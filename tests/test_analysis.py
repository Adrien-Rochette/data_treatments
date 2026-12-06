"""Tests du module 3 — analyse."""

from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app_logengine.m1_ingestion import list_input_files, read_sources, structure_stream
from app_logengine.m2_pipeline import IP_INCONNUE, NormalizedLog, run_pipeline
from app_logengine.m3_analysis import (
    NIVEAUX_ERREUR,
    BruteforceTracker,
    StreamStats,
    compare_ips,
    detect_bruteforce,
    is_login_failure,
    is_login_success,
    load_blacklist,
    slide_window,
    track_stats,
)

DEBUT = datetime(2026, 12, 1, 8, 0, 0)
ECHEC = {"action": "connexion", "details": {"resultat": "echec"}}
SUCCES = {"action": "login_success"}


def log(
    secondes: int = 0,
    *,
    ip: str = "10.0.0.1",
    utilisateur: str = "root",
    severite: str = "INFO",
    payload: object = None,
) -> NormalizedLog:
    """NormalizedLog minimal, daté de DEBUT + secondes."""
    return {
        "identifiant": utilisateur,
        "severite": severite,
        "horodatage": DEBUT + timedelta(seconds=secondes),
        "connexion": (ip, 22, "SSH"),
        "payload": payload if payload is not None else {"action": "lecture"},  # type: ignore[typeddict-item]
        "source": ("test.csv", 2),
        "resume": "",
    }


def echecs(
    nombre: int, pas: int = 5, debut: int = 0, **champs: str
) -> list[NormalizedLog]:
    """Série de `nombre` échecs de connexion espacés de `pas` secondes."""
    return [log(debut + i * pas, payload=ECHEC, **champs) for i in range(nombre)]


# --- stats.py : defaultdict et set en un seul passage ------------------------

def stats_de(logs: list[NormalizedLog]) -> StreamStats:
    """Statistiques d'une liste de logs, calculées par track_stats."""
    stats = StreamStats()
    for _ in track_stats(iter(logs), stats):
        pass
    return stats


def test_compteurs_par_niveau_et_par_utilisateur() -> None:
    stats = stats_de(
        [
            log(severite="INFO", utilisateur="alice"),
            log(severite="ERROR", utilisateur="bob"),
            log(severite="ERROR", utilisateur="alice"),
        ]
    )
    assert stats.par_niveau == {"INFO": 1, "ERROR": 2}
    assert stats.par_utilisateur == {"alice": 2, "bob": 1}
    assert stats.par_niveau["CRITICAL"] == 0  # defaultdict : pas de KeyError


# --- ip_sets.py -------------------------------------------------------------

def test_load_blacklist(tmp_path: Path) -> None:
    fichier = tmp_path / "blacklist.txt"
    fichier.write_text(
        "# commentaire\n203.0.113.7\n\n  198.51.100.23  # fin de ligne\n"
        "pas-une-ip\n2001:0db8:0000::0012\n",
        encoding="utf-8",
    )
    blacklist = load_blacklist(fichier)
    assert isinstance(blacklist, frozenset)
    # L'IPv6 est réécrite sous forme abrégée, comme dans le module 1.
    assert blacklist == {"203.0.113.7", "198.51.100.23", "2001:db8::12"}


def test_ips_actives_et_en_erreur() -> None:
    stats = stats_de(
        [
            log(ip="10.0.0.1", severite="INFO"),
            log(ip="10.0.0.2", severite="ERROR"),
            log(ip="10.0.0.3", severite="CRITICAL"),
            log(ip="10.0.0.2", severite="WARNING"),
        ]
    )
    assert stats.ips_actives == {"10.0.0.1", "10.0.0.2", "10.0.0.3"}
    assert stats.ips_erreur == {"10.0.0.2", "10.0.0.3"}
    assert NIVEAUX_ERREUR == {"ERROR", "CRITICAL"}


def test_ip_inconnue_comptee_sans_etre_une_ip_active() -> None:
    stats = stats_de([log(ip=IP_INCONNUE, severite="CRITICAL"), log(ip="10.0.0.1")])
    assert stats.total == 2
    assert stats.par_niveau["CRITICAL"] == 1
    assert stats.ips_actives == {"10.0.0.1"}
    assert stats.ips_erreur == set()


def test_compare_ips() -> None:
    actives = {"1.1.1.1", "2.2.2.2"}
    blacklist = frozenset({"2.2.2.2", "3.3.3.3"})
    resultat = compare_ips(actives, blacklist)
    assert resultat == {
        "union": {"1.1.1.1", "2.2.2.2", "3.3.3.3"},
        "intersection": {"2.2.2.2"},
        "difference": {"1.1.1.1"},
        "difference_symetrique": {"1.1.1.1", "3.3.3.3"},
    }
    assert actives == {"1.1.1.1", "2.2.2.2"}  # les entrées ne sont pas modifiées


# --- bruteforce.py : reconnaissance des connexions ---------------------------

@pytest.mark.parametrize(
    "payload",
    [
        {"action": "login_failed"},
        {"action": "CONNEXION_REFUSEE"},
        ECHEC,
        {"payload": {"action": "connexion", "resultat": "echec"}},
        {"payload": "Échec de connexion"},
    ],
)
def test_is_login_failure(payload: dict[str, object]) -> None:
    entree = log(payload=payload)
    assert is_login_failure(entree)
    assert not is_login_success(entree)


@pytest.mark.parametrize(
    "payload",
    [
        SUCCES,
        {"action": "connexion", "details": {"resultat": "succes"}},
        {"payload": "connexion réussie"},
        {"payload": {"action": "connexion", "resultat": "réussite"}},
    ],
)
def test_is_login_success(payload: dict[str, object]) -> None:
    entree = log(payload=payload)
    assert is_login_success(entree)
    assert not is_login_failure(entree)


def test_evenement_neutre() -> None:
    entree = log(payload={"action": "connexion", "duree_ms": 12, "note": "x"})
    assert not is_login_failure(entree)
    assert not is_login_success(entree)


# --- bruteforce.py : détection ----------------------------------------------

def test_alerte_au_seuil() -> None:
    alertes = list(detect_bruteforce(echecs(5), max_failures=5, window_seconds=60))
    assert len(alertes) == 1
    alerte = alertes[0]
    assert alerte["type"] == "bruteforce"
    assert (alerte["ip"], alerte["utilisateur"]) == ("10.0.0.1", "root")
    assert alerte["tentatives"] == 5
    assert alerte["duree"] == 20.0
    assert alerte["debut"].tzinfo is timezone.utc


def test_pas_d_alerte_sous_le_seuil() -> None:
    assert list(detect_bruteforce(echecs(4), max_failures=5)) == []


def test_une_seule_alerte_par_serie() -> None:
    assert len(list(detect_bruteforce(echecs(12, pas=2), max_failures=5))) == 1


def test_echecs_hors_fenetre_ignores() -> None:
    # 5 échecs espacés de 30 s : jamais 5 dans une fenêtre de 60 s.
    assert list(detect_bruteforce(echecs(5, pas=30), window_seconds=60)) == []


def test_succes_remet_la_serie_a_zero() -> None:
    logs = [*echecs(4), log(25, payload=SUCCES), *echecs(4, debut=30)]
    assert list(detect_bruteforce(logs, max_failures=5)) == []


def test_nouvelle_alerte_apres_une_pause() -> None:
    logs = [*echecs(5), *echecs(5, debut=500)]
    assert len(list(detect_bruteforce(logs, max_failures=5))) == 2


def test_series_separees_par_ip_et_utilisateur() -> None:
    logs = [
        *echecs(3, ip="1.1.1.1"),
        *echecs(3, ip="2.2.2.2"),
        *echecs(3, utilisateur="bob"),
    ]
    assert list(detect_bruteforce(logs, max_failures=4)) == []


def test_retour_en_arriere_de_plus_d_une_fenetre_reinitialise() -> None:
    # Ex. second fichier plus ancien que le premier : nouvelle série.
    logs = [*echecs(3, debut=100), *echecs(3, debut=0)]
    assert list(detect_bruteforce(logs, max_failures=5)) == []


def test_leger_desordre_tolere() -> None:
    # Deux sources fusionnées : un échec arrive avec quelques secondes de retard.
    logs = [log(s, payload=ECHEC) for s in (0, 10, 20, 15, 30)]
    (alerte,) = detect_bruteforce(logs, max_failures=5, window_seconds=60)
    assert alerte["tentatives"] == 5
    assert alerte["duree"] == 30.0  # la fenêtre reste triée


def date(secondes: int) -> datetime:
    return (DEBUT + timedelta(seconds=secondes)).replace(tzinfo=timezone.utc)


def test_slide_window_while_else() -> None:
    dates: deque[datetime] = deque()
    assert slide_window(dates, date(0), 60)  # fenêtre vide : nouvelle série
    assert not slide_window(dates, date(30), 60)  # break : la série continue
    assert slide_window(dates, date(200), 60)  # tout vidé sans break : else
    assert list(dates) == [date(200)]


def test_purge_libere_les_couples_inactifs() -> None:
    suivi = BruteforceTracker(max_failures=5, window_seconds=60, intervalle_purge=3)
    for i in range(3):  # trois couples différents, un échec chacun
        suivi.observe(log(i, ip=f"10.0.0.{i}", payload=ECHEC))
    assert len(suivi.fenetres) == 3  # 3e log : purge, mais rien n'a expiré
    suivi.observe(log(500))
    suivi.observe(log(501))
    suivi.observe(log(502))  # 6e log : purge à t = 502 s
    assert len(suivi.fenetres) == 0


def test_purge_sans_effet_sur_la_detection() -> None:
    logs = [*echecs(4), *echecs(3, ip="9.9.9.9", debut=30), *echecs(5, debut=500)]
    avec = BruteforceTracker(max_failures=5, intervalle_purge=2)
    sans = BruteforceTracker(max_failures=5)
    assert [avec.observe(x) for x in logs] == [sans.observe(x) for x in logs]


def test_fuseaux_melanges() -> None:
    logs = echecs(3)
    for i in range(2):
        aware = log(15 + i * 5, payload=ECHEC)
        aware["horodatage"] = aware["horodatage"].replace(tzinfo=timezone.utc)
        logs.append(aware)
    assert len(list(detect_bruteforce(logs, max_failures=5))) == 1


@pytest.mark.parametrize("parametres", [{"max_failures": 0}, {"window_seconds": -1}])
def test_parametres_invalides(parametres: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        list(detect_bruteforce([], **parametres))


# --- intégration M1 -> M2 -> M3 ---------------------------------------------

def test_pipeline_complet_sur_data_input() -> None:
    fichiers = list_input_files()
    if not fichiers:
        pytest.skip("aucun fichier dans data_input")
    logs = list(run_pipeline(structure_stream(read_sources(fichiers))))
    stats = stats_de(logs)
    assert sum(stats.par_niveau.values()) == stats.total == len(logs)
    assert stats.ips_erreur <= stats.ips_actives
    assert list(detect_bruteforce(logs))  # les jeux de test contiennent des attaques
