"""Tests du module 3 — analyse."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app_logengine.m1_ingestion import list_input_files, read_sources, structure_stream
from app_logengine.m2_pipeline import LogNormalise, run_pipeline
from app_logengine.m3_analysis import (
    collect_ips,
    compare_ips,
    count_by_level,
    count_by_user,
    detect_bruteforce,
    get_active_ips,
    get_error_ips,
    is_login_failure,
    is_login_success,
    load_blacklist,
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
) -> LogNormalise:
    """LogNormalise minimal, daté de DEBUT + secondes."""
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
) -> list[LogNormalise]:
    """Série de `nombre` échecs de connexion espacés de `pas` secondes."""
    return [log(debut + i * pas, payload=ECHEC, **champs) for i in range(nombre)]


# --- counters.py ------------------------------------------------------------

def test_count_by_level_et_by_user() -> None:
    logs = [
        log(severite="INFO", utilisateur="alice"),
        log(severite="ERROR", utilisateur="bob"),
        log(severite="ERROR", utilisateur="alice"),
    ]
    assert count_by_level(logs) == {"INFO": 1, "ERROR": 2}
    assert count_by_user(logs) == {"alice": 2, "bob": 1}


def test_compteurs_flux_vide_et_dict_simple() -> None:
    resultat = count_by_level([])
    assert resultat == {}
    assert type(resultat) is dict  # pas de defaultdict qui fuit vers l'appelant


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
    logs = [
        log(ip="10.0.0.1", severite="INFO"),
        log(ip="10.0.0.2", severite="ERROR"),
        log(ip="10.0.0.3", severite="CRITICAL"),
        log(ip="10.0.0.2", severite="WARNING"),
    ]
    assert get_active_ips(logs) == {"10.0.0.1", "10.0.0.2", "10.0.0.3"}
    assert get_error_ips(logs) == {"10.0.0.2", "10.0.0.3"}
    assert collect_ips(iter(logs)) == (get_active_ips(logs), get_error_ips(logs))


def test_collect_ips_lit_un_generateur_une_seule_fois() -> None:
    flux = (entree for entree in [log(ip="1.1.1.1", severite="ERROR")])
    actives, erreurs = collect_ips(flux)
    assert actives == erreurs == {"1.1.1.1"}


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


def test_logs_non_chronologiques_reinitialisent() -> None:
    logs = [*echecs(3, debut=100), *echecs(3, debut=0)]
    assert list(detect_bruteforce(logs, max_failures=5)) == []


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
    assert sum(count_by_level(logs).values()) == len(logs)
    actives, erreurs = collect_ips(logs)
    assert erreurs <= actives
    assert list(detect_bruteforce(logs))  # les jeux de test contiennent des attaques
