"""Tests du module 4.1 — moteur de règles."""

import json
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from app_logengine.m1_ingestion import list_input_files, read_sources, structure_stream
from app_logengine.m2_pipeline import LogNormalise, run_pipeline
from app_logengine.m3_analysis import detect_bruteforce
from app_logengine.m4_rules import (
    REGLES,
    Alerte,
    BilanRegles,
    Etat,
    RegleInconnueError,
    apply_security_rules,
    get_rule,
    list_rules,
    load_rules_config,
    make_alert,
    register_rule,
    resolve_rules,
    rule_blacklisted_ip,
    rule_bruteforce,
    rule_critical,
    rule_error_flood,
    rule_parameters,
    unregister_rule,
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
        "source": ("test.csv", secondes + 2),
        "resume": f"log {secondes}",
    }


def echecs(
    nombre: int, pas: int = 5, debut: int = 0, **champs: str
) -> list[LogNormalise]:
    """Série de `nombre` échecs de connexion espacés de `pas` secondes."""
    return [log(debut + i * pas, payload=ECHEC, **champs) for i in range(nombre)]


# --- registry.py ------------------------------------------------------------


def test_regles_integrees_enregistrees() -> None:
    assert {"blacklisted_ip", "bruteforce", "critical", "error_flood"} <= set(
        list_rules()
    )
    assert get_rule("bruteforce") is rule_bruteforce
    assert get_rule("rule_critical") is rule_critical  # préfixe toléré
    assert get_rule(" Critical ") is rule_critical


def test_regle_inconnue() -> None:
    with pytest.raises(RegleInconnueError, match="inconnue"):
        get_rule("nexiste_pas")
    with pytest.raises(KeyError):  # RegleInconnueError hérite de KeyError
        unregister_rule("nexiste_pas")


def test_register_rule_decorateur_et_doublon() -> None:
    @register_rule
    def rule_test_temporaire(entree: LogNormalise, etat: Etat, /) -> Alerte | None:
        return None

    try:
        assert REGLES["test_temporaire"] is rule_test_temporaire
        assert register_rule(rule_test_temporaire) is rule_test_temporaire  # idempotent

        def rule_test_temporaire_bis(
            entree: LogNormalise, etat: Etat, /
        ) -> Alerte | None:
            return None

        rule_test_temporaire_bis.__name__ = "rule_test_temporaire"
        with pytest.raises(ValueError, match="déjà enregistrée"):
            register_rule(rule_test_temporaire_bis)
    finally:
        unregister_rule("test_temporaire")
    assert "test_temporaire" not in REGLES


# --- builtin.py -------------------------------------------------------------


def test_rule_critical() -> None:
    assert rule_critical(log(severite="INFO"), {}) is None
    alerte = rule_critical(log(severite="CRITICAL"), {})
    assert alerte is not None
    assert alerte["regle"] == "critical"
    assert alerte["niveau"] == "CRITICAL"
    assert alerte["source"] == ("test.csv", 2)


def test_rule_blacklisted_ip_une_alerte_par_ip() -> None:
    blacklist = frozenset({"6.6.6.6"})
    etat: Etat = {}
    resultats = [
        rule_blacklisted_ip(log(ip=ip), etat, blacklist=blacklist)
        for ip in ("1.1.1.1", "6.6.6.6", "6.6.6.6")
    ]
    assert resultats[0] is None
    assert resultats[1] is not None and resultats[1]["ip"] == "6.6.6.6"
    assert resultats[2] is None  # déjà signalée
    assert rule_blacklisted_ip(log(ip="6.6.6.6"), {}) is None  # blacklist vide


def test_rule_error_flood_au_seuil() -> None:
    etat: Etat = {}
    resultats = [
        rule_error_flood(log(severite=niveau), etat, seuil_erreurs=3)
        for niveau in ("ERROR", "INFO", "CRITICAL", "ERROR", "ERROR")
    ]
    assert [r is not None for r in resultats] == [False, False, False, True, False]


def _bruteforce(logs: list[LogNormalise], **config: int) -> list[Alerte]:
    etat: Etat = {}
    return [
        alerte
        for entree in logs
        if (alerte := rule_bruteforce(entree, etat, **config)) is not None
    ]


def test_rule_bruteforce() -> None:
    assert len(_bruteforce(echecs(5), max_failures=5)) == 1
    assert _bruteforce(echecs(4), max_failures=5) == []
    assert len(_bruteforce(echecs(12, pas=2), max_failures=5)) == 1  # 1 par série
    assert _bruteforce(echecs(5, pas=30), window_seconds=60) == []
    assert (
        _bruteforce([*echecs(4), log(25, payload=SUCCES), *echecs(4, debut=30)]) == []
    )
    assert len(_bruteforce([*echecs(5), *echecs(5, debut=500)])) == 2


def test_rule_bruteforce_meme_resultat_que_le_module_3() -> None:
    logs = [
        *echecs(6, ip="1.1.1.1"),
        *echecs(3, ip="2.2.2.2", debut=10),
        log(40, payload=SUCCES, ip="1.1.1.1"),
        *echecs(7, ip="1.1.1.1", debut=45, pas=3),
        *echecs(5, ip="1.1.1.1", debut=400),
    ]
    m3 = list(detect_bruteforce(logs, max_failures=5, window_seconds=60))
    m4 = _bruteforce(logs, max_failures=5, window_seconds=60)
    assert [(a["ip"], a["utilisateur"]) for a in m3] == [
        (a["ip"], a["utilisateur"]) for a in m4
    ]


# --- engine.py : résolution et paramètres ------------------------------------


def test_resolve_rules() -> None:
    def rule_maison(entree: LogNormalise, etat: Etat, /) -> Alerte | None:
        return None

    assert [nom for nom, _ in resolve_rules()] == sorted(REGLES)
    resolues = resolve_rules("critical", rule_maison, rule_maison)
    assert [nom for nom, _ in resolues] == ["critical", "maison", "maison#2"]
    with pytest.raises(TypeError):
        resolve_rules(42)  # type: ignore[arg-type]
    with pytest.raises(RegleInconnueError):
        resolve_rules("inconnue")


def test_rule_parameters_par_introspection() -> None:
    config = {"max_failures": 3, "window_seconds": 10, "blacklist": frozenset()}
    assert rule_parameters(rule_bruteforce, config) == {
        "max_failures": 3,
        "window_seconds": 10,
    }
    assert rule_parameters(rule_critical, config) == {}

    def rule_tout(entree: LogNormalise, etat: Etat, /, **reste: object) -> None:
        return None

    assert rule_parameters(rule_tout, config) == config


# --- engine.py : apply_security_rules ----------------------------------------


def test_apply_security_rules_fonctions_et_kwargs() -> None:
    logs = [*echecs(3, ip="6.6.6.6"), log(20, severite="CRITICAL")]
    bilan = BilanRegles()
    alertes = list(
        apply_security_rules(
            rule_bruteforce,
            "critical",
            rule_blacklisted_ip,
            logs=logs,
            bilan=bilan,
            max_failures=3,
            blacklist=frozenset({"6.6.6.6"}),
        )
    )
    assert [a["regle"] for a in alertes] == ["blacklisted_ip", "bruteforce", "critical"]
    assert bilan.regles == ("bruteforce", "critical", "blacklisted_ip")
    assert bilan.logs_analyses == 4
    assert bilan.total_alertes == 3
    assert bilan.parametres_inutilises == frozenset()


def test_apply_security_rules_avec_lambda() -> None:
    logs = [log(utilisateur="guest"), log(utilisateur="alice")]
    alertes = list(
        apply_security_rules(
            lambda entree, etat: (
                make_alert("guest", "WARNING", entree, "compte invité")
                if entree["identifiant"] == "guest"
                else None
            ),
            logs=logs,
        )
    )
    assert [a["utilisateur"] for a in alertes] == ["guest"]


def test_apply_security_rules_est_paresseux() -> None:
    lus: list[int] = []

    def flux() -> Iterator[LogNormalise]:
        for i in range(3):
            lus.append(i)
            yield log(i, severite="CRITICAL")

    alertes = apply_security_rules("critical", logs=flux())
    assert lus == []  # rien n'est lu avant le parcours
    next(alertes)
    assert lus == [0]  # un seul log lu pour la première alerte


def test_regles_verifiees_avant_le_parcours() -> None:
    with pytest.raises(RegleInconnueError):
        apply_security_rules("inconnue", logs=[])  # sans list() : erreur immédiate


def test_regle_fautive_desactivee_les_autres_continuent() -> None:
    def rule_fragile(entree: LogNormalise, etat: Etat, /) -> Alerte | None:
        raise RuntimeError("boum")

    bilan = BilanRegles()
    logs = [log(i, severite="CRITICAL") for i in range(3)]
    alertes = list(
        apply_security_rules(rule_fragile, "critical", logs=logs, bilan=bilan)
    )
    assert len(alertes) == 3
    assert bilan.erreurs == {"fragile": "RuntimeError: boum"}


def test_config_invalide_desactive_la_regle() -> None:
    bilan = BilanRegles()
    list(
        apply_security_rules("bruteforce", logs=echecs(2), bilan=bilan, max_failures=0)
    )
    assert "bruteforce" in bilan.erreurs


def test_parametre_inutilise_signale() -> None:
    bilan = BilanRegles()
    list(apply_security_rules("critical", logs=[], bilan=bilan, max_failure=3))
    assert bilan.parametres_inutilises == {"max_failure"}


# --- engine.py : configuration -----------------------------------------------


def test_load_rules_config(tmp_path: Path) -> None:
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "blacklist.txt").write_text("6.6.6.6\n", encoding="utf-8")
    settings = tmp_path / "config" / "settings.json"
    settings.write_text(
        json.dumps(
            {
                "bruteforce": {"max_failures": 3, "window_seconds": 30},
                "paths": {"blacklist": "config/blacklist.txt"},
            }
        ),
        encoding="utf-8",
    )
    assert load_rules_config(settings) == {
        "max_failures": 3,
        "window_seconds": 30,
        "blacklist": frozenset({"6.6.6.6"}),
    }


def test_load_rules_config_blacklist_absente(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"paths": {"blacklist": "absente.txt"}}), "utf-8")
    assert load_rules_config(settings) == {"blacklist": frozenset()}


# --- intégration M1 -> M2 -> M4 ---------------------------------------------


def test_moteur_sur_data_input() -> None:
    fichiers = list_input_files()
    if not fichiers:
        pytest.skip("aucun fichier dans data_input")
    config = load_rules_config()

    def flux() -> Iterator[LogNormalise]:
        return run_pipeline(structure_stream(read_sources(fichiers)))

    bilan = BilanRegles()
    alertes = list(apply_security_rules(logs=flux(), bilan=bilan, **config))
    assert bilan.erreurs == {}
    assert len(alertes) == bilan.total_alertes
    attendu = list(
        detect_bruteforce(
            flux(),
            max_failures=config["max_failures"],
            window_seconds=config["window_seconds"],
        )
    )
    assert bilan.alertes_par_regle["bruteforce"] == len(attendu) > 0
