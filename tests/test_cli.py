"""Tests de la configuration, des statistiques M3, des exports et de la CLI."""

import csv
import json
import subprocess
import sys
from collections import Counter
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app_logengine.cli import build_parser, main, resolve_inputs, run_analysis
from app_logengine.config import load_settings, parse_settings
from app_logengine.exceptions import (
    ConfigError,
    FormatError,
    LogEngineError,
    ParseError,
    UnknownRuleError,
)
from app_logengine.m1_ingestion import read_sources, structure_stream
from app_logengine.m1_ingestion.parser import SEVERITES as SEVERITES_PARSER
from app_logengine.m2_pipeline import NormalizedLog, run_pipeline
from app_logengine.m3_analysis import StreamStats, track_stats
from app_logengine.models import SEVERITES, Severity
from app_logengine.reporting import (
    export_report_json,
    format_console,
    tee_alerts_csv,
)
from app_logengine.utils import RACINE_PROJET

# --------------------------------------------------------------------------- #
# models
# --------------------------------------------------------------------------- #


def test_severity_source_unique() -> None:
    assert {niveau.value for niveau in Severity} == SEVERITES
    assert SEVERITES_PARSER is SEVERITES  # le parser n'a pas sa propre copie


@pytest.mark.parametrize(
    "exception", [ConfigError, FormatError, ParseError, UnknownRuleError]
)
def test_exceptions_heritent_de_logengineerror(exception: type[Exception]) -> None:
    assert issubclass(exception, LogEngineError)


def test_severity_from_text_et_ordre() -> None:
    assert Severity.from_text(" warning ") is Severity.WARNING
    assert Severity.INFO.rang < Severity.CRITICAL.rang
    assert Severity.at_least(Severity.ERROR) == {"ERROR", "CRITICAL"}
    with pytest.raises(ValueError, match="FATAL"):
        Severity.from_text("FATAL")


# --------------------------------------------------------------------------- #
# config
# --------------------------------------------------------------------------- #


def test_load_settings(projet: Path) -> None:
    settings = load_settings(projet)
    racine = projet.parent.parent
    assert settings.regles.seuil_erreurs == 3
    assert settings.paths.sources == (racine / "data_input",)
    assert settings.paths.output == racine / "data_output"
    assert settings.load_blacklist() == {"203.0.113.7", "198.51.100.23"}


def test_settings_immuable(projet: Path) -> None:
    settings = load_settings(projet)
    with pytest.raises(AttributeError):
        settings.regles = settings.regles  # type: ignore[misc]


def test_rules_config_surcharges(projet: Path) -> None:
    config = load_settings(projet).rules_config(max_failures=2, window_seconds=None)
    assert config["max_failures"] == 2
    assert config["window_seconds"] == 60  # None = option non donnée
    assert config["seuil_erreurs"] == 3


def test_settings_par_defaut(tmp_path: Path) -> None:
    settings = parse_settings({}, tmp_path)
    assert settings.regles.max_failures == 5
    assert settings.paths.sources == (tmp_path / "data_input",)
    assert settings.paths.blacklist is None
    assert settings.load_blacklist() == frozenset()


@pytest.mark.parametrize(
    "donnees",
    [
        {"bruteforce": {"max_failures": 0}},
        {"bruteforce": {"window_seconds": "60"}},
        {"regles": {"seuil_erreurs": True}},
        {"bruteforce": []},
        {"paths": {"sources": 3}},
        {"paths": {"output": ""}},
    ],
)
def test_settings_invalides(tmp_path: Path, donnees: dict[str, object]) -> None:
    with pytest.raises(ConfigError):
        parse_settings(donnees, tmp_path)


def test_settings_fichier_absent_ou_casse(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="introuvable"):
        load_settings(tmp_path / "absent.json")
    casse = tmp_path / "settings.json"
    casse.write_text("{pas du json", encoding="utf-8")
    with pytest.raises(ConfigError, match="JSON"):
        load_settings(casse)


def test_blacklist_absente_donne_ensemble_vide(tmp_path: Path) -> None:
    settings = parse_settings({"paths": {"blacklist": "absente.txt"}}, tmp_path)
    assert settings.load_blacklist() == frozenset()


def test_settings_du_projet_valide() -> None:
    settings = load_settings()
    assert settings.regles.max_failures > 0
    assert settings.paths.blacklist is not None


# --------------------------------------------------------------------------- #
# M3 — statistiques en un seul passage
# --------------------------------------------------------------------------- #


def test_track_stats_un_seul_passage(log_file: Path) -> None:
    def logs() -> Iterator[NormalizedLog]:
        """Nouveau flux à chaque appel (un générateur ne se lit qu'une fois)."""
        return run_pipeline(structure_stream(read_sources([log_file])))

    stats = StreamStats()
    sortie = list(track_stats(logs(), stats))
    assert len(sortie) == stats.total == 7
    assert stats.par_niveau == Counter(x["severite"] for x in logs())
    assert stats.par_utilisateur == Counter(x["identifiant"] for x in logs())
    assert stats.ips_actives == {x["connexion"][0] for x in logs()}
    assert stats.ips_erreur == {"203.0.113.7", "10.0.0.5"}
    assert stats.top_users(1) == [("admin", 5)]
    assert stats.debut == datetime(2026, 12, 1, 8, 0, tzinfo=timezone.utc)
    assert stats.fin == datetime(2026, 12, 1, 8, 3, tzinfo=timezone.utc)


def test_track_stats_est_paresseux() -> None:
    stats = StreamStats()
    flux = track_stats(iter(()), stats)
    assert stats.total == 0 and next(flux, None) is None


# --------------------------------------------------------------------------- #
# Pipeline complet et exports
# --------------------------------------------------------------------------- #


def test_run_analysis(projet: Path, tmp_path: Path) -> None:
    settings = load_settings(projet)
    vues: list[str] = []
    resultat = run_analysis(
        list(resolve_inputs(settings.paths.sources)),
        settings,
        afficher=lambda alerte: vues.append(alerte["regle"]),
        mesurer_memoire=True,
    )
    rapport = resultat.rapport
    assert rapport["lignes"]["valides"] == 7
    assert rapport["lignes"]["invalides"] == 1
    assert rapport["lignes"]["texte_brut"] == 0
    assert rapport["pipeline"] == {"entrees": 7, "rejetees": 0}
    assert rapport["logs"]["par_niveau"] == {"INFO": 1, "ERROR": 5, "CRITICAL": 1}
    assert rapport["ips"]["intersection"] == ["203.0.113.7"]
    assert rapport["ips"]["erreurs_par_ip"] == {"203.0.113.7": 5, "10.0.0.5": 1}
    assert rapport["ips"]["union"] == sorted(
        {"192.168.1.10", "203.0.113.7", "10.0.0.5", "198.51.100.23"}
    )
    assert rapport["alertes"]["par_regle"] == {
        "blacklisted_ip": 1, "bruteforce": 1, "critical": 1, "error_flood": 1
    }
    assert sorted(vues) == sorted(rapport["alertes"]["par_regle"])
    assert rapport["performance"]["pic_memoire_ko"] is not None
    assert "blacklist" not in rapport["parametres"]
    assert rapport["parametres"]["niveau_min"] is None

    # Fichiers écrits dans le dossier output de settings.json.
    csv_alertes, json_rapport = resultat.fichiers_ecrits
    assert csv_alertes.parent == tmp_path / "data_output"
    with csv_alertes.open(encoding="utf-8-sig", newline="") as fichier:
        lignes = list(csv.DictReader(fichier, delimiter=";"))
    assert len(lignes) == 4 and lignes[0]["fichier"] == "logs.csv"
    assert json.loads(json_rapport.read_text("utf-8"))["alertes"]["total"] == 4


def test_run_analysis_regles_choisies(projet: Path) -> None:
    settings = load_settings(projet)
    resultat = run_analysis(
        list(resolve_inputs(settings.paths.sources)),
        settings,
        regles=["critical"],
        exporter_csv=False,
        exporter_json=False,
        nb_exemples=0,
    )
    assert resultat.fichiers_ecrits == []
    assert resultat.rapport["alertes"]["par_regle"] == {"critical": 1}
    assert resultat.rapport["alertes"]["exemples"] == []


def test_run_analysis_blacklist_surchargee(projet: Path) -> None:
    settings = load_settings(projet)
    rapport = run_analysis(
        list(resolve_inputs(settings.paths.sources)),
        settings,
        regles=["blacklisted_ip"],
        surcharges={"blacklist": frozenset({"10.0.0.5"})},
        exporter_csv=False,
        exporter_json=False,
    ).rapport
    assert rapport["ips"]["blacklist"] == ["10.0.0.5"]
    assert rapport["ips"]["intersection"] == ["10.0.0.5"]
    assert rapport["alertes"]["par_regle"] == {"blacklisted_ip": 1}


def test_run_analysis_niveau_min(projet: Path) -> None:
    settings = load_settings(projet)
    rapport = run_analysis(
        list(resolve_inputs(settings.paths.sources)),
        settings,
        niveau_min=Severity.ERROR,
        exporter_csv=False,
        exporter_json=False,
    ).rapport
    assert rapport["logs"]["par_niveau"] == {"ERROR": 5, "CRITICAL": 1}
    assert rapport["parametres"]["niveau_min"] == "ERROR"


def test_resolve_inputs(tmp_path: Path, log_file: Path) -> None:
    (tmp_path / "notes.json").write_text("{}", encoding="utf-8")
    assert list(resolve_inputs([tmp_path])) == [log_file]  # dossier : .csv/.txt
    assert list(resolve_inputs([tmp_path / "notes.json"])) == [
        tmp_path / "notes.json"  # fichier explicite : M1 décidera
    ]
    assert list(resolve_inputs([tmp_path / "absent.csv"])) == []


def test_tee_alerts_csv_paresseux(tmp_path: Path) -> None:
    chemin = tmp_path / "sortie" / "alertes.csv"
    flux = tee_alerts_csv(iter(()), chemin)
    assert not chemin.exists()  # rien n'est écrit avant le parcours
    assert list(flux) == []
    assert chemin.read_text("utf-8-sig").startswith("regle;niveau")


def test_export_et_format_console(projet: Path, tmp_path: Path) -> None:
    settings = load_settings(projet)
    rapport = run_analysis(
        list(resolve_inputs(settings.paths.sources)),
        settings,
        exporter_csv=False,
        exporter_json=False,
    ).rapport
    texte = format_console(rapport)
    assert "Lignes CSV invalides : 1" in texte
    assert "203.0.113.7" in texte
    chemin = export_report_json(rapport, tmp_path / "r.json")
    assert json.loads(chemin.read_text("utf-8"))["fichiers"] == ["logs.csv"]


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def test_main_sans_commande_lance_run(
    projet: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["-s", str(projet), "--sans-export"]) == 0
    sortie = capsys.readouterr().out
    assert "RAPPORT LOG-ENGINE" in sortie
    assert "Alertes : 4" in sortie


def test_main_run_fichier_et_options(
    projet: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fichier = tmp_path / "data_input" / "logs.csv"
    code = main(
        ["-s", str(projet), "run", str(fichier), "--max-failures", "10",
         "-r", "bruteforce", "-a", "-f", "json", "-o", str(tmp_path / "out")]
    )
    assert code == 0
    sortie = capsys.readouterr().out
    assert "Alertes : 0" in sortie  # 5 échecs < 10
    assert len(list((tmp_path / "out").glob("rapport_*.json"))) == 1
    assert not list((tmp_path / "out").glob("alertes_*.csv"))


def test_main_erreurs_utilisateur(
    projet: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["-s", str(projet), "run", "-r", "inexistante"]) == 2
    assert "règle inconnue" in capsys.readouterr().err
    assert main(["-s", str(tmp_path / "absent.json")]) == 2
    assert "introuvable" in capsys.readouterr().err
    assert main(["-s", str(projet), "run", str(tmp_path / "vide")]) == 2
    with pytest.raises(SystemExit):
        main(["run", "--max-failures", "0"])
    with pytest.raises(SystemExit):
        main(["run", "--niveau-min", "FATAL"])


def test_bug_non_deguise_en_erreur_utilisateur(
    projet: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Une exception qui n'est pas une LogEngineError est un bug : elle remonte.
    def boum(*args: object, **kwargs: object) -> None:
        raise ValueError("bug interne")

    monkeypatch.setattr("app_logengine.cli.run_analysis", boum)
    with pytest.raises(ValueError, match="bug interne"):
        main(["-s", str(projet), "--sans-export"])


@pytest.mark.parametrize(
    "commande",
    [["main.py"], ["-m", "app_logengine"]],
)
def test_code_de_sortie_transmis_au_systeme(
    tmp_path: Path, commande: list[str]
) -> None:
    resultat = subprocess.run(
        [sys.executable, *commande, "run", str(tmp_path / "absent.csv")],
        cwd=RACINE_PROJET,
        capture_output=True,
    )
    assert resultat.returncode == 2
    # Vers un tube, la sortie est en UTF-8 (accents lisibles dans Git Bash).
    assert "générez-en" in resultat.stderr.decode("utf-8")


def test_main_generate(projet: Path, tmp_path: Path) -> None:
    assert main(["-s", str(projet), "generate", "-n", "50", "-g", "3"]) == 0
    (chemin,) = (tmp_path / "data_temp" / "sample").glob("simulation_50_*.csv")
    assert len(chemin.read_text("utf-8").splitlines()) == 51  # en-tête + 50


def test_main_audit(
    projet: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["-s", str(projet), "audit", "-o", str(tmp_path / "audit")]) == 0
    sortie = capsys.readouterr().out
    assert "cli.cmd_audit" in sortie
    (chemin,) = (tmp_path / "audit").glob("audit_*.json")
    audit = json.loads(chemin.read_text("utf-8"))
    noms_locaux = {variable["nom"] for variable in audit["locals"]}
    assert {"args", "settings", "resultat", "rapport"} <= noms_locaux
    assert any(v["nom"] == "run_analysis" for v in audit["globals"])


def test_main_regles(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["regles"]) == 0
    assert "bruteforce" in capsys.readouterr().out


def test_parser_aide_liste_les_commandes() -> None:
    aide = build_parser().format_help()
    for commande in ("run", "generate", "audit", "regles"):
        assert commande in aide
