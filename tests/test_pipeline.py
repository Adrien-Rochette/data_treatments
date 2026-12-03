"""Tests du module 2 — pipeline."""

from collections.abc import Iterable, Iterator
from datetime import datetime
from itertools import count, islice
from pathlib import Path

import pytest

from app_logengine.m1_ingestion import (
    Bilan,
    LogRecord,
    read_sources,
    structure_stream,
)
from app_logengine.m2_pipeline import (
    build_pipeline,
    clean_text,
    drop_empty,
    normalize,
    normalize_data,
    route_entry,
    run_pipeline,
    severity_filter,
    valid_log_filter,
)


def log(**champs: object) -> LogRecord:
    """LogRecord valide, dont on peut remplacer certains champs."""
    base: dict[str, object] = {
        "identifiant": "alice",
        "severite": "INFO",
        "horodatage": datetime(2026, 12, 1, 8, 0, 0),
        "connexion": ("192.168.1.10", 443, "https"),
        "payload": {"action": "lecture"},
        "source": ("test.csv", 2),
    }
    base.update(champs)
    return base  # type: ignore[return-value]


# --- filters.py -------------------------------------------------------------

def test_drop_empty_retire_les_entrees_vides() -> None:
    assert list(drop_empty([None, "", {}, (), "texte", log()])) == ["texte", log()]


@pytest.mark.parametrize(
    "invalide",
    [
        "pas un dictionnaire",
        {"identifiant": "alice"},
        log(identifiant="  "),
        log(severite="DEBUG"),
        log(horodatage=None),
        log(connexion=("999.1.1.1", 22, "SSH")),
        log(connexion=("10.0.0.1", 22)),
        log(payload="pas un dict"),
    ],
)
def test_valid_log_filter_rejette(invalide: object) -> None:
    assert list(valid_log_filter([invalide])) == []


def test_valid_log_filter_garde_les_logs_valides() -> None:
    assert list(valid_log_filter([log(), log(connexion=("2001:db8::12", None, None))]))


def test_severity_filter() -> None:
    logs = [log(severite="INFO"), log(severite="ERROR"), log(severite="CRITICAL")]
    garde = severity_filter(logs, "error", "critical")
    assert [x["severite"] for x in garde] == ["ERROR", "CRITICAL"]


# --- router.py --------------------------------------------------------------

def test_route_log_du_module_1_inchange() -> None:
    entree = log()
    assert route_entry(entree) is entree


def test_route_dictionnaire_level_code() -> None:
    record = route_entry({"level": "error", "code": 500, "ip": "10.0.0.5"})
    assert record is not None
    assert record["severite"] == "ERROR"
    assert record["connexion"] == ("10.0.0.5", None, None)
    assert record["payload"] == {"details": {"code": 500, "ip": "10.0.0.5"}}


@pytest.mark.parametrize(
    "connexion",
    [("10.0.0.1", 22, "SSH"), ("10.0.0.1", None, None), ("10.0.0.1", 80, None)],
)
def test_route_tuple_de_connexion(connexion: tuple[object, ...]) -> None:
    record = route_entry(connexion)
    assert record is not None
    assert record["connexion"] == connexion
    assert record["identifiant"] == "inconnu"


def test_route_chaine_brute() -> None:
    brute = "2026-12-01T08:00:00 critical 203.0.113.7 root  trop  d'échecs"
    record = route_entry(brute)
    assert record is not None
    assert record["severite"] == "CRITICAL"
    assert record["identifiant"] == "root"
    assert record["horodatage"] == datetime(2026, 12, 1, 8, 0, 0)
    assert record["payload"] == {"message": "trop  d'échecs"}


@pytest.mark.parametrize(
    "inconnue",
    [42, ["a", "b"], ("10.0.0.1", "22", "SSH"), "trop court", "hier ERROR 1.2.3.4 bob"],
)
def test_route_format_inconnu(inconnue: object) -> None:
    assert route_entry(inconnue) is None


# --- transforms.py ----------------------------------------------------------

def test_clean_text() -> None:
    assert clean_text("  a   b \t c ") == "a b c"


def test_normalize() -> None:
    sortie = normalize(
        log(
            identifiant="  Alice ",
            severite="warning",
            payload={" Message ": "  accès   refusé ", "details": {"code": 403}},
        )
    )
    assert sortie["identifiant"] == "alice"
    assert sortie["severite"] == "WARNING"
    assert sortie["connexion"] == ("192.168.1.10", 443, "HTTPS")
    assert sortie["payload"] == {"message": "accès refusé", "details": {"code": 403}}
    assert sortie["resume"] == (
        "2026-12-01 08:00:00 [WARNING ] alice @ 192.168.1.10:443/HTTPS"
    )


def test_normalize_data_est_paresseux() -> None:
    assert isinstance(normalize_data([log()]), map)


# --- chain.py ---------------------------------------------------------------

def test_build_pipeline_applique_les_etapes_dans_l_ordre() -> None:
    def doubler(flux: Iterable[int]) -> Iterator[int]:
        return map(lambda x: x * 2, flux)

    def pairs_seulement(flux: Iterable[int]) -> Iterator[int]:
        return filter(lambda x: x % 4 == 0, flux)

    assert list(build_pipeline(range(5), doubler, pairs_seulement)) == [0, 4, 8]


def test_build_pipeline_sans_etape_renvoie_la_source() -> None:
    assert list(build_pipeline([1, 2])) == [1, 2]


def test_run_pipeline_ne_charge_pas_tout_le_flux() -> None:
    # Flux infini : si le pipeline lisait tout, ce test ne se terminerait pas.
    infini = (log(identifiant=f"user{n}") for n in count())
    premiers = list(islice(run_pipeline(infini), 3))
    assert [x["identifiant"] for x in premiers] == ["user0", "user1", "user2"]


def test_run_pipeline_formats_melanges() -> None:
    flux = [
        log(),
        None,
        "",
        {"level": "ERROR", "code": 500, "ip": "10.0.0.5"},
        {"level": "ERROR", "code": 500},  # sans IP : rejeté par le filtre
        ("10.0.0.1", 22, "ssh"),
        "2026-12-01T08:00:00 ERROR 203.0.113.7 root échec",
        "ligne illisible",
        42,
    ]
    sortie = list(run_pipeline(flux))
    assert [x["connexion"][0] for x in sortie] == [
        "192.168.1.10",
        "10.0.0.5",
        "10.0.0.1",
        "203.0.113.7",
    ]
    assert all("resume" in x for x in sortie)


def test_module_1_puis_module_2(tmp_path: Path) -> None:
    fichier = tmp_path / "logs.csv"
    fichier.write_text(
        "IDENTIFIANT;adresse_ip_source;SEVERITE;DATE;PORT;PROTOCOLE;message\n"
        "Alice;192.168.1.10;info;2026-12-01T08:00:00;443;https;  ok  \n"
        ";192.168.1.11;INFO;2026-12-01T08:00:01;80;HTTP;sans identifiant\n"
        "root;203.0.113.7;ERROR;01/12/2026 08:00:02;22;SSH;échec\n",
        encoding="utf-8",
    )
    bilan = Bilan()
    sortie = list(run_pipeline(structure_stream(read_sources([fichier], bilan), bilan)))
    assert (bilan.valides, bilan.invalides) == (2, 1)
    assert [x["identifiant"] for x in sortie] == ["alice", "root"]
    assert sortie[0]["payload"] == {"message": "ok"}
    assert sortie[0]["connexion"] == ("192.168.1.10", 443, "HTTPS")
