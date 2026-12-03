"""Tests du module 4.2 — audit globals()/locals()."""

import json
import os
from collections.abc import Iterator
from functools import partial
from pathlib import Path
from typing import Any

import pytest

from app_logengine.m4_audit import (
    MASQUE,
    audit_inspector,
    categorize,
    describe_variable,
    export_json,
    format_report,
    is_sensitive,
    snapshot_scope,
    take_snapshot,
)

VARIABLE_GLOBALE_DE_TEST = "visible"


def _generateur() -> Iterator[int]:
    yield 1
    yield 2


# --- categorize / describe_variable -----------------------------------------


@pytest.mark.parametrize(
    ("valeur", "categorie"),
    [
        (os, "module"),
        (Path, "classe"),
        (_generateur(), "generateur"),
        (iter([1]), "generateur"),
        (len, "fonction"),
        (lambda: None, "fonction"),
        (partial(int, base=2), "fonction"),
        ("abc".upper, "fonction"),
        (42, "donnee"),
        ({"a": 1}, "donnee"),
    ],
)
def test_categorize(valeur: object, categorie: str) -> None:
    assert categorize(valeur) == categorie


def test_is_sensitive() -> None:
    assert is_sensitive("DB_PASSWORD")
    assert is_sensitive("api_token")
    assert not is_sensitive("utilisateur")


def test_describe_variable() -> None:
    variable = describe_variable("liste", list(range(1000)))
    assert variable["nom"] == "liste"
    assert variable["type"] == "list"
    assert variable["taille_octets"] > 0
    assert len(variable["apercu"]) < 60  # aperçu tronqué par reprlib
    assert describe_variable("mot_de_passe", "hunter2")["apercu"] == MASQUE
    assert describe_variable("p", Path("x"))["type"].endswith("Path")


def test_describe_variable_repr_defaillant() -> None:
    class Cassee:
        def __repr__(self) -> str:
            raise RuntimeError("non")

    # reprlib remplace un __repr__ qui échoue par « <Cassee instance at …> ».
    assert "Cassee" in describe_variable("c", Cassee())["apercu"]


def test_audit_ne_consomme_pas_les_generateurs() -> None:
    gen = _generateur()
    snapshot_scope({"gen": gen})
    assert list(gen) == [1, 2]


# --- snapshot_scope ---------------------------------------------------------


def test_snapshot_scope_filtres() -> None:
    portee: dict[str, Any] = {"b": 1, "a": len, "_prive": 2, "os": os}
    assert [v["nom"] for v in snapshot_scope(portee)] == ["a", "b", "os"]
    assert "_prive" in {v["nom"] for v in snapshot_scope(portee, inclure_prives=True)}
    donnees = snapshot_scope(portee, categories={"donnee"})
    assert [v["nom"] for v in donnees] == ["b"]
    with pytest.raises(ValueError, match="inconnues"):
        snapshot_scope(portee, categories={"inexistante"})


# --- take_snapshot avec globals() / locals() --------------------------------


def test_take_snapshot_globals_locals() -> None:
    seuil = 5
    api_token = "secret"  # noqa: S105
    VARIABLE_GLOBALE_DE_TEST = "locale"  # noqa: N806  (masque volontairement le global)
    rapport = take_snapshot(globals(), locals(), contexte="test")

    noms_locaux = {v["nom"] for v in rapport["locals"]}
    noms_globaux = {v["nom"] for v in rapport["globals"]}
    assert {"seuil", "api_token", "VARIABLE_GLOBALE_DE_TEST"} <= noms_locaux
    assert "test_take_snapshot_globals_locals" in noms_globaux
    assert rapport["resume"]["masquages"] == ["VARIABLE_GLOBALE_DE_TEST"]
    assert "api_token" in rapport["resume"]["valeurs_masquees"]
    assert rapport["resume"]["locals"]["nombre"] == len(rapport["locals"])
    assert rapport["contexte"] == "test"
    assert seuil == 5 and api_token and VARIABLE_GLOBALE_DE_TEST


def test_take_snapshot_sans_argument_lit_l_appelant() -> None:
    marqueur_local = 123
    rapport = take_snapshot()
    assert "marqueur_local" in {v["nom"] for v in rapport["locals"]}
    assert marqueur_local == 123


def test_take_snapshot_niveau_module() -> None:
    portee: dict[str, Any] = {"x": 1}
    rapport = take_snapshot(portee, portee)  # au niveau module : globals() is locals()
    assert rapport["resume"]["portee_module"] is True
    assert rapport["locals"] == []


def test_audit_inspector() -> None:
    rapport = audit_inspector()
    assert "take_snapshot" in {v["nom"] for v in rapport["globals"]}
    assert [v["nom"] for v in rapport["locals"]] == ["contexte"]


# --- export -----------------------------------------------------------------


def test_export_json_et_format(tmp_path: Path) -> None:
    donnees = {1, 2}
    rapport = take_snapshot(globals(), locals(), contexte="export")
    chemin = export_json(rapport, tmp_path / "sous" / "audit.json")
    relu = json.loads(chemin.read_text(encoding="utf-8"))
    assert relu["contexte"] == "export"
    assert "donnees" in {v["nom"] for v in relu["locals"]}

    texte = format_report(rapport)
    assert "[globals]" in texte and "[locals]" in texte and "donnees" in texte
    assert donnees
