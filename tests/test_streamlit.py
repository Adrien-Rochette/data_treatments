"""Test de fumée de l'interface Streamlit (app_streamlit.py), sans navigateur."""

from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

APP = Path(__file__).resolve().parents[1] / "app_streamlit.py"


@pytest.fixture
def app() -> AppTest:
    if not APP.exists():
        pytest.skip("app_streamlit.py absent : exécuter notebooks/app_streamlit.ipynb")
    at = AppTest.from_file(str(APP), default_timeout=120)
    at.run()
    return at


def test_accueil(app: AppTest) -> None:
    assert not app.exception
    assert app.title[0].value == "🛡️ log-engine"


def test_analyse_du_jeu_de_test(app: AppTest) -> None:
    if not list((APP.parent / "data_input").glob("*.csv")):
        pytest.skip("aucun fichier dans data_input")
    app.sidebar.button[0].click().run()
    assert not app.exception
    assert len(app.tabs) == 7
    labels = {metrique.label for metrique in app.metric}
    assert {"Lignes lues", "Alertes", "Pic mémoire"} <= labels


@pytest.mark.parametrize(
    ("liste", "message"),
    [
        ("Règles appliquées", "Choisissez au moins une règle."),
        ("Fichiers", "Aucun fichier à analyser."),
    ],
)
def test_selection_vide(app: AppTest, liste: str, message: str) -> None:
    (selection,) = [m for m in app.sidebar.multiselect if m.label == liste]
    selection.set_value([]).run()
    app.sidebar.button[0].click().run()
    assert not app.exception
    assert [e.value for e in app.sidebar.error] == [message]
