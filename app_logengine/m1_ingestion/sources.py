"""Lecture de plusieurs fichiers CSV à la suite, avec yield from."""

from collections.abc import Iterable, Iterator
from pathlib import Path

from .readers import RawLine, read_lines
from .simulator import DOSSIER_ENTREE


def read_sources(chemins: Iterable[str | Path]) -> Iterator[RawLine]:
    """Enchaîne les lignes de plusieurs fichiers, chacun avec son propre en-tête."""
    for chemin in chemins:
        yield from read_lines(chemin)


def list_input_files(dossier: str | Path = DOSSIER_ENTREE) -> list[Path]:
    """CSV présents dans le dossier (liste vide s'il n'y en a aucun)."""
    return sorted(Path(dossier).glob("*.csv"))
