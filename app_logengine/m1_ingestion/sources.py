"""Lecture de plusieurs fichiers de logs à la suite, avec yield from."""

import logging
from collections.abc import Iterable, Iterator
from pathlib import Path

from ..exceptions import FormatError
from ..models import RawLine, TextLine
from .readers import is_supported, read_lines
from .simulator import DOSSIER_ENTREE
from .structurer import IngestionReport

logger = logging.getLogger(__name__)


def read_sources(
    chemins: Iterable[str | Path], bilan: IngestionReport | None = None
) -> Iterator[RawLine | TextLine]:
    """Enchaîne les lignes de plusieurs fichiers, chacun avec son propre format.

    Un fichier illisible (FormatError) est signalé puis sauté : les autres
    fichiers sont quand même lus. S'il est donné, le bilan garde ces erreurs.
    """
    for chemin in chemins:
        try:
            yield from read_lines(chemin)
        except FormatError as erreur:
            logger.warning("Fichier ignoré — %s", erreur)
            if bilan is not None:
                bilan.fichiers_ignores.append(erreur)


def list_input_files(dossier: str | Path = DOSSIER_ENTREE) -> list[Path]:
    """Fichiers .csv et .txt du dossier, triés (liste vide s'il n'y en a aucun)."""
    dossier = Path(dossier)
    if not dossier.is_dir():
        return []
    return sorted(
        chemin
        for chemin in dossier.iterdir()
        if chemin.is_file() and is_supported(chemin)
    )
