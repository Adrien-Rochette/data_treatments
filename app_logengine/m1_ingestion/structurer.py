"""Construction du dictionnaire final de chaque ligne de log."""

import logging
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from ..exceptions import FormatError, ParseError
from ..models import LogRecord, RawLine, TextLine
from .parser import ParsedLine, parse_line

logger = logging.getLogger(__name__)

# Nombre d'erreurs gardées en exemple dans le bilan (pour ne pas saturer la RAM).
MAX_ERREURS_GARDEES = 20


@dataclass
class IngestionReport:
    """Bilan de lecture : lignes valides, invalides, texte brut et exemples."""

    valides: int = 0
    invalides: int = 0
    # Lignes de texte brut transmises telles quelles au routeur du module 2.
    textes_bruts: int = 0
    erreurs: list[ParseError] = field(default_factory=list)
    # Fichiers entiers sautés par read_sources (extension, binaire, en-tête…).
    fichiers_ignores: list[FormatError] = field(default_factory=list)


def structure_line(ligne: ParsedLine) -> LogRecord:
    """Assemble le dictionnaire final à partir d'une ligne validée."""
    return {
        "identifiant": ligne["identifiant"],
        "severite": ligne["severite"],
        "horodatage": ligne["horodatage"],
        "connexion": (ligne["ip"], ligne["port"], ligne["protocole"]),
        "payload": ligne["payload"],
        "source": (ligne["fichier"], ligne["ligne"]),
    }


def structure_stream(
    lignes: Iterable[RawLine | TextLine], bilan: IngestionReport | None = None
) -> Iterator[LogRecord | TextLine]:
    """Parse puis structure chaque ligne tabulaire, à la demande.

    Les lignes invalides sont comptées dans le bilan puis sautées : le flux
    continue. Les lignes de texte brut passent telles quelles : c'est le
    routeur match-case du module 2 qui les interprète.
    """
    if bilan is None:
        bilan = IngestionReport()
    for brute in lignes:
        if isinstance(brute, TextLine):
            bilan.textes_bruts += 1
            yield brute
            continue
        try:
            ligne = parse_line(brute)
        except ParseError as erreur:
            bilan.invalides += 1
            if len(bilan.erreurs) < MAX_ERREURS_GARDEES:
                bilan.erreurs.append(erreur)
            logger.warning("Ligne ignorée — %s", erreur)
        else:
            bilan.valides += 1
            yield structure_line(ligne)
