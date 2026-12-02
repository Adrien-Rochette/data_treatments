"""Construction du dictionnaire final de chaque ligne de log."""

import logging
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import TypedDict

from .parser import ParsedLine, ParseError, Payload, parse_line
from .readers import FormatError, RawLine

logger = logging.getLogger(__name__)

# (ip, port, protocole) et (fichier, numéro de ligne) : tuples immuables.
Connexion = tuple[str, int | None, str | None]
Source = tuple[str, int]

# Nombre d'erreurs gardées en exemple dans le bilan (pour ne pas saturer la RAM).
MAX_ERREURS_GARDEES = 20


class LogRecord(TypedDict):
    """Ligne de log structurée, transmise au module 2."""

    identifiant: str
    severite: str
    horodatage: datetime
    connexion: Connexion
    payload: Payload
    source: Source


@dataclass
class Bilan:
    """Compteurs de lecture : lignes valides, invalides et quelques exemples."""

    valides: int = 0
    invalides: int = 0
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
    lignes: Iterable[RawLine], bilan: Bilan | None = None
) -> Iterator[LogRecord]:
    """Parse puis structure chaque ligne ; les invalides sont comptées et sautées."""
    if bilan is None:
        bilan = Bilan()
    for brute in lignes:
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
