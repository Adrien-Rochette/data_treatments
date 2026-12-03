"""Comptage des logs par catégorie avec defaultdict (aucune KeyError possible)."""

from collections import defaultdict
from collections.abc import Iterable

from ..m1_ingestion.structurer import LogRecord


def count_by_level(logs: Iterable[LogRecord]) -> dict[str, int]:
    """Compte le nombre de logs par niveau de sévérité."""
    compteur: defaultdict[str, int] = defaultdict(int)
    for log in logs:
        compteur[log["severite"]] += 1  # clé absente -> int() == 0
    return dict(compteur)


def count_by_user(logs: Iterable[LogRecord]) -> dict[str, int]:
    """Compte le nombre de logs par utilisateur."""
    compteur: defaultdict[str, int] = defaultdict(int)
    for log in logs:
        compteur[log["identifiant"]] += 1
    return dict(compteur)
