from collections import defaultdict
from collections.abc import Iterable
from app_logengine.m2_pipeline import LogNormalise


def count_by_level(logs: Iterable[LogNormalise]) -> dict[str, int]:
    """Compte le nombre de logs par niveau de sévérité."""

    compteur = defaultdict(int)

    for log in logs:
        niveau = log["severite"]
        compteur[niveau] += 1

    return dict(compteur)


def count_by_user(logs: Iterable[LogNormalise]) -> dict[str, int]:
    """Compte le nombre de logs par utilisateur."""

    compteur = defaultdict(int)

    for log in logs:
        utilisateur = log["identifiant"]
        compteur[utilisateur] += 1

    return dict(compteur)