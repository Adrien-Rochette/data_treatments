from collections.abc import Iterable
from pathlib import Path
from app_logengine.m2_pipeline import LogNormalise


def load_blacklist(chemin: str | Path) -> frozenset[str]:
    """Charge les adresses IP blacklistées."""

    blacklist = set()

    with open(chemin, "r", encoding="utf-8") as fichier:
        for ligne in fichier:
            ip = ligne.strip()

            if ip == "" or ip.startswith("#"):
                continue

            blacklist.add(ip)

    return frozenset(blacklist)


def get_active_ips(logs: Iterable[LogNormalise]) -> set[str]:
    """Récupère toutes les adresses IP actives."""

    ips = set()

    for log in logs:
        ip = log["connexion"][0]
        ips.add(ip)

    return ips


def get_error_ips(logs: Iterable[LogNormalise]) -> set[str]:
    """Récupère les adresses IP ayant généré des erreurs."""

    erreurs = set()

    for log in logs:
        if log["severite"] in ("ERROR", "CRITICAL"):
            ip = log["connexion"][0]
            erreurs.add(ip)

    return erreurs


def compare_ips(
    actives: set[str],
    blacklist: frozenset[str]
) -> dict[str, set[str]]:
    """Compare les IP actives avec les IP blacklistées."""

    union = actives | blacklist
    intersection = actives & blacklist
    difference = actives - blacklist
    difference_symetrique = actives ^ blacklist

    return {
        "union": union,
        "intersection": intersection,
        "difference": difference,
        "difference_symetrique": difference_symetrique
    }