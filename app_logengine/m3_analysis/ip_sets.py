"""Ensembles d'adresses IP : actives, en erreur, et comparaison avec la blacklist."""

import ipaddress
import logging
from collections.abc import Iterable
from pathlib import Path
from typing import TypedDict

from ..m1_ingestion.structurer import LogRecord

logger = logging.getLogger(__name__)

# Niveaux considérés comme des erreurs.
NIVEAUX_ERREUR = frozenset({"ERROR", "CRITICAL"})


class ComparaisonIPs(TypedDict):
    """Résultat des quatre opérations d'ensembles entre IP actives et blacklist."""

    union: set[str]
    intersection: set[str]
    difference: set[str]
    difference_symetrique: set[str]


def load_blacklist(chemin: str | Path) -> frozenset[str]:
    """Charge les IP blacklistées (une par ligne, # pour un commentaire).

    Les adresses sont réécrites sous la même forme que dans le module 1
    (ex. IPv6 abrégée) pour que les comparaisons d'ensembles soient justes.
    Une ligne qui n'est pas une adresse IP est signalée puis ignorée.
    """
    blacklist: set[str] = set()
    with open(chemin, encoding="utf-8") as fichier:
        for numero, ligne in enumerate(fichier, start=1):
            texte = ligne.split("#", 1)[0].strip()
            if not texte:
                continue
            try:
                blacklist.add(str(ipaddress.ip_address(texte)))
            except ValueError:
                logger.warning("Blacklist, ligne %d ignorée : %r", numero, texte)
    return frozenset(blacklist)


def collect_ips(logs: Iterable[LogRecord]) -> tuple[set[str], set[str]]:
    """Renvoie (IP actives, IP en erreur) en un seul passage sur le flux.

    À préférer à get_active_ips puis get_error_ips sur un même générateur :
    un générateur ne se lit qu'une fois, le second appel ne verrait plus rien.
    """
    actives: set[str] = set()
    erreurs: set[str] = set()
    for log in logs:
        ip = log["connexion"][0]
        actives.add(ip)
        if log["severite"] in NIVEAUX_ERREUR:
            erreurs.add(ip)
    return actives, erreurs


def get_active_ips(logs: Iterable[LogRecord]) -> set[str]:
    """Ensemble des adresses IP présentes dans les logs."""
    return {log["connexion"][0] for log in logs}


def get_error_ips(logs: Iterable[LogRecord]) -> set[str]:
    """Ensemble des adresses IP ayant généré au moins un ERROR ou CRITICAL."""
    return {log["connexion"][0] for log in logs if log["severite"] in NIVEAUX_ERREUR}


def compare_ips(actives: set[str], blacklist: frozenset[str]) -> ComparaisonIPs:
    """Compare les IP actives avec la blacklist immuable.

    - union : toutes les IP connues (actives ou blacklistées) ;
    - intersection : IP actives ET blacklistées (alerte) ;
    - difference : IP actives non blacklistées ;
    - difference_symetrique : IP dans un seul des deux ensembles.
    """
    return {
        "union": actives | blacklist,
        "intersection": actives & blacklist,
        "difference": actives - blacklist,
        "difference_symetrique": actives ^ blacklist,
    }
