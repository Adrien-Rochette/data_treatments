"""Ensembles d'adresses IP : blacklist immuable et comparaison avec les IP actives.

Les ensembles d'IP actives et d'IP en erreur sont construits au fil du flux
par StreamStats (stats.py), en un seul passage.
"""

import ipaddress
import logging
from pathlib import Path

from ..models import IpComparison, Severity

logger = logging.getLogger(__name__)

# Niveaux considérés comme des erreurs : ERROR et CRITICAL.
NIVEAUX_ERREUR = Severity.at_least(Severity.ERROR)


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


def compare_ips(actives: set[str], blacklist: frozenset[str]) -> IpComparison:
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
