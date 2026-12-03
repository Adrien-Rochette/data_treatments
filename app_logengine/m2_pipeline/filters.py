"""Filtrage paresseux des logs avec filter() et des fonctions lambda."""

import ipaddress
from collections.abc import Iterable, Iterator
from datetime import datetime
from typing import cast

from ..m1_ingestion.parser import SEVERITES
from ..m1_ingestion.structurer import LogRecord

CHAMPS_REQUIS = frozenset(LogRecord.__annotations__)


def _ip_valide(ip: object) -> bool:
    """Vrai si ip est une adresse IPv4 ou IPv6 correcte."""
    try:
        ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return True


def drop_empty(flux: Iterable[object]) -> Iterator[object]:
    """Retire les entrées vides : None, "", {}, (), etc. (filter(None, ...))."""
    return filter(None, flux)


def valid_log_filter(flux: Iterable[object]) -> Iterator[LogRecord]:
    """Garde seulement les dictionnaires au format LogRecord complet et cohérent."""
    return cast(
        Iterator[LogRecord],
        filter(
            lambda entree: (
                isinstance(entree, dict)
                and CHAMPS_REQUIS <= entree.keys()
                and isinstance(entree["identifiant"], str)
                and bool(entree["identifiant"].strip())
                and entree["severite"] in SEVERITES
                and isinstance(entree["horodatage"], datetime)
                and isinstance(entree["connexion"], tuple)
                and len(entree["connexion"]) == 3
                and _ip_valide(entree["connexion"][0])
                and isinstance(entree["payload"], dict)
            ),
            flux,
        ),
    )


def severity_filter(flux: Iterable[LogRecord], *niveaux: str) -> Iterator[LogRecord]:
    """Garde les logs dont la sévérité fait partie des niveaux donnés."""
    voulus = frozenset(niveau.upper() for niveau in niveaux)
    return filter(lambda log: log["severite"] in voulus, flux)
