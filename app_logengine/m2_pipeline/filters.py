"""Filtrage paresseux des logs avec filter(), un prédicat nommé et des lambda."""

import ipaddress
import logging
from collections.abc import Iterable, Iterator
from datetime import datetime
from typing import TypeVar, cast

from ..models import SEVERITES, LogRecord

logger = logging.getLogger(__name__)

L = TypeVar("L", bound=LogRecord)


def _is_valid_ip(ip: str) -> bool:
    """Vrai si ip est une adresse IPv4 ou IPv6 correcte."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return True


def drop_empty(flux: Iterable[object]) -> Iterator[object]:
    """Retire les entrées vides : None, "", {}, (), etc. (filter(None, ...))."""
    return filter(None, flux)


def is_valid_log(entree: object) -> bool:
    """Prédicat : vrai si entree est un LogRecord complet et cohérent.

    La forme est vérifiée par match-case (clés, types, tuple de connexion),
    les valeurs par la garde « if ». Une entrée rejetée est journalisée.
    """
    match entree:
        case {
            "identifiant": str() as identifiant,
            "severite": str() as severite,
            "horodatage": datetime(),
            "connexion": tuple((str() as ip, _, _)),
            "payload": dict(),
            "source": _,
        } if identifiant.strip() and severite in SEVERITES and _is_valid_ip(ip):
            return True
    logger.warning("Entrée rejetée par le pipeline (M2) : %.150r", entree)
    return False


def valid_log_filter(flux: Iterable[object]) -> Iterator[LogRecord]:
    """Garde seulement les LogRecord complets et cohérents (filter + prédicat)."""
    return cast(Iterator[LogRecord], filter(is_valid_log, flux))


def severity_filter(flux: Iterable[L], *niveaux: str) -> Iterator[L]:
    """Garde les logs dont la sévérité fait partie des niveaux donnés."""
    voulus = frozenset(niveau.upper() for niveau in niveaux)
    return filter(lambda log: log["severite"] in voulus, flux)
