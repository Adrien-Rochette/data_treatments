"""Routage des entrées selon leur format, avec match-case.

Formats reconnus, un `case` chacun :
- TextLine : ligne d'un fichier de texte brut (module 1). Son texte est décodé
  (objet JSON → dict, tableau JSON → tuple, sinon chaîne) puis routé à nouveau,
  en gardant (fichier, ligne) comme source ;
- un LogRecord déjà structuré par le module 1 ;
- un dictionnaire court, par exemple {"level": "ERROR", "code": 500} ;
- un tuple de connexion (ip, port, protocole) ;
- une chaîne brute « DATE SEVERITE IP IDENTIFIANT message… ».

Chaque format est converti en LogRecord ; une entrée inconnue donne None,
que filter(None, ...) retire ensuite.
"""

import logging
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from typing import cast

from ..m1_ingestion.parser import parse_date, parse_payload_value
from ..models import IP_INCONNUE, Connection, LogRecord, Payload, Source, TextLine

logger = logging.getLogger(__name__)

IDENTIFIANT_INCONNU = "inconnu"
# Source d'une entrée qui ne vient pas d'un fichier.
SOURCE_FLUX: Source = ("flux", 0)
# Clés lues pour dater un dictionnaire {"level", "code"}.
CLES_DATE = ("date", "timestamp")


def _record(
    identifiant: str,
    severite: str,
    horodatage: datetime,
    connexion: Connection,
    payload: Payload,
    source: Source,
) -> LogRecord:
    """Construit un LogRecord pour une entrée routée."""
    return {
        "identifiant": identifiant,
        "severite": severite.upper(),
        "horodatage": horodatage,
        "connexion": connexion,
        "payload": payload,
        "source": source,
    }


def _now() -> datetime:
    """Date de réception d'une entrée qui n'a pas d'horodatage (UTC)."""
    return datetime.now(timezone.utc)


def _timestamp(valeur: object) -> datetime | None:
    """Date d'un dictionnaire : absente → maintenant, illisible → None."""
    if valeur is None:
        return _now()
    if not isinstance(valeur, str):
        return None
    try:
        return parse_date(valeur)
    except ValueError:
        return None


def _decode_text(texte: str) -> object:
    """Texte d'une ligne : objet JSON → dict, tableau JSON → tuple, sinon str."""
    valeur = parse_payload_value(texte)
    return tuple(valeur) if isinstance(valeur, list) else valeur


def _route_text(brute: str, source: Source) -> LogRecord | None:
    """Découpe une ligne « DATE SEVERITE IP IDENTIFIANT message… »."""
    match brute.split(maxsplit=4):
        case [date, severite, ip, identifiant, *message]:
            try:
                horodatage = parse_date(date)
            except ValueError:
                logger.warning("Date illisible, entrée ignorée : %.150r", brute)
                return None
            payload: Payload = {"message": " ".join(message)}
            return _record(
                identifiant, severite, horodatage, (ip, None, None), payload, source
            )
        case _:
            logger.warning("Ligne de texte trop courte, ignorée : %.150r", brute)
            return None


def route_entry(entree: object, source: Source = SOURCE_FLUX) -> LogRecord | None:
    """Convertit une entrée en LogRecord selon son format, ou renvoie None.

    source : (fichier, ligne) d'origine, pour les entrées qui n'en ont pas.
    """
    match entree:
        # Avant le cas « tuple » : une TextLine est aussi un tuple de 3 éléments.
        case TextLine(fichier=fichier, ligne=ligne, texte=texte):
            return route_entry(_decode_text(texte), (fichier, ligne))

        case {
            "identifiant": _,
            "severite": _,
            "horodatage": _,
            "connexion": _,
            "payload": _,
            "source": _,
        }:
            return cast(LogRecord, entree)  # déjà structuré par le module 1

        case {"level": str() as niveau, "code": int() as code, **reste}:
            date = next((reste[cle] for cle in CLES_DATE if cle in reste), None)
            horodatage = _timestamp(date)
            if horodatage is None:
                logger.warning("Date illisible, entrée ignorée : %.150r", entree)
                return None
            return _record(
                str(reste.get("user", IDENTIFIANT_INCONNU)),
                niveau,
                horodatage,
                (str(reste.get("ip", IP_INCONNUE)), None, None),
                {"details": {"code": code, **{str(k): v for k, v in reste.items()}}},
                source,
            )

        # tuple(...) : seul un vrai tuple correspond (pas une liste).
        case tuple((str() as ip, (int() | None) as port, (str() | None) as protocole)):
            return _record(
                IDENTIFIANT_INCONNU, "INFO", _now(), (ip, port, protocole), {}, source
            )

        case str() as brute:
            return _route_text(brute, source)

        case _:
            logger.warning("Format d'entrée non reconnu : %.150r", entree)
            return None


def route_data(flux: Iterable[object]) -> Iterator[LogRecord | None]:
    """Applique route_entry à chaque entrée du flux, à la demande."""
    return map(route_entry, flux)
