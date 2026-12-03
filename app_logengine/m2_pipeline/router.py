"""Routage des entrées selon leur format, avec match-case.

Formats reconnus :
- un LogRecord déjà structuré par le module 1 ;
- un dictionnaire court, par exemple {"level": "ERROR", "code": 500} ;
- un tuple de connexion (ip, port, protocole) ;
- une chaîne brute « DATE SEVERITE IP IDENTIFIANT message… ».

Chaque format est converti en LogRecord ; une entrée inconnue donne None,
que filter(None, ...) retire ensuite.
"""

from collections.abc import Iterable, Iterator
from datetime import datetime
from typing import cast

from ..m1_ingestion.parser import Payload, parse_date
from ..m1_ingestion.structurer import Connexion, LogRecord

IDENTIFIANT_INCONNU = "inconnu"
SOURCE_FLUX = ("flux", 0)


def _record(
    identifiant: str,
    severite: str,
    horodatage: datetime,
    connexion: Connexion,
    payload: Payload,
) -> LogRecord:
    """Construit un LogRecord pour une entrée qui ne vient pas d'un fichier."""
    return {
        "identifiant": identifiant,
        "severite": severite.upper(),
        "horodatage": horodatage,
        "connexion": connexion,
        "payload": payload,
        "source": SOURCE_FLUX,
    }


def _route_text(brute: str) -> LogRecord | None:
    """Découpe une ligne « DATE SEVERITE IP IDENTIFIANT message… »."""
    match brute.split(maxsplit=4):
        case [date, severite, ip, identifiant, *message]:
            try:
                horodatage = parse_date(date)
            except ValueError:
                return None
            payload: Payload = {"message": " ".join(message)}
            return _record(identifiant, severite, horodatage, (ip, None, None), payload)
        case _:
            return None


def route_entry(entree: object) -> LogRecord | None:
    """Convertit une entrée en LogRecord selon son format, ou renvoie None."""
    match entree:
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
            return _record(
                str(reste.get("user", IDENTIFIANT_INCONNU)),
                niveau,
                datetime.now(),
                (str(reste.get("ip", "")), None, None),
                {"details": {"code": code, **{str(k): v for k, v in reste.items()}}},
            )

        case (str() as ip, (int() | None) as port, (str() | None) as protocole):
            return _record(
                IDENTIFIANT_INCONNU,
                "INFO",
                datetime.now(),
                (ip, port, protocole),
                {},
            )

        case str() as brute:
            return _route_text(brute)

        case _:
            return None


def route_data(flux: Iterable[object]) -> Iterator[LogRecord | None]:
    """Applique route_entry à chaque entrée du flux, à la demande."""
    return map(route_entry, flux)
