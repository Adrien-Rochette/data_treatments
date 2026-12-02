from collections.abc import Iterable, Iterator
import datetime

CHAMPS_REQUIS = {"identifiant", "severite", "horodatage", "connexion", "payload", "source"}
SEVERITES_VALIDES = {"INFO", "WARNING", "ERROR", "CRITICAL"}


def valid_log_filter(flux: Iterable[dict]) -> Iterator[dict]:
    return filter(
        lambda item: (
            isinstance(item, dict)
            and CHAMPS_REQUIS.issubset(item.keys()) 
            and bool(str(item.get("identifiant", "")).strip())
            and str(item.get("severite", "")).upper() in SEVERITES_VALIDES
            and isinstance(item.get("horodatage"), datetime.datetime)
            and isinstance(item.get("connexion"), tuple)
            and len(item["connexion"]) == 3
            and bool(item["connexion"][0])
        ),
        flux,
    )



