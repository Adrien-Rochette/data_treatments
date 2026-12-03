"""Détection d'attaques par force brute (échecs de connexion répétés).

Combine une boucle for (parcours du flux) et une boucle while (fenêtre
glissante), avec break, continue et la clause else des boucles.
"""

from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from typing import TypedDict

from ..m1_ingestion.parser import Payload
from ..m2_pipeline.transforms import LogNormalise

# Valeurs reconnues dans le payload (comparées après normalisation du module 2).
ACTIONS_ECHEC = frozenset({"login_failed", "connexion_refusee"})
ACTIONS_SUCCES = frozenset({"login_success"})
RESULTATS_ECHEC = frozenset({"echec"})
RESULTATS_SUCCES = frozenset({"succes", "réussite"})
TEXTES_ECHEC = frozenset({"échec de connexion"})
TEXTES_SUCCES = frozenset({"connexion réussie"})

# Clé de suivi : (adresse IP, identifiant utilisateur).
Cle = tuple[str, str]


class AlerteBruteforce(TypedDict):
    """Alerte émise quand une série d'échecs dépasse le seuil."""

    type: str
    ip: str
    utilisateur: str
    tentatives: int
    debut: datetime
    fin: datetime
    duree: float


def _payload_matches(
    payload: Payload,
    actions: frozenset[str],
    resultats: frozenset[str],
    textes: frozenset[str],
) -> bool:
    """Vrai si le payload décrit l'action ou le résultat de connexion cherché."""
    action = str(payload.get("action", "")).lower()
    if action in actions:
        return True

    details = payload.get("details")
    if (
        action == "connexion"
        and isinstance(details, dict)
        and details.get("resultat") in resultats
    ):
        return True

    # for ... else : le else ne s'exécute que si aucune valeur n'a provoqué break.
    for valeur in payload.values():
        if (
            isinstance(valeur, dict)
            and valeur.get("action") == "connexion"
            and valeur.get("resultat") in resultats
        ):
            break
        if isinstance(valeur, str) and valeur.lower() in textes:
            break
    else:
        return False
    return True


def is_login_failure(log: LogNormalise) -> bool:
    """Vrai si le log correspond à un échec de connexion."""
    return _payload_matches(
        log["payload"], ACTIONS_ECHEC, RESULTATS_ECHEC, TEXTES_ECHEC
    )


def is_login_success(log: LogNormalise) -> bool:
    """Vrai si le log correspond à une connexion réussie."""
    return _payload_matches(
        log["payload"], ACTIONS_SUCCES, RESULTATS_SUCCES, TEXTES_SUCCES
    )


def _as_utc(date: datetime) -> datetime:
    """Date avec fuseau UTC (une date sans fuseau est considérée en UTC)."""
    if date.tzinfo is None:
        return date.replace(tzinfo=timezone.utc)
    return date.astimezone(timezone.utc)


def detect_bruteforce(
    logs: Iterable[LogNormalise],
    max_failures: int = 5,
    window_seconds: int = 60,
) -> Iterator[AlerteBruteforce]:
    """Émet une alerte quand max_failures échecs d'un même couple (IP, utilisateur)
    tombent dans une fenêtre de window_seconds secondes.

    Une connexion réussie remet la série à zéro. Une seule alerte est émise
    par série ; une nouvelle série peut en déclencher une autre.
    """
    if max_failures <= 0 or window_seconds <= 0:
        raise ValueError("max_failures et window_seconds doivent être positifs.")

    tentatives: defaultdict[Cle, deque[datetime]] = defaultdict(deque)
    alertes: set[Cle] = set()

    for log in logs:
        ip = log["connexion"][0]
        utilisateur = log["identifiant"]
        date = _as_utc(log["horodatage"])
        cle = (ip, utilisateur)

        # Une connexion réussie interrompt la série.
        if is_login_success(log):
            tentatives.pop(cle, None)
            alertes.discard(cle)
            continue

        # Événement sans rapport avec une connexion échouée.
        if not is_login_failure(log):
            continue

        dates = tentatives[cle]

        # Logs non chronologiques (ex. début d'un autre fichier) : on repart à zéro.
        if dates and date < dates[-1]:
            dates.clear()
            alertes.discard(cle)

        # Fenêtre glissante : on retire les échecs trop anciens.
        while dates:
            if (date - dates[0]).total_seconds() <= window_seconds:
                break  # le plus ancien est dans la fenêtre : les suivants aussi
            dates.popleft()
        else:
            # Boucle terminée sans break : la fenêtre est vide, la série
            # précédente est close et pourra de nouveau être signalée.
            alertes.discard(cle)

        dates.append(date)

        if len(dates) < max_failures or cle in alertes:
            continue

        alertes.add(cle)
        yield {
            "type": "bruteforce",
            "ip": ip,
            "utilisateur": utilisateur,
            "tentatives": len(dates),
            "debut": dates[0],
            "fin": date,
            "duree": (date - dates[0]).total_seconds(),
        }
