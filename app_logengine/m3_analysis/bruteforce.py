"""Détection d'attaques par force brute (échecs de connexion répétés).

Une seule implémentation, BruteforceTracker, utilisée à la fois par
detect_bruteforce (sur tout un flux) et par la règle « bruteforce » du
module 4 (log par log). Boucles utilisées :

- for (parcours du flux) + continue (log sans intérêt) : detect_bruteforce ;
- while + break + else (fenêtre glissante) : slide_window ;
- for + break + else (recherche dans le payload) : _payload_matches.
"""

from bisect import insort
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from datetime import datetime

from ..models import BruteforceAlert, NormalizedLog, Payload
from ..utils import as_utc

# Valeurs reconnues dans le payload (comparées après normalisation du module 2).
ACTIONS_ECHEC = frozenset({"login_failed", "connexion_refusee"})
ACTIONS_SUCCES = frozenset({"login_success"})
RESULTATS_ECHEC = frozenset({"echec"})
RESULTATS_SUCCES = frozenset({"succes", "réussite"})
TEXTES_ECHEC = frozenset({"échec de connexion"})
TEXTES_SUCCES = frozenset({"connexion réussie"})

# Tous les N logs observés, les couples (IP, utilisateur) inactifs sont oubliés :
# la mémoire reste bornée même sur un flux sans fin.
INTERVALLE_PURGE = 10_000

# Clé de suivi : (adresse IP, identifiant utilisateur).
Key = tuple[str, str]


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


def is_login_failure(log: NormalizedLog) -> bool:
    """Vrai si le log correspond à un échec de connexion."""
    return _payload_matches(
        log["payload"], ACTIONS_ECHEC, RESULTATS_ECHEC, TEXTES_ECHEC
    )


def is_login_success(log: NormalizedLog) -> bool:
    """Vrai si le log correspond à une connexion réussie."""
    return _payload_matches(
        log["payload"], ACTIONS_SUCCES, RESULTATS_SUCCES, TEXTES_SUCCES
    )


def slide_window(
    dates: deque[datetime], date: datetime, window_seconds: float
) -> bool:
    """Ajoute date à la fenêtre glissante (triée) et retire les dates trop anciennes.

    Renvoie True si la série précédente est close (fenêtre vide avant l'ajout).

    - léger désordre (moins d'une fenêtre, ex. deux sources fusionnées) : la
      date est insérée à sa place, la série continue ;
    - retour en arrière de plus d'une fenêtre (ex. fichier suivant plus
      ancien) : la série repart de zéro.
    """
    if dates and (dates[-1] - date).total_seconds() > window_seconds:
        dates.clear()
    reference = max(date, dates[-1]) if dates else date

    serie_close = False
    while dates:
        if (reference - dates[0]).total_seconds() <= window_seconds:
            break  # le plus ancien est dans la fenêtre : les suivants aussi
        dates.popleft()
    else:
        # Boucle terminée sans break : la fenêtre est vide, la série
        # précédente est close et pourra de nouveau être signalée.
        serie_close = True
    insort(dates, date)  # garde la fenêtre triée même si date arrive en retard
    return serie_close


class BruteforceTracker:
    """Suivi des échecs de connexion par couple (IP, utilisateur).

    Alerte quand max_failures échecs d'un même couple tombent dans une fenêtre
    de window_seconds secondes. Une connexion réussie remet la série à zéro.
    Une seule alerte par série ; une nouvelle série peut en déclencher une autre.
    """

    def __init__(
        self,
        max_failures: int = 5,
        window_seconds: int = 60,
        intervalle_purge: int = INTERVALLE_PURGE,
    ) -> None:
        if max_failures <= 0 or window_seconds <= 0 or intervalle_purge <= 0:
            raise ValueError(
                "max_failures, window_seconds et intervalle_purge doivent être "
                "positifs."
            )
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.intervalle_purge = intervalle_purge
        self.fenetres: defaultdict[Key, deque[datetime]] = defaultdict(deque)
        self.signalees: set[Key] = set()
        self._observes = 0

    def observe(self, log: NormalizedLog) -> BruteforceAlert | None:
        """Prend en compte un log ; renvoie une alerte si le seuil est atteint."""
        cle = (log["connexion"][0], log["identifiant"])
        date = as_utc(log["horodatage"])
        self._observes += 1
        if self._observes % self.intervalle_purge == 0:
            self.purge(date)

        if is_login_success(log):  # une connexion réussie interrompt la série
            self.fenetres.pop(cle, None)
            self.signalees.discard(cle)
            return None
        if not is_login_failure(log):
            return None

        dates = self.fenetres[cle]
        if slide_window(dates, date, self.window_seconds):
            self.signalees.discard(cle)
        if len(dates) < self.max_failures or cle in self.signalees:
            return None

        self.signalees.add(cle)
        return {
            "type": "bruteforce",
            "ip": cle[0],
            "utilisateur": cle[1],
            "tentatives": len(dates),
            "debut": dates[0],
            "fin": dates[-1],
            "duree": (dates[-1] - dates[0]).total_seconds(),
        }

    def purge(self, maintenant: datetime) -> int:
        """Oublie les couples dont le dernier échec est sorti de la fenêtre.

        Sans effet sur les détections : leur prochain échec aurait de toute
        façon trouvé une fenêtre vide. Renvoie le nombre de couples oubliés.
        """
        expires = [
            cle
            for cle, dates in self.fenetres.items()
            if not dates
            or (maintenant - dates[-1]).total_seconds() > self.window_seconds
        ]
        for cle in expires:
            del self.fenetres[cle]
            self.signalees.discard(cle)
        return len(expires)


def detect_bruteforce(
    logs: Iterable[NormalizedLog],
    max_failures: int = 5,
    window_seconds: int = 60,
) -> Iterator[BruteforceAlert]:
    """Émet une alerte quand max_failures échecs d'un même couple (IP, utilisateur)
    tombent dans une fenêtre de window_seconds secondes (voir BruteforceTracker).
    """
    suivi = BruteforceTracker(max_failures, window_seconds)
    for log in logs:
        alerte = suivi.observe(log)
        if alerte is None:
            continue  # log sans rapport, ou série encore sous le seuil
        yield alerte
