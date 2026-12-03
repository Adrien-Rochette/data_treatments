from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from datetime import timezone
from app_logengine.m2_pipeline import LogNormalise


def is_login_failure(log: LogNormalise) -> bool:
    """Vérifie si le log correspond à un échec de connexion."""

    payload = log["payload"]
    action = str(payload.get("action", "")).lower()
    details = payload.get("details", {})

    if action in ("login_failed", "connexion_refusee"):
        return True

    if action == "connexion" and isinstance(details, dict):
        if details.get("resultat") == "echec":
            return True

    for valeur in payload.values():

        if isinstance(valeur, dict):
            if valeur.get("action") == "connexion":
                if valeur.get("resultat") == "echec":
                    return True

        if isinstance(valeur, str):
            if valeur.lower() == "échec de connexion":
                return True

    return False


def is_login_success(log: LogNormalise) -> bool:
    """Vérifie si le log correspond à une connexion réussie."""

    payload = log["payload"]
    action = str(payload.get("action", "")).lower()
    details = payload.get("details", {})

    if action == "login_success":
        return True

    if action == "connexion" and isinstance(details, dict):
        if details.get("resultat") in ("succes", "réussite"):
            return True

    for valeur in payload.values():

        if isinstance(valeur, str):
            if valeur.lower() == "connexion réussie":
                return True

        if isinstance(valeur, dict):
            if valeur.get("action") == "connexion":
                if valeur.get("resultat") in ("succes", "réussite"):
                    return True

    return False


def detect_bruteforce(
    logs: Iterable[LogNormalise],
    max_failures: int = 5,
    window_seconds: int = 60
) -> Iterator[dict]:
    """Détecte les séries d'échecs de connexion."""

    if max_failures <= 0 or window_seconds <= 0:
        raise ValueError("Les paramètres doivent être positifs.")

    tentatives = defaultdict(deque)
    alertes = set()

    for log in logs:

        ip = log["connexion"][0]
        utilisateur = log["identifiant"]
        date = log["horodatage"]

        # Uniformisation des fuseaux horaires
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        else:
            date = date.astimezone(timezone.utc)

        cle = (ip, utilisateur)

        # Une connexion réussie interrompt la série
        if is_login_success(log):
            tentatives.pop(cle, None)
            alertes.discard(cle)
            continue

        # On ignore les événements sans rapport
        if not is_login_failure(log):
            continue

        dates = tentatives[cle]

        # Réinitialisation si les logs ne sont pas chronologiques
        if dates and date < dates[-1]:
            dates.clear()
            alertes.discard(cle)

        # Suppression des anciennes tentatives
        while dates:

            duree = (date - dates[0]).total_seconds()

            if duree <= window_seconds:
                break

            dates.popleft()

        else:
            alertes.discard(cle)

        # Ajout du nouvel échec
        dates.append(date)

        # Détection d'une attaque potentielle
        if len(dates) >= max_failures:

            if cle in alertes:
                continue

            alertes.add(cle)

            yield {
                "type": "bruteforce",
                "ip": ip,
                "utilisateur": utilisateur,
                "tentatives": len(dates),
                "debut": dates[0],
                "fin": date,
                "duree": (date - dates[0]).total_seconds()
            }