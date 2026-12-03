"""Règles de sécurité fournies avec le moteur.

Chaque règle examine UN log à la fois (le flux n'est jamais chargé en
mémoire) ; celles qui ont besoin de mémoire la gardent dans `etat`.
Elles réutilisent les fonctions du module 3 pour reconnaître les connexions.
"""

from collections import defaultdict, deque
from datetime import datetime, timezone

from ..m2_pipeline.transforms import LogNormalise
from ..m3_analysis.bruteforce import is_login_failure, is_login_success
from ..m3_analysis.ip_sets import NIVEAUX_ERREUR
from .registry import Alerte, Etat, register_rule

# Clé de suivi : (adresse IP, identifiant utilisateur).
Cle = tuple[str, str]


def make_alert(regle: str, niveau: str, log: LogNormalise, message: str) -> Alerte:
    """Construit une alerte à partir du log qui l'a déclenchée."""
    return {
        "regle": regle,
        "niveau": niveau,
        "ip": log["connexion"][0],
        "utilisateur": log["identifiant"],
        "horodatage": log["horodatage"],
        "message": message,
        "source": log["source"],
    }


def _en_utc(date: datetime) -> datetime:
    """Date avec fuseau UTC, pour comparer des dates avec et sans fuseau."""
    if date.tzinfo is None:
        return date.replace(tzinfo=timezone.utc)
    return date.astimezone(timezone.utc)


@register_rule
def rule_critical(log: LogNormalise, etat: Etat, /) -> Alerte | None:
    """Chaque événement de sévérité CRITICAL donne une alerte."""
    if log["severite"] != "CRITICAL":
        return None
    message = f"événement critique : {log['resume']}"
    return make_alert("critical", "CRITICAL", log, message)


@register_rule
def rule_blacklisted_ip(
    log: LogNormalise,
    etat: Etat,
    /,
    *,
    blacklist: frozenset[str] = frozenset(),
) -> Alerte | None:
    """Alerte à la première apparition de chaque IP blacklistée."""
    ip = log["connexion"][0]
    if ip not in blacklist:
        return None
    deja_vues: set[str] = etat.setdefault("deja_vues", set())
    if ip in deja_vues:
        return None
    deja_vues.add(ip)
    return make_alert(
        "blacklisted_ip", "ERROR", log, f"activité d'une IP blacklistée : {ip}"
    )


@register_rule
def rule_error_flood(
    log: LogNormalise,
    etat: Etat,
    /,
    *,
    seuil_erreurs: int = 20,
) -> Alerte | None:
    """Alerte (une fois) quand une IP atteint seuil_erreurs ERROR/CRITICAL."""
    if seuil_erreurs <= 0:
        raise ValueError("seuil_erreurs doit être positif.")
    if log["severite"] not in NIVEAUX_ERREUR:
        return None
    erreurs: defaultdict[str, int] = etat.setdefault("erreurs", defaultdict(int))
    ip = log["connexion"][0]
    erreurs[ip] += 1
    if erreurs[ip] != seuil_erreurs:
        return None
    return make_alert(
        "error_flood", "WARNING", log, f"{ip} a produit {seuil_erreurs} erreurs"
    )


@register_rule
def rule_bruteforce(
    log: LogNormalise,
    etat: Etat,
    /,
    *,
    max_failures: int = 5,
    window_seconds: int = 60,
) -> Alerte | None:
    """max_failures échecs d'un même couple (IP, utilisateur) en window_seconds.

    Version « temps réel » de m3_analysis.detect_bruteforce : même règle,
    mais appliquée log par log pour cohabiter avec les autres règles en un
    seul passage sur le flux. Une connexion réussie remet la série à zéro ;
    une seule alerte par série.
    """
    if max_failures <= 0 or window_seconds <= 0:
        raise ValueError("max_failures et window_seconds doivent être positifs.")

    fenetres: defaultdict[Cle, deque[datetime]] = etat.setdefault(
        "fenetres", defaultdict(deque)
    )
    signalees: set[Cle] = etat.setdefault("signalees", set())
    cle = (log["connexion"][0], log["identifiant"])

    if is_login_success(log):
        fenetres.pop(cle, None)
        signalees.discard(cle)
        return None
    if not is_login_failure(log):
        return None

    date = _en_utc(log["horodatage"])
    dates = fenetres[cle]
    if dates and date < dates[-1]:  # logs non chronologiques : nouvelle série
        dates.clear()
    while dates and (date - dates[0]).total_seconds() > window_seconds:
        dates.popleft()
    if not dates:  # fenêtre vide : la série précédente est close
        signalees.discard(cle)
    dates.append(date)

    if len(dates) < max_failures or cle in signalees:
        return None
    signalees.add(cle)
    duree = (date - dates[0]).total_seconds()
    return make_alert(
        "bruteforce",
        "CRITICAL",
        log,
        f"{len(dates)} échecs de connexion pour {cle[1]!r} depuis {cle[0]} "
        f"en {duree:.0f} s",
    )
