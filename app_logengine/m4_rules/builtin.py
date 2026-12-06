"""Règles de sécurité fournies avec le moteur.

Chaque règle examine UN log à la fois (le flux n'est jamais chargé en
mémoire) ; celles qui ont besoin de mémoire la gardent dans `etat`.
Elles réutilisent le module 3 pour reconnaître et suivre les connexions.
"""

from collections import defaultdict

from ..m3_analysis.bruteforce import BruteforceTracker
from ..m3_analysis.ip_sets import NIVEAUX_ERREUR
from ..models import Alert, NormalizedLog
from .registry import RuleState, register_rule


def make_alert(regle: str, niveau: str, log: NormalizedLog, message: str) -> Alert:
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


@register_rule
def rule_critical(log: NormalizedLog, etat: RuleState, /) -> Alert | None:
    """Chaque événement de sévérité CRITICAL donne une alerte."""
    if log["severite"] != "CRITICAL":
        return None
    message = f"événement critique : {log['resume']}"
    return make_alert("critical", "CRITICAL", log, message)


@register_rule
def rule_blacklisted_ip(
    log: NormalizedLog,
    etat: RuleState,
    /,
    *,
    blacklist: frozenset[str] = frozenset(),
) -> Alert | None:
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
    log: NormalizedLog,
    etat: RuleState,
    /,
    *,
    seuil_erreurs: int = 20,
) -> Alert | None:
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
    log: NormalizedLog,
    etat: RuleState,
    /,
    *,
    max_failures: int = 5,
    window_seconds: int = 60,
) -> Alert | None:
    """max_failures échecs d'un même couple (IP, utilisateur) en window_seconds.

    Même algorithme que m3_analysis.detect_bruteforce (BruteforceTracker),
    appliqué log par log pour cohabiter avec les autres règles en un seul
    passage sur le flux.
    """
    suivi: BruteforceTracker | None = etat.get("suivi")
    if suivi is None:
        suivi = etat["suivi"] = BruteforceTracker(max_failures, window_seconds)
    alerte = suivi.observe(log)
    if alerte is None:
        return None
    return make_alert(
        "bruteforce",
        "CRITICAL",
        log,
        f"{alerte['tentatives']} échecs de connexion pour {alerte['utilisateur']!r} "
        f"depuis {alerte['ip']} en {alerte['duree']:.0f} s",
    )
