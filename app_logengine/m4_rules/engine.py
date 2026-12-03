"""Moteur de règles : apply_security_rules(*regles, logs=..., **config).

- *regles : fonctions de sécurité (objets de première classe) ou noms de
  règles enregistrées ; aucune règle = toutes les règles du registre ;
- **config : paramètres dynamiques. Chaque règle ne reçoit que ceux qu'elle
  déclare dans sa signature (lue par introspection avec inspect.signature).

Le flux de logs est parcouru UNE seule fois, paresseusement : toutes les
règles examinent un log avant que le suivant soit lu.
"""

import inspect
import json
import logging
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..m2_pipeline.transforms import LogNormalise
from ..m3_analysis.ip_sets import load_blacklist
from . import builtin  # noqa: F401  (import = enregistrement des règles intégrées)
from .registry import REGLES, Alerte, Etat, Regle, get_rule, rule_name

logger = logging.getLogger(__name__)

RACINE_PROJET = Path(__file__).resolve().parents[2]
FICHIER_SETTINGS = RACINE_PROJET / "config" / "settings.json"

# Paramètres qui permettent de recevoir un argument nommé.
_NOMMABLES = (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)


@dataclass
class BilanRegles:
    """Compte rendu d'une exécution du moteur."""

    regles: tuple[str, ...] = ()
    logs_analyses: int = 0
    alertes_par_regle: defaultdict[str, int] = field(
        default_factory=lambda: defaultdict(int)
    )
    # Règle désactivée -> erreur qui l'a arrêtée.
    erreurs: dict[str, str] = field(default_factory=dict)
    # Paramètres de **config qu'aucune règle n'utilise (faute de frappe ?).
    parametres_inutilises: frozenset[str] = frozenset()

    @property
    def total_alertes(self) -> int:
        """Nombre total d'alertes émises."""
        return sum(self.alertes_par_regle.values())


@dataclass
class _RegleActive:
    """Une règle prête à tourner : nom, fonction, paramètres et mémoire."""

    nom: str
    fonction: Regle
    parametres: dict[str, Any]
    etat: Etat = field(default_factory=dict)


def resolve_rules(*regles: Regle | str) -> list[tuple[str, Regle]]:
    """(nom, fonction) de chaque règle ; aucune règle = tout le registre.

    Les noms en double reçoivent un suffixe (#2, #3…) pour rester distincts.
    """
    if not regles:
        return sorted(REGLES.items())

    resolues: list[tuple[str, Regle]] = []
    noms: set[str] = set()
    for regle in regles:
        match regle:
            case str() as nom:
                fonction = get_rule(nom)
            case _ if callable(regle):
                fonction = regle
            case _:
                raise TypeError(
                    f"règle invalide : {regle!r} (fonction ou nom de règle attendu)"
                )
        nom = base = rule_name(fonction)
        numero = 1
        while nom in noms:
            numero += 1
            nom = f"{base}#{numero}"
        noms.add(nom)
        resolues.append((nom, fonction))
    return resolues


def rule_parameters(regle: Regle, config: Mapping[str, Any]) -> dict[str, Any]:
    """Sous-ensemble de config que la règle accepte (introspection).

    Les deux premiers paramètres (log, etat) sont fournis par le moteur ;
    une règle qui déclare **kwargs reçoit toute la configuration.
    """
    try:
        parametres = list(inspect.signature(regle).parameters.values())[2:]
    except (TypeError, ValueError):  # signature illisible (certains built-ins)
        return {}
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parametres):
        return dict(config)
    acceptes = {p.name for p in parametres if p.kind in _NOMMABLES}
    return {cle: valeur for cle, valeur in config.items() if cle in acceptes}


def apply_security_rules(
    *regles: Regle | str,
    logs: Iterable[LogNormalise],
    bilan: BilanRegles | None = None,
    **config: Any,
) -> Iterator[Alerte]:
    """Applique les règles à chaque log et produit les alertes au fil de l'eau.

    Exemple :
        apply_security_rules(rule_bruteforce, "critical", logs=flux,
                             max_failures=3, blacklist=frozenset({...}))

    Les règles sont vérifiées tout de suite (TypeError, RegleInconnueError) ;
    les logs ne sont lus qu'au parcours du résultat. Une règle qui lève une
    exception est désactivée et notée dans bilan.erreurs : les autres
    continuent. Le bilan, s'il est donné, est rempli pendant le parcours.
    """
    if bilan is None:
        bilan = BilanRegles()

    actives = [
        _RegleActive(nom, fonction, rule_parameters(fonction, config))
        for nom, fonction in resolve_rules(*regles)
    ]
    utilises = {cle for active in actives for cle in active.parametres}
    bilan.regles = tuple(active.nom for active in actives)
    bilan.parametres_inutilises = frozenset(config.keys() - utilises)
    if bilan.parametres_inutilises:
        logger.warning(
            "Paramètres utilisés par aucune règle : %s",
            ", ".join(sorted(bilan.parametres_inutilises)),
        )
    return _evaluate(actives, logs, bilan)


def _evaluate(
    actives: list[_RegleActive], logs: Iterable[LogNormalise], bilan: BilanRegles
) -> Iterator[Alerte]:
    """Boucle du moteur : un passage sur le flux, toutes les règles par log."""
    for log in logs:
        bilan.logs_analyses += 1
        for active in actives:
            if active.nom in bilan.erreurs:
                continue  # règle désactivée après une erreur
            try:
                alerte = active.fonction(log, active.etat, **active.parametres)
            except Exception as erreur:  # une règle fautive n'arrête pas le moteur
                bilan.erreurs[active.nom] = f"{type(erreur).__name__}: {erreur}"
                logger.error(
                    "Règle %r désactivée (log %s) : %s",
                    active.nom, log.get("source"), erreur,
                )
                continue
            if alerte is None:
                continue
            bilan.alertes_par_regle[active.nom] += 1
            yield alerte


def load_rules_config(chemin: str | Path = FICHIER_SETTINGS) -> dict[str, Any]:
    """Configuration des règles lue dans settings.json.

    Reprend les sections "bruteforce" et "regles" et charge la blacklist
    indiquée par paths.blacklist (chemin relatif à la racine du projet). Une
    blacklist introuvable est signalée et remplacée par un ensemble vide.
    (Version sans validation ; la CLI utilise app_logengine.config.)
    """
    chemin = Path(chemin)
    with chemin.open(encoding="utf-8") as fichier:
        settings = json.load(fichier)

    config: dict[str, Any] = dict(settings.get("bruteforce", {}))
    config.update(settings.get("regles", {}))
    chemin_blacklist = settings.get("paths", {}).get("blacklist")
    if chemin_blacklist:
        racine = chemin.resolve().parent.parent  # config/settings.json -> racine
        try:
            config["blacklist"] = load_blacklist(racine / chemin_blacklist)
        except OSError as erreur:
            logger.warning("Blacklist non chargée : %s", erreur)
            config["blacklist"] = frozenset()
    return config
