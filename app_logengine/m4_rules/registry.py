"""Registre des règles de sécurité : ajouter une règle = écrire 1 fonction décorée.

Une règle est une fonction ordinaire, manipulée comme un objet de première
classe : elle est rangée dans un dictionnaire, retrouvée par son nom, puis
passée en argument au moteur (apply_security_rules).

Contrat d'une règle :

    def rule_xxx(log, etat, /, *, parametre=valeur_par_defaut) -> Alert | None

- log : un NormalizedLog (sortie du module 2) ;
- etat : dictionnaire propre à la règle, conservé d'un log à l'autre
  (compteurs, fenêtres glissantes…) ; une règle sans mémoire l'ignore ;
- les paramètres nommés viennent des **kwargs du moteur ;
- renvoie une Alert, ou None si le log ne déclenche rien.
"""

from collections.abc import Callable, MutableMapping
from typing import Any

from ..exceptions import UnknownRuleError
from ..models import Alert

# Mémoire d'une règle entre deux logs.
RuleState = MutableMapping[str, Any]

# Une règle : (log, etat, **parametres) -> Alert | None.
Rule = Callable[..., Alert | None]

# Préfixe retiré du nom de la fonction pour obtenir le nom de la règle.
PREFIXE = "rule_"

# Nom de la règle -> fonction. Rempli par @register_rule à l'import de builtin.py.
REGLES: dict[str, Rule] = {}


def rule_name(regle: Rule) -> str:
    """Nom court d'une règle : rule_bruteforce -> bruteforce."""
    nom = getattr(regle, "__name__", type(regle).__name__)
    return nom.removeprefix(PREFIXE)


def register_rule(regle: Rule) -> Rule:
    """Décorateur : enregistre la règle sous son nom court et la renvoie intacte."""
    nom = rule_name(regle)
    deja = REGLES.get(nom)
    if deja is not None and deja is not regle:
        raise ValueError(f"une règle nommée {nom!r} est déjà enregistrée")
    REGLES[nom] = regle
    return regle


def unregister_rule(nom: str) -> Rule:
    """Retire une règle du registre et la renvoie."""
    try:
        return REGLES.pop(nom.removeprefix(PREFIXE))
    except KeyError:
        raise UnknownRuleError(nom, list_rules()) from None


def get_rule(nom: str) -> Rule:
    """Règle enregistrée sous ce nom (avec ou sans le préfixe rule_)."""
    try:
        return REGLES[nom.strip().lower().removeprefix(PREFIXE)]
    except KeyError:
        raise UnknownRuleError(nom, list_rules()) from None


def list_rules() -> tuple[str, ...]:
    """Noms des règles enregistrées, triés."""
    return tuple(sorted(REGLES))
