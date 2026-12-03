"""Registre des règles de sécurité : ajouter une règle = écrire 1 fonction décorée.

Une règle est une fonction ordinaire, manipulée comme un objet de première
classe : elle est rangée dans un dictionnaire, retrouvée par son nom, puis
passée en argument au moteur (apply_security_rules).

Contrat d'une règle :

    def rule_xxx(log, etat, /, *, parametre=valeur_par_defaut) -> Alerte | None

- log : un LogNormalise (sortie du module 2) ;
- etat : dictionnaire propre à la règle, conservé d'un log à l'autre
  (compteurs, fenêtres glissantes…) ; une règle sans mémoire l'ignore ;
- les paramètres nommés viennent des **kwargs du moteur ;
- renvoie une Alerte, ou None si le log ne déclenche rien.
"""

from collections.abc import Callable, MutableMapping
from datetime import datetime
from typing import Any, TypedDict

from ..m1_ingestion.structurer import Source

# Mémoire d'une règle entre deux logs.
Etat = MutableMapping[str, Any]

# Préfixe retiré du nom de la fonction pour obtenir le nom de la règle.
PREFIXE = "rule_"


class Alerte(TypedDict):
    """Alerte émise par une règle de sécurité."""

    regle: str
    niveau: str  # WARNING, ERROR ou CRITICAL
    ip: str
    utilisateur: str
    horodatage: datetime
    message: str
    source: Source  # (fichier, numéro de ligne) du log déclencheur


# Une règle : (log, etat, **parametres) -> Alerte | None.
Regle = Callable[..., Alerte | None]


class RegleInconnueError(KeyError):
    """Nom de règle absent du registre."""

    def __init__(self, nom: str) -> None:
        super().__init__(nom)
        self.nom = nom

    def __str__(self) -> str:
        connues = ", ".join(list_rules()) or "(aucune)"
        return f"règle inconnue : {self.nom!r} (règles disponibles : {connues})"


# Nom de la règle -> fonction. Rempli par @register_rule à l'import de builtin.py.
REGLES: dict[str, Regle] = {}


def rule_name(regle: Regle) -> str:
    """Nom court d'une règle : rule_bruteforce -> bruteforce."""
    nom = getattr(regle, "__name__", type(regle).__name__)
    return nom.removeprefix(PREFIXE)


def register_rule(regle: Regle) -> Regle:
    """Décorateur : enregistre la règle sous son nom court et la renvoie intacte."""
    nom = rule_name(regle)
    deja = REGLES.get(nom)
    if deja is not None and deja is not regle:
        raise ValueError(f"une règle nommée {nom!r} est déjà enregistrée")
    REGLES[nom] = regle
    return regle


def unregister_rule(nom: str) -> Regle:
    """Retire une règle du registre et la renvoie."""
    try:
        return REGLES.pop(nom.removeprefix(PREFIXE))
    except KeyError:
        raise RegleInconnueError(nom) from None


def get_rule(nom: str) -> Regle:
    """Règle enregistrée sous ce nom (avec ou sans le préfixe rule_)."""
    try:
        return REGLES[nom.strip().lower().removeprefix(PREFIXE)]
    except KeyError:
        raise RegleInconnueError(nom) from None


def list_rules() -> tuple[str, ...]:
    """Noms des règles enregistrées, triés."""
    return tuple(sorted(REGLES))
