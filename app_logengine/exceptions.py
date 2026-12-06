"""Exceptions du projet.

Toutes héritent de LogEngineError : la CLI les transforme en un message clair
(code de sortie 2). Une autre exception est un bug : elle remonte normalement,
avec sa trace, au lieu d'être déguisée en « erreur d'utilisation ».

Chacune hérite aussi de l'exception standard la plus proche (ValueError,
KeyError) pour rester compatible avec un `except ValueError` existant.
"""

from collections.abc import Iterable


class LogEngineError(Exception):
    """Erreur prévue du moteur : donnée, fichier, règle ou configuration invalide."""


class ConfigError(LogEngineError, ValueError):
    """settings.json absent, illisible ou avec une valeur invalide."""


class FormatError(LogEngineError, ValueError):
    """Fichier entier illisible (extension, binaire, encodage, en-tête)."""

    def __init__(self, fichier: str, raison: str) -> None:
        super().__init__(f"{fichier} : {raison}")
        self.fichier = fichier
        self.raison = raison


class ParseError(LogEngineError, ValueError):
    """Ligne invalide : garde le fichier, le numéro de ligne et la raison."""

    def __init__(self, fichier: str, ligne: int, raison: str) -> None:
        super().__init__(f"{fichier}, ligne {ligne} : {raison}")
        self.fichier = fichier
        self.ligne = ligne
        self.raison = raison


class UnknownRuleError(LogEngineError, KeyError):
    """Nom de règle absent du registre (hérite de KeyError : c'est une clé)."""

    def __init__(self, nom: str, connues: Iterable[str] = ()) -> None:
        super().__init__(nom)
        self.nom = nom
        self.connues = tuple(connues)

    def __str__(self) -> str:
        connues = ", ".join(self.connues) or "(aucune)"
        return f"règle inconnue : {self.nom!r} (règles disponibles : {connues})"


__all__ = [
    "ConfigError",
    "FormatError",
    "LogEngineError",
    "ParseError",
    "UnknownRuleError",
]
