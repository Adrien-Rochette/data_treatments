"""Modèles de données partagés par tous les modules (source unique).

Les modules importent leurs types d'ici, jamais l'inverse : ce fichier ne
dépend d'aucun autre module du projet.

    from app_logengine.models import LogRecord, NormalizedLog, Severity

Données qui circulent dans le pipeline :

    RawLine / TextLine ─► LogRecord ─► NormalizedLog ─► Alert
         (M1 lecture)      (M1)          (M2)            (M4)
"""

from datetime import datetime
from enum import Enum
from typing import Any, NamedTuple, TypedDict


class Severity(str, Enum):
    """Niveaux de sévérité acceptés, du moins grave au plus grave."""

    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"

    @property
    def rang(self) -> int:
        """Position du niveau : 0 pour INFO … 3 pour CRITICAL."""
        return list(Severity).index(self)

    @classmethod
    def from_text(cls, texte: str) -> "Severity":
        """Niveau correspondant au texte (casse et espaces ignorés).

        Lève ValueError si le texte n'est pas un niveau connu.
        """
        try:
            return cls(texte.strip().upper())
        except ValueError:
            connus = ", ".join(niveau.value for niveau in cls)
            raise ValueError(
                f"sévérité inconnue : {texte!r} (attendu : {connus})"
            ) from None

    @classmethod
    def at_least(cls, minimum: "Severity") -> frozenset[str]:
        """Noms des niveaux au moins aussi graves que minimum."""
        return frozenset(n.value for n in cls if n.rang >= minimum.rang)


# Noms des niveaux, pour les tests d'appartenance rapides (« x in SEVERITES »).
SEVERITES: frozenset[str] = frozenset(niveau.value for niveau in Severity)


# --------------------------------------------------------------------------- #
# Module 1 : lignes lues dans les fichiers
# --------------------------------------------------------------------------- #

# Ligne d'un fichier tabulaire : (nom du fichier, numéro de ligne, {colonne: valeur}).
RawLine = tuple[str, int, dict[str, str]]


class TextLine(NamedTuple):
    """Ligne d'un fichier de texte brut (type syslog), sans en-tête de colonnes.

    Même forme que RawLine (fichier, ligne, contenu) : le contenu est ici le
    texte de la ligne, interprété ensuite par le routeur match-case (module 2).
    """

    fichier: str
    ligne: int
    texte: str


# Valeur d'une colonne de payload : objet JSON (dict), tableau JSON ou texte brut.
PayloadValue = dict[str, Any] | list[Any] | str
Payload = dict[str, PayloadValue]

# Métadonnées fixes, en tuples immuables :
# (adresse IP, port, protocole) — port et protocole peuvent manquer (None) ;
# (fichier, numéro de ligne) d'où vient le log.
Connection = tuple[str, int | None, str | None]
Source = tuple[str, int]

# Adresse « non spécifiée » donnée à une entrée sans IP : le log est gardé, mais
# cette adresse n'est pas une vraie IP (le module 3 ne la compte pas).
IP_INCONNUE = "0.0.0.0"


class LogRecord(TypedDict):
    """Ligne de log structurée par le module 1 (ou par le routeur du module 2)."""

    identifiant: str
    severite: str
    horodatage: datetime
    connexion: Connection
    payload: Payload
    source: Source


# --------------------------------------------------------------------------- #
# Module 2 : log normalisé
# --------------------------------------------------------------------------- #


class NormalizedLog(LogRecord):
    """LogRecord nettoyé, avec un résumé lisible sur une ligne."""

    resume: str


# --------------------------------------------------------------------------- #
# Modules 3 et 4 : résultats d'analyse
# --------------------------------------------------------------------------- #


class IpComparison(TypedDict):
    """Résultat des quatre opérations d'ensembles entre IP actives et blacklist."""

    union: set[str]
    intersection: set[str]
    difference: set[str]
    difference_symetrique: set[str]


class BruteforceAlert(TypedDict):
    """Alerte émise quand une série d'échecs de connexion dépasse le seuil."""

    type: str
    ip: str
    utilisateur: str
    tentatives: int
    debut: datetime
    fin: datetime
    duree: float


class Alert(TypedDict):
    """Alerte émise par une règle de sécurité du moteur (module 4)."""

    regle: str
    niveau: str  # WARNING, ERROR ou CRITICAL
    ip: str
    utilisateur: str
    horodatage: datetime
    message: str
    source: Source  # (fichier, numéro de ligne) du log déclencheur


__all__ = [
    "SEVERITES",
    "Alert",
    "BruteforceAlert",
    "Connection",
    "IpComparison",
    "LogRecord",
    "NormalizedLog",
    "Payload",
    "PayloadValue",
    "RawLine",
    "Severity",
    "Source",
    "TextLine",
]
