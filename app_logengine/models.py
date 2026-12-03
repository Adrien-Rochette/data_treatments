"""Modèles de données partagés : Severity, ConnMeta et les TypedDict du pipeline.

Les TypedDict sont définis dans leur module (là où ils sont produits) et
regroupés ici pour pouvoir les importer d'un seul endroit :

    from app_logengine.models import LogRecord, LogNormalise, Severity
"""

from enum import Enum

from .m1_ingestion.parser import SEVERITES
from .m1_ingestion.structurer import Connexion, LogRecord, Source
from .m2_pipeline.transforms import LogNormalise
from .m3_analysis.bruteforce import AlerteBruteforce
from .m4_rules.registry import Alerte

# Métadonnées fixes d'une connexion : (IP, port, protocole), tuple immuable.
# Le port et le protocole peuvent manquer (colonnes facultatives) : None.
ConnMeta = Connexion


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


# Niveaux reconnus par le parser (vérifié égal à Severity par les tests).
NIVEAUX = SEVERITES

__all__ = [
    "NIVEAUX",
    "Alerte",
    "AlerteBruteforce",
    "ConnMeta",
    "LogNormalise",
    "LogRecord",
    "Severity",
    "Source",
]
