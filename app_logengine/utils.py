"""Outils communs à tous les modules : racine du projet et dates en UTC."""

from datetime import datetime, timezone
from pathlib import Path

# Dossier qui contient app_logengine/, config/, data_input/…
RACINE_PROJET = Path(__file__).resolve().parents[1]


def as_utc(date: datetime) -> datetime:
    """Date avec fuseau UTC (une date sans fuseau est considérée en UTC).

    Les fichiers mélangent des dates avec fuseau (« Z ») et sans fuseau ;
    Python refuse de comparer les deux, d'où cette conversion avant tout calcul.
    """
    if date.tzinfo is None:
        return date.replace(tzinfo=timezone.utc)
    return date.astimezone(timezone.utc)
