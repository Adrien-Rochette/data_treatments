"""Lecture de config/settings.json → dataclass(frozen=True).

Les chemins du fichier sont relatifs à la racine du projet (le dossier qui
contient config/). Une valeur invalide lève ConfigError avec un message clair,
au lieu d'une erreur obscure au milieu du pipeline.
"""

import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .m3_analysis.ip_sets import load_blacklist

logger = logging.getLogger(__name__)

RACINE_PROJET = Path(__file__).resolve().parents[1]
FICHIER_SETTINGS = RACINE_PROJET / "config" / "settings.json"

SECTIONS_CONNUES = frozenset({"bruteforce", "regles", "paths"})


class ConfigError(ValueError):
    """settings.json absent, illisible ou avec une valeur invalide."""


@dataclass(frozen=True)
class RulesSettings:
    """Réglages des règles de sécurité (transmis en **kwargs au moteur)."""

    max_failures: int = 5
    window_seconds: int = 60
    seuil_erreurs: int = 20


@dataclass(frozen=True)
class PathsSettings:
    """Chemins absolus utilisés par le pipeline."""

    sources: tuple[Path, ...]
    temp: Path
    output: Path
    blacklist: Path | None


@dataclass(frozen=True)
class Settings:
    """Configuration complète, immuable une fois chargée."""

    regles: RulesSettings
    paths: PathsSettings

    def load_blacklist(self) -> frozenset[str]:
        """IP blacklistées ; ensemble vide (avec un avertissement) si absente."""
        if self.paths.blacklist is None:
            return frozenset()
        try:
            return load_blacklist(self.paths.blacklist)
        except OSError as erreur:
            logger.warning("Blacklist non chargée : %s", erreur)
            return frozenset()

    def rules_config(self, **surcharges: Any) -> dict[str, Any]:
        """Paramètres pour apply_security_rules(**config).

        Les surcharges valant None sont ignorées (option CLI non donnée).
        """
        config: dict[str, Any] = {
            "max_failures": self.regles.max_failures,
            "window_seconds": self.regles.window_seconds,
            "seuil_erreurs": self.regles.seuil_erreurs,
            "blacklist": self.load_blacklist(),
        }
        config.update({cle: v for cle, v in surcharges.items() if v is not None})
        return config


def _section(donnees: Mapping[str, Any], nom: str) -> Mapping[str, Any]:
    """Sous-dictionnaire nom de donnees ({} s'il manque)."""
    section = donnees.get(nom, {})
    if not isinstance(section, Mapping):
        raise ConfigError(f"la section {nom!r} doit être un objet JSON")
    return section


def _positive_int(section: Mapping[str, Any], cle: str, defaut: int) -> int:
    """Entier strictement positif lu dans section (défaut s'il manque)."""
    valeur = section.get(cle, defaut)
    # bool est une sous-classe d'int : true/false ne sont pas des nombres ici.
    if isinstance(valeur, bool) or not isinstance(valeur, int) or valeur <= 0:
        raise ConfigError(f"{cle} doit être un entier positif (reçu : {valeur!r})")
    return valeur


def _path(racine: Path, valeur: object, cle: str) -> Path:
    """Chemin absolu (un chemin relatif part de la racine du projet)."""
    if not isinstance(valeur, str) or not valeur.strip():
        raise ConfigError(f"paths.{cle} doit être un chemin (reçu : {valeur!r})")
    chemin = Path(valeur)
    return chemin if chemin.is_absolute() else racine / chemin


def parse_settings(donnees: Mapping[str, Any], racine: Path) -> Settings:
    """Construit Settings à partir du JSON déjà décodé."""
    inconnues = donnees.keys() - SECTIONS_CONNUES
    if inconnues:
        logger.warning("settings.json : sections ignorées : %s", sorted(inconnues))

    bruteforce = _section(donnees, "bruteforce")
    regles = _section(donnees, "regles")
    defauts = RulesSettings()
    reglages = RulesSettings(
        max_failures=_positive_int(bruteforce, "max_failures", defauts.max_failures),
        window_seconds=_positive_int(
            bruteforce, "window_seconds", defauts.window_seconds
        ),
        seuil_erreurs=_positive_int(regles, "seuil_erreurs", defauts.seuil_erreurs),
    )

    paths = _section(donnees, "paths")
    sources = paths.get("sources", ["data_input"])
    if isinstance(sources, str):
        sources = [sources]
    if not isinstance(sources, list):
        raise ConfigError("paths.sources doit être une liste de chemins")
    blacklist = paths.get("blacklist")
    chemins = PathsSettings(
        sources=tuple(_path(racine, s, "sources") for s in sources),
        temp=_path(racine, paths.get("temp", "data_temp"), "temp"),
        output=_path(racine, paths.get("output", "data_output"), "output"),
        blacklist=None if blacklist is None else _path(racine, blacklist, "blacklist"),
    )
    return Settings(regles=reglages, paths=chemins)


def load_settings(chemin: str | Path = FICHIER_SETTINGS) -> Settings:
    """Lit settings.json ; la racine du projet est le parent du dossier config/."""
    chemin = Path(chemin)
    try:
        with chemin.open(encoding="utf-8") as fichier:
            donnees = json.load(fichier)
    except FileNotFoundError:
        raise ConfigError(f"fichier de configuration introuvable : {chemin}") from None
    except json.JSONDecodeError as erreur:
        raison = f"{chemin.name} n'est pas du JSON valide : {erreur}"
        raise ConfigError(raison) from None
    if not isinstance(donnees, dict):
        raise ConfigError(f"{chemin.name} doit contenir un objet JSON")
    return parse_settings(donnees, chemin.resolve().parent.parent)
