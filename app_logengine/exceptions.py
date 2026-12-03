"""Exceptions du projet, regroupées pour pouvoir les importer d'un seul endroit."""

from .config import ConfigError
from .m1_ingestion.parser import ParseError
from .m1_ingestion.readers import FormatError
from .m4_rules.registry import RegleInconnueError

__all__ = ["ConfigError", "FormatError", "ParseError", "RegleInconnueError"]
