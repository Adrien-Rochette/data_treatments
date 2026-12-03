"""Exceptions du projet, regroupées pour pouvoir les importer d'un seul endroit."""

from .m1_ingestion.parser import ParseError
from .m1_ingestion.readers import FormatError

__all__ = ["FormatError", "ParseError"]
