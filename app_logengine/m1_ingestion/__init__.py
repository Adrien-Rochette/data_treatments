"""Module 1 — ingestion : lecture, validation et structuration des logs CSV/TXT."""

from .parser import ParseError, parse_line
from .readers import EXTENSIONS, FormatError, read_lines
from .simulator import generate_rows, simulate
from .sources import list_input_files, read_sources
from .structurer import Bilan, LogRecord, structure_line, structure_stream

__all__ = [
    "EXTENSIONS",
    "Bilan",
    "FormatError",
    "LogRecord",
    "ParseError",
    "generate_rows",
    "list_input_files",
    "parse_line",
    "read_lines",
    "read_sources",
    "simulate",
    "structure_line",
    "structure_stream",
]
