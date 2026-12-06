"""Module 1 — ingestion : lecture, validation et structuration des logs CSV/TXT."""

from ..exceptions import FormatError, ParseError
from ..models import LogRecord, RawLine, TextLine
from .parser import parse_line
from .readers import EXTENSIONS, is_text_log, read_lines
from .simulator import generate_rows, simulate
from .sources import list_input_files, read_sources
from .structurer import IngestionReport, structure_line, structure_stream

__all__ = [
    "EXTENSIONS",
    "FormatError",
    "IngestionReport",
    "LogRecord",
    "ParseError",
    "RawLine",
    "TextLine",
    "generate_rows",
    "is_text_log",
    "list_input_files",
    "parse_line",
    "read_lines",
    "read_sources",
    "simulate",
    "structure_line",
    "structure_stream",
]
