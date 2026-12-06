"""Module 4.2 — audit : instantané de globals()/locals() exporté en JSON."""

from .inspector import (
    MASQUE,
    AuditedVariable,
    AuditReport,
    audit_inspector,
    categorize,
    describe_variable,
    export_json,
    format_report,
    is_sensitive,
    snapshot_scope,
    summarize_scope,
    take_snapshot,
)

__all__ = [
    "MASQUE",
    "AuditReport",
    "AuditedVariable",
    "audit_inspector",
    "categorize",
    "describe_variable",
    "export_json",
    "format_report",
    "is_sensitive",
    "snapshot_scope",
    "summarize_scope",
    "take_snapshot",
]
