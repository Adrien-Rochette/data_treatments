"""Module 4.1 — moteur de règles : apply_security_rules(*regles, **config)."""

from .builtin import (
    make_alert,
    rule_blacklisted_ip,
    rule_bruteforce,
    rule_critical,
    rule_error_flood,
)
from .engine import (
    BilanRegles,
    apply_security_rules,
    load_rules_config,
    resolve_rules,
    rule_parameters,
)
from .registry import (
    REGLES,
    Alerte,
    Etat,
    Regle,
    RegleInconnueError,
    get_rule,
    list_rules,
    register_rule,
    rule_name,
    unregister_rule,
)

__all__ = [
    "REGLES",
    "Alerte",
    "BilanRegles",
    "Etat",
    "Regle",
    "RegleInconnueError",
    "apply_security_rules",
    "get_rule",
    "list_rules",
    "load_rules_config",
    "make_alert",
    "register_rule",
    "resolve_rules",
    "rule_blacklisted_ip",
    "rule_bruteforce",
    "rule_critical",
    "rule_error_flood",
    "rule_name",
    "rule_parameters",
    "unregister_rule",
]
