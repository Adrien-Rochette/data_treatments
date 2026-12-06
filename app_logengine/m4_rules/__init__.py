"""Module 4.1 — moteur de règles : apply_security_rules(*regles, **config)."""

from ..exceptions import UnknownRuleError
from ..models import Alert
from .builtin import (
    make_alert,
    rule_blacklisted_ip,
    rule_bruteforce,
    rule_critical,
    rule_error_flood,
)
from .engine import RulesReport, apply_security_rules, resolve_rules, rule_parameters
from .registry import (
    REGLES,
    Rule,
    RuleState,
    get_rule,
    list_rules,
    register_rule,
    rule_name,
    unregister_rule,
)

__all__ = [
    "REGLES",
    "Alert",
    "Rule",
    "RuleState",
    "RulesReport",
    "UnknownRuleError",
    "apply_security_rules",
    "get_rule",
    "list_rules",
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
