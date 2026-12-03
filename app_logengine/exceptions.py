"""Module 3 : agrégation et analyse des données."""

from .ip_sets import (
    load_blacklist,
    get_active_ips,
    get_error_ips,
    compare_ips
)

from .counters import (
    count_by_level,
    count_by_user
)

from .bruteforce import (
    is_login_failure,
    is_login_success,
    detect_bruteforce
)

__all__ = [
    "load_blacklist",
    "get_active_ips",
    "get_error_ips",
    "compare_ips",
    "count_by_level",
    "count_by_user",
    "is_login_failure",
    "is_login_success",
    "detect_bruteforce"
]