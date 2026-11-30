"""Prédicats, filter(lambda …), filter(None, …)."""

def valid_log_filter(flux: iter):
    return filter(lambda item: item is not None and item != "",flux)


