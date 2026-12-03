def route_entry(entry: object) -> dict:
    match entry:
        case dict() as data:
            return dict(data)
        case (str() as ip, int() as port, str() as proto):
            return {
                "identifiant": "",
                "severite": "INFO",
                "horodatage": None,
                "connexion": (ip, port, proto),
                "payload": {},
                "source": ("stream", 0),
            }
        case str() as raw:
            return {
                "identifiant": "",
                "severite": "INFO",
                "horodatage": None,
                "connexion": ("", None, None),
                "payload": {"raw": raw},
                "source": ("stream", 0),
            }
        case _:
            return {
                "identifiant": "",
                "severite": "WARNING",
                "horodatage": None,
                "connexion": ("", None, None),
                "payload": {"invalid": repr(entry)},
                "source": ("stream", 0),
            }