from collections.abc import Iterable, Iterator
import datetime

def _format_ip_port_proto(connexion: object) -> tuple[str, int | None, str | None]:
    match connexion:
        case (ip, port, proto):
            ip_clean = str(ip).strip() if ip is not None else ""
            port_clean = (
                port
                if isinstance(port, int) and not isinstance(port, bool) and 0 <= port <= 65535
                else None
            )
            proto_clean = str(proto).strip().upper() if proto else None
            return (ip_clean, port_clean, proto_clean)
        case _:
            return ("", None, None)


def normalize(entry: object) -> dict:
    match entry:
        case dict() as data:
            identifiant = str(data.get("identifiant", "")).strip().lower()
            severite = str(data.get("severite", "INFO")).strip().upper()
            horodatage = data.get("horodatage")
            ip, port, proto = _format_ip_port_proto(data.get("connexion"))
            payload = data.get("payload", {})
            source = data.get("source", ("unknown", 0))

        case (str() as ip, int() as port, str() as proto):
            identifiant = ""
            severite = "INFO"
            horodatage = None
            ip, port, proto = _format_ip_port_proto((ip, port, proto))
            payload = {}
            source = ("stream", 0)

        case str() as raw:
            identifiant = ""
            severite = "INFO"
            horodatage = None
            ip, port, proto = ("", None, None)
            payload = {"raw": " ".join(raw.split())}
            source = ("stream", 0)

        case _:
            identifiant = ""
            severite = "WARNING"
            horodatage = None
            ip, port, proto = ("", None, None)
            payload = {"invalid": repr(entry)}
            source = ("stream", 0)

    horodatage_str = (
        horodatage.strftime("%Y-%m-%d %H:%M:%S")
        if isinstance(horodatage, datetime.datetime)
        else ""
    )
    connexion_clean = (ip, port, proto)
    resume = f"[{severite}] {identifiant or 'inconnu'} -> {ip or 'n/a'}:{port if port is not None else '-'} ({proto or '-'})"

    return {
        "identifiant": identifiant,
        "severite": severite,
        "horodatage": horodatage,
        "horodatage_str": horodatage_str,
        "connexion": connexion_clean,
        "payload": payload,
        "source": source,
        "resume": resume,
    }

def normalize_data(flux: Iterable[object]) -> Iterator[dict]:
    return map(normalize, flux)