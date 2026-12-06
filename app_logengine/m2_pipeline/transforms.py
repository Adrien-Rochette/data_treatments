"""Normalisation des logs avec map()."""

from collections.abc import Iterable, Iterator

from ..models import LogRecord, NormalizedLog, Payload

FORMAT_DATE = "%Y-%m-%d %H:%M:%S"


def clean_text(texte: str) -> str:
    """Retire les espaces en trop (début, fin et espaces répétés)."""
    return " ".join(texte.split())


def clean_payload(payload: Payload) -> Payload:
    """Clés en minuscules et textes nettoyés ; les objets JSON restent tels quels."""
    return {
        clean_text(cle).lower(): (
            clean_text(valeur) if isinstance(valeur, str) else valeur
        )
        for cle, valeur in payload.items()
    }


def normalize(log: LogRecord) -> NormalizedLog:
    """Nettoie un log : casse, espaces, protocole, et ajoute un résumé f-string."""
    identifiant = clean_text(log["identifiant"]).lower()
    severite = log["severite"].strip().upper()
    ip, port, protocole = log["connexion"]
    ip = ip.strip()
    protocole = clean_text(protocole).upper() if protocole else None
    texte_port = port if port is not None else "-"
    resume = (
        f"{log['horodatage']:{FORMAT_DATE}} [{severite:<8}] "
        f"{identifiant} @ {ip}:{texte_port}/{protocole or '-'}"
    )
    return {
        "identifiant": identifiant,
        "severite": severite,
        "horodatage": log["horodatage"],
        "connexion": (ip, port, protocole),
        "payload": clean_payload(log["payload"]),
        "source": log["source"],
        "resume": resume,
    }


def normalize_data(flux: Iterable[LogRecord]) -> Iterator[NormalizedLog]:
    """Applique normalize à chaque log du flux, à la demande."""
    return map(normalize, flux)
