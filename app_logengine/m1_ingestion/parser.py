"""Validation et conversion d'une ligne brute du CSV."""

import ipaddress
import json
from datetime import datetime
from typing import Any, TypedDict

from .readers import RawLine

SEVERITES = frozenset({"INFO", "WARNING", "ERROR", "CRITICAL"})
FORMAT_DATE_FR = "%d/%m/%Y %H:%M:%S"

# Colonnes qui ne sont PAS du payload (comparées en majuscules).
COLONNES_CONNUES = frozenset(
    {"IDENTIFIANT", "ADRESSE_IP_SOURCE", "SEVERITE", "DATE", "PORT", "PROTOCOLE"}
)

# Valeur d'une colonne de payload : objet JSON ou texte brut.
PayloadValue = dict[str, Any] | list[Any] | str
Payload = dict[str, PayloadValue]


class ParseError(Exception):
    """Ligne invalide : garde le fichier, le numéro de ligne et la raison."""

    def __init__(self, fichier: str, ligne: int, raison: str) -> None:
        super().__init__(f"{fichier}, ligne {ligne} : {raison}")
        self.fichier = fichier
        self.ligne = ligne
        self.raison = raison


class ParsedLine(TypedDict):
    """Ligne validée, avec des valeurs déjà converties."""

    fichier: str
    ligne: int
    identifiant: str
    severite: str
    horodatage: datetime
    ip: str
    port: int | None
    protocole: str | None
    payload: Payload


def parse_date(texte: str) -> datetime:
    """Convertit une date ISO 8601 ou JJ/MM/AAAA HH:MM:SS en datetime."""
    if texte.endswith("Z"):  # Python 3.10 ne comprend pas « Z » : on le traduit
        texte = texte[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(texte)
    except ValueError:
        return datetime.strptime(texte, FORMAT_DATE_FR)


def parse_port(texte: str) -> int | None:
    """Convertit un port (0 à 65535) ; une case vide donne None."""
    if not texte:
        return None
    port = int(texte)
    if not 0 <= port <= 65535:
        raise ValueError(f"port hors limites : {port}")
    return port


def parse_payload_value(texte: str) -> PayloadValue:
    """Renvoie l'objet JSON (dict ou liste) si le texte en est un, sinon le texte."""
    if texte.lstrip()[:1] not in ("{", "["):
        return texte
    try:
        valeur = json.loads(texte)
    except json.JSONDecodeError:
        return texte  # JSON cassé : on garde le texte brut
    if isinstance(valeur, (dict, list)):
        return valeur
    return texte


def parse_line(brute: RawLine) -> ParsedLine:
    """Valide une ligne brute et convertit ses valeurs ; lève ParseError sinon."""
    fichier, numero, contenu = brute

    # DictReader met une clé None (trop de valeurs) ou des valeurs None (pas assez).
    if None in contenu:
        raise ParseError(fichier, numero, "trop de valeurs sur la ligne")
    if None in contenu.values():
        raise ParseError(fichier, numero, "il manque des valeurs sur la ligne")

    # Nom en majuscules -> nom exact dans le CSV, pour tolérer « Severite », etc.
    noms = {nom.strip().upper(): nom for nom in contenu}

    def valeur(colonne: str, obligatoire: bool = True) -> str:
        """Valeur (sans espaces autour) de la colonne, ou "" si elle est absente."""
        if colonne not in noms:
            if obligatoire:
                raise ParseError(fichier, numero, f"colonne {colonne} absente")
            return ""
        return contenu[noms[colonne]].strip()

    identifiant = valeur("IDENTIFIANT")
    if not identifiant:
        raise ParseError(fichier, numero, "identifiant utilisateur vide")

    severite = valeur("SEVERITE").upper()
    if severite not in SEVERITES:
        raise ParseError(fichier, numero, f"sévérité inconnue : {severite!r}")

    texte_date = valeur("DATE")
    try:
        horodatage = parse_date(texte_date)
    except ValueError:
        raise ParseError(fichier, numero, f"date invalide : {texte_date!r}") from None

    texte_ip = valeur("ADRESSE_IP_SOURCE")
    try:
        ip = str(ipaddress.ip_address(texte_ip))
    except ValueError:
        raison = f"adresse IP invalide : {texte_ip!r}"
        raise ParseError(fichier, numero, raison) from None

    texte_port = valeur("PORT", obligatoire=False)
    try:
        port = parse_port(texte_port)
    except ValueError:
        raise ParseError(fichier, numero, f"port invalide : {texte_port!r}") from None

    protocole = valeur("PROTOCOLE", obligatoire=False) or None

    payload = {
        nom: parse_payload_value(texte)
        for nom, texte in contenu.items()
        if nom.strip().upper() not in COLONNES_CONNUES
    }

    return {
        "fichier": fichier,
        "ligne": numero,
        "identifiant": identifiant,
        "severite": severite,
        "horodatage": horodatage,
        "ip": ip,
        "port": port,
        "protocole": protocole,
        "payload": payload,
    }
