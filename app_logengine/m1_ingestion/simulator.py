"""Génération de fichiers CSV de logs simulés, écrits ligne par ligne."""

import csv
import json
import random
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

from ..exceptions import ConfigError, FormatError
from ..models import Severity
from ..utils import RACINE_PROJET
from .readers import is_supported, read_header

DOSSIER_ENTREE = RACINE_PROJET / "data_input"
DOSSIER_TEMP = RACINE_PROJET / "data_temp"

# Jusqu'à ce nombre de lignes : data_temp/sample ; au-delà : data_temp/generated.
SEUIL_SAMPLE = 10_000

# Format utilisé quand data_input ne contient aucun CSV.
EN_TETE_PAR_DEFAUT = ["IDENTIFIANT", "PAYLOAD", "adresse_ip_source", "SEVERITE", "DATE"]
SEPARATEUR_PAR_DEFAUT = ";"

TAUX_INVALIDES = 0.05  # part des lignes volontairement invalides
TAUX_RAFALE = 0.01  # chance de démarrer une série d'échecs de connexion
DEBUT = datetime(2026, 11, 1, 8, 0, 0)

UTILISATEURS = ["alice", "bob", "charlie", "diane", "admin", "root", "guest"]
IPS_NORMALES = [f"192.168.1.{i}" for i in range(2, 40)] + ["10.0.0.5", "2001:db8::12"]
IPS_ATTAQUANTES = ["203.0.113.7", "198.51.100.23", "45.155.205.99"]
PORTS = ["22", "80", "443", "3306", "8080"]
PROTOCOLES = ["TCP", "UDP", "SSH", "HTTP"]
SEVERITES = [niveau.value for niveau in Severity]  # INFO … CRITICAL
POIDS_SEVERITES = [70, 15, 10, 5]  # un poids par niveau, dans le même ordre
ACTIONS = ["lecture", "ecriture", "connexion", "deconnexion", "sauvegarde"]
MESSAGES = ["connexion réussie", "fichier lu", "requête lente", "service redémarré"]

# Valeurs volontairement fausses, par colonne, pour fabriquer des lignes invalides.
VALEURS_INVALIDES = {
    "IDENTIFIANT": "",
    "ADRESSE_IP_SOURCE": "999.12.0.1",
    "SEVERITE": "FATAL",
    "DATE": "32/13/2026 25:61:00",
}


def read_input_header(
    dossier: str | Path = DOSSIER_ENTREE,
) -> tuple[list[str], str] | None:
    """En-tête et séparateur du premier .csv/.txt tabulaire de data_input, sinon None.

    Les fichiers de texte brut (sans en-tête) sont sautés.
    """
    for chemin in sorted(Path(dossier).glob("*")):
        if not (chemin.is_file() and is_supported(chemin)):
            continue
        try:
            en_tete = read_header(chemin)
        except FormatError:
            continue  # fichier inutilisable : on essaie le suivant
        if en_tete is not None:
            colonnes, separateur = en_tete
            return [nom.strip() for nom in colonnes], separateur
    return None


def output_dir(nb_lignes: int, racine: str | Path = DOSSIER_TEMP) -> Path:
    """Dossier de destination selon la taille : sample ou generated."""
    sous_dossier = "sample" if nb_lignes <= SEUIL_SAMPLE else "generated"
    return Path(racine) / sous_dossier


def _payload(rng: random.Random, echec: bool) -> str:
    """Valeur de payload : moitié JSON, moitié texte brut."""
    if echec:
        if rng.random() < 0.5:
            return json.dumps({"action": "connexion", "resultat": "echec"})
        return "échec de connexion"
    if rng.random() < 0.5:
        objet = {"action": rng.choice(ACTIONS), "duree_ms": rng.randint(1, 900)}
        return json.dumps(objet, ensure_ascii=False)
    return rng.choice(MESSAGES)


def _row(
    colonnes: list[str],
    rng: random.Random,
    instant: datetime,
    *,
    utilisateur: str,
    ip: str,
    severite: str,
    echec: bool = False,
    invalide: bool = False,
) -> list[str]:
    """Construit une ligne du CSV dans l'ordre des colonnes de l'en-tête."""
    if rng.random() < 0.7:
        date = instant.isoformat(timespec="seconds")
    else:
        date = instant.strftime("%d/%m/%Y %H:%M:%S")
    valeurs = {
        "IDENTIFIANT": utilisateur,
        "ADRESSE_IP_SOURCE": ip,
        "SEVERITE": severite,
        "DATE": date,
        "PORT": "22" if echec else rng.choice(PORTS),
        "PROTOCOLE": "SSH" if echec else rng.choice(PROTOCOLES),
    }
    if invalide:
        colonne = rng.choice(list(VALEURS_INVALIDES))
        valeurs[colonne] = VALEURS_INVALIDES[colonne]

    ligne = []
    for nom in colonnes:
        cle = nom.strip().upper()
        ligne.append(valeurs[cle] if cle in valeurs else _payload(rng, echec))
    return ligne


def generate_rows(
    nb_lignes: int, graine: int, colonnes: list[str]
) -> Iterator[list[str]]:
    """Produit nb_lignes lignes simulées (sans l'en-tête), une par une."""
    rng = random.Random(graine)
    instant = DEBUT
    produites = 0
    while produites < nb_lignes:
        if rng.random() < TAUX_RAFALE:
            # Série d'échecs de connexion consécutifs depuis une même IP.
            ip = rng.choice(IPS_ATTAQUANTES)
            utilisateur = rng.choice(UTILISATEURS)
            taille = min(rng.randint(5, 10), nb_lignes - produites)
            for _ in range(taille):
                instant += timedelta(seconds=rng.randint(1, 3))
                yield _row(
                    colonnes, rng, instant,
                    utilisateur=utilisateur, ip=ip, severite="ERROR", echec=True,
                )
            produites += taille
        else:
            instant += timedelta(seconds=rng.randint(1, 30))
            yield _row(
                colonnes, rng, instant,
                utilisateur=rng.choice(UTILISATEURS),
                ip=rng.choice(IPS_NORMALES),
                severite=rng.choices(SEVERITES, weights=POIDS_SEVERITES)[0],
                invalide=rng.random() < TAUX_INVALIDES,
            )
            produites += 1


def simulate(
    nb_lignes: int,
    graine: int = 0,
    racine: str | Path = DOSSIER_TEMP,
    dossier_entree: str | Path = DOSSIER_ENTREE,
) -> Path:
    """Écrit un CSV simulé de nb_lignes lignes et renvoie son chemin.

    Lève ConfigError si le dossier de destination est dans data_input (le jeu
    de test fourni ne doit jamais être modifié).
    """
    if nb_lignes < 0:
        raise ValueError("le nombre de lignes doit être positif")
    dossier = output_dir(nb_lignes, racine)
    if dossier.resolve().is_relative_to(Path(dossier_entree).resolve()):
        raise ConfigError("le simulateur ne doit jamais écrire dans data_input")
    dossier.mkdir(parents=True, exist_ok=True)

    en_tete = read_input_header(dossier_entree)
    colonnes, separateur = en_tete or (EN_TETE_PAR_DEFAUT, SEPARATEUR_PAR_DEFAUT)

    chemin = dossier / f"simulation_{nb_lignes}_lignes_graine{graine}.csv"
    with chemin.open("w", encoding="utf-8", newline="") as fichier:
        ecrivain = csv.writer(fichier, delimiter=separateur)
        ecrivain.writerow(colonnes)
        for ligne in generate_rows(nb_lignes, graine, colonnes):
            ecrivain.writerow(ligne)
    return chemin
