"""Lecture paresseuse d'UN fichier de logs (.csv ou .txt), ligne par ligne."""

import codecs
import csv
from collections.abc import Iterator
from itertools import chain
from pathlib import Path

# Une ligne brute : (nom du fichier, numéro de ligne, {colonne: valeur}).
RawLine = tuple[str, int, dict[str, str]]

# Extensions lues (comparées en minuscules) : même format tabulaire pour les deux.
EXTENSIONS = (".csv", ".txt")

# Séparateurs acceptés, par ordre de préférence en cas d'égalité.
SEPARATEURS = (";", ",", "\t", "|")

# Colonnes sans lesquelles aucune ligne du fichier ne peut être valide.
COLONNES_OBLIGATOIRES = ("IDENTIFIANT", "ADRESSE_IP_SOURCE", "SEVERITE", "DATE")

# Taille des blocs lus pour détecter l'encodage (la mémoire reste constante).
TAILLE_BLOC = 64 * 1024

# Débuts de fichiers binaires courants, pour donner un message clair.
SIGNATURES_BINAIRES = {
    b"PK\x03\x04": "archive ZIP (Word .docx, Excel .xlsx…)",
    b"\xd0\xcf\x11\xe0": "ancien format Office (.doc, .xls)",
    b"%PDF": "PDF",
}


class FormatError(ValueError):
    """Fichier entier illisible (extension, binaire, encodage, en-tête)."""

    def __init__(self, fichier: str, raison: str) -> None:
        super().__init__(f"{fichier} : {raison}")
        self.fichier = fichier
        self.raison = raison


def is_supported(chemin: str | Path) -> bool:
    """Vrai si l'extension du fichier est .csv ou .txt (majuscules ou non)."""
    return Path(chemin).suffix.lower() in EXTENSIONS


def detect_delimiter(en_tete: str) -> str:
    """Renvoie le séparateur le plus présent dans la ligne d'en-tête."""
    return max(SEPARATEURS, key=en_tete.count)


def detect_encoding(chemin: str | Path) -> str:
    """Encodage du fichier : UTF-16 (BOM), UTF-8, sinon Windows-1252 (Excel/ANSI).

    Lève FormatError si le fichier est binaire (Word, PDF…). Le fichier est
    parcouru par blocs : il n'est jamais chargé entièrement en mémoire.
    """
    chemin = Path(chemin)
    with chemin.open("rb") as fichier:
        bloc = fichier.read(TAILLE_BLOC)
        if bloc.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            return "utf-16"
        for signature, nature in SIGNATURES_BINAIRES.items():
            if bloc.startswith(signature):
                raise FormatError(chemin.name, f"fichier binaire ({nature})")
        if b"\x00" in bloc:
            raise FormatError(chemin.name, "fichier binaire, pas du texte")

        decodeur = codecs.getincrementaldecoder("utf-8")()
        try:
            while bloc:
                decodeur.decode(bloc)
                bloc = fichier.read(TAILLE_BLOC)
            decodeur.decode(b"", final=True)
        except UnicodeDecodeError:
            return "cp1252"
    return "utf-8-sig"  # utf-8-sig retire le BOM éventuel ajouté par Excel


def parse_header(fichier: str, en_tete: str) -> tuple[list[str], str]:
    """Colonnes et séparateur de l'en-tête ; FormatError s'il est inutilisable."""
    if en_tete.lstrip()[:1] in ("{", "["):
        raise FormatError(
            fichier, "contenu JSON : il faut un en-tête de colonnes (format CSV)"
        )
    separateur = detect_delimiter(en_tete)
    colonnes = next(csv.reader([en_tete], delimiter=separateur), [])
    presentes = {nom.strip().upper() for nom in colonnes}
    manquantes = [nom for nom in COLONNES_OBLIGATOIRES if nom not in presentes]
    if manquantes:
        raison = "colonnes obligatoires absentes de l'en-tête : " + ", ".join(
            manquantes
        )
        raise FormatError(fichier, raison)
    return colonnes, separateur


def read_header(chemin: str | Path) -> tuple[list[str], str] | None:
    """En-tête validé et séparateur d'un fichier, ou None s'il est vide."""
    chemin = Path(chemin)
    with chemin.open(encoding=detect_encoding(chemin), newline="") as fichier:
        en_tete = fichier.readline()
    if not en_tete:
        return None
    return parse_header(chemin.name, en_tete)


def read_lines(chemin: str | Path) -> Iterator[RawLine]:
    """Produit (fichier, numéro de ligne, contenu brut) pour chaque ligne.

    Accepte les .csv et les .txt au même format (en-tête + séparateur).
    Le fichier est lu à la demande : une seule ligne est en mémoire à la fois.
    Lève FormatError si le fichier entier est inutilisable.
    """
    chemin = Path(chemin)
    if not is_supported(chemin):
        extension = chemin.suffix or "(aucune)"
        raison = f"extension {extension} non prise en charge (attendu : .csv ou .txt)"
        raise FormatError(chemin.name, raison)

    encodage = detect_encoding(chemin)
    with chemin.open(encoding=encodage, newline="") as fichier:
        en_tete = fichier.readline()
        if not en_tete:
            return  # fichier vide : aucune ligne
        _, separateur = parse_header(chemin.name, en_tete)
        # On remet l'en-tête devant le reste du fichier pour que DictReader le lise.
        lecteur = csv.DictReader(chain([en_tete], fichier), delimiter=separateur)
        try:
            for contenu in lecteur:
                # line_num = numéro de la ligne physique (l'en-tête est la ligne 1).
                yield chemin.name, lecteur.line_num, contenu
        except (UnicodeDecodeError, csv.Error) as erreur:
            raison = f"lecture impossible après la ligne {lecteur.line_num} ({erreur})"
            raise FormatError(chemin.name, raison) from erreur
