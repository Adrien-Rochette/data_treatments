"""Lecture paresseuse d'UN fichier de logs (.csv ou .txt), ligne par ligne.

Deux formats sont reconnus :

- tabulaire (.csv ou .txt) : une ligne d'en-tête puis des valeurs séparées par
  « ; », « , », une tabulation ou « | » → RawLine (fichier, ligne, {colonne: valeur}) ;
- texte brut (.txt sans en-tête, type syslog) : chaque ligne commence par une
  date ISO → TextLine (fichier, ligne, texte). Ces lignes ne sont pas découpées
  ici : c'est le routeur match-case du module 2 qui les interprète.
"""

import codecs
import csv
from collections.abc import Iterable, Iterator
from itertools import chain
from pathlib import Path
from typing import TextIO

from ..exceptions import FormatError
from ..models import RawLine, TextLine
from .parser import parse_date

# Extensions lues (comparées en minuscules).
EXTENSIONS = (".csv", ".txt")

# Extension qui peut contenir du texte brut sans en-tête.
EXTENSION_TEXTE = ".txt"

# Séparateurs acceptés, par ordre de préférence en cas d'égalité.
SEPARATEURS = (";", ",", "\t", "|")

# Colonnes sans lesquelles aucune ligne du fichier ne peut être valide.
COLONNES_OBLIGATOIRES = ("IDENTIFIANT", "ADRESSE_IP_SOURCE", "SEVERITE", "DATE")

# Taille du début de fichier examiné pour détecter l'encodage.
TAILLE_BLOC = 64 * 1024

# Débuts de fichiers binaires courants, pour donner un message clair.
SIGNATURES_BINAIRES = {
    b"PK\x03\x04": "archive ZIP (Word .docx, Excel .xlsx…)",
    b"\xd0\xcf\x11\xe0": "ancien format Office (.doc, .xls)",
    b"%PDF": "PDF",
}

# Gestionnaire d'erreurs de décodage : dans un fichier UTF-8, un octet invalide
# (ex. ligne ajoutée depuis Excel en Windows-1252) est relu en Windows-1252 au
# lieu de faire échouer la lecture. Le fichier n'est ainsi lu qu'une seule fois.
GESTIONNAIRE_CP1252 = "logengine_cp1252"


def _cp1252_fallback(erreur: UnicodeError) -> tuple[str, int]:
    """Décode en Windows-1252 les octets que l'UTF-8 n'a pas pu décoder."""
    if not isinstance(erreur, UnicodeDecodeError):
        raise erreur
    octets = bytes(erreur.object[erreur.start:erreur.end])
    return octets.decode("cp1252", errors="replace"), erreur.end


codecs.register_error(GESTIONNAIRE_CP1252, _cp1252_fallback)


def is_supported(chemin: str | Path) -> bool:
    """Vrai si l'extension du fichier est .csv ou .txt (majuscules ou non)."""
    return Path(chemin).suffix.lower() in EXTENSIONS


def detect_delimiter(en_tete: str) -> str:
    """Renvoie le séparateur le plus présent dans la ligne d'en-tête."""
    return max(SEPARATEURS, key=en_tete.count)


def detect_encoding(chemin: str | Path) -> str:
    """Encodage du fichier : UTF-16 (BOM), UTF-8, sinon Windows-1252 (Excel/ANSI).

    Seul le premier bloc de 64 Ko est examiné : le fichier entier n'est lu
    qu'une fois, par read_lines. Un octet non UTF-8 situé plus loin est décodé
    en Windows-1252 par le gestionnaire GESTIONNAIRE_CP1252.
    Lève FormatError si le fichier est binaire (Word, PDF…).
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
    try:
        # final=False : un caractère coupé à la fin du bloc n'est pas une erreur.
        codecs.getincrementaldecoder("utf-8")().decode(bloc, final=False)
    except UnicodeDecodeError:
        return "cp1252"
    return "utf-8-sig"  # utf-8-sig retire le BOM éventuel ajouté par Excel


def open_log_file(chemin: str | Path) -> TextIO:
    """Ouvre un fichier de logs en texte avec le bon encodage (à fermer)."""
    encodage = detect_encoding(chemin)
    erreurs = GESTIONNAIRE_CP1252 if encodage.startswith("utf-8") else "strict"
    return Path(chemin).open(encoding=encodage, errors=erreurs, newline="")


def is_text_log(chemin: str | Path, premiere_ligne: str) -> bool:
    """Vrai pour un .txt en texte brut : sa 1re ligne commence par une date.

    Format attendu : « DATE SEVERITE IP IDENTIFIANT message… » (date ISO sans
    espace, ex. 2026-12-01T08:00:00). Un .csv n'est jamais du texte brut.
    """
    if Path(chemin).suffix.lower() != EXTENSION_TEXTE:
        return False
    mots = premiere_ligne.split(maxsplit=4)
    if len(mots) < 4:
        return False
    try:
        parse_date(mots[0])
    except ValueError:
        return False
    return True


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
    """En-tête validé et séparateur d'un fichier tabulaire, ou None s'il est vide."""
    chemin = Path(chemin)
    with open_log_file(chemin) as fichier:
        en_tete = fichier.readline()
    if not en_tete:
        return None
    return parse_header(chemin.name, en_tete)


def _read_table(
    fichier: str, lignes: Iterable[str], separateur: str
) -> Iterator[RawLine]:
    """Lignes d'un fichier tabulaire (l'en-tête est la première ligne)."""
    lecteur = csv.DictReader(lignes, delimiter=separateur)
    try:
        for contenu in lecteur:
            # line_num = numéro de la ligne physique (l'en-tête est la ligne 1).
            yield fichier, lecteur.line_num, contenu
    except (UnicodeDecodeError, csv.Error) as erreur:
        raison = f"lecture impossible après la ligne {lecteur.line_num} ({erreur})"
        raise FormatError(fichier, raison) from erreur


def _read_text(fichier: str, lignes: Iterable[str]) -> Iterator[TextLine]:
    """Lignes d'un fichier de texte brut ; les lignes vides sont sautées."""
    numero = 0
    try:
        for numero, texte in enumerate(lignes, start=1):
            texte = texte.strip()
            if not texte:
                continue
            yield TextLine(fichier, numero, texte)
    except UnicodeDecodeError as erreur:
        raison = f"lecture impossible après la ligne {numero} ({erreur})"
        raise FormatError(fichier, raison) from erreur


def read_lines(chemin: str | Path) -> Iterator[RawLine | TextLine]:
    """Produit chaque ligne du fichier, à la demande.

    - fichier tabulaire : RawLine (fichier, numéro de ligne, {colonne: valeur}) ;
    - .txt de texte brut : TextLine (fichier, numéro de ligne, texte).

    Le fichier est lu une seule fois : une seule ligne est en mémoire à la fois.
    Lève FormatError si le fichier entier est inutilisable.
    """
    chemin = Path(chemin)
    if not is_supported(chemin):
        extension = chemin.suffix or "(aucune)"
        raison = f"extension {extension} non prise en charge (attendu : .csv ou .txt)"
        raise FormatError(chemin.name, raison)

    with open_log_file(chemin) as fichier:
        premiere = fichier.readline()
        if not premiere:
            return  # fichier vide : aucune ligne
        # On remet la première ligne devant le reste du fichier.
        lignes = chain([premiere], fichier)
        if is_text_log(chemin, premiere):
            yield from _read_text(chemin.name, lignes)
        else:
            _, separateur = parse_header(chemin.name, premiere)
            yield from _read_table(chemin.name, lignes, separateur)
