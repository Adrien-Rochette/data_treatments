"""Lecture paresseuse d'UN fichier CSV de logs, ligne par ligne."""

import csv
from collections.abc import Iterator
from pathlib import Path

# Une ligne brute : (nom du fichier, numéro de ligne, {colonne: valeur}).
RawLine = tuple[str, int, dict[str, str]]

# Séparateurs acceptés, par ordre de préférence en cas d'égalité.
SEPARATEURS = (";", ",", "\t")


def detect_delimiter(en_tete: str) -> str:
    """Renvoie le séparateur le plus présent dans la ligne d'en-tête."""
    return max(SEPARATEURS, key=en_tete.count)


def read_lines(chemin: str | Path) -> Iterator[RawLine]:
    """Produit (fichier, numéro de ligne, contenu brut) pour chaque ligne du CSV.

    Le fichier est lu à la demande : une seule ligne est en mémoire à la fois.
    """
    chemin = Path(chemin)
    # utf-8-sig retire le BOM éventuel ajouté par Excel.
    with chemin.open(encoding="utf-8-sig", newline="") as fichier:
        separateur = detect_delimiter(fichier.readline())
        fichier.seek(0)  # on relit depuis le début pour que DictReader voie l'en-tête
        lecteur = csv.DictReader(fichier, delimiter=separateur)
        for contenu in lecteur:
            # line_num = numéro de la ligne physique (l'en-tête est la ligne 1).
            yield chemin.name, lecteur.line_num, contenu
