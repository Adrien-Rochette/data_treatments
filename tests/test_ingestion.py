"""Tests du module 1 — ingestion."""

import csv
import inspect
from datetime import datetime
from pathlib import Path

import pytest

from app_logengine.exceptions import ConfigError
from app_logengine.m1_ingestion import (
    FormatError,
    IngestionReport,
    ParseError,
    TextLine,
    list_input_files,
    parse_line,
    read_lines,
    read_sources,
    simulate,
    simulator,
    structure_stream,
)
from app_logengine.m1_ingestion.readers import detect_delimiter, detect_encoding

EN_TETE = "IDENTIFIANT;PAYLOAD;adresse_ip_source;SEVERITE;DATE"


def ecrire(chemin: Path, *lignes: str, bom: bool = False) -> Path:
    """Écrit un petit CSV de test et renvoie son chemin."""
    encodage = "utf-8-sig" if bom else "utf-8"
    chemin.write_text("\n".join(lignes) + "\n", encoding=encodage)
    return chemin


def brute(**contenu: str) -> tuple[str, int, dict[str, str]]:
    """Ligne brute valide, dont on peut remplacer certaines colonnes."""
    ligne = {
        "IDENTIFIANT": "alice",
        "PAYLOAD": "connexion réussie",
        "adresse_ip_source": "192.168.1.10",
        "SEVERITE": "INFO",
        "DATE": "2026-11-27T10:00:00",
    }
    ligne.update(contenu)
    return ("test.csv", 2, ligne)


# --- readers.py -------------------------------------------------------------

@pytest.mark.parametrize(
    ("en_tete", "attendu"),
    [("A;B;C", ";"), ("A,B,C", ","), ("A\tB\tC", "\t")],
)
def test_detect_delimiter(en_tete: str, attendu: str) -> None:
    assert detect_delimiter(en_tete) == attendu


def test_read_lines_est_paresseux(tmp_path: Path) -> None:
    # Un générateur n'ouvre pas le fichier avant le premier next().
    gen = read_lines(tmp_path / "absent.csv")
    assert inspect.isgenerator(gen)
    with pytest.raises(FileNotFoundError):
        next(gen)


def test_read_lines_une_ligne_a_la_fois(tmp_path: Path) -> None:
    chemin = ecrire(
        tmp_path / "a.csv",
        EN_TETE,
        "alice;ok;10.0.0.1;INFO;2026-11-27T10:00:00",
        "bob;ok;10.0.0.2;ERROR;2026-11-27T10:00:05",
        bom=True,
    )
    gen = read_lines(chemin)
    fichier, numero, contenu = next(gen)
    assert (fichier, numero) == ("a.csv", 2)  # l'en-tête est la ligne 1
    assert contenu["IDENTIFIANT"] == "alice"  # BOM bien retiré du 1er nom
    assert next(gen)[1] == 3
    assert next(gen, None) is None


# --- sources.py -------------------------------------------------------------

def test_read_sources_plusieurs_fichiers_en_tetes_differents(tmp_path: Path) -> None:
    a = ecrire(
        tmp_path / "a.csv", EN_TETE, "alice;ok;10.0.0.1;INFO;2026-11-27T10:00:00"
    )
    b = ecrire(
        tmp_path / "b.csv",
        "IDENTIFIANT,adresse_ip_source,SEVERITE,DATE,PORT,PROTOCOLE,message,details",
        'bob,10.0.0.2,ERROR,27/11/2026 10:00:05,22,SSH,refus,"{""essai"": 3}"',
    )
    gen = read_sources([a, b])
    assert inspect.isgenerator(gen)
    lignes = list(gen)  # deux lignes seulement : list() est acceptable dans un test
    assert [(f, n) for f, n, _ in lignes] == [("a.csv", 2), ("b.csv", 2)]
    assert "PAYLOAD" in lignes[0][2]
    assert "message" in lignes[1][2] and "details" in lignes[1][2]


def test_list_input_files_utilise_data_input(tmp_path: Path) -> None:
    entree = tmp_path / "data_input"
    entree.mkdir()
    ecrire(entree / "logs.csv", EN_TETE)
    ecrire(entree / "MAJ.CSV", EN_TETE)
    ecrire(entree / "notes.txt", EN_TETE)
    for ignore in ("notes.md", "logs.json", "rapport.docx", "sans_extension"):
        ecrire(entree / ignore, EN_TETE)
    (entree / "dossier.csv").mkdir()  # un dossier n'est pas un fichier de logs
    # L'ordre du tri dépend du système (Windows ignore la casse) : on compare les noms.
    noms = {chemin.name for chemin in list_input_files(entree)}
    assert noms == {"MAJ.CSV", "logs.csv", "notes.txt"}


def test_list_input_files_dossier_absent(tmp_path: Path) -> None:
    assert list_input_files(tmp_path / "absent") == []


def test_read_sources_saute_les_fichiers_illisibles(tmp_path: Path) -> None:
    ligne = "alice;ok;10.0.0.1;INFO;2026-11-27T10:00:00"
    a = ecrire(tmp_path / "a.csv", EN_TETE, ligne)
    json_ = ecrire(tmp_path / "b.json", '{"IDENTIFIANT": "bob"}')
    word = tmp_path / "c.docx"
    word.write_bytes(b"PK\x03\x04binaire")
    d = ecrire(tmp_path / "d.txt", EN_TETE, ligne)
    bilan = IngestionReport()
    lignes = list(read_sources([a, json_, word, d], bilan))
    assert [(f, n) for f, n, _ in lignes] == [("a.csv", 2), ("d.txt", 2)]
    assert [e.fichier for e in bilan.fichiers_ignores] == ["b.json", "c.docx"]


# --- formats .csv / .txt ----------------------------------------------------

LIGNE = "alice;ok;10.0.0.1;INFO;2026-11-27T10:00:00"


@pytest.mark.parametrize("separateur", [";", ",", "\t", "|"])
def test_txt_lu_comme_csv(tmp_path: Path, separateur: str) -> None:
    chemin = ecrire(
        tmp_path / "logs.txt",
        EN_TETE.replace(";", separateur),
        LIGNE.replace(";", separateur),
    )
    (record,) = structure_stream(read_lines(chemin))
    assert record["identifiant"] == "alice"
    assert record["source"] == ("logs.txt", 2)


@pytest.mark.parametrize(
    ("nom", "contenu", "raison"),
    [
        ("logs.json", EN_TETE, "extension .json"),
        ("logs", EN_TETE, r"extension \(aucune\)"),
        ("logs.txt", '{"IDENTIFIANT": "alice"}', "JSON"),
        ("logs.txt", "[1, 2]", "JSON"),
        ("logs.txt", "alice 10.0.0.1 INFO texte libre", "IDENTIFIANT"),
        ("logs.csv", "IDENTIFIANT;SEVERITE;DATE", "ADRESSE_IP_SOURCE"),
    ],
)
def test_read_lines_refuse_format(
    tmp_path: Path, nom: str, contenu: str, raison: str
) -> None:
    chemin = ecrire(tmp_path / nom, contenu, LIGNE)
    with pytest.raises(FormatError, match=raison) as erreur:
        next(read_lines(chemin))
    assert erreur.value.fichier == nom


@pytest.mark.parametrize(
    ("debut", "nature"),
    [(b"PK\x03\x04", "ZIP"), (b"%PDF-1.7", "PDF"), (b"\xd0\xcf\x11\xe0", "Office"),
     (b"abc\x00def", "binaire")],
)
def test_read_lines_refuse_binaire(tmp_path: Path, debut: bytes, nature: str) -> None:
    chemin = tmp_path / "word.txt"  # même renommé en .txt, un binaire est refusé
    chemin.write_bytes(debut + b"suite")
    with pytest.raises(FormatError, match=nature):
        next(read_lines(chemin))


def test_read_lines_fichier_vide(tmp_path: Path) -> None:
    chemin = tmp_path / "vide.txt"
    chemin.write_bytes(b"")
    assert list(read_lines(chemin)) == []


@pytest.mark.parametrize("encodage", ["cp1252", "utf-16", "utf-8-sig", "utf-8"])
def test_read_lines_encodages(tmp_path: Path, encodage: str) -> None:
    chemin = tmp_path / "accents.txt"
    texte = f"{EN_TETE}\nhélène;déjà vu €;10.0.0.1;INFO;2026-11-27T10:00:00\n"
    chemin.write_bytes(texte.encode(encodage))
    ((_, _, contenu),) = read_lines(chemin)
    assert contenu["IDENTIFIANT"] == "hélène"
    assert contenu["PAYLOAD"] == "déjà vu €"


def test_encodage_detecte_sur_le_debut_seulement(tmp_path: Path) -> None:
    # Début UTF-8 (pur ASCII sur plus de 64 Ko), puis une ligne en cp1252 :
    # elle est décodée par le gestionnaire de repli, le fichier est lu une fois.
    chemin = tmp_path / "melange.csv"
    debut = f"{EN_TETE}\n" + "alice;ok;10.0.0.1;INFO;2026-11-27T10:00:00\n" * 2000
    fin = "hélène;déjà vu;10.0.0.2;INFO;2026-11-27T10:00:01\n".encode("cp1252")
    chemin.write_bytes(debut.encode("utf-8") + fin)
    assert detect_encoding(chemin) == "utf-8-sig"
    *_, (_, _, contenu) = read_lines(chemin)
    assert contenu["IDENTIFIANT"] == "hélène"
    assert contenu["PAYLOAD"] == "déjà vu"


# --- fichiers de texte brut (.txt sans en-tête) ------------------------------


TEXTE = "2026-12-01T09:00:00 INFO 10.0.0.1 alice connexion réussie"
JSON_ENONCE = '{"level": "ERROR", "code": 500}'


def test_txt_texte_brut_produit_des_textline(tmp_path: Path) -> None:
    chemin = ecrire(tmp_path / "syslog.txt", TEXTE, "", JSON_ENONCE, "texte libre")
    lignes = list(read_lines(chemin))
    assert lignes == [
        TextLine("syslog.txt", 1, TEXTE),
        TextLine("syslog.txt", 3, JSON_ENONCE),  # la ligne vide est sautée
        TextLine("syslog.txt", 4, "texte libre"),  # le module 2 décidera
    ]
    assert all(isinstance(ligne, tuple) for ligne in lignes)  # même forme que RawLine


def test_csv_commencant_par_une_date_reste_refuse(tmp_path: Path) -> None:
    # Le texte brut n'est accepté que dans un .txt : un .csv doit avoir un en-tête.
    chemin = ecrire(tmp_path / "sans_en_tete.csv", TEXTE)
    with pytest.raises(FormatError, match="IDENTIFIANT"):
        next(read_lines(chemin))


def test_structure_stream_laisse_passer_le_texte_brut(tmp_path: Path) -> None:
    chemin = ecrire(tmp_path / "syslog.txt", TEXTE)
    bilan = IngestionReport()
    (sortie,) = structure_stream(read_lines(chemin), bilan)
    assert isinstance(sortie, TextLine)
    assert (bilan.valides, bilan.invalides, bilan.textes_bruts) == (0, 0, 1)


def test_list_input_files_vide_ne_simule_rien(tmp_path: Path) -> None:
    entree = tmp_path / "data_input"
    entree.mkdir()
    assert list_input_files(entree) == []
    assert list(tmp_path.iterdir()) == [entree]  # aucun fichier créé nulle part


# --- parser.py --------------------------------------------------------------

def test_parse_line_valide_iso() -> None:
    ligne = parse_line(brute())
    assert ligne["identifiant"] == "alice"
    assert ligne["severite"] == "INFO"
    assert ligne["horodatage"] == datetime(2026, 11, 27, 10, 0, 0)
    assert ligne["ip"] == "192.168.1.10"
    assert ligne["port"] is None and ligne["protocole"] is None


@pytest.mark.parametrize(
    "texte", ["27/11/2026 10:00:00", "2026-11-27 10:00:00", "2026-11-27T10:00:00Z"]
)
def test_parse_line_formats_de_date(texte: str) -> None:
    horodatage = parse_line(brute(DATE=texte))["horodatage"]
    assert horodatage.replace(tzinfo=None) == datetime(2026, 11, 27, 10, 0, 0)


def test_parse_line_ipv6() -> None:
    assert parse_line(brute(adresse_ip_source="2001:db8::12"))["ip"] == "2001:db8::12"


@pytest.mark.parametrize(
    ("colonne", "valeur", "raison"),
    [
        ("IDENTIFIANT", "  ", "identifiant"),
        ("SEVERITE", "FATAL", "sévérité"),
        ("DATE", "32/13/2026 25:61:00", "date"),
        ("DATE", "hier", "date"),
        ("adresse_ip_source", "999.12.0.1", "adresse IP"),
        ("adresse_ip_source", "", "adresse IP"),
    ],
)
def test_parse_line_invalide(colonne: str, valeur: str, raison: str) -> None:
    with pytest.raises(ParseError) as erreur:
        parse_line(brute(**{colonne: valeur}))
    assert erreur.value.fichier == "test.csv"
    assert erreur.value.ligne == 2
    assert raison in erreur.value.raison


def test_parse_line_colonne_absente() -> None:
    fichier, numero, contenu = brute()
    del contenu["DATE"]
    with pytest.raises(ParseError, match="colonne DATE absente"):
        parse_line((fichier, numero, contenu))


def test_parse_line_payload_json_et_brut() -> None:
    _, _, contenu = brute()
    contenu.pop("PAYLOAD")
    contenu["message"] = "échec de connexion"
    contenu["details"] = '{"essai": 3, "ok": false}'
    contenu["liste"] = "[1, 2]"
    contenu["nombre"] = "42"  # JSON valide mais pas un objet : reste du texte
    contenu["casse"] = '{"essai": '  # JSON cassé : reste du texte
    payload = parse_line(("t.csv", 2, contenu))["payload"]
    assert payload == {
        "message": "échec de connexion",
        "details": {"essai": 3, "ok": False},
        "liste": [1, 2],
        "nombre": "42",
        "casse": '{"essai": ',
    }


# --- structurer.py ----------------------------------------------------------

def test_structure_stream_tuples_et_port(tmp_path: Path) -> None:
    chemin = ecrire(
        tmp_path / "c.csv",
        "IDENTIFIANT;adresse_ip_source;SEVERITE;DATE;PORT;PROTOCOLE;message",
        "alice;10.0.0.1;INFO;2026-11-27T10:00:00;443;TCP;ok",
    )
    (record,) = structure_stream(read_lines(chemin))
    assert record["connexion"] == ("10.0.0.1", 443, "TCP")
    assert isinstance(record["connexion"], tuple)
    assert record["source"] == ("c.csv", 2)
    assert isinstance(record["source"], tuple)
    assert record["payload"] == {"message": "ok"}
    assert set(record) == {
        "identifiant", "severite", "horodatage", "connexion", "payload", "source"
    }


def test_structure_stream_compte_et_continue(tmp_path: Path) -> None:
    chemin = ecrire(
        tmp_path / "d.csv",
        EN_TETE,
        "alice;ok;10.0.0.1;INFO;2026-11-27T10:00:00",
        "bob;ok;999.1.1.1;INFO;2026-11-27T10:00:01",  # IP invalide
        "charlie;ok;10.0.0.3",  # valeurs manquantes
        "diane;ok;10.0.0.4;ERROR;27/11/2026 10:00:03",
    )
    bilan = IngestionReport()
    gen = structure_stream(read_lines(chemin), bilan)
    assert inspect.isgenerator(gen)
    identifiants = [record["identifiant"] for record in gen]
    assert identifiants == ["alice", "diane"]
    assert (bilan.valides, bilan.invalides) == (2, 2)
    assert [e.ligne for e in bilan.erreurs] == [3, 4]


# --- simulator.py -----------------------------------------------------------

def lire_csv(chemin: Path) -> list[list[str]]:
    with chemin.open(encoding="utf-8", newline="") as fichier:
        return list(csv.reader(fichier, delimiter=";"))


@pytest.mark.parametrize(
    ("nb_lignes", "dossier"),
    [(10, "sample"), (simulator.SEUIL_SAMPLE, "sample"),
     (simulator.SEUIL_SAMPLE + 1, "generated")],
)
def test_simulate_choix_sample_generated(
    tmp_path: Path, nb_lignes: int, dossier: str
) -> None:
    chemin = simulate(nb_lignes, 1, tmp_path / "data_temp", tmp_path / "data_input")
    assert chemin.parent == tmp_path / "data_temp" / dossier
    assert len(lire_csv(chemin)) == nb_lignes + 1  # + l'en-tête


def test_simulate_reproductible(tmp_path: Path) -> None:
    a = simulate(200, 7, tmp_path / "a", tmp_path / "in")
    b = simulate(200, 7, tmp_path / "b", tmp_path / "in")
    assert a.read_bytes() == b.read_bytes()


def test_simulate_contenu_varie(tmp_path: Path) -> None:
    chemin = simulate(3000, 3, tmp_path / "data_temp", tmp_path / "data_input")
    bilan = IngestionReport()
    records = list(structure_stream(read_lines(chemin), bilan))
    assert bilan.valides > 0 and bilan.invalides > 0
    payloads = [r["payload"]["PAYLOAD"] for r in records]
    assert any(isinstance(p, dict) for p in payloads)
    assert any(isinstance(p, str) for p in payloads)

    # Au moins 5 échecs consécutifs depuis la même IP.
    plus_longue, serie, ip_precedente = 0, 0, None
    for record in records:
        ip = record["connexion"][0]
        echec = "échec" in str(record["payload"]) or "echec" in str(record["payload"])
        serie = serie + 1 if echec and ip == ip_precedente else (1 if echec else 0)
        ip_precedente = ip if echec else None
        plus_longue = max(plus_longue, serie)
    assert plus_longue >= 5


def test_simulate_reprend_en_tete_de_data_input(tmp_path: Path) -> None:
    entree = tmp_path / "data_input"
    entree.mkdir()
    en_tete = "IDENTIFIANT,adresse_ip_source,SEVERITE,DATE,PORT,PROTOCOLE,msg,extra"
    ecrire(entree / "reel.csv", en_tete)
    chemin = simulate(20, 1, tmp_path / "data_temp", entree)
    assert chemin.read_text(encoding="utf-8").splitlines()[0] == en_tete
    assert [p.name for p in entree.iterdir()] == ["reel.csv"]


def test_simulate_saute_les_en_tetes_invalides(tmp_path: Path) -> None:
    entree = tmp_path / "data_input"
    entree.mkdir()
    ecrire(entree / "a_notes.txt", "pas un en-tête de logs")
    en_tete = "IDENTIFIANT|adresse_ip_source|SEVERITE|DATE|message"
    ecrire(entree / "b_logs.txt", en_tete)
    chemin = simulate(20, 1, tmp_path / "data_temp", entree)
    assert chemin.read_text(encoding="utf-8").splitlines()[0] == en_tete


def test_simulate_refuse_data_input(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="data_input"):
        simulate(10, 1, tmp_path / "data_input", tmp_path / "data_input")
