# Module 1 — Ingestion

Rôle du module : lire les fichiers de logs `.csv` et `.txt` **sans jamais les charger
entièrement en mémoire**, vérifier chaque ligne et la transformer en dictionnaire prêt
à être utilisé par le module 2.

## Formats acceptés

| Fichier | Lu ? | Condition |
|---------|------|-----------|
| `.csv` | oui | en-tête de colonnes en ligne 1 |
| `.txt` tabulaire | oui | **même format qu'un CSV** : en-tête + séparateur |
| `.txt` texte brut | oui | pas d'en-tête : la 1re ligne commence par une date |
| `.json`, `.docx`, `.pdf`, autre | non | fichier signalé (`FormatError`) et sauté |

- Séparateurs reconnus : `;`, `,`, tabulation, `|` (le plus présent dans l'en-tête).
- Encodages : UTF-8 (avec ou sans BOM), UTF-16 (avec BOM) et Windows-1252
  (« ANSI », ce que produisent souvent Excel et le Bloc-notes sous Windows).
- L'extension est comparée sans tenir compte des majuscules (`LOGS.TXT` est lu).

Exemple de `.txt` tabulaire :

```text
IDENTIFIANT|adresse_ip_source|SEVERITE|DATE|PORT|PROTOCOLE|message
alice|192.168.1.10|INFO|2026-11-27T10:00:00|443|HTTPS|connexion réussie
root|203.0.113.7|ERROR|27/11/2026 10:00:02|22|SSH|{"resultat": "echec"}
```

Exemple de `.txt` en texte brut (`data_input/logs_texte_brut.txt`) :

```text
2026-12-01T09:01:00 ERROR 185.220.101.4 root échec de connexion
{"level": "ERROR", "code": 500, "ip": "192.168.1.12", "user": "charlie"}
ligne de texte libre, sans date ni niveau
```

Le module 1 ne cherche pas à comprendre une ligne de texte brut : il la transmet
telle quelle, sous forme de `TextLine(fichier, ligne, texte)`, et c'est le routeur
`match-case` du module 2 qui reconnaît sa forme (chaîne, objet JSON…) ou la
rejette. Un `.txt` qui ne commence ni par une date ni par un en-tête valide est
refusé : on ne saurait pas quelle valeur est l'IP, la date, etc.

## Le chemin d'une ligne

```
fichiers CSV/TXT ──► readers.py ──► sources.py ──► parser.py ──► structurer.py ──► module 2
                 (1 fichier)    (n fichiers)   (vérifie)     (dict final)
                      └─ texte brut : TextLine ────────────────────┘ (passe telle quelle)
```

Chaque étape est un **générateur** : une ligne passe toute la chaîne avant que la
suivante soit lue. Mesure sur le pipeline complet (modules 1 à 4) : 390 000 lignes
(44 Mo) avec un pic mémoire d'environ 630 Ko.

## Les fichiers

### `readers.py` — lire UN fichier

- `is_supported(chemin)` : vrai pour `.csv` et `.txt`.
- `detect_delimiter(en_tete)` : regarde la ligne d'en-tête et choisit le séparateur
  le plus présent parmi `;`, `,`, tabulation et `|`.
- `detect_encoding(chemin)` : repère les fichiers binaires (Word, PDF…) dès les
  premiers octets et n'examine que les **64 premiers Ko** : le fichier n'est lu en
  entier qu'une seule fois, par `read_lines`. Si un octet non UTF-8 apparaît plus
  loin (ligne ajoutée depuis Excel, par exemple), le gestionnaire d'erreurs
  `logengine_cp1252` (enregistré avec `codecs.register_error`) le décode en
  Windows-1252 au lieu de faire échouer la lecture.
- `open_log_file(chemin)` : ouvre le fichier avec l'encodage détecté.
- `is_text_log(chemin, premiere_ligne)` : vrai pour un `.txt` dont la 1re ligne
  commence par une date (au moins 4 mots, le premier lisible par `parse_date`).
- `parse_header(fichier, en_tete)` : vérifie que l'en-tête contient les 4 colonnes
  obligatoires (et que ce n'est pas du JSON) ; sinon `FormatError`, et **le fichier
  entier** est refusé d'un coup au lieu de rejeter chaque ligne une par une.
- `read_header(chemin)` : colonnes et séparateur d'un fichier (utilisé par le
  simulateur).
- `read_lines(chemin)` : contrôle l'extension et l'encodage, puis donne les lignes
  une par une avec `yield` :
  - fichier tabulaire : `RawLine = (nom_du_fichier, numéro_de_ligne, {colonne: valeur})`,
    l'en-tête étant la ligne 1 ;
  - texte brut : `TextLine(fichier, ligne, texte)`, lignes vides sautées.

  Un fichier vide ne donne aucune ligne.
- Aucun `list()` ni `readlines()` : `csv.DictReader` et la boucle sur le fichier
  lisent à la demande.
- `FormatError` (`.fichier`, `.raison`) : erreur sur un fichier entier, à ne pas
  confondre avec `ParseError` qui concerne une seule ligne. Les deux héritent de
  `LogEngineError` (`app_logengine/exceptions.py`).

### `sources.py` — lire PLUSIEURS fichiers

- `read_sources(chemins, bilan=None)` : boucle sur une liste de fichiers et fait
  `yield from read_lines(chemin)` pour chacun. Les lignes de tous les fichiers sortent
  donc dans un seul flux, et chaque fichier garde son propre en-tête (ses colonnes de
  payload peuvent être différentes). Un fichier illisible (`FormatError`) est signalé
  par `logging.warning`, ajouté à `bilan.fichiers_ignores` si un `IngestionReport`
  est passé, et **les autres fichiers sont quand même lus**.
- `list_input_files(dossier)` : renvoie la liste triée des `.csv` et `.txt` de
  `data_input` (liste vide s'il n'y en a aucun ; rien n'est généré automatiquement).

`readers.py` sait lire un fichier ; `sources.py` en enchaîne plusieurs. On sépare les
deux pour montrer `yield` d'un côté et `yield from` de l'autre, comme demandé.

### `parser.py` — vérifier et convertir une ligne

`parse_line(ligne_brute)` contrôle chaque valeur et la convertit :

| Colonne | Contrôle | Résultat |
|---|---|---|
| `IDENTIFIANT` | non vide | `str` |
| `SEVERITE` | INFO, WARNING, ERROR ou CRITICAL (majuscules ou non) | `str` en majuscules |
| `DATE` | ISO 8601 (`2026-11-27T10:00:00`) ou `27/11/2026 10:00:00` | `datetime` |
| `adresse_ip_source` | `ipaddress.ip_address` (IPv4 ou IPv6) | `str` |
| `PORT` (facultative) | entier entre 0 et 65535 | `int` ou `None` |
| `PROTOCOLE` (facultative) | aucun | `str` ou `None` |
| toute autre colonne | c'est du **payload** | objet JSON (`dict`/`list`) ou texte brut |

- Les noms de colonnes connus sont reconnus sans tenir compte des majuscules.
- Les sévérités acceptées viennent de l'`Enum` `Severity` (`app_logengine/models.py`).
- Une valeur de payload qui commence par `{` ou `[` et qui est du JSON valide devient
  un `dict` ou une `list` ; sinon elle reste du texte (même un JSON cassé).
- Si quelque chose ne va pas, la fonction lève `ParseError`, qui contient
  `.fichier`, `.ligne` et `.raison` (ex. : `logs.csv, ligne 12 : adresse IP invalide`).

### `structurer.py` — construire le dictionnaire final

- `structure_line(ligne)` construit un `LogRecord` :

```python
{
    "identifiant": "alice",
    "severite": "ERROR",
    "horodatage": datetime(2026, 11, 27, 10, 0, 0),
    "connexion": ("192.168.1.10", 22, "SSH"),   # tuple : (ip, port, protocole)
    "payload": {"PAYLOAD": {"action": "connexion", "resultat": "echec"}},
    "source": ("logs.csv", 12),                 # tuple : (fichier, ligne)
}
```

- `structure_stream(lignes, bilan)` : générateur qui enchaîne parsing et
  structuration sur tout le flux, avec `try / except / else` :
  - une `TextLine` est comptée (`textes_bruts`) et transmise telle quelle ;
  - `try` : on parse la ligne ;
  - `except ParseError` : la ligne est comptée comme invalide, signalée par
    `logging.warning`, et **le flux continue** ;
  - `else` : la ligne est comptée comme valide et envoyée avec `yield`.
- `IngestionReport` : petit objet qui compte `valides`, `invalides` et
  `textes_bruts`, garde les 20 premières erreurs en exemple (pas toutes, pour ne
  pas remplir la mémoire) et la liste des fichiers sautés (`fichiers_ignores`).

### `simulator.py` — fabriquer des CSV de test

- `simulate(nb_lignes, graine)` écrit un CSV ligne par ligne et renvoie son chemin.
  - jusqu'à `SEUIL_SAMPLE` (10 000) lignes → `data_temp/sample/` ;
  - au-delà → `data_temp/generated/` (ignoré par git) ;
  - n'écrit **jamais** dans `data_input` (une vérification le bloque, `ConfigError`).
- Reprend l'en-tête et le séparateur du premier fichier **tabulaire valide** de
  `data_input` s'il en existe un (les fichiers à l'en-tête invalide sont sautés),
  sinon utilise `IDENTIFIANT;PAYLOAD;adresse_ip_source;SEVERITE;DATE`.
- Contenu généré : environ 5 % de lignes invalides (IP, sévérité, date ou identifiant
  faux), des payloads JSON et texte, et des séries de 5 à 10 échecs de connexion
  consécutifs depuis une même IP (sévérité `ERROR`, payload contenant « echec »), pour
  tester la détection de force brute du module 3.
- Même graine = même fichier, à l'octet près (utile pour les tests).
- `generate_rows(...)` : le générateur qui produit les lignes, utilisable sans fichier.

### `__init__.py` — la vitrine du module

Rend les fonctions publiques importables directement :

```python
from app_logengine.m1_ingestion import list_input_files, read_sources, structure_stream
```

## Exemple d'utilisation

```python
from app_logengine.m1_ingestion import (
    IngestionReport, TextLine, list_input_files, read_sources, simulate, structure_stream,
)

fichiers = list_input_files() or [simulate(1_000, graine=42)]
bilan = IngestionReport()
for record in structure_stream(read_sources(fichiers, bilan), bilan):
    if isinstance(record, TextLine):
        continue  # texte brut : interprété par le module 2
    print(record["identifiant"], record["severite"], record["connexion"])
print(bilan.valides, "valides /", bilan.invalides, "invalides /", bilan.textes_bruts, "texte brut")
print(len(bilan.fichiers_ignores), "fichier(s) ignoré(s)")
```

## Tests

`tests/test_ingestion.py` vérifie : la lecture paresseuse, plusieurs fichiers avec des
en-têtes différents, les lignes valides et invalides, les payloads JSON et texte, les
tuples `connexion` et `source`, le choix `sample` / `generated` du simulateur, et les
formats : `.txt` avec chaque séparateur, `.txt` en texte brut (`TextLine`, lignes
vides sautées), refus des `.json`/`.docx`/binaires/en-têtes invalides, fichier vide,
encodages UTF-8, UTF-16 et Windows-1252 (y compris un octet Windows-1252 situé après
les 64 premiers Ko), et la poursuite de la lecture quand un fichier est sauté.

```bash
pytest tests/test_ingestion.py
```

## Limites connues

- Une date avec fuseau (`Z`, `+02:00`) donne un `datetime` avec fuseau, une date
  `JJ/MM/AAAA` un `datetime` sans. Le module 1 les garde telles quelles ; les
  modules 3 et 4 les ramènent en UTC (`utils.as_utc`) avant de les comparer.
- Un fichier qui n'est ni UTF-8 ni UTF-16 est lu en Windows-1252 : un autre encodage
  (rare) peut donner des accents faux sans erreur.
- Si un fichier devient illisible en cours de route, les lignes déjà lues sont gardées
  et le reste du fichier est sauté.
- Développé et testé avec Python 3.14 ; le code évite les nouveautés postérieures à
  3.10 (ruff et mypy le vérifient avec cette cible).
