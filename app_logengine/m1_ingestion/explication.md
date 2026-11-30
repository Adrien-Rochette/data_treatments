# Module 1 — Ingestion

Rôle du module : lire les fichiers CSV de logs **sans jamais les charger entièrement
en mémoire**, vérifier chaque ligne et la transformer en dictionnaire prêt à être
utilisé par le module 2.

## Le chemin d'une ligne

```
fichiers CSV ──► readers.py ──► sources.py ──► parser.py ──► structurer.py ──► module 2
                 (1 fichier)    (n fichiers)   (vérifie)     (dict final)
```

Chaque étape est un **générateur** : une ligne passe toute la chaîne avant que la
suivante soit lue. Résultat mesuré : un fichier d'un million de lignes (78 Mo) est
traité avec un pic mémoire d'environ 1 Mo.

## Les fichiers

### `readers.py` — lire UN fichier

- `detect_delimiter(en_tete)` : regarde la ligne d'en-tête et choisit le séparateur
  le plus présent parmi `;`, `,` et tabulation.
- `read_lines(chemin)` : ouvre le fichier en `utf-8-sig` (ce qui retire le BOM
  qu'ajoute Excel), puis donne les lignes une par une avec `yield`, sous la forme
  `(nom_du_fichier, numéro_de_ligne, {colonne: valeur})`. L'en-tête est la ligne 1.
- Aucun `list()` ni `readlines()` : `csv.DictReader` lit le fichier à la demande.

### `sources.py` — lire PLUSIEURS fichiers

- `read_sources(chemins)` : boucle sur une liste de fichiers et fait
  `yield from read_lines(chemin)` pour chacun. Les lignes de tous les fichiers sortent
  donc dans un seul flux, et chaque fichier garde son propre en-tête (ses colonnes de
  payload peuvent être différentes).
- `list_input_files(dossier)` : renvoie la liste triée des `.csv` de `data_input`
  (liste vide s'il n'y en a aucun ; rien n'est généré automatiquement).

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
- Une valeur de payload qui commence par `{` ou `[` et qui est du JSON valide devient
  un `dict` ou une `list` ; sinon elle reste du texte (même un JSON cassé).
- Si quelque chose ne va pas, la fonction lève `ParseError`, qui contient
  `.fichier`, `.ligne` et `.raison` (ex. : `logs.csv, ligne 12 : adresse IP invalide`).

### `structurer.py` — construire le dictionnaire final

- `structure_line(ligne)` construit :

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
  - `try` : on parse la ligne ;
  - `except ParseError` : la ligne est comptée comme invalide, signalée par
    `logging.warning`, et **le flux continue** ;
  - `else` : la ligne est comptée comme valide et envoyée avec `yield`.
- `Bilan` : petit objet qui compte `valides` et `invalides`, et garde les 20 premières
  erreurs en exemple (pas toutes, pour ne pas remplir la mémoire).

### `simulator.py` — fabriquer des CSV de test

- `simulate(nb_lignes, graine)` écrit un CSV ligne par ligne et renvoie son chemin.
  - jusqu'à `SEUIL_SAMPLE` (10 000) lignes → `data_temp/sample/` ;
  - au-delà → `data_temp/generated/` (ignoré par git) ;
  - n'écrit **jamais** dans `data_input` (une vérification le bloque).
- Reprend l'en-tête et le séparateur du premier CSV de `data_input` s'il en existe un,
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
    Bilan, list_input_files, read_sources, simulate, structure_stream,
)

fichiers = list_input_files() or [simulate(1_000, graine=42)]
bilan = Bilan()
for record in structure_stream(read_sources(fichiers), bilan):
    print(record["identifiant"], record["severite"], record["connexion"])
print(bilan.valides, "valides /", bilan.invalides, "invalides")
```

## Tests

`tests/test_ingestion.py` vérifie : la lecture paresseuse, plusieurs fichiers avec des
en-têtes différents, les lignes valides et invalides, les payloads JSON et texte, les
tuples `connexion` et `source`, et le choix `sample` / `generated` du simulateur.

```bash
pytest tests/test_ingestion.py
```

## Limites connues

- Une date avec fuseau (`Z`, `+02:00`) donne un `datetime` avec fuseau, une date
  `JJ/MM/AAAA` un `datetime` sans : Python refuse de les comparer entre eux.
- Si une colonne obligatoire manque dans l'en-tête, chaque ligne est rejetée une par une.
- Testé avec Python 3.14 uniquement ; le code évite les nouveautés postérieures à 3.10.
