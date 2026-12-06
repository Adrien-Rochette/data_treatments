# log-engine

Moteur d'analyse de flux de logs de sécurité en ligne de commande :
**ingestion → pipeline → analyse → règles → audit → rapport**.

Les fichiers sont lus ligne par ligne grâce à des générateurs, sans jamais être
chargés en entier en mémoire. Mesure : 390 000 lignes (44 Mo) analysées en un
seul passage avec un pic mémoire d'environ 630 Ko (`python main.py run -m`).

## Installation

**Python 3.10 ou plus récent** (développé et testé en 3.14). Le package
`app_logengine` n'utilise que la bibliothèque standard ; ruff et mypy le
vérifient avec la cible 3.10.

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` fige l'environnement de travail : outils de qualité (pytest,
ruff, mypy), Jupyter et matplotlib pour le rapport, Streamlit pour l'interface.

- Python 3.12 et plus : versions du `pip freeze` du venv du projet ;
- Python 3.10 et 3.11 : certaines bibliothèques récentes (numpy, pandas,
  matplotlib…) ne les prennent plus en charge. Des **marqueurs**
  `; python_version < "3.12"` donnent alors la dernière version compatible,
  choisie par pip pour ces versions (résolution vérifiée avec
  `pip install --dry-run`, sous Windows).

Pour avoir aussi la commande `log-engine` (équivalent de `python main.py`) :

```bash
pip install -e .
log-engine --help
```

## Interface graphique (soutenance)

Ouvrir **`notebooks/app_streamlit.ipynb`** avec le noyau du venv puis **Run All** :
le notebook montre `main.py`, écrit l'interface `app_streamlit.py` section par
section (`%%writefile`), puis lance `streamlit run` en arrière-plan. Le lien
s'affiche en bas du notebook et le navigateur s'ouvre. `arreter()` arrête le
serveur.

`app_streamlit.py` est **généré** par le notebook (et ignoré par git) : on
modifie le notebook, pas le fichier. Une fois le notebook exécuté, l'interface se
relance sans lui : `streamlit run app_streamlit.py`.

L'interface appelle `run_analysis`, la même fonction que `python main.py run` :

| Onglet | Contenu |
|---|---|
| Vue d'ensemble | chiffres clés, constats automatiques (IP attaquantes hors blacklist…), graphiques |
| Alertes | filtres règle / niveau / IP, chronologie, export CSV |
| IP & blacklist | `\|`, `&`, `-`, `^` entre IP actives et blacklist, erreurs par IP |
| Activité | utilisateurs et protocoles (compteurs `defaultdict`) |
| Qualité des données | fichiers refusés, lignes invalides classées par cause, entrées rejetées par le pipeline |
| Pipeline pas à pas | une ligne suivie de `read_lines` à `normalize`, routeur `match-case`, exemple de l'énoncé |
| Rapport & audit | rapport JSON, instantané `globals()` / `locals()` |

## Lancement

```bash
python main.py                    # pipeline complet sur data_input/ (= run)
python main.py --help             # aide générale
python main.py run --help         # toutes les options de run
```

| Commande | Rôle |
|---|---|
| `run [FICHIERS/DOSSIERS…]` | pipeline complet ; rapport console + `data_output/rapport_*.json` + `data_output/alertes_*.csv` |
| `generate -n 100000 -g 42` | écrit un fichier de logs simulé dans `data_temp/` (jamais dans `data_input/`) |
| `audit` | pipeline puis instantané `globals()` / `locals()` → `data_output/audit_*.json` |
| `regles` | liste les règles de sécurité enregistrées |

Options utiles de `run` (et `audit`) :

```bash
python main.py run data_input/logs_test.txt -a        # un fichier, chaque alerte affichée
python main.py run -r bruteforce critical             # seulement certaines règles
python main.py run --max-failures 3 --window 30       # réglages (sinon config/settings.json)
python main.py run --niveau-min error                 # seulement ERROR et CRITICAL (filter + lambda)
python main.py run -m --sans-export                   # pic mémoire, pas de fichiers écrits
python main.py -v run                                 # détail des lignes et entrées rejetées
python main.py generate -n 200000 && python main.py run data_temp/generated
```

Les options globales (`-v`, `-s settings.json`) se placent **avant** la
sous-commande ; sans sous-commande, `run` est ajouté (`python main.py -v` suffit).

Codes de sortie : `0` succès, `2` erreur d'utilisation (fichier, règle ou
configuration invalide : toute `LogEngineError`, affichée en une ligne), `130`
interruption. Une autre exception est un bug : sa trace complète est gardée.

Quand la sortie est redirigée (`> rapport.txt`, tube, Git Bash), elle est écrite
en UTF-8 pour que les accents restent lisibles sous Windows.

## Données d'entrée : `data_input/`

| Fichier | Format | Contenu |
|---|---|---|
| `logs_systeme.csv` | en-tête, séparateur `;` | logs système, lignes volontairement invalides |
| `logs_web.csv` | en-tête, séparateur `,` | logs web, autres colonnes de payload |
| `logs_test.txt` | en-tête, séparateur `\|` | `.txt` tabulaire (même format qu'un CSV) |
| `logs_texte_brut.txt` | **texte brut**, sans en-tête | une entrée par ligne : chaîne `DATE NIVEAU IP UTILISATEUR message`, objet JSON `{"level", "code", …}` ou texte libre |

Soit 2 043 lignes tabulaires (1 836 valides, 207 invalides) et 18 lignes de texte
brut. Un `.txt` dont la première ligne commence par une date est lu en texte
brut : chaque ligne est envoyée telle quelle (`TextLine`) au routeur `match-case`
du module 2, qui reconnaît sa forme. Les autres `.txt` doivent avoir un en-tête
de colonnes.

## Configuration : `config/settings.json`

```json
{
  "bruteforce": {"max_failures": 5, "window_seconds": 60},
  "regles": {"seuil_erreurs": 20},
  "paths": {
    "sources": ["data_input"], "temp": "data_temp",
    "output": "data_output", "blacklist": "config/blacklist.txt"
  }
}
```

Les chemins sont relatifs à la racine du projet. Le fichier est lu par
`app_logengine/config.py` dans des `dataclass(frozen=True)` validées : une valeur
invalide donne un message clair (`ConfigError`). Les options de la ligne de
commande ont priorité sur le fichier.

## Architecture

```
main.py                         point d'entrée → app_logengine.cli.main()
pyproject.toml                  paquet installable, commande log-engine, ruff, mypy, pytest
app_logengine/
├── cli.py                      argparse : run / generate / audit / regles
├── config.py                   settings.json → dataclass(frozen=True)
├── models.py                   Enum Severity, TextLine (NamedTuple), TypedDict, IP_INCONNUE
├── exceptions.py               LogEngineError → ConfigError, FormatError, ParseError, UnknownRuleError
├── utils.py                    RACINE_PROJET, as_utc
├── m1_ingestion/               yield, yield from, parsing, tuples      (explication.md)
├── m2_pipeline/                filter + lambda, map, match-case        (explication.md)
├── m3_analysis/                set/frozenset, defaultdict, force brute (explication.md)
├── m4_rules/                   apply_security_rules(*args, **kwargs)   (explication.md)
├── m4_audit/                   globals() / locals() → JSON             (explication.md)
└── reporting/                  rapport console / JSON / CSV
config/                         settings.json, blacklist.txt
data_input/                     jeu de test fourni (4 fichiers, voir ci-dessus)
data_temp/                      fichiers générés (sample ≤ 10 000 lignes, generated au-delà)
data_output/                    rapports, alertes et audits produits
notebooks/rapport.ipynb         rapport synthétique (exécuté, avec graphiques)
notebooks/app_streamlit.ipynb   soutenance : main.py + écriture et lancement de l'interface
tests/                          pytest
```

L'énoncé découpe le module 4 en deux parties : le moteur de règles
(`apply_security_rules`) et l'introspection (`globals()` / `locals()`). Elles
n'ont aucun lien de code entre elles, d'où deux paquets, `m4_rules` et
`m4_audit`.

En un seul passage sur le flux :

```
read_sources ─► structure_stream ─► run_pipeline ─► track_stats ─► apply_security_rules ─► tee_alerts_csv ─► for
   (M1)            (M1)               (M2)            (M3)              (M4)                  (rapport)
```

Chaque module dépend seulement des modules précédents et de `models.py` /
`exceptions.py` / `utils.py`, qui ne dépendent de rien.

### Conventions de nommage

- **En anglais** : modules, classes, fonctions et méthodes du package
  (`read_sources`, `StreamStats`, `BruteforceTracker`…), comme la bibliothèque
  standard qu'ils côtoient (`filter`, `map`, `defaultdict`) ;
- **en français** : variables, paramètres, constantes, clés des dictionnaires
  produits (`severite`, `horodatage`, `connexion`…), messages et documentation,
  qui reprennent le vocabulaire de l'énoncé.

## Correspondance avec l'énoncé

| Exigence | Où |
|---|---|
| Générateur `yield` ligne par ligne | `m1_ingestion/readers.py` : `read_lines` |
| Sous-générateur `yield from` sur plusieurs fichiers | `m1_ingestion/sources.py` : `read_sources` |
| Fichiers de logs « au format texte brut » | `readers.py` : `is_text_log`, `TextLine` → routeur du module 2 |
| Dictionnaire typé (datetime, sévérité, IP, utilisateur, payload JSON / texte) | `m1_ingestion/parser.py`, `structurer.py` |
| Tuples immuables `(IP, port, protocole)` | `structurer.py` : `connexion`, `source` |
| `filter()` + `lambda`, `filter(None, …)` | `m2_pipeline/filters.py` : `severity_filter`, `drop_empty`, `valid_log_filter` |
| `map()` de normalisation, f-strings | `m2_pipeline/transforms.py` |
| `match-case` : chaîne brute, dict `{'level': 'ERROR', 'code': 500}`, tuple | `m2_pipeline/router.py` : `route_entry` |
| `set` d'IP en erreur, opérations `\| & - ^` avec un `frozenset` | `m3_analysis/stats.py` (`ips_actives`, `ips_erreur`), `ip_sets.py` |
| `defaultdict` sans `KeyError` | `m3_analysis/stats.py` : `StreamStats` |
| Force brute : `for` + `while`, `break`, `continue`, `else` | `m3_analysis/bruteforce.py` : `slide_window`, `detect_bruteforce` |
| `apply_security_rules(*args, **kwargs)`, fonctions de première classe | `m4_rules/engine.py`, `registry.py` |
| Audit `globals()` / `locals()` exporté | `m4_audit/inspector.py`, commande `audit` |
| `main.py` qui pilote le pipeline | `main.py` → `cli.py` |
| Rapport synthétique `.ipynb` | `notebooks/rapport.ipynb` |

## Tests et qualité

```bash
pytest                 # 207 tests (dont 4 sur l'interface Streamlit)
ruff check .           # PEP 8 (E, F, W, I, N, UP, B)
mypy                   # typage strict du package, cible Python 3.10
```

Le rapport se ré-exécute avec :

```bash
jupyter nbconvert --to notebook --execute --inplace notebooks/rapport.ipynb
```

## Qui a fait quoi

| Module | Membres |
|--------|---------|
| Module 1 — ingestion (`m1_ingestion`) | Adrien.R |
| Module 2 — pipeline (`m2_pipeline`) | Malo, Adrien.P |
| Module 3 — analyse (`m3_analysis`) | Mael |
| Module 4a — moteur de règles (`m4_rules`) | Adrien.R, Malo |
| Module 4b — audit `globals()` / `locals()` (`m4_audit`) | Adrien.R, Adrien.P |
