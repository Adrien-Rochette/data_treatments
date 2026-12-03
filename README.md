# log-engine

Moteur d'analyse de flux de logs de sécurité en ligne de commande :
**ingestion → pipeline → analyse → règles → audit → rapport**.

Les fichiers sont lus ligne par ligne grâce à des générateurs, sans jamais être
chargés en entier en mémoire. Mesure : 300 000 lignes (34 Mo) analysées avec un
pic mémoire d'environ 650 Ko.

## Installation

**Python 3.12+ requis (testé en 3.14).** Les versions figées dans
`requirements.txt` (numpy, contourpy…) n'existent pas pour Python 3.10 ou 3.11.
Le package `app_logengine` lui-même reste compatible 3.10 (ruff et mypy le
vérifient avec cette cible).

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` est généré par `pip freeze` depuis le venv du projet. Il
contient les outils de qualité (pytest, ruff, mypy), Jupyter / matplotlib pour
le rapport et Streamlit pour l'interface. Le moteur lui-même n'utilise que la
bibliothèque standard.

## Interface graphique (soutenance)

Ouvrir **`notebooks/app_streamlit.ipynb`** avec le noyau du venv puis **Run All** :
le notebook montre `main.py`, écrit l'interface `app_streamlit.py` section par
section (`%%writefile`), puis lance `streamlit run` en arrière-plan. Le lien
s'affiche en bas du notebook et le navigateur s'ouvre. `arreter()` arrête le
serveur.

Sans notebook : `streamlit run app_streamlit.py`.

L'interface appelle `run_analysis`, la même fonction que `python main.py run` :

| Onglet | Contenu |
|---|---|
| Vue d'ensemble | chiffres clés, constats automatiques (IP attaquantes hors blacklist…), graphiques |
| Alertes | filtres règle / niveau / IP, chronologie, export CSV |
| IP & blacklist | `\|`, `&`, `-`, `^` entre IP actives et blacklist, erreurs par IP |
| Activité | utilisateurs et protocoles (compteurs `defaultdict`) |
| Qualité des données | fichiers refusés, lignes invalides classées par cause |
| Pipeline pas à pas | une ligne suivie de `read_lines` à `normalize`, routeur `match-case` |
| Rapport & audit | rapport JSON, instantané `globals()` / `locals()` |

`app_streamlit.py` est **généré** par le notebook : modifier le notebook, pas le
fichier.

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
python main.py run -m --sans-export                   # pic mémoire, pas de fichiers écrits
python main.py -v run                                 # détail des lignes invalides
python main.py generate -n 200000 && python main.py run data_temp/generated
```

Codes de sortie : `0` succès, `2` erreur d'utilisation (fichier, règle ou
configuration invalide), `130` interruption.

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
app_streamlit.py                interface Streamlit (générée par notebooks/app_streamlit.ipynb)
app_logengine/
├── cli.py                      argparse : run / generate / audit / regles
├── config.py                   settings.json → dataclass(frozen=True)
├── models.py                   Enum Severity, ConnMeta, TypedDict partagés
├── exceptions.py               ConfigError, FormatError, ParseError, RegleInconnueError
├── m1_ingestion/               yield, yield from, parsing, tuples   (explication.md)
├── m2_pipeline/                filter + lambda, map, match-case     (explication.md)
├── m3_analysis/                set/frozenset, defaultdict, force brute (explication.md)
├── m4_rules/                   apply_security_rules(*args, **kwargs) (explication.md)
├── m4_audit/                   globals() / locals() → JSON          (explication.md)
└── reporting_local_data_output/  rapport console / JSON / CSV
config/                         settings.json, blacklist.txt
data_input/                     jeu de test fourni (3 fichiers, 2 043 lignes)
data_temp/                      fichiers générés (sample ≤ 10 000 lignes, generated au-delà)
data_output/                    rapports, alertes et audits produits
notebooks/rapport.ipynb         rapport synthétique (exécuté, avec graphiques)
notebooks/app_streamlit.ipynb   soutenance : main.py + écriture et lancement de l'interface
tests/                          pytest
```

En un seul passage sur le flux :

```
read_sources ─► structure_stream ─► run_pipeline ─► track_stats ─► apply_security_rules ─► tee_alerts_csv ─► for
   (M1)            (M1)               (M2)            (M3)              (M4)                  (rapport)
```

## Correspondance avec l'énoncé

| Exigence | Où |
|---|---|
| Générateur `yield` ligne par ligne | `m1_ingestion/readers.py` : `read_lines` |
| Sous-générateur `yield from` sur plusieurs fichiers | `m1_ingestion/sources.py` : `read_sources` |
| Dictionnaire typé (datetime, sévérité, IP, utilisateur, payload JSON / texte) | `m1_ingestion/parser.py`, `structurer.py` |
| Tuples immuables `(IP, port, protocole)` | `structurer.py` : `connexion`, `source` |
| `filter()` + `lambda`, `filter(None, …)` | `m2_pipeline/filters.py` |
| `map()` de normalisation, f-strings | `m2_pipeline/transforms.py` |
| `match-case` : chaîne brute, dict `{'level', 'code'}`, tuple | `m2_pipeline/router.py` |
| `set` d'IP en erreur, opérations `\| & - ^` avec un `frozenset` | `m3_analysis/ip_sets.py` |
| `defaultdict` sans `KeyError` | `m3_analysis/counters.py`, `stats.py` |
| Force brute : `for` + `while`, `break`, `continue`, `else` | `m3_analysis/bruteforce.py` |
| `apply_security_rules(*args, **kwargs)`, fonctions de première classe | `m4_rules/engine.py`, `registry.py` |
| Audit `globals()` / `locals()` exporté | `m4_audit/inspector.py`, commande `audit` |
| `main.py` qui pilote le pipeline | `main.py` → `cli.py` |
| Rapport synthétique `.ipynb` | `notebooks/rapport.ipynb` |

## Tests et qualité

```bash
pytest                 # 184 tests (dont un test de fumée de l'interface)
ruff check .           # PEP 8 (E, F, W, I, N, UP, B)
mypy                   # typage strict du package
```

Le rapport se ré-exécute avec :

```bash
jupyter nbconvert --to notebook --execute --inplace notebooks/rapport.ipynb
```

## Qui a fait quoi

| Membre | Modules |
|--------|---------|
| …      | m1_ingestion |
| …      | m2_pipeline |
| …      | m3_analysis |
| …      | m4_rules / m4_audit |
