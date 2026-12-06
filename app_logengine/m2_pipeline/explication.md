# Module 2 — Pipeline

Rôle du module : prendre le flux du module 1 (ou n'importe quel flux d'entrées),
le filtrer, router chaque entrée selon son format avec `match-case`, puis la
normaliser. Tout reste paresseux : rien n'est lu avant la boucle `for`.

## Fichiers

| Fichier | Rôle | Notion de l'énoncé |
|---|---|---|
| `filters.py` | `drop_empty` (retire None, "", {}…) ; `is_valid_log`, prédicat qui vérifie la forme d'un LogRecord par `match-case` et ses valeurs par une garde `if`, et journalise chaque rejet ; `valid_log_filter` = `filter(is_valid_log, flux)` ; `severity_filter(flux, *niveaux)` garde certains niveaux avec une `lambda` | `filter(None, ...)`, `filter()` + `lambda` |
| `router.py` | `route_entry` convertit chaque format en LogRecord ; `route_data` l'applique au flux | `match-case`, `map()` |
| `transforms.py` | `normalize` : identifiant en minuscules, sévérité et protocole en majuscules, espaces en trop retirés, clés du payload en minuscules, champ `resume` en f-string | `map()`, f-strings |
| `chain.py` | `build_pipeline(source, *etapes)` branche des fonctions les unes sur les autres (`functools.reduce`) ; `run_pipeline(source, bilan=None)` utilise les étapes par défaut ; `PipelineReport` compte les entrées et les rejets | fonctions passées en argument |

## Formats reconnus par `route_entry`

| Entrée | Résultat |
|---|---|
| `TextLine(fichier, ligne, texte)` (ligne d'un `.txt` en texte brut, module 1) | texte décodé (objet JSON → `dict`, tableau JSON → `tuple`, sinon chaîne) puis **routé à nouveau** ; la source reste `(fichier, ligne)` |
| LogRecord du module 1 | renvoyé tel quel |
| `{"level": "ERROR", "code": 500}` (exemple de l'énoncé), clés `ip`, `user`, `date` facultatives | LogRecord, `code` et le reste dans `payload["details"]` ; sans `ip` → `0.0.0.0` (`IP_INCONNUE`), sans `user` → `inconnu`, sans `date` → heure de réception (UTC), date illisible → `None` |
| tuple `(ip, port, protocole)`, port et protocole pouvant être None | LogRecord, identifiant `inconnu`, sévérité INFO, heure de réception ; une **liste** de même contenu n'est pas reconnue (motif `tuple(...)`) |
| chaîne `"DATE SEVERITE IP IDENTIFIANT message…"` | LogRecord, message dans `payload["message"]` |
| autre chose | `None` (avec un avertissement), retiré ensuite par `filter(None, ...)` |

Le cas `TextLine` est placé avant le cas « tuple » : une `TextLine` est un
`NamedTuple`, donc aussi un tuple de 3 éléments.

Le routeur ne juge pas les valeurs : une sévérité `FATAL` ou une IP `999.1.1.1`
donnent un LogRecord, que `valid_log_filter` rejette à l'étape suivante.
L'adresse `0.0.0.0` est valide : l'entrée de l'énoncé est gardée, et le module 3
ne la compte pas parmi les IP actives.

## Ordre des étapes par défaut

```
drop_empty -> route_data -> drop_empty -> valid_log_filter -> normalize_data
```

Avec un `PipelineReport`, ses méthodes `count_in` et `count_out` (des méthodes
liées, passées comme n'importe quelle fonction) sont ajoutées au début et à la
fin : `bilan.entrees`, `bilan.sorties` et `bilan.rejetees` sont remplis pendant le
parcours, sans relire le flux.

## Brancher les modules 1 et 2

```python
from app_logengine.m1_ingestion import IngestionReport, list_input_files, read_sources, structure_stream
from app_logengine.m2_pipeline import PipelineReport, run_pipeline, severity_filter

bilan = IngestionReport()
bilan_m2 = PipelineReport()
flux_m1 = structure_stream(read_sources(list_input_files(), bilan), bilan)

for log in run_pipeline(flux_m1, bilan_m2):
    print(log["resume"])
print(bilan_m2.rejetees, "entrée(s) rejetée(s)")

# Seulement les erreurs (option --niveau-min de la CLI) :
# erreurs = severity_filter(run_pipeline(flux_m1), "ERROR", "CRITICAL")
```

Chaque log sorti est un `NormalizedLog` : les champs du `LogRecord` du module 1
plus `resume`.

## Tests

`tests/test_pipeline.py` vérifie chaque filtre, chaque `case` du routeur
(exemple exact de l'énoncé, liste refusée, date illisible, `TextLine` contenant
une chaîne, un objet ou un tableau JSON), la normalisation, la paresse du
pipeline (flux infini), le décompte des rejets et la chaîne module 1 → module 2
sur un fichier de texte brut.

```bash
pytest tests/test_pipeline.py
```
