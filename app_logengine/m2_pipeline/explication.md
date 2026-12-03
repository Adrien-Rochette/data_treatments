# Module 2 — Pipeline

Rôle du module : prendre le flux du module 1 (ou n'importe quel flux d'entrées),
le filtrer, router chaque entrée selon son format avec `match-case`, puis la
normaliser. Tout reste paresseux : rien n'est lu avant la boucle `for`.

## Fichiers

| Fichier | Rôle | Notion de l'énoncé |
|---|---|---|
| `filters.py` | `drop_empty` (retire None, "", {}…), `valid_log_filter` (garde les LogRecord complets et cohérents), `severity_filter` (garde certains niveaux) | `filter(None, ...)`, `filter()` + `lambda` |
| `router.py` | `route_entry` convertit chaque format en LogRecord ; `route_data` l'applique au flux | `match-case`, `map()` |
| `transforms.py` | `normalize` : identifiant en minuscules, sévérité et protocole en majuscules, espaces en trop retirés, clés du payload en minuscules, champ `resume` en f-string | `map()`, f-strings |
| `chain.py` | `build_pipeline(source, *etapes)` branche des fonctions les unes sur les autres ; `run_pipeline` utilise les étapes par défaut | fonctions passées en argument |

## Formats reconnus par `route_entry`

| Entrée | Résultat |
|---|---|
| LogRecord du module 1 | renvoyé tel quel |
| `{"level": "ERROR", "code": 500, "ip": "...", "user": "..."}` | LogRecord, `code` et le reste dans `payload["details"]` |
| tuple `(ip, port, protocole)`, port et protocole pouvant être None | LogRecord, identifiant `inconnu`, sévérité INFO |
| chaîne `"DATE SEVERITE IP IDENTIFIANT message…"` | LogRecord, message dans `payload["message"]` |
| autre chose | `None`, retiré ensuite par `filter(None, ...)` |

Pour un dictionnaire `level` ou un tuple, l'horodatage est l'heure de réception.

## Ordre des étapes par défaut

```
drop_empty -> route_data -> drop_empty -> valid_log_filter -> normalize_data
```

## Brancher les modules 1 et 2

```python
from app_logengine.m1_ingestion import Bilan, list_input_files, read_sources, structure_stream
from app_logengine.m2_pipeline import run_pipeline, severity_filter

bilan = Bilan()
flux_m1 = structure_stream(read_sources(list_input_files(), bilan), bilan)

for log in run_pipeline(flux_m1):
    print(log["resume"])

# Pour le module 3 : seulement les erreurs
# erreurs = severity_filter(run_pipeline(flux_m1), "ERROR", "CRITICAL")
```

Chaque log sorti est un `LogNormalise` : les champs du `LogRecord` du module 1
plus `resume`.
