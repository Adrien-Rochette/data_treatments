# Module 4.2 — Audit (introspection)

Rôle du module : prendre un **instantané des variables en mémoire** d'une portée,
à partir de `globals()` et `locals()`, et l'exporter en JSON pour l'audit et le
débogage. C'est la seconde partie du module 4 de l'énoncé, indépendante du moteur
de règles (`m4_rules`).

En ligne de commande : `python main.py audit` lance le pipeline puis écrit
l'instantané dans `data_output/audit_*.json`.

## Utilisation

```python
from app_logengine.m4_audit import export_json, format_report, take_snapshot

def analyse():
    seuil = 5
    flux = ...
    rapport = take_snapshot(globals(), locals(), contexte="analyse")
    print(format_report(rapport))
    export_json(rapport)          # data_output/audit_AAAAMMJJ_HHMMSS.json
```

`take_snapshot()` sans argument lit les portées de la fonction appelante.

## Fonctions (`inspector.py`)

| Fonction | Rôle | Notion |
|---|---|---|
| `take_snapshot(globales, locales, *, contexte, **filtres)` | rapport complet des deux portées | `globals()`, `locals()`, `**kwargs` |
| `snapshot_scope(portee, *, inclure_prives, categories)` | décrit chaque variable, triée par nom | `filter()` + `lambda`, `map()` |
| `describe_variable(nom, valeur)` | catégorie, type, taille (`sys.getsizeof`), aperçu (`reprlib`) → `AuditedVariable` | |
| `categorize(valeur)` | module / classe / generateur / fonction / appelable / donnee | `match-case` |
| `is_sensitive(nom)` | vrai si le nom évoque un secret : la valeur est remplacée par `MASQUE` | |
| `summarize_scope(variables)` | nombre, taille cumulée, répartition par catégorie → `ScopeSummary` | `defaultdict` |
| `audit_inspector()` | auto-audit : `globals()` du module et `locals()` de la fonction | |
| `export_json(rapport, chemin=None)` | écrit le rapport en JSON | |
| `format_report(rapport)` | version lisible pour la console | f-strings |

## Contenu du rapport (`AuditReport`)

```json
{
  "horodatage": "2026-12-03T14:00:00", "contexte": "analyse",
  "python": "3.14.8", "plateforme": "Windows-11-...",
  "globals": [{"nom": "...", "categorie": "fonction", "type": "function",
               "taille_octets": 160, "apercu": "<function ...>"}],
  "locals":  [{"nom": "seuil", "categorie": "donnee", "type": "int", ...}],
  "resume": {
    "globals": {"nombre": 12, "taille_octets": 3400, "par_categorie": {...}},
    "locals":  {...},
    "portee_module": false,
    "masquages": ["..."],
    "valeurs_masquees": ["api_token"]
  }
}
```

- `masquages` : noms locaux qui cachent un global du même nom (`globals & locals`) ;
- `portee_module` : vrai quand `locals() is globals()` (appel au niveau module) ; les
  variables ne sont alors listées qu'une fois ;
- `valeurs_masquees` : variables dont le nom évoque un secret (`password`, `token`,
  `secret`, `api_key`…) : leur valeur est remplacée par `***masqué***`.

## Garanties

- **Lecture seule** : l'audit ne modifie rien et ne parcourt pas les valeurs ; un
  générateur audité n'est pas consommé (le flux de logs reste intact) ;
- aperçus tronqués par `reprlib` : une grosse liste ne remplit ni le rapport ni la RAM ;
- un `__repr__` défaillant ou un objet sans taille ne fait pas échouer l'audit ;
- `sys.getsizeof` donne la taille de l'objet lui-même, pas celle de son contenu.

## Tests

```bash
pytest tests/test_audit.py
```
