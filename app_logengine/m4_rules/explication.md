# Module 4.1 — Moteur de règles

Rôle du module : appliquer des **règles de sécurité** (des fonctions) au flux de logs
normalisés du module 2 et produire des **alertes**, en un seul passage et sans
charger le flux en mémoire.

L'énoncé découpe le module 4 en deux parties sans lien de code entre elles : ce
moteur de règles (`m4_rules`) et l'introspection `globals()` / `locals()`
(`m4_audit`).

## Fichiers

| Fichier | Rôle | Notion de l'énoncé |
|---|---|---|
| `registry.py` | `@register_rule` range chaque règle dans le dictionnaire `REGLES` ; `get_rule`, `list_rules`, `unregister_rule` ; types `Rule`, `RuleState` | fonctions = objets de première classe |
| `builtin.py` | `make_alert` et les règles fournies : `critical`, `blacklisted_ip`, `error_flood`, `bruteforce` | `defaultdict`, `frozenset` |
| `engine.py` | `apply_security_rules(*regles, logs=..., **config)`, `RulesReport`, `resolve_rules`, `rule_parameters` | `*args`, `**kwargs`, `match-case`, `inspect.signature` |

Le type `Alert` (alerte produite par une règle) est défini dans
`app_logengine/models.py` et réexporté ici.

## Écrire une règle

```python
from app_logengine.m4_rules import Alert, RuleState, make_alert, register_rule

@register_rule                      # enregistrée sous le nom « port_telnet »
def rule_port_telnet(log, etat: RuleState, /, *, port: int = 23) -> Alert | None:
    if log["connexion"][1] != port:
        return None
    return make_alert("port_telnet", "WARNING", log, f"connexion sur le port {port}")
```

- `log` : un `NormalizedLog` ; `etat` : dictionnaire propre à la règle, gardé d'un
  log à l'autre (compteurs, fenêtres…) ;
- les paramètres après `*` sont les **réglages** : le moteur les remplit avec les
  `**kwargs` qui portent le même nom ;
- renvoie une `Alert` ou `None`.

## Le moteur

```python
apply_security_rules(rule_bruteforce, "critical", lambda log, etat: None,
                     logs=flux, bilan=bilan,
                     max_failures=3, blacklist=frozenset({"203.0.113.7"}))
```

- `*regles` : fonctions (même des `lambda`) ou noms de règles enregistrées, triés
  avec `match-case` ; **aucune règle = toutes les règles du registre** ;
- `**config` : chaque règle ne reçoit que les paramètres qu'elle déclare
  (`inspect.signature`) ; une règle avec `**kwargs` reçoit tout. Un paramètre
  utilisé par aucune règle (faute de frappe) est signalé dans le bilan ;
- les règles sont vérifiées **tout de suite** (`TypeError`, `UnknownRuleError` qui
  liste les règles disponibles), mais les logs ne sont lus qu'au parcours : le
  résultat est un générateur ;
- une règle qui lève une exception est **désactivée** et notée dans
  `bilan.erreurs`, les autres continuent ;
- `RulesReport` : règles utilisées, logs analysés, alertes par règle
  (`defaultdict`), erreurs, paramètres inutilisés.

## Règles fournies

| Règle | Déclenchement | Réglages |
|---|---|---|
| `critical` | chaque log `CRITICAL` | — |
| `blacklisted_ip` | 1re apparition d'une IP de la blacklist | `blacklist` |
| `error_flood` | une IP atteint N `ERROR`/`CRITICAL` (une fois) | `seuil_erreurs=20` |
| `bruteforce` | N échecs d'un couple (IP, utilisateur) en X s | `max_failures=5`, `window_seconds=60` |

`bruteforce` garde un `BruteforceTracker` du module 3 dans son `etat` : c'est le
**même code** que `m3_analysis.detect_bruteforce`, appliqué log par log pour
tourner avec les autres règles dans le même passage. Les tests vérifient que les
deux signalent les mêmes couples (IP, utilisateur), dans le même ordre.

## Brancher M1 → M2 → M4

```python
from app_logengine.config import load_settings
from app_logengine.m1_ingestion import list_input_files, read_sources, structure_stream
from app_logengine.m2_pipeline import run_pipeline
from app_logengine.m4_rules import RulesReport, apply_security_rules

config = load_settings().rules_config()   # settings.json : bruteforce, seuil_erreurs, blacklist
bilan = RulesReport()
flux = run_pipeline(structure_stream(read_sources(list_input_files())))
for alerte in apply_security_rules(logs=flux, bilan=bilan, **config):
    print(f"[{alerte['niveau']}] {alerte['regle']} : {alerte['message']}")
print(dict(bilan.alertes_par_regle), bilan.erreurs)
```

## Tests

```bash
pytest tests/test_rules.py
```
