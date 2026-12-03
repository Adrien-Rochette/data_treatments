# Module 4.1 — Moteur de règles

Rôle du module : appliquer des **règles de sécurité** (des fonctions) au flux de logs
normalisés du module 2 et produire des **alertes**, en un seul passage et sans
charger le flux en mémoire.

## Fichiers

| Fichier | Rôle | Notion de l'énoncé |
|---|---|---|
| `registry.py` | `@register_rule` range chaque règle dans le dictionnaire `REGLES` ; `get_rule`, `list_rules`, `unregister_rule` ; types `Alerte`, `Regle`, `Etat` | fonctions = objets de première classe |
| `builtin.py` | règles fournies : `critical`, `blacklisted_ip`, `error_flood`, `bruteforce` | `defaultdict`, `deque`, `frozenset` |
| `engine.py` | `apply_security_rules(*regles, logs=..., **config)`, `BilanRegles`, `load_rules_config` | `*args`, `**kwargs`, `match-case`, `inspect.signature` |

## Écrire une règle

```python
from app_logengine.m4_rules import Alerte, Etat, make_alert, register_rule

@register_rule                      # enregistrée sous le nom « port_telnet »
def rule_port_telnet(log, etat: Etat, /, *, port: int = 23) -> Alerte | None:
    if log["connexion"][1] != port:
        return None
    return make_alert("port_telnet", "WARNING", log, f"connexion sur le port {port}")
```

- `log` : un `LogNormalise` ; `etat` : dictionnaire propre à la règle, gardé d'un log
  à l'autre (compteurs, fenêtres…) ;
- les paramètres après `*` sont les **réglages** : le moteur les remplit avec les
  `**kwargs` qui portent le même nom ;
- renvoie une `Alerte` ou `None`.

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
- les règles sont vérifiées **tout de suite** (`TypeError`, `RegleInconnueError`),
  mais les logs ne sont lus qu'au parcours : le résultat est un générateur ;
- une règle qui lève une exception est **désactivée** et notée dans
  `bilan.erreurs`, les autres continuent ;
- `BilanRegles` : règles utilisées, logs analysés, alertes par règle
  (`defaultdict`), erreurs, paramètres inutilisés.

## Règles fournies

| Règle | Déclenchement | Réglages |
|---|---|---|
| `critical` | chaque log `CRITICAL` | — |
| `blacklisted_ip` | 1re apparition d'une IP de la blacklist | `blacklist` |
| `error_flood` | une IP atteint N `ERROR`/`CRITICAL` (une fois) | `seuil_erreurs=20` |
| `bruteforce` | N échecs d'un couple (IP, utilisateur) en X s | `max_failures=5`, `window_seconds=60` |

`bruteforce` est la version « log par log » de `m3_analysis.detect_bruteforce` :
elle réutilise `is_login_failure` / `is_login_success` du module 3 et donne le même
nombre d'alertes (vérifié par les tests), mais peut tourner avec les autres règles
dans le même passage.

## Brancher M1 → M2 → M4

```python
from app_logengine.m1_ingestion import list_input_files, read_sources, structure_stream
from app_logengine.m2_pipeline import run_pipeline
from app_logengine.m4_rules import BilanRegles, apply_security_rules, load_rules_config

config = load_rules_config()   # settings.json : bruteforce + blacklist
bilan = BilanRegles()
flux = run_pipeline(structure_stream(read_sources(list_input_files())))
for alerte in apply_security_rules(logs=flux, bilan=bilan, **config):
    print(f"[{alerte['niveau']}] {alerte['regle']} : {alerte['message']}")
print(dict(bilan.alertes_par_regle), bilan.erreurs)
```

## Tests

```bash
pytest tests/test_rules.py
```
