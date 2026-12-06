# Module 3 — Analyse

Rôle du module : agréger le flux de logs normalisés du module 2 (ensembles d'IP,
compteurs) et détecter les attaques par force brute.

## Fichiers

| Fichier | Rôle | Notion de l'énoncé |
|---|---|---|
| `stats.py` | `StreamStats` + `track_stats` : compteurs et ensembles d'IP remplis en **un seul passage** | `defaultdict`, `set`, générateur « tap » |
| `ip_sets.py` | `load_blacklist` (→ `frozenset`), `compare_ips`, `NIVEAUX_ERREUR` | `set`, `frozenset`, `\|`, `&`, `-`, `^` |
| `bruteforce.py` | `slide_window`, `BruteforceTracker`, `detect_bruteforce`, `is_login_failure`, `is_login_success` | boucles `for` + `while`, `break`, `continue`, `else` |

## Statistiques en un seul passage (`stats.py`)

Un générateur ne se lit qu'une fois. `track_stats` laisse donc passer chaque log
sans le modifier et met à jour un objet `StreamStats` au vol : la CLI calcule les
statistiques du module 3 **et** les alertes du module 4 sans relire les fichiers.

```python
stats = StreamStats()
for alerte in apply_security_rules(logs=track_stats(flux, stats), **config):
    ...
stats.par_niveau, stats.par_utilisateur, stats.ips_erreur, stats.top_users(5)
```

| Attribut | Type | Contenu |
|---|---|---|
| `par_niveau`, `par_utilisateur`, `par_protocole`, `erreurs_par_ip` | `defaultdict(int)` | une clé absente vaut 0 : `+= 1` sans `KeyError`, et `stats.par_niveau["DEBUG"]` donne 0 |
| `ips_actives` | `set` | toutes les IP vues, chacune une seule fois |
| `ips_erreur` | `set` | IP ayant au moins un log `ERROR` ou `CRITICAL` |
| `total`, `debut`, `fin` | `int`, `datetime` | nombre de logs et période couverte (en UTC) |

L'adresse « non spécifiée » `0.0.0.0` (`IP_INCONNUE`), donnée par le module 2 à
une entrée sans IP, est comptée dans les compteurs mais n'entre pas dans les
ensembles d'IP : ce n'est pas une vraie adresse.

## Ensembles d'IP (`ip_sets.py`)

```python
blacklist = load_blacklist("config/blacklist.txt")   # frozenset (immuable)
compare_ips(stats.ips_actives, blacklist)
# {"union": actives | blacklist,          toutes les IP connues
#  "intersection": actives & blacklist,   IP actives ET blacklistées -> alerte
#  "difference": actives - blacklist,     IP actives saines
#  "difference_symetrique": actives ^ blacklist}
```

- La blacklist accepte les commentaires (`#`) ; une ligne qui n'est pas une IP est
  signalée puis ignorée. Les IP sont réécrites sous leur forme canonique
  (`ipaddress`) pour que les comparaisons IPv6 soient justes.
- `compare_ips` ne modifie pas ses entrées ; le `frozenset` ne peut de toute façon
  pas l'être (`blacklist.add(...)` lève `AttributeError`).

## Détection de force brute (`bruteforce.py`)

Une alerte est émise quand un même couple `(IP, utilisateur)` cumule
`max_failures` échecs de connexion en `window_seconds` secondes. Une seule
implémentation, `BruteforceTracker`, sert à `detect_bruteforce` (tout un flux,
module 3) **et** à la règle `bruteforce` du moteur (log par log, module 4).

- `detect_bruteforce(logs, max_failures=5, window_seconds=60)` : `for` parcourt
  le flux ; `continue` saute les logs qui ne déclenchent rien ;
- `BruteforceTracker.observe(log)` : une connexion réussie remet la série à zéro ;
  un échec est ajouté à la fenêtre du couple ; une seule alerte par série ;
- `slide_window(dates, date, window_seconds)` fait glisser la fenêtre (`deque`) :
  le `while` retire les dates trop anciennes, `break` dès que la plus ancienne est
  dans la fenêtre ; le **`else` du `while`** ne s'exécute que si la fenêtre a été
  vidée sans `break`, ce qui clôt la série précédente (elle pourra de nouveau être
  signalée) ;
- `_payload_matches` utilise un `for … else` : le `else` (pas de correspondance)
  ne s'exécute que si aucune valeur du payload n'a provoqué de `break`.

Ordre des logs :

- un **léger désordre** (moins d'une fenêtre, par exemple deux sources fusionnées)
  est toléré : la date est insérée à sa place (`bisect.insort`), la fenêtre reste
  triée ;
- un retour en arrière de plus d'une fenêtre (fichier suivant plus ancien) démarre
  une nouvelle série ;
- les dates avec et sans fuseau sont ramenées en UTC (`utils.as_utc`).

Mémoire : tous les 10 000 logs, `purge` oublie les couples dont le dernier échec
est sorti de la fenêtre. Cela ne change aucune détection (leur prochain échec
aurait trouvé une fenêtre vide) mais borne la mémoire sur un flux sans fin.

Échecs reconnus : `action` = `login_failed` / `connexion_refusee`, `action` =
`connexion` avec `resultat` = `echec` (directement ou dans `details`), ou le texte
`échec de connexion`. Succès : `login_success`, `resultat` = `succes`, `connexion réussie`.

## Tests

`tests/test_analysis.py` vérifie les compteurs `defaultdict`, les ensembles d'IP
(dont `0.0.0.0` ignorée), `compare_ips`, la reconnaissance des échecs et succès,
le seuil, la fenêtre, la remise à zéro, le léger désordre, `slide_window` pas à
pas (`break` / `else`), la purge (sans effet sur les détections) et le pipeline
complet sur `data_input`.

```bash
pytest tests/test_analysis.py tests/test_cli.py
```
