# Module 3 — Analyse

Rôle du module : agréger le flux de logs normalisés du module 2 (ensembles d'IP,
compteurs) et détecter les attaques par force brute.

## Fichiers

| Fichier | Rôle | Notion de l'énoncé |
|---|---|---|
| `ip_sets.py` | `load_blacklist` (→ `frozenset`), `get_active_ips`, `get_error_ips`, `collect_ips` (les deux en un passage), `compare_ips` | `set`, `frozenset`, `\|`, `&`, `-`, `^` |
| `counters.py` | `count_by_level`, `count_by_user` | `defaultdict(int)` : aucune `KeyError` |
| `bruteforce.py` | `detect_bruteforce`, `is_login_failure`, `is_login_success` | boucles `for` + `while`, `break`, `continue`, `else` |
| `stats.py` | `StatsFlux` + `track_stats` : tous les compteurs et ensembles en **un seul passage** | générateur « tap », `defaultdict`, `set` |

## Ensembles d'IP

```python
blacklist = load_blacklist("config/blacklist.txt")   # frozenset (immuable)
actives, en_erreur = collect_ips(flux)               # deux set, un seul passage
compare_ips(actives, blacklist)
# {"union": actives | blacklist,          toutes les IP connues
#  "intersection": actives & blacklist,   IP actives ET blacklistées -> alerte
#  "difference": actives - blacklist,     IP actives saines
#  "difference_symetrique": actives ^ blacklist}
```

- La blacklist accepte les commentaires (`#`) ; une ligne qui n'est pas une IP est
  signalée puis ignorée. Les IP sont réécrites sous leur forme canonique
  (`ipaddress`) pour que les comparaisons IPv6 soient justes.
- Un générateur ne se lit qu'une fois : appeler `get_active_ips` puis
  `get_error_ips` sur le **même** générateur laisserait le second vide. D'où
  `collect_ips`, et `StatsFlux` pour le pipeline complet.

## Détection de force brute

`detect_bruteforce(logs, max_failures=5, window_seconds=60)` émet une alerte quand
un même couple `(IP, utilisateur)` cumule `max_failures` échecs de connexion en
`window_seconds` secondes.

- `for` parcourt le flux ; `continue` saute les logs qui ne sont pas des échecs ;
- une connexion réussie remet la série à zéro ;
- `while` fait glisser la fenêtre (`deque`) : `break` dès que le plus ancien échec
  est dans la fenêtre ; le **`else` du `while`** ne s'exécute que si la fenêtre a
  été vidée sans `break`, ce qui clôt la série précédente (elle pourra de nouveau
  être signalée) ;
- `_payload_matches` utilise un `for … else` : le `else` (pas de correspondance)
  ne s'exécute que si aucune valeur du payload n'a provoqué de `break` ;
- une seule alerte par série ; les dates avec et sans fuseau sont ramenées en UTC.

Échecs reconnus : `action` = `login_failed` / `connexion_refusee`, `action` =
`connexion` avec `resultat` = `echec` (directement ou dans `details`), ou le texte
`échec de connexion`. Succès : `login_success`, `resultat` = `succes`, `connexion réussie`.

## Statistiques en un seul passage (`stats.py`)

```python
stats = StatsFlux()
for alerte in apply_security_rules(logs=track_stats(flux, stats), **config):
    ...
stats.par_niveau, stats.par_utilisateur, stats.ips_erreur, stats.top_users(5)
```

`track_stats` laisse passer chaque log sans le modifier et met `stats` à jour au
vol : la CLI calcule ainsi les statistiques du module 3 et les alertes du module 4
sans relire les fichiers. Les tests vérifient que ses résultats sont identiques à
ceux de `count_by_level`, `count_by_user` et `collect_ips`.

## Tests

```bash
pytest tests/test_analysis.py tests/test_cli.py
```
