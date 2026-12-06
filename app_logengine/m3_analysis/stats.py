"""Agrégation en un seul passage : compteurs et ensembles d'IP mis à jour au vol.

Un générateur ne se lit qu'une fois. Pour calculer les statistiques du module 3
ET appliquer les règles du module 4 sans relire les fichiers, track_stats laisse
passer chaque log inchangé tout en mettant à jour un objet StreamStats :

    stats = StreamStats()
    for alerte in apply_security_rules(logs=track_stats(flux, stats)):
        ...
    print(stats.par_niveau, stats.ips_erreur)
"""

from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from heapq import nlargest
from typing import TypeVar

from ..models import IP_INCONNUE, LogRecord
from ..utils import as_utc
from .ip_sets import NIVEAUX_ERREUR

L = TypeVar("L", bound=LogRecord)


@dataclass
class StreamStats:
    """Statistiques cumulées sur un flux de logs (aucune KeyError possible).

    - compteurs defaultdict(int) : une clé absente vaut 0 ;
    - ips_actives / ips_erreur : set, chaque IP n'y est qu'une fois
      (l'adresse « non spécifiée » IP_INCONNUE n'y entre pas).
    """

    total: int = 0
    par_niveau: defaultdict[str, int] = field(
        default_factory=lambda: defaultdict(int)
    )
    par_utilisateur: defaultdict[str, int] = field(
        default_factory=lambda: defaultdict(int)
    )
    par_protocole: defaultdict[str, int] = field(
        default_factory=lambda: defaultdict(int)
    )
    # Nombre de logs ERROR/CRITICAL par IP (borné par le nombre d'IP uniques).
    erreurs_par_ip: defaultdict[str, int] = field(
        default_factory=lambda: defaultdict(int)
    )
    ips_actives: set[str] = field(default_factory=set)
    ips_erreur: set[str] = field(default_factory=set)
    debut: datetime | None = None
    fin: datetime | None = None

    def add(self, log: LogRecord) -> None:
        """Prend en compte un log."""
        ip, _, protocole = log["connexion"]
        self.total += 1
        self.par_niveau[log["severite"]] += 1  # clé absente -> int() == 0
        self.par_utilisateur[log["identifiant"]] += 1
        self.par_protocole[protocole or "-"] += 1
        if ip != IP_INCONNUE:  # log sans IP : compté, mais pas d'IP à retenir
            self.ips_actives.add(ip)
            if log["severite"] in NIVEAUX_ERREUR:
                self.ips_erreur.add(ip)
                self.erreurs_par_ip[ip] += 1

        # Dates ramenées en UTC : les fichiers mélangent dates avec et sans fuseau.
        date = as_utc(log["horodatage"])
        if self.debut is None or date < self.debut:
            self.debut = date
        if self.fin is None or date > self.fin:
            self.fin = date

    def top_users(self, nombre: int = 5) -> list[tuple[str, int]]:
        """Les utilisateurs les plus actifs, du plus actif au moins actif."""
        return nlargest(
            nombre, self.par_utilisateur.items(), key=lambda paire: paire[1]
        )


def track_stats(logs: Iterable[L], stats: StreamStats) -> Iterator[L]:
    """Laisse passer chaque log inchangé en mettant stats à jour (paresseux)."""
    for log in logs:
        stats.add(log)
        yield log
