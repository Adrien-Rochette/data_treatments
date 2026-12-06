"""Assemblage des étapes du module 2 en un seul pipeline paresseux."""

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from functools import reduce
from typing import Any, TypeVar, cast

from ..models import NormalizedLog
from .filters import drop_empty, valid_log_filter
from .router import route_data
from .transforms import normalize_data

T = TypeVar("T")
Step = Callable[[Iterable[Any]], Iterator[Any]]

# Ordre : vides -> routage -> entrées non reconnues -> validation -> normalisation.
ETAPES_PAR_DEFAUT: tuple[Step, ...] = (
    drop_empty,
    route_data,
    drop_empty,
    valid_log_filter,
    normalize_data,
)


@dataclass
class PipelineReport:
    """Entrées reçues et logs produits par le pipeline ; la différence = rejets."""

    entrees: int = 0
    sorties: int = 0

    @property
    def rejetees(self) -> int:
        """Entrées vides, de format inconnu ou invalides, retirées du flux."""
        return self.entrees - self.sorties

    def count_in(self, flux: Iterable[T]) -> Iterator[T]:
        """Étape qui compte les entrées et les laisse passer inchangées."""
        for entree in flux:
            self.entrees += 1
            yield entree

    def count_out(self, flux: Iterable[T]) -> Iterator[T]:
        """Étape qui compte les logs produits et les laisse passer inchangés."""
        for sortie in flux:
            self.sorties += 1
            yield sortie


def build_pipeline(source: Iterable[Any], *etapes: Step) -> Iterator[Any]:
    """Branche les étapes les unes sur les autres ; rien n'est lu avant la boucle.

    Les étapes sont des fonctions passées en argument : chacune reçoit le flux
    produit par la précédente et renvoie un nouvel itérateur.
    """
    return reduce(lambda flux, etape: etape(flux), etapes, iter(source))


def run_pipeline(
    source: Iterable[object], bilan: PipelineReport | None = None
) -> Iterator[NormalizedLog]:
    """Pipeline complet du module 2 avec les étapes par défaut.

    S'il est donné, le bilan compte les entrées et les rejets au passage : ses
    méthodes count_in / count_out sont passées comme étapes (objets de première
    classe) avant et après les étapes par défaut.
    """
    etapes = ETAPES_PAR_DEFAUT
    if bilan is not None:
        etapes = (bilan.count_in, *ETAPES_PAR_DEFAUT, bilan.count_out)
    return cast(Iterator[NormalizedLog], build_pipeline(source, *etapes))
