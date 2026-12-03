"""Assemblage des étapes du module 2 en un seul pipeline paresseux."""

from collections.abc import Callable, Iterable, Iterator
from functools import reduce
from typing import Any, cast

from .filters import drop_empty, valid_log_filter
from .router import route_data
from .transforms import LogNormalise, normalize_data

Etape = Callable[[Iterable[Any]], Iterator[Any]]

# Ordre : vides -> routage -> entrées non reconnues -> validation -> normalisation.
ETAPES_PAR_DEFAUT: tuple[Etape, ...] = (
    drop_empty,
    route_data,
    drop_empty,
    valid_log_filter,
    normalize_data,
)


def build_pipeline(source: Iterable[Any], *etapes: Etape) -> Iterator[Any]:
    """Branche les étapes les unes sur les autres ; rien n'est lu avant la boucle.

    Les étapes sont des fonctions passées en argument : chacune reçoit le flux
    produit par la précédente et renvoie un nouvel itérateur.
    """
    return reduce(lambda flux, etape: etape(flux), etapes, iter(source))


def run_pipeline(source: Iterable[object]) -> Iterator[LogNormalise]:
    """Pipeline complet du module 2 avec les étapes par défaut."""
    return cast(Iterator[LogNormalise], build_pipeline(source, *ETAPES_PAR_DEFAUT))
