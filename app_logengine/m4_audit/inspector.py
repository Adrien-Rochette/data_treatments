"""Audit de l'état d'exécution : instantané de globals()/locals(), filtré, export JSON.

Usage typique, depuis n'importe quelle fonction ou module :

    rapport = take_snapshot(globals(), locals(), contexte="fin du pipeline")
    export_json(rapport)

Le rapport décrit chaque variable (catégorie, type, taille, aperçu) sans
jamais la modifier ni la parcourir : un générateur audité n'est pas consommé.
Les valeurs dont le nom évoque un secret (password, token…) sont masquées.
"""

import inspect
import json
import platform
import reprlib
import sys
import types
from collections import defaultdict
from collections.abc import Collection, Iterator, Mapping
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any, TypedDict

RACINE_PROJET = Path(__file__).resolve().parents[2]
DOSSIER_SORTIE = RACINE_PROJET / "data_output"

# Un nom contenant l'un de ces mots voit sa valeur masquée dans le rapport.
MOTS_SENSIBLES = (
    "password", "passwd", "mot_de_passe", "mdp", "secret", "token",
    "api_key", "apikey", "cle_api", "credential", "private_key",
)
MASQUE = "***masqué***"

CATEGORIES = frozenset(
    {"module", "classe", "fonction", "generateur", "appelable", "donnee"}
)

# Aperçus courts : reprlib tronque les longues chaînes et grandes collections.
_APERCU = reprlib.Repr()
_APERCU.maxstring = 80
_APERCU.maxother = 80
_APERCU.maxlist = _APERCU.maxtuple = _APERCU.maxset = _APERCU.maxdict = 6
_APERCU.maxfrozenset = 6


class VariableAudit(TypedDict):
    """Description d'une variable présente dans une portée."""

    nom: str
    categorie: str
    type: str
    taille_octets: int
    apercu: str


class ResumePortee(TypedDict):
    """Chiffres clés d'une portée."""

    nombre: int
    taille_octets: int
    par_categorie: dict[str, int]


class RapportAudit(TypedDict):
    """Rapport complet, prêt à être exporté en JSON."""

    horodatage: str
    contexte: str
    python: str
    plateforme: str
    globals: list[VariableAudit]
    locals: list[VariableAudit]
    resume: dict[str, Any]


def categorize(valeur: object) -> str:
    """Catégorie d'une valeur, déterminée par match-case sur son type."""
    match valeur:
        case types.ModuleType():
            return "module"
        case type():
            return "classe"
        case types.GeneratorType() | types.CoroutineType() | Iterator():
            return "generateur"
        case (
            types.FunctionType()
            | types.BuiltinFunctionType()
            | types.MethodType()
            | partial()
        ):
            return "fonction"
        case _ if callable(valeur):
            return "appelable"
        case _:
            return "donnee"


def is_sensitive(nom: str) -> bool:
    """Vrai si le nom de variable évoque un secret à ne pas exporter."""
    nom = nom.lower()
    return any(mot in nom for mot in MOTS_SENSIBLES)


def _type_name(valeur: object) -> str:
    """Nom qualifié du type : builtins.int -> int, sinon module.Classe."""
    classe = type(valeur)
    if classe.__module__ == "builtins":
        return classe.__qualname__
    return f"{classe.__module__}.{classe.__qualname__}"


def describe_variable(nom: str, valeur: object) -> VariableAudit:
    """Décrit une variable sans la modifier (aperçu tronqué, secrets masqués)."""
    try:
        taille = sys.getsizeof(valeur)
    except TypeError:  # objets d'extensions C sans taille connue
        taille = 0

    if is_sensitive(nom):
        apercu = MASQUE
    else:
        try:
            apercu = _APERCU.repr(valeur)
        except Exception as erreur:  # un __repr__ défaillant ne bloque pas l'audit
            apercu = f"<aperçu impossible : {type(erreur).__name__}>"

    return {
        "nom": nom,
        "categorie": categorize(valeur),
        "type": _type_name(valeur),
        "taille_octets": taille,
        "apercu": apercu,
    }


def snapshot_scope(
    portee: Mapping[str, Any],
    *,
    inclure_prives: bool = False,
    categories: Collection[str] | None = None,
) -> list[VariableAudit]:
    """Décrit les variables d'une portée (globals() ou locals()), triées par nom.

    - inclure_prives : garde aussi les noms commençant par « _ » ;
    - categories : ne garde que ces catégories (ex. {"donnee", "generateur"}).
    """
    if categories is not None and not CATEGORIES.issuperset(categories):
        inconnues = ", ".join(sorted(set(categories) - CATEGORIES))
        raise ValueError(f"catégories inconnues : {inconnues}")

    # Copie : la portée peut changer pendant l'audit (ex. globals() du module).
    elements = sorted(dict(portee).items())
    visibles = filter(
        lambda item: inclure_prives or not item[0].startswith("_"), elements
    )
    decrites = map(lambda item: describe_variable(*item), visibles)
    return [
        variable
        for variable in decrites
        if categories is None or variable["categorie"] in categories
    ]


def summarize_scope(variables: list[VariableAudit]) -> ResumePortee:
    """Nombre de variables, taille cumulée et répartition par catégorie."""
    par_categorie: defaultdict[str, int] = defaultdict(int)
    for variable in variables:
        par_categorie[variable["categorie"]] += 1
    return {
        "nombre": len(variables),
        "taille_octets": sum(variable["taille_octets"] for variable in variables),
        "par_categorie": dict(par_categorie),
    }


def take_snapshot(
    globales: Mapping[str, Any] | None = None,
    locales: Mapping[str, Any] | None = None,
    *,
    contexte: str = "",
    **filtres: Any,
) -> RapportAudit:
    """Instantané de deux portées : à appeler avec globals() et locals().

    Sans argument, les portées de la fonction appelante sont lues dans sa
    frame d'exécution. Les **filtres sont transmis à snapshot_scope
    (inclure_prives, categories).
    """
    if globales is None or locales is None:
        frame = inspect.currentframe()
        appelant = frame.f_back if frame is not None else None
        try:
            if appelant is None:
                raise RuntimeError("frame de l'appelant introuvable")
            globales = appelant.f_globals if globales is None else globales
            locales = appelant.f_locals if locales is None else locales
        finally:
            del frame, appelant  # évite un cycle de références avec la frame

    variables_globales = snapshot_scope(globales, **filtres)
    # Au niveau module, locals() est globals() : inutile de tout lister deux fois.
    meme_portee = locales is globales
    variables_locales = [] if meme_portee else snapshot_scope(locales, **filtres)

    noms_globaux = {variable["nom"] for variable in variables_globales}
    noms_locaux = {variable["nom"] for variable in variables_locales}
    return {
        "horodatage": datetime.now().isoformat(timespec="seconds"),
        "contexte": contexte,
        "python": platform.python_version(),
        "plateforme": platform.platform(),
        "globals": variables_globales,
        "locals": variables_locales,
        "resume": {
            "globals": summarize_scope(variables_globales),
            "locals": summarize_scope(variables_locales),
            "portee_module": meme_portee,
            # Noms locaux qui cachent une variable globale du même nom.
            "masquages": sorted(noms_globaux & noms_locaux),
            "valeurs_masquees": sorted(
                nom for nom in noms_globaux | noms_locaux if is_sensitive(nom)
            ),
        },
    }


def audit_inspector() -> RapportAudit:
    """Auto-audit : globals() de ce module et locals() de cette fonction."""
    contexte = __name__
    return take_snapshot(globals(), locals(), contexte=contexte)


def export_json(rapport: RapportAudit, chemin: str | Path | None = None) -> Path:
    """Écrit le rapport en JSON et renvoie son chemin.

    Par défaut : data_output/audit_AAAAMMJJ_HHMMSS.json.
    """
    if chemin is None:
        horodatage = datetime.now().strftime("%Y%m%d_%H%M%S")
        chemin = DOSSIER_SORTIE / f"audit_{horodatage}.json"
    chemin = Path(chemin)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    with chemin.open("w", encoding="utf-8") as fichier:
        json.dump(rapport, fichier, ensure_ascii=False, indent=2, default=str)
    return chemin


def format_report(rapport: RapportAudit) -> str:
    """Rapport lisible en console : une ligne par variable."""
    lignes = [
        f"Audit {rapport['contexte'] or '(sans contexte)'} — {rapport['horodatage']}"
        f" — Python {rapport['python']}",
    ]
    for portee, variables in (
        ("globals", rapport["globals"]),
        ("locals", rapport["locals"]),
    ):
        resume = rapport["resume"][portee]
        lignes.append(
            f"\n[{portee}] {resume['nombre']} variable(s), "
            f"{resume['taille_octets']} octets"
        )
        lignes.extend(
            f"  {v['nom']:<24} {v['categorie']:<10} {v['type']:<28} "
            f"{v['taille_octets']:>8}  {v['apercu']}"
            for v in variables
        )
    if rapport["resume"]["masquages"]:
        lignes.append(
            "\nNoms locaux masquant un global : "
            + ", ".join(rapport["resume"]["masquages"])
        )
    return "\n".join(lignes)
