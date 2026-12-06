"""Interface en ligne de commande : sous-commandes run / generate / audit / regles.

    python main.py                       # = run : pipeline complet sur data_input
    python main.py run fichier.csv -v    # fichiers ou dossiers choisis
    python main.py generate -n 100000    # gros fichier de test dans data_temp
    python main.py audit                 # pipeline + instantané globals()/locals()
    python main.py regles                # règles de sécurité disponibles

Le pipeline lit les fichiers UNE seule fois, ligne par ligne :

    M1 read_sources → structure_stream → M2 run_pipeline (→ severity_filter)
       → M3 track_stats → M4 apply_security_rules → (CSV des alertes) → boucle for

Les statistiques (M3) sont mises à jour au passage et les alertes (M4) sortent
au fil de l'eau : la mémoire ne dépend pas de la taille des fichiers.
"""

import argparse
import io
import logging
import os
import sys
import time
import tracemalloc
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import FICHIER_SETTINGS, Settings, load_settings
from .exceptions import LogEngineError
from .m1_ingestion import (
    IngestionReport,
    list_input_files,
    read_sources,
    simulate,
    structure_stream,
)
from .m2_pipeline import PipelineReport, run_pipeline, severity_filter
from .m3_analysis import StreamStats, compare_ips, track_stats
from .m4_audit import export_json, format_report, take_snapshot
from .m4_rules import RulesReport, apply_security_rules, get_rule, list_rules
from .models import Alert, Severity
from .reporting import (
    AnalysisReport,
    build_report,
    export_report_json,
    format_alert,
    format_console,
    tee_alerts_csv,
)
from .reporting.exporters import timestamp

logger = logging.getLogger("app_logengine")

# Codes de sortie.
OK = 0
ERREUR_UTILISATION = 2
INTERROMPU = 130

COMMANDES = ("run", "generate", "audit", "regles")


@dataclass
class AnalysisResult:
    """Ce que renvoie le pipeline : le rapport et les fichiers écrits."""

    rapport: AnalysisReport
    fichiers_ecrits: list[Path]


# --------------------------------------------------------------------------- #
# Pipeline
# --------------------------------------------------------------------------- #


def resolve_inputs(entrees: Iterable[str | Path]) -> Iterator[Path]:
    """Fichiers à lire : un dossier donne ses .csv/.txt, un fichier est pris tel quel.

    Un fichier d'un autre format est quand même transmis : le module 1 le
    refusera avec une FormatError claire, notée dans le bilan.
    """
    for entree in map(Path, entrees):
        if entree.is_dir():
            yield from list_input_files(entree)
        elif entree.is_file():
            yield entree
        else:
            logger.error("Entrée introuvable, ignorée : %s", entree)


def run_analysis(
    fichiers: Sequence[Path],
    settings: Settings,
    *,
    regles: Sequence[str] = (),
    surcharges: Mapping[str, Any] | None = None,
    niveau_min: Severity | None = None,
    dossier_sortie: Path | None = None,
    exporter_json: bool = True,
    exporter_csv: bool = True,
    nb_exemples: int = 10,
    afficher: Callable[[Alert], None] | None = None,
    mesurer_memoire: bool = False,
) -> AnalysisResult:
    """Exécute tout le pipeline M1 → M4 en un seul passage sur les fichiers.

    - regles : noms des règles à appliquer (vide = toutes) ;
    - surcharges : réglages qui remplacent ceux de settings.json (None = garder),
      y compris "blacklist" (frozenset) ;
    - niveau_min : ne garder que les logs au moins aussi graves (None = tous) ;
    - afficher : fonction appelée sur chaque alerte (passée en argument).
    """
    # Les règles sont vérifiées AVANT de lire le moindre fichier.
    fonctions = [get_rule(nom) for nom in regles]
    config = settings.rules_config(**(surcharges or {}))
    sortie = dossier_sortie or settings.paths.output
    horodatage = timestamp()
    fichiers_ecrits: list[Path] = []

    if mesurer_memoire:
        tracemalloc.start()
    debut = time.perf_counter()

    bilan = IngestionReport()
    bilan_pipeline = PipelineReport()
    stats = StreamStats()
    bilan_regles = RulesReport()

    # Chaîne de générateurs : rien n'est lu avant la boucle for plus bas.
    flux_m1 = structure_stream(read_sources(fichiers, bilan), bilan)
    flux_m2 = run_pipeline(flux_m1, bilan_pipeline)
    if niveau_min is not None:
        flux_m2 = severity_filter(flux_m2, *Severity.at_least(niveau_min))
    flux_m3 = track_stats(flux_m2, stats)
    alertes = apply_security_rules(
        *fonctions, logs=flux_m3, bilan=bilan_regles, **config
    )
    if exporter_csv:
        chemin_csv = sortie / f"alertes_{horodatage}.csv"
        alertes = tee_alerts_csv(alertes, chemin_csv)
        fichiers_ecrits.append(chemin_csv)

    exemples: list[Alert] = []
    try:
        for alerte in alertes:
            if len(exemples) < nb_exemples:  # mémoire bornée : N exemples max
                exemples.append(alerte)
            if afficher is not None:
                afficher(alerte)
    finally:
        duree = time.perf_counter() - debut
        pic = None
        if mesurer_memoire:
            pic = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()

    blacklist: frozenset[str] = config["blacklist"]
    parametres = {
        **config,
        "niveau_min": niveau_min.value if niveau_min is not None else None,
    }
    rapport = build_report(
        fichiers=fichiers,
        bilan=bilan,
        bilan_pipeline=bilan_pipeline,
        stats=stats,
        comparaison=compare_ips(stats.ips_actives, blacklist),
        blacklist=blacklist,
        bilan_regles=bilan_regles,
        exemples=exemples,
        parametres=parametres,
        duree=duree,
        pic_memoire=pic,
    )
    if exporter_json:
        chemin_json = sortie / f"rapport_{horodatage}.json"
        fichiers_ecrits.append(export_report_json(rapport, chemin_json))
    return AnalysisResult(rapport, fichiers_ecrits)


# --------------------------------------------------------------------------- #
# Sous-commandes
# --------------------------------------------------------------------------- #


def _input_files(args: argparse.Namespace, settings: Settings) -> list[Path]:
    """Fichiers donnés en argument, sinon ceux des dossiers de settings.json."""
    entrees = args.entrees or settings.paths.sources
    # Liste de chemins (pas de contenu) : utile pour savoir s'il y a des fichiers.
    return list(resolve_inputs(entrees))


def _analyze(
    args: argparse.Namespace, settings: Settings, *, exporter: bool
) -> AnalysisResult | None:
    """Partie commune de run et audit ; None s'il n'y a rien à analyser."""
    fichiers = _input_files(args, settings)
    if not fichiers:
        print(
            "Aucun fichier .csv/.txt à analyser. Donnez des fichiers en argument "
            "ou générez-en un : python main.py generate",
            file=sys.stderr,
        )
        return None
    return run_analysis(
        fichiers,
        settings,
        regles=args.regles or (),
        surcharges={
            "max_failures": args.max_failures,
            "window_seconds": args.window,
            "seuil_erreurs": args.seuil_erreurs,
        },
        niveau_min=Severity(args.niveau_min) if args.niveau_min else None,
        dossier_sortie=args.sortie,
        exporter_json=exporter and "json" in args.formats,
        exporter_csv=exporter and "csv" in args.formats,
        nb_exemples=args.exemples,
        afficher=(lambda a: print(format_alert(a))) if args.alertes else None,
        mesurer_memoire=args.memoire,
    )


def cmd_run(args: argparse.Namespace) -> int:
    """Pipeline complet + rapport console, JSON et CSV."""
    settings = load_settings(args.settings)
    resultat = _analyze(args, settings, exporter=not args.sans_export)
    if resultat is None:
        return ERREUR_UTILISATION
    print(format_console(resultat.rapport))
    for chemin in resultat.fichiers_ecrits:
        print(f"Écrit : {chemin}")
    return OK


def cmd_audit(args: argparse.Namespace) -> int:
    """Pipeline puis instantané de globals() (module cli) et locals() (ici)."""
    settings = load_settings(args.settings)
    resultat = _analyze(args, settings, exporter=False)
    if resultat is None:
        return ERREUR_UTILISATION
    rapport = resultat.rapport
    print(
        f"Pipeline : {rapport['logs']['total']} logs, "
        f"{rapport['alertes']['total']} alertes\n"
    )
    audit = take_snapshot(globals(), locals(), contexte="cli.cmd_audit")
    print(format_report(audit))
    sortie = args.sortie or settings.paths.output
    chemin = export_json(audit, sortie / f"audit_{timestamp()}.json")
    print(f"\nÉcrit : {chemin}")
    return OK


def cmd_generate(args: argparse.Namespace) -> int:
    """Écrit un fichier de logs simulé dans data_temp (sample ou generated)."""
    settings = load_settings(args.settings)
    chemin = simulate(args.lignes, args.graine, settings.paths.temp)
    taille = chemin.stat().st_size / 1024 / 1024
    print(f"Fichier généré : {chemin} ({args.lignes} lignes, {taille:.1f} Mo)")
    print(f"Pour l'analyser : python main.py run \"{chemin}\"")
    return OK


def cmd_rules(_args: argparse.Namespace) -> int:
    """Liste les règles enregistrées avec la première ligne de leur docstring."""
    for nom in list_rules():
        doc = (get_rule(nom).__doc__ or "").strip().splitlines()
        print(f"  {nom:<16}{doc[0] if doc else ''}")
    return OK


# --------------------------------------------------------------------------- #
# argparse
# --------------------------------------------------------------------------- #


def _positive(texte: str) -> int:
    """Type argparse : entier strictement positif."""
    try:
        valeur = int(texte)
    except ValueError:
        raise argparse.ArgumentTypeError(f"entier attendu : {texte!r}") from None
    if valeur <= 0:
        raise argparse.ArgumentTypeError(f"doit être positif : {valeur}")
    return valeur


def _add_analysis_options(parser: argparse.ArgumentParser) -> None:
    """Options communes à run et audit."""
    parser.add_argument(
        "entrees", nargs="*", type=Path, metavar="FICHIER_OU_DOSSIER",
        help="fichiers .csv/.txt ou dossiers (défaut : paths.sources de settings)",
    )
    parser.add_argument(
        "-r", "--regles", nargs="+", metavar="REGLE",
        help="règles à appliquer (défaut : toutes ; voir la commande regles)",
    )
    parser.add_argument("--max-failures", type=_positive, help="échecs avant alerte")
    parser.add_argument("--window", type=_positive, help="fenêtre force brute (s)")
    parser.add_argument("--seuil-erreurs", type=_positive, help="erreurs par IP")
    parser.add_argument(
        "--niveau-min", type=str.upper, choices=[n.value for n in Severity],
        help="n'analyser que les logs au moins aussi graves (défaut : tous)",
    )
    parser.add_argument(
        "-o", "--sortie", type=Path, help="dossier de sortie (défaut : data_output)"
    )
    parser.add_argument(
        "-a", "--alertes", action="store_true", help="afficher chaque alerte"
    )
    parser.add_argument(
        "-e", "--exemples", type=_positive, default=10,
        help="nombre d'alertes gardées en exemple dans le rapport (défaut : 10)",
    )
    parser.add_argument(
        "-m", "--memoire", action="store_true",
        help="mesurer le pic mémoire (tracemalloc, plus lent)",
    )


def build_parser() -> argparse.ArgumentParser:
    """Analyseur d'arguments avec ses sous-commandes."""
    parser = argparse.ArgumentParser(
        prog="log-engine",
        description="Moteur d'analyse de logs de sécurité "
        "(ingestion → pipeline → analyse → règles → audit → rapport).",
    )
    parser.add_argument(
        "-s", "--settings", type=Path, default=FICHIER_SETTINGS,
        help="fichier de configuration (défaut : config/settings.json)",
    )
    parser.add_argument(
        "-v", "--verbose", action="count", default=0,
        help="-v : lignes et fichiers ignorés ; -vv : détails",
    )
    sous = parser.add_subparsers(dest="commande", metavar="COMMANDE")

    run = sous.add_parser("run", help="pipeline complet (commande par défaut)")
    _add_analysis_options(run)
    run.add_argument(
        "-f", "--formats", nargs="+", choices=("json", "csv"),
        default=["json", "csv"], help="fichiers à écrire (défaut : json csv)",
    )
    run.add_argument(
        "--sans-export", action="store_true", help="rapport console uniquement"
    )
    run.set_defaults(fonction=cmd_run)

    gen = sous.add_parser("generate", help="générer un fichier de logs de test")
    gen.add_argument(
        "-n", "--lignes", type=_positive, default=10_000,
        help="nombre de lignes (défaut : 10000)",
    )
    gen.add_argument("-g", "--graine", type=int, default=0, help="graine aléatoire")
    gen.set_defaults(fonction=cmd_generate)

    audit = sous.add_parser("audit", help="pipeline + instantané globals()/locals()")
    _add_analysis_options(audit)
    audit.set_defaults(fonction=cmd_audit, formats=[])

    regles = sous.add_parser("regles", help="lister les règles de sécurité")
    regles.set_defaults(fonction=cmd_rules)
    return parser


def _configure_logging(verbosite: int) -> None:
    """Niveau des messages de log selon -v / -vv."""
    niveau = {0: logging.ERROR, 1: logging.WARNING}.get(verbosite, logging.DEBUG)
    logging.basicConfig(level=niveau, format="%(levelname)s %(name)s : %(message)s")


def _configure_console() -> None:
    """Sortie console robuste aux accents.

    Vers un terminal, l'encodage du terminal est gardé. Vers un tube ou un
    fichier (Git Bash, redirection « > »), la sortie est écrite en UTF-8 :
    sous Windows, Python utiliserait sinon cp1252 et un caractère comme « → »
    ferait planter l'affichage. C'est le comportement par défaut à partir de
    Python 3.15 (PEP 686). PYTHONIOENCODING, s'il est défini, reste prioritaire.
    """
    for flux in (sys.stdout, sys.stderr):
        if not isinstance(flux, io.TextIOWrapper):
            continue  # sortie remplacée (Jupyter, tests) : on n'y touche pas
        if flux.isatty() or os.environ.get("PYTHONIOENCODING"):
            flux.reconfigure(errors="replace")
        else:
            flux.reconfigure(encoding="utf-8", errors="replace")


def main(argv: Sequence[str] | None = None) -> int:
    """Analyse les arguments, lance la sous-commande et renvoie le code de sortie."""
    # Avant argparse : l'aide et les erreurs d'arguments contiennent des accents.
    _configure_console()
    arguments = list(sys.argv[1:] if argv is None else argv)
    # Sans sous-commande, on lance run (ex. « python main.py » ou « main.py -v »).
    aide = {"-h", "--help"}
    if not any(a in COMMANDES for a in arguments) and not aide & set(arguments):
        arguments.insert(_global_options_end(arguments), "run")

    args = build_parser().parse_args(arguments)
    _configure_logging(args.verbose)
    try:
        code: int = args.fonction(args)
    except LogEngineError as erreur:  # erreur prévue : message clair, pas de trace
        print(f"Erreur : {erreur}", file=sys.stderr)
        return ERREUR_UTILISATION
    except OSError as erreur:
        print(f"Erreur d'accès fichier : {erreur}", file=sys.stderr)
        return ERREUR_UTILISATION
    except KeyboardInterrupt:
        print("\nInterrompu.", file=sys.stderr)
        return INTERROMPU
    return code


def _global_options_end(arguments: Sequence[str]) -> int:
    """Indice où insérer la sous-commande : juste après les options globales.

    « -s fichier -v x.csv » → la sous-commande va avant « x.csv ».
    """
    i = 0
    while i < len(arguments):
        argument = arguments[i]
        if argument in ("-s", "--settings"):
            i += 2  # l'option et sa valeur
            continue
        if argument.startswith("--settings=") or argument == "--verbose":
            i += 1
            continue
        if argument.startswith("-v") and set(argument[1:]) == {"v"}:
            i += 1  # -v, -vv, -vvv
            continue
        break  # premier argument qui n'est pas une option globale
    else:
        return len(arguments)  # rien que des options globales (ou aucun argument)
    return i

