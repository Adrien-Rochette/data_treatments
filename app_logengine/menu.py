"""Menu interactif : montre ce que fait chaque module sur les fichiers de data_input.

    python main.py          # sans argument : ce menu
    python main.py run ...  # avec arguments : la ligne de commande habituelle (cli.py)

Chaque choix lance seulement les modules nécessaires et affiche leur résultat :
1 = M1 seul, 2 = M1 → M2, 3 = M1 → M2 → M3, 4 = M1 → M2 → M4 (règles),
5 = audit globals()/locals(), 6 = pipeline complet, 7 = générer un fichier.
"""

import itertools
from collections.abc import Callable, Iterator, Set
from pathlib import Path

from .cli import _configure_console, _configure_logging, resolve_inputs
from .cli import main as cli_main
from .config import Settings, load_settings
from .exceptions import LogEngineError
from .m1_ingestion import IngestionReport, read_sources, structure_stream
from .m2_pipeline import PipelineReport, run_pipeline
from .m3_analysis import StreamStats, compare_ips, detect_bruteforce, track_stats
from .m4_audit import format_report, take_snapshot
from .m4_rules import RulesReport, apply_security_rules, get_rule, list_rules
from .models import NormalizedLog, TextLine
from .reporting import format_alert

NB_EXEMPLES = 5  # lignes / logs / alertes affichés en exemple
LARGEUR = 70


def _titre(texte: str) -> None:
    """Bandeau de section."""
    print("\n" + "=" * LARGEUR)
    print(f" {texte}")
    print("=" * LARGEUR)


def _apercu(ips: Set[str], maximum: int = 6) -> str:
    """« n IP : a, b, c… » : un ensemble lisible même s'il est grand."""
    triees = sorted(ips)
    suite = ", …" if len(triees) > maximum else ""
    return f"{len(triees)} IP : {', '.join(triees[:maximum])}{suite}"


def _fichiers(settings: Settings) -> list[Path]:
    """Fichiers .csv/.txt des dossiers sources de settings.json."""
    fichiers = list(resolve_inputs(settings.paths.sources))
    if not fichiers:
        print("Aucun fichier .csv/.txt dans data_input : utilisez le choix 7.")
    return fichiers


def _flux_m2(
    fichiers: list[Path], bilan: IngestionReport, bilan_m2: PipelineReport
) -> Iterator[NormalizedLog]:
    """Chaîne M1 → M2 (paresseuse)."""
    flux_m1 = structure_stream(read_sources(fichiers, bilan), bilan)
    return run_pipeline(flux_m1, bilan_m2)


# --------------------------------------------------------------------------- #
# Une fonction par choix du menu
# --------------------------------------------------------------------------- #


def demo_m1(settings: Settings) -> None:
    """Module 1 : lecture des fichiers et structuration des lignes."""
    _titre("MODULE 1 — Ingestion (lecture, validation, structuration)")
    fichiers = _fichiers(settings)
    if not fichiers:
        return
    print("Fichiers lus :")
    for chemin in fichiers:
        print(f"  - {chemin.name}")

    bilan = IngestionReport()
    print(f"\n{NB_EXEMPLES} premières lignes structurées :")
    affichees = 0
    for element in structure_stream(read_sources(fichiers, bilan), bilan):
        if affichees >= NB_EXEMPLES:
            continue  # on termine la lecture pour avoir le bilan complet
        affichees += 1
        if isinstance(element, TextLine):
            print(
                f"  [texte brut] {element.fichier}:{element.ligne} → {element.texte!r}"
            )
            continue
        ip, port, protocole = element["connexion"]
        fichier, ligne = element["source"]
        print(
            f"  {fichier}:{ligne}  {element['identifiant']:<10} "
            f"{element['severite']:<8} {element['horodatage']:%Y-%m-%d %H:%M:%S}  "
            f"({ip}, {port}, {protocole})"
        )
        print(f"      payload = {element['payload']}")

    print("\nBilan de l'ingestion :")
    print(f"  Lignes valides     : {bilan.valides}")
    print(f"  Lignes invalides   : {bilan.invalides}")
    print(f"  Lignes texte brut  : {bilan.textes_bruts}")
    print(f"  Fichiers ignorés   : {len(bilan.fichiers_ignores)}")
    for ignore in bilan.fichiers_ignores:
        print(f"    - {ignore}")
    for erreur in bilan.erreurs[:NB_EXEMPLES]:
        print(f"  Erreur : {erreur}")


def demo_m2(settings: Settings) -> None:
    """Module 2 : routage match-case, filtres et normalisation."""
    _titre("MODULE 2 — Pipeline (filtrage, routage, normalisation)")
    fichiers = _fichiers(settings)
    if not fichiers:
        return
    print("Étapes : drop_empty → route_data → drop_empty → valid_log_filter "
          "→ normalize_data\n")
    bilan, bilan_m2 = IngestionReport(), PipelineReport()
    print(f"{NB_EXEMPLES} premiers logs normalisés (champ « resume ») :")
    for numero, log in enumerate(_flux_m2(fichiers, bilan, bilan_m2), start=1):
        if numero <= NB_EXEMPLES:
            print(f"  {log['resume']}")

    print("\nBilan du pipeline :")
    print(f"  Entrées reçues du module 1 : {bilan_m2.entrees}")
    print(f"  Logs normalisés en sortie  : {bilan_m2.sorties}")
    print(f"  Entrées rejetées           : {bilan_m2.rejetees}")


def demo_m3(settings: Settings) -> None:
    """Module 3 : statistiques, ensembles d'IP et force brute."""
    _titre("MODULE 3 — Analyse (statistiques, IP, force brute)")
    fichiers = _fichiers(settings)
    if not fichiers:
        return
    regles = settings.regles
    stats = StreamStats()
    flux = track_stats(_flux_m2(fichiers, IngestionReport(), PipelineReport()), stats)
    attaques = list(
        detect_bruteforce(
            flux, max_failures=regles.max_failures, window_seconds=regles.window_seconds
        )
    )

    print(f"Logs analysés : {stats.total}")
    if stats.debut and stats.fin:
        print(
            f"Période       : {stats.debut:%Y-%m-%d %H:%M:%S} → "
            f"{stats.fin:%Y-%m-%d %H:%M:%S} (UTC)"
        )
    print(f"Par niveau    : {dict(stats.par_niveau)}")
    print(f"Par protocole : {dict(stats.par_protocole)}")
    print(f"Top utilisateurs : {stats.top_users(5)}")
    top_erreurs = sorted(stats.erreurs_par_ip.items(), key=lambda x: -x[1])[:5]
    print(f"Top IP en erreur : {top_erreurs}")

    blacklist = settings.load_blacklist()
    comparaison = compare_ips(stats.ips_actives, blacklist)
    print("\nEnsembles d'IP :")
    print(f"  IP actives          : {_apercu(stats.ips_actives)}")
    print(f"  Blacklist           : {_apercu(blacklist)}")
    suspectes = _apercu(comparaison["intersection"])
    print(f"  Actives & blacklist : {suspectes}  ← suspectes")
    print(f"  Actives - blacklist : {_apercu(comparaison['difference'])}")
    print(f"  IP avec erreurs     : {_apercu(stats.ips_erreur)}")

    print(
        f"\nForce brute (≥ {regles.max_failures} échecs en "
        f"{regles.window_seconds} s) : {len(attaques)} détection(s)"
    )
    for alerte in attaques[:NB_EXEMPLES]:
        print(
            f"  {alerte['ip']} / {alerte['utilisateur']} : {alerte['tentatives']} "
            f"tentatives en {alerte['duree']:.0f} s "
            f"({alerte['debut']:%H:%M:%S} → {alerte['fin']:%H:%M:%S})"
        )


def demo_m4_regles(settings: Settings) -> None:
    """Module 4.1 : moteur de règles de sécurité."""
    _titre("MODULE 4.1 — Moteur de règles de sécurité")
    print("Règles enregistrées :")
    for nom in list_rules():
        doc = (get_rule(nom).__doc__ or "").strip().splitlines()
        print(f"  {nom:<16}{doc[0] if doc else ''}")
    fichiers = _fichiers(settings)
    if not fichiers:
        return

    bilan = RulesReport()
    alertes = apply_security_rules(
        logs=_flux_m2(fichiers, IngestionReport(), PipelineReport()),
        bilan=bilan,
        **settings.rules_config(),
    )
    print(f"\n{NB_EXEMPLES} premières alertes :")
    for alerte in itertools.islice(alertes, NB_EXEMPLES):
        print(f"  {format_alert(alerte)}")
    for _ in alertes:  # finir le flux pour compléter le bilan
        pass

    print("\nBilan des règles :")
    print(f"  Logs analysés : {bilan.logs_analyses}")
    print(f"  Alertes       : {bilan.total_alertes}")
    for nom, nombre in sorted(bilan.alertes_par_regle.items()):
        print(f"    {nom:<16}{nombre}")
    for nom, erreur in bilan.erreurs.items():
        print(f"  Règle en erreur : {nom} ({erreur})")


def demo_m4_audit(settings: Settings) -> None:
    """Module 4.2 : instantané de globals() et locals()."""
    _titre("MODULE 4.2 — Audit (globals() / locals())")
    fichiers = _fichiers(settings)
    seuil = settings.regles.max_failures  # variables locales visibles dans l'audit
    flux = _flux_m2(fichiers, IngestionReport(), PipelineReport())
    print(f"Variables locales : fichiers, seuil={seuil}, flux (générateur non lu)\n")
    audit = take_snapshot(globals(), locals(), contexte="menu.demo_m4_audit")
    print(format_report(audit))


def pipeline_complet(_settings: Settings) -> None:
    """Pipeline M1 → M4 avec rapport console, JSON et CSV (= python main.py run)."""
    _titre("PIPELINE COMPLET (M1 → M4) + rapport")
    cli_main(["run"])


def generer(_settings: Settings) -> None:
    """Génère un fichier de logs de test dans data_temp."""
    _titre("GÉNÉRER UN FICHIER DE TEST")
    texte = input("Nombre de lignes [10000] : ").strip() or "10000"
    cli_main(["generate", "-n", texte])


CHOIX: dict[str, tuple[str, Callable[[Settings], None]]] = {
    "1": ("Module 1 — Ingestion des fichiers", demo_m1),
    "2": ("Module 2 — Pipeline (routage, filtres, normalisation)", demo_m2),
    "3": ("Module 3 — Analyse (stats, IP, force brute)", demo_m3),
    "4": ("Module 4.1 — Règles de sécurité et alertes", demo_m4_regles),
    "5": ("Module 4.2 — Audit globals() / locals()", demo_m4_audit),
    "6": ("Pipeline complet + rapport (JSON/CSV)", pipeline_complet),
    "7": ("Générer un fichier de logs de test", generer),
}


def _afficher_menu() -> None:
    _titre("LOG-ENGINE — Menu")
    for touche, (libelle, _) in CHOIX.items():
        print(f"  {touche}. {libelle}")
    print("  0. Quitter")


def menu() -> int:
    """Boucle du menu ; renvoie le code de sortie."""
    _configure_console()
    # Comme la CLI sans -v : les lignes ignorées sont résumées dans les bilans.
    _configure_logging(0)
    while True:
        _afficher_menu()
        try:
            choix = input("\nVotre choix : ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choix in ("0", "q", "Q"):
            return 0
        if choix not in CHOIX:
            print(f"Choix inconnu : {choix!r}")
            continue
        try:
            CHOIX[choix][1](load_settings())
        except LogEngineError as erreur:
            print(f"Erreur : {erreur}")
        except KeyboardInterrupt:
            print("\nInterrompu.")
        try:
            input("\nAppuyez sur Entrée pour revenir au menu...")
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
