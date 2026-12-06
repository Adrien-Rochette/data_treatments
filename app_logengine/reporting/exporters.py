"""Sortie console / JSON / CSV du rapport d'analyse.

- build_report : assemble les résultats des modules 1 à 4 en un dictionnaire ;
- format_console : version lisible pour le terminal (f-strings) ;
- export_report_json : écrit le rapport en JSON ;
- tee_alerts_csv : écrit chaque alerte dans un CSV AU FIL DE L'EAU et la laisse
  passer, pour ne jamais garder toutes les alertes en mémoire.
"""

import csv
import json
from collections.abc import Iterable, Iterator, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any, TypedDict

from ..m1_ingestion.structurer import IngestionReport
from ..m2_pipeline.chain import PipelineReport
from ..m3_analysis.stats import StreamStats
from ..m4_rules.engine import RulesReport
from ..models import Alert, IpComparison, Severity

COLONNES_ALERTES = (
    "regle", "niveau", "horodatage", "ip", "utilisateur", "message", "fichier", "ligne"
)


class AnalysisReport(TypedDict):
    """Rapport complet d'une exécution du pipeline (sérialisable en JSON)."""

    genere_le: str
    fichiers: list[str]
    fichiers_ignores: list[dict[str, str]]
    lignes: dict[str, Any]
    pipeline: dict[str, int]
    logs: dict[str, Any]
    ips: dict[str, Any]
    alertes: dict[str, Any]
    parametres: dict[str, Any]
    performance: dict[str, Any]


def timestamp() -> str:
    """Horodatage pour les noms de fichiers : AAAAMMJJ_HHMMSS."""
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def alert_row(alerte: Alert) -> dict[str, Any]:
    """Alerte à plat (source découpée en fichier / ligne), prête pour CSV/JSON."""
    fichier, ligne = alerte["source"]
    return {
        "regle": alerte["regle"],
        "niveau": alerte["niveau"],
        "horodatage": alerte["horodatage"].isoformat(),
        "ip": alerte["ip"],
        "utilisateur": alerte["utilisateur"],
        "message": alerte["message"],
        "fichier": fichier,
        "ligne": ligne,
    }


def format_alert(alerte: Alert) -> str:
    """Une alerte sur une ligne."""
    fichier, ligne = alerte["source"]
    return (
        f"[{alerte['niveau']:<8}] {alerte['regle']:<14} {alerte['message']}"
        f"  ({fichier}:{ligne})"
    )


def build_report(
    *,
    fichiers: Iterable[Path],
    bilan: IngestionReport,
    bilan_pipeline: PipelineReport,
    stats: StreamStats,
    comparaison: IpComparison,
    blacklist: frozenset[str],
    bilan_regles: RulesReport,
    exemples: list[Alert],
    parametres: Mapping[str, Any],
    duree: float,
    pic_memoire: int | None = None,
) -> AnalysisReport:
    """Rassemble les résultats des quatre modules dans un seul rapport."""
    ordre = [niveau.value for niveau in Severity]
    par_niveau = {n: stats.par_niveau[n] for n in ordre if n in stats.par_niveau}
    return {
        "genere_le": datetime.now().isoformat(timespec="seconds"),
        "fichiers": [Path(f).name for f in fichiers],
        "fichiers_ignores": [
            {"fichier": e.fichier, "raison": e.raison} for e in bilan.fichiers_ignores
        ],
        "lignes": {
            "valides": bilan.valides,
            "invalides": bilan.invalides,
            "texte_brut": bilan.textes_bruts,
            "exemples_erreurs": [str(erreur) for erreur in bilan.erreurs],
        },
        "pipeline": {
            "entrees": bilan_pipeline.entrees,
            "rejetees": bilan_pipeline.rejetees,
        },
        "logs": {
            "total": stats.total,
            "debut": stats.debut.isoformat() if stats.debut else None,
            "fin": stats.fin.isoformat() if stats.fin else None,
            "par_niveau": par_niveau,
            "par_utilisateur": dict(
                sorted(stats.par_utilisateur.items(), key=lambda p: (-p[1], p[0]))
            ),
            "par_protocole": dict(sorted(stats.par_protocole.items())),
        },
        "ips": {
            "actives": len(stats.ips_actives),
            "en_erreur": sorted(stats.ips_erreur),
            "erreurs_par_ip": dict(
                sorted(stats.erreurs_par_ip.items(), key=lambda p: (-p[1], p[0]))
            ),
            "blacklist": sorted(blacklist),
            "union": sorted(comparaison["union"]),
            "intersection": sorted(comparaison["intersection"]),
            "difference": sorted(comparaison["difference"]),
            "difference_symetrique": sorted(comparaison["difference_symetrique"]),
        },
        "alertes": {
            "total": bilan_regles.total_alertes,
            "regles": list(bilan_regles.regles),
            "par_regle": dict(sorted(bilan_regles.alertes_par_regle.items())),
            "erreurs_regles": dict(bilan_regles.erreurs),
            "parametres_inutilises": sorted(bilan_regles.parametres_inutilises),
            "exemples": [alert_row(alerte) for alerte in exemples],
        },
        "parametres": {k: v for k, v in parametres.items() if k != "blacklist"},
        "performance": {
            "duree_s": round(duree, 3),
            "logs_par_seconde": round(stats.total / duree) if duree > 0 else None,
            "pic_memoire_ko": None if pic_memoire is None else pic_memoire // 1024,
        },
    }


def _bar(valeur: int, maximum: int, largeur: int = 30) -> str:
    """Petite barre de proportion en caractères."""
    if maximum <= 0:
        return ""
    return "#" * max(1, round(largeur * valeur / maximum)) if valeur else ""


def format_console(rapport: AnalysisReport, *, top: int = 5) -> str:
    """Rapport lisible dans un terminal."""
    lignes_m1 = rapport["lignes"]
    pipeline = rapport["pipeline"]
    logs = rapport["logs"]
    ips = rapport["ips"]
    alertes = rapport["alertes"]
    perf = rapport["performance"]
    trait = "=" * 72

    sortie = [
        trait,
        f" RAPPORT LOG-ENGINE — {rapport['genere_le']}",
        trait,
        f"Fichiers lus         : {', '.join(rapport['fichiers']) or '(aucun)'}",
    ]
    for ignore in rapport["fichiers_ignores"]:
        sortie.append(f"  ! ignoré : {ignore['fichier']} — {ignore['raison']}")
    sortie += [
        f"Lignes CSV valides   : {lignes_m1['valides']}",
        f"Lignes CSV invalides : {lignes_m1['invalides']}",
        f"Lignes texte brut    : {lignes_m1['texte_brut']}"
        "  (routées par match-case)",
        f"Entrées rejetées     : {pipeline['rejetees']}  (pipeline M2)",
        f"Logs analysés        : {logs['total']}"
        + (f"  (du {logs['debut']} au {logs['fin']})" if logs["debut"] else ""),
        "",
        "Logs par niveau :",
    ]
    maximum = max(logs["par_niveau"].values(), default=0)
    sortie += [
        f"  {niveau:<9}{nombre:>8}  {_bar(nombre, maximum)}"
        for niveau, nombre in logs["par_niveau"].items()
    ]
    sortie.append(f"\nUtilisateurs les plus actifs (top {top}) :")
    sortie += [
        f"  {utilisateur:<12}{nombre:>8}"
        for utilisateur, nombre in list(logs["par_utilisateur"].items())[:top]
    ]
    sortie += [
        "",
        f"IP actives            : {ips['actives']}",
        f"IP en erreur          : {len(ips['en_erreur'])}",
        f"IP blacklistées       : {len(ips['blacklist'])}",
        f"  union (|)           : {len(ips['union'])}",
        f"  intersection (&)    : {', '.join(ips['intersection']) or '(aucune)'}",
        f"  différence (-)      : {len(ips['difference'])} IP actives non blacklistées",
        f"  diff. symétrique (^): {len(ips['difference_symetrique'])}",
        "",
        f"Alertes : {alertes['total']}  (règles : {', '.join(alertes['regles'])})",
    ]
    sortie += [
        f"  {regle:<16}{nombre:>6}" for regle, nombre in alertes["par_regle"].items()
    ]
    for regle, erreur in alertes["erreurs_regles"].items():
        sortie.append(f"  ! règle {regle} désactivée : {erreur}")
    if alertes["parametres_inutilises"]:
        inutiles = ", ".join(alertes["parametres_inutilises"])
        sortie.append(f"  ! paramètres utilisés par aucune règle : {inutiles}")
    if alertes["exemples"]:
        sortie.append(f"\nPremières alertes ({len(alertes['exemples'])}) :")
        sortie += [
            f"  [{a['niveau']:<8}] {a['regle']:<14} {a['message']}"
            for a in alertes["exemples"]
        ]
    sortie.append("")
    vitesse = perf["logs_par_seconde"]
    ligne_perf = f"Durée : {perf['duree_s']} s"
    if vitesse is not None:
        ligne_perf += f"  ({vitesse} logs/s)"
    if perf["pic_memoire_ko"] is not None:
        ligne_perf += f"  — pic mémoire : {perf['pic_memoire_ko']} Ko"
    sortie += [ligne_perf, trait]
    return "\n".join(sortie)


def export_report_json(rapport: AnalysisReport, chemin: str | Path) -> Path:
    """Écrit le rapport en JSON (UTF-8, indenté) et renvoie son chemin."""
    chemin = Path(chemin)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    with chemin.open("w", encoding="utf-8") as fichier:
        json.dump(rapport, fichier, ensure_ascii=False, indent=2, default=str)
    return chemin


def tee_alerts_csv(alertes: Iterable[Alert], chemin: str | Path) -> Iterator[Alert]:
    """Écrit chaque alerte dans un CSV puis la renvoie, une à une.

    Le fichier est créé au premier next() et fermé à la fin du flux (ou si le
    générateur est fermé) : même avec des millions d'alertes, une seule est
    en mémoire à la fois.
    """
    chemin = Path(chemin)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    with chemin.open("w", encoding="utf-8-sig", newline="") as fichier:
        ecrivain = csv.DictWriter(fichier, fieldnames=COLONNES_ALERTES, delimiter=";")
        ecrivain.writeheader()
        for alerte in alertes:
            ecrivain.writerow(alert_row(alerte))
            yield alerte
