"""Interface Streamlit de log-engine.

Fichier GÉNÉRÉ par notebooks/app_streamlit.ipynb (cellules %%writefile) :
modifiez le notebook puis ré-exécutez-le plutôt que d'éditer ce fichier.

    streamlit run app_streamlit.py

L'interface appelle la même fonction que « python main.py run » :
app_logengine.cli.run_analysis (M1 → M2 → M3 → M4 en un seul passage).
"""

import ast
import ipaddress
import json
import logging
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

import altair as alt
import pandas as pd
import streamlit as st

from app_logengine.cli import resolve_inputs, run_analysis
from app_logengine.config import ConfigError, Settings, load_settings
from app_logengine.m1_ingestion import (
    FormatError,
    ParseError,
    parse_line,
    read_lines,
    simulate,
    structure_line,
)
from app_logengine.m2_pipeline import normalize, route_entry
from app_logengine.m4_audit import RapportAudit, take_snapshot
from app_logengine.m4_rules import Alerte, RegleInconnueError, get_rule, list_rules
from app_logengine.reporting_local_data_output import alert_row

# Les lignes invalides sont résumées dans l'onglet Qualité, pas une par une.
logging.getLogger("app_logengine").setLevel(logging.ERROR)

BLEU = "#257de0"
GRIS = "#b4b4b4"
ORANGE = "#f47230"
TEXTE = "#191919"
GRILLE = "#e5e5e5"
# Couleurs des règles : ordre fixe, une couleur par règle quelle que soit la sélection.
PALETTE = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17"]

MAX_ALERTES = 5_000  # alertes gardées pour l'affichage (la mémoire reste bornée)
REGLES_ATTAQUE = frozenset({"bruteforce", "error_flood"})


def nombre(valeur: float) -> str:
    """12345 -> « 12 345 »."""
    return f"{valeur:,.0f}".replace(",", " ")


def date_courte(texte: str | None) -> str:
    """Date ISO -> « 27/11/2026 10:00 »."""
    if not texte:
        return "-"
    return datetime.fromisoformat(texte).strftime("%d/%m/%Y %H:%M")


def as_json(objet: object) -> Any:
    """Objet affichable par st.json (dates, tuples et ensembles convertis)."""
    return json.loads(json.dumps(objet, default=str, ensure_ascii=False))


def bar_chart(
    donnees: dict[str, int],
    unite: str,
    titre: str,
    statuts: dict[str, str] | None = None,
) -> alt.LayerChart:
    """Barres horizontales triées, valeur au bout, info-bulle au survol.

    statuts : catégorie -> statut, pour colorer les barres (légende affichée).
    """
    df = pd.DataFrame({"categorie": list(donnees), "nombre": list(donnees.values())})
    if statuts is None:
        couleur: Any = alt.value(BLEU)
    else:
        df["statut"] = df["categorie"].map(statuts)
        couleur = alt.Color(
            "statut:N",
            title=None,
            scale=alt.Scale(
                domain=["Blacklistée", "Attaquante hors blacklist", "Autre"],
                range=[BLEU, ORANGE, GRIS],
            ),
            legend=alt.Legend(orient="top"),
        )
    base = alt.Chart(df, title=titre).encode(
        y=alt.Y("categorie:N", sort=None, title=None,
                axis=alt.Axis(ticks=False, domain=False, labelLimit=180)),
        x=alt.X("nombre:Q", title=unite, axis=alt.Axis(gridColor=GRILLE)),
        tooltip=[alt.Tooltip("categorie:N", title=""),
                 alt.Tooltip("nombre:Q", title=unite, format=",")],
    )
    barres = base.mark_bar(size=16, cornerRadiusEnd=4).encode(color=couleur)
    valeurs = base.mark_text(align="left", dx=4, color=TEXTE).encode(text="nombre:Q")
    return (barres + valeurs).properties(height=max(110, 30 * len(df)))


# --------------------------------------------------------------------------- #
# Barre latérale
# --------------------------------------------------------------------------- #

SOURCES = ("Jeu de test (data_input)", "Importer des fichiers", "Fichier simulé")


def borne(valeur: int, minimum: int, maximum: int) -> int:
    """Valeur ramenée dans [minimum, maximum] (défaut d'un curseur)."""
    return min(max(valeur, minimum), maximum)


def lire_blacklist(texte: str) -> tuple[frozenset[str], list[str]]:
    """IP valides (frozenset) et entrées rejetées d'un texte « une IP par ligne »."""
    valides: set[str] = set()
    rejets: list[str] = []
    for ligne in texte.splitlines():
        entree = ligne.split("#", 1)[0].strip()
        if not entree:
            continue
        try:
            valides.add(str(ipaddress.ip_address(entree)))
        except ValueError:
            rejets.append(entree)
    return frozenset(valides), rejets


def barre_laterale(settings: Settings) -> dict[str, Any] | None:
    """Affiche les réglages ; renvoie le choix si « Lancer » a été cliqué."""
    sb = st.sidebar
    sb.title("🛡️ log-engine")
    sb.caption("Analyse de flux de logs de sécurité")

    sb.subheader("1. Données")
    choix: dict[str, Any] = {
        "source": sb.radio("Source", SOURCES, label_visibility="collapsed")
    }
    if choix["source"] == SOURCES[0]:
        disponibles = list(resolve_inputs(settings.paths.sources))
        noms = [chemin.name for chemin in disponibles]
        gardes = sb.multiselect("Fichiers", noms, default=noms)
        choix["fichiers"] = [c for c in disponibles if c.name in gardes]
    elif choix["source"] == SOURCES[1]:
        choix["envois"] = sb.file_uploader(
            "Fichiers de logs",
            accept_multiple_files=True,
            help="Tous les formats sont acceptés ici : un fichier non .csv/.txt "
            "est refusé par le module 1 et apparaît dans l'onglet Qualité.",
        ) or []
    else:
        choix["lignes"] = sb.number_input(
            "Nombre de lignes", 1_000, 1_000_000, 50_000, step=10_000
        )
        choix["graine"] = sb.number_input("Graine aléatoire", 0, 99_999, 42)

    sb.subheader("2. Règles de sécurité")
    regles = list_rules()
    choix["regles"] = sb.multiselect(
        "Règles appliquées",
        regles,
        default=regles,
        help="\n".join(
            f"- **{nom}** : {(get_rule(nom).__doc__ or '').strip().splitlines()[0]}"
            for nom in regles
        ),
    )
    reglages = settings.regles
    choix["max_failures"] = sb.slider(
        "Force brute : nombre d'échecs", 2, 20, borne(reglages.max_failures, 2, 20)
    )
    choix["window_seconds"] = sb.slider(
        "Force brute : fenêtre (s)", 10, 600,
        borne(reglages.window_seconds, 10, 600), step=10,
    )
    choix["seuil_erreurs"] = sb.slider(
        "error_flood : erreurs par IP", 5, 100, borne(reglages.seuil_erreurs, 5, 100)
    )
    with sb.expander("Blacklist (frozenset)"):
        choix["blacklist"] = st.text_area(
            "Une IP par ligne",
            "\n".join(sorted(settings.load_blacklist())),
            height=110,
        )

    sb.subheader("3. Options")
    choix["memoire"] = sb.toggle("Mesurer le pic mémoire", value=True)
    choix["exporter"] = sb.toggle("Écrire rapport JSON + CSV (data_output)")
    lancer = sb.button("▶ Lancer l'analyse", type="primary", width="stretch")
    return choix if lancer else None


# --------------------------------------------------------------------------- #
# Exécution du pipeline
# --------------------------------------------------------------------------- #


def preparer_fichiers(choix: dict[str, Any], settings: Settings) -> list[Path]:
    """Chemins à analyser selon la source choisie."""
    if "fichiers" in choix:
        return list(choix["fichiers"])
    if "envois" in choix:
        dossier = settings.paths.temp / "uploads"
        dossier.mkdir(parents=True, exist_ok=True)
        chemins = []
        for envoi in choix["envois"]:
            chemin = dossier / Path(envoi.name).name
            chemin.write_bytes(envoi.getbuffer())
            chemins.append(chemin)
        return chemins
    with st.spinner("Génération du fichier simulé…"):
        lignes, graine = int(choix["lignes"]), int(choix["graine"])
        return [simulate(lignes, graine, settings.paths.temp)]


def analyser(
    fichiers: list[Path], settings: Settings, choix: dict[str, Any]
) -> dict[str, Any]:
    """Pipeline complet M1 → M4 (même fonction que « python main.py run »)."""
    blacklist, _ = lire_blacklist(choix["blacklist"])
    alertes: list[Alerte] = []

    def collecter(alerte: Alerte) -> None:
        if len(alertes) < MAX_ALERTES:
            alertes.append(alerte)

    resultat = run_analysis(
        fichiers,
        settings,
        regles=choix["regles"],
        surcharges={
            "max_failures": choix["max_failures"],
            "window_seconds": choix["window_seconds"],
            "seuil_erreurs": choix["seuil_erreurs"],
            "blacklist": blacklist,
        },
        exporter_json=choix["exporter"],
        exporter_csv=choix["exporter"],
        afficher=collecter,
        mesurer_memoire=choix["memoire"],
    )
    return {
        "rapport": resultat.rapport,
        "alertes": alertes,
        "fichiers": fichiers,
        "ecrits": resultat.fichiers_ecrits,
        "regles": list(choix["regles"]),
    }


def lancer(choix: dict[str, Any], settings: Settings) -> None:
    """Vérifie le choix, lance l'analyse et garde le résultat dans la session."""
    if not choix["regles"]:
        st.sidebar.error("Choisissez au moins une règle.")
        return
    _, rejets = lire_blacklist(choix["blacklist"])
    if rejets:
        st.sidebar.warning("Ignorées (pas des IP) : " + ", ".join(rejets))
    fichiers = preparer_fichiers(choix, settings)
    if not fichiers:
        st.sidebar.error("Aucun fichier à analyser.")
        return
    try:
        with st.spinner("Analyse en cours…"):
            st.session_state["resultat"] = analyser(fichiers, settings, choix)
    except (RegleInconnueError, ValueError, OSError) as erreur:
        st.error(f"Analyse impossible : {erreur}")
        return
    st.session_state.pop("audit", None)


# --------------------------------------------------------------------------- #
# Onglet : vue d'ensemble
# --------------------------------------------------------------------------- #


def ips_attaquantes(res: dict[str, Any]) -> Counter[str]:
    """Nombre d'alertes « d'attaque » (force brute, flood) par IP."""
    return Counter(a["ip"] for a in res["alertes"] if a["regle"] in REGLES_ATTAQUE)


def constats(res: dict[str, Any]) -> None:
    """Conclusions de sécurité tirées des ensembles d'IP et des alertes."""
    ips = res["rapport"]["ips"]
    blacklist = set(ips["blacklist"])
    attaques = ips_attaquantes(res)
    hors_blacklist = [
        (ip, n) for ip, n in attaques.most_common() if ip not in blacklist
    ]
    inactives = sorted(blacklist - set(ips["intersection"]))

    st.subheader("Constats")
    if ips["intersection"]:
        st.error(
            f"**{len(ips['intersection'])} IP blacklistée(s) active(s)** dans les "
            f"logs : {', '.join(ips['intersection'])}",
            icon="🚫",
        )
    if hors_blacklist:
        liste = ", ".join(f"**{ip}** ({n} alerte(s))" for ip, n in hors_blacklist)
        st.warning(
            f"IP attaquante(s) **absente(s) de la blacklist** : {liste}. "
            "À ajouter dans `config/blacklist.txt`.",
            icon="⚠️",
        )
    if inactives:
        st.info(
            f"IP blacklistée(s) jamais vue(s) dans ces logs : {', '.join(inactives)}",
            icon="ℹ️",
        )
    if not REGLES_ATTAQUE & set(res["regles"]):
        st.caption("Règles bruteforce / error_flood désactivées : constats partiels.")
    elif not (ips["intersection"] or hors_blacklist):
        st.success("Aucune activité suspecte détectée.", icon="✅")


def onglet_vue_ensemble(res: dict[str, Any]) -> None:
    """Chiffres clés, constats et graphiques principaux."""
    rapport = res["rapport"]
    lignes, logs = rapport["lignes"], rapport["logs"]
    alertes, perf = rapport["alertes"], rapport["performance"]
    lues = lignes["valides"] + lignes["invalides"]
    part = 100 * lignes["invalides"] / lues if lues else 0.0

    c = st.columns(6)
    c[0].metric("Lignes lues", nombre(lues), border=True)
    c[1].metric("Lignes invalides", nombre(lignes["invalides"]), f"{part:.1f} %",
                delta_color="off", delta_arrow="off", border=True)
    c[2].metric("Logs analysés", nombre(logs["total"]), border=True)
    c[3].metric("Alertes", nombre(alertes["total"]), border=True)
    vitesse = perf["logs_par_seconde"]
    c[4].metric("Durée", f"{perf['duree_s']:.2f} s",
                f"{nombre(vitesse)} logs/s" if vitesse else None,
                delta_color="off", delta_arrow="off", border=True)
    pic = perf["pic_memoire_ko"]
    c[5].metric("Pic mémoire", f"{nombre(pic)} Ko" if pic is not None else "—",
                help="Mesuré avec tracemalloc pendant tout le pipeline.", border=True)

    constats(res)

    gauche, droite = st.columns(2)
    gauche.altair_chart(
        bar_chart(logs["par_niveau"], "logs", "Logs par niveau de sévérité"),
        width="stretch",
    )
    par_regle = dict(sorted(alertes["par_regle"].items(), key=lambda p: -p[1]))
    droite.altair_chart(
        bar_chart(par_regle, "alertes", "Alertes par règle"), width="stretch"
    )


# --------------------------------------------------------------------------- #
# Onglet : alertes
# --------------------------------------------------------------------------- #


def onglet_alertes(res: dict[str, Any]) -> None:
    """Table filtrable des alertes, chronologie et export CSV."""
    alertes = res["alertes"]
    total = res["rapport"]["alertes"]["total"]
    if not alertes:
        st.info("Aucune alerte émise par les règles sélectionnées.")
        return

    df = pd.DataFrame([alert_row(a) for a in alertes])
    df["horodatage"] = pd.to_datetime(df["horodatage"], utc=True, format="ISO8601")

    f1, f2, f3 = st.columns([2, 2, 3])
    regles = f1.multiselect("Règle", sorted(df["regle"].unique()),
                            default=sorted(df["regle"].unique()))
    niveaux = f2.multiselect("Niveau", sorted(df["niveau"].unique()),
                             default=sorted(df["niveau"].unique()))
    recherche = f3.text_input("IP ou utilisateur contient", placeholder="203.0.113")
    masque = df["regle"].isin(regles) & df["niveau"].isin(niveaux)
    if recherche:
        masque &= df["ip"].str.contains(recherche, regex=False) | df[
            "utilisateur"
        ].str.contains(recherche, case=False, regex=False)
    vue = df[masque]

    note = f" (les {nombre(MAX_ALERTES)} premières)" if total > len(alertes) else ""
    st.caption(f"{nombre(len(vue))} alerte(s) affichée(s) sur {nombre(total)}{note}")

    couleurs = alt.Scale(domain=list(list_rules()), range=PALETTE[: len(list_rules())])
    chronologie = (
        alt.Chart(vue, title="Alertes par heure")
        .mark_bar(cornerRadiusEnd=2)
        .encode(
            x=alt.X("yearmonthdatehours(horodatage):T", title=None),
            y=alt.Y("count():Q", title="alertes", axis=alt.Axis(gridColor=GRILLE)),
            color=alt.Color("regle:N", scale=couleurs, title=None,
                            legend=alt.Legend(orient="top")),
            tooltip=[alt.Tooltip("yearmonthdatehours(horodatage):T", title="heure"),
                     alt.Tooltip("regle:N", title="règle"),
                     alt.Tooltip("count():Q", title="alertes")],
        )
        .properties(height=220)
    )
    st.altair_chart(chronologie, width="stretch")

    st.dataframe(
        vue,
        hide_index=True,
        column_config={
            "horodatage": st.column_config.DatetimeColumn(
                "Horodatage (UTC)", format="DD/MM/YYYY HH:mm:ss"
            ),
            "message": st.column_config.TextColumn("Message", width="large"),
        },
    )
    st.download_button(
        "⬇ Télécharger la sélection (CSV)",
        vue.to_csv(index=False, sep=";").encode("utf-8-sig"),
        file_name="alertes.csv",
        mime="text/csv",
    )


# --------------------------------------------------------------------------- #
# Onglets : IP & blacklist, activité
# --------------------------------------------------------------------------- #

OPERATIONS = (
    ("union", "Union", "A | B", "IP actives ou blacklistées"),
    ("intersection", "Intersection", "A & B", "IP actives ET blacklistées"),
    ("difference", "Différence", "A - B", "IP actives non blacklistées"),
    ("difference_symetrique", "Diff. symétrique", "A ^ B",
     "IP dans un seul des deux ensembles"),
)


def onglet_ips(res: dict[str, Any]) -> None:
    """Opérations d'ensembles et erreurs par IP."""
    ips = res["rapport"]["ips"]
    st.caption(
        f"A = {ips['actives']} IP actives (set) · "
        f"B = {len(ips['blacklist'])} IP blacklistées (frozenset)"
    )
    colonnes = st.columns(4)
    for colonne, (cle, nom, symbole, aide) in zip(colonnes, OPERATIONS, strict=True):
        colonne.metric(f"{nom}  `{symbole}`", len(ips[cle]), help=aide, border=True)
    for cle, nom, symbole, aide in OPERATIONS:
        with st.expander(f"{nom} ({symbole}) — {aide} : {len(ips[cle])} IP"):
            st.write(", ".join(ips[cle]) or "(vide)")

    erreurs = dict(list(ips["erreurs_par_ip"].items())[:15])
    if not erreurs:
        return
    blacklist = set(ips["blacklist"])
    attaques = ips_attaquantes(res)
    statuts = {
        ip: "Blacklistée" if ip in blacklist
        else "Attaquante hors blacklist" if ip in attaques
        else "Autre"
        for ip in erreurs
    }
    st.altair_chart(
        bar_chart(erreurs, "logs ERROR / CRITICAL",
                  "IP ayant généré le plus d'erreurs (top 15)", statuts),
        width="stretch",
    )


def onglet_activite(res: dict[str, Any]) -> None:
    """Utilisateurs les plus actifs et protocoles (compteurs defaultdict)."""
    logs = res["rapport"]["logs"]
    st.caption(
        f"Logs du {date_courte(logs['debut'])} au {date_courte(logs['fin'])} (UTC)"
    )
    gauche, droite = st.columns(2)
    top = dict(list(logs["par_utilisateur"].items())[:10])
    gauche.altair_chart(
        bar_chart(top, "logs", "Utilisateurs les plus actifs (top 10)"),
        width="stretch",
    )
    protocoles = dict(sorted(logs["par_protocole"].items(), key=lambda p: -p[1]))
    droite.altair_chart(
        bar_chart(protocoles, "logs", "Logs par protocole"), width="stretch"
    )


# --------------------------------------------------------------------------- #
# Onglet : qualité des données
# --------------------------------------------------------------------------- #


def causes_invalides(fichiers: list[Path]) -> pd.DataFrame:
    """Lignes rejetées par fichier et par cause (relecture paresseuse)."""
    causes: Counter[tuple[str, str]] = Counter()
    for chemin in fichiers:
        try:
            for brute in read_lines(chemin):
                try:
                    parse_line(brute)
                except ParseError as erreur:
                    causes[(chemin.name, erreur.raison.split(" :")[0])] += 1
        except FormatError:
            continue  # fichier entier refusé : déjà listé plus haut
    lignes = [(f, cause, n) for (f, cause), n in causes.items()]
    df = pd.DataFrame(lignes, columns=["fichier", "cause", "lignes"])
    return df.sort_values(["fichier", "lignes"], ascending=[True, False])


def onglet_qualite(res: dict[str, Any]) -> None:
    """Fichiers lus / ignorés et lignes invalides."""
    rapport = res["rapport"]
    gauche, droite = st.columns(2)
    with gauche:
        st.subheader("Fichiers")
        lus = pd.DataFrame(
            [(c.name, round(c.stat().st_size / 1024, 1)) for c in res["fichiers"]
             if c.exists()],
            columns=["fichier", "taille (Ko)"],
        )
        st.dataframe(lus, hide_index=True)
        for ignore in rapport["fichiers_ignores"]:
            st.error(f"**{ignore['fichier']}** refusé : {ignore['raison']}", icon="📄")
        if not rapport["fichiers_ignores"]:
            st.success("Tous les fichiers ont été lus.", icon="✅")
    with droite:
        st.subheader("Lignes invalides")
        lignes = rapport["lignes"]
        st.metric("Lignes rejetées", nombre(lignes["invalides"]),
                  f"sur {nombre(lignes['valides'] + lignes['invalides'])}",
                  delta_color="off", delta_arrow="off")
        with st.expander("Premiers exemples (bilan du module 1)"):
            for exemple in lignes["exemples_erreurs"]:
                st.text(exemple)

    if lignes["invalides"] and st.button("Classer toutes les lignes invalides"):
        with st.spinner("Relecture des fichiers…"):
            st.dataframe(causes_invalides(res["fichiers"]), hide_index=True)


# --------------------------------------------------------------------------- #
# Onglet : pipeline pas à pas
# --------------------------------------------------------------------------- #

EXEMPLES_ROUTEUR = {
    "Chaîne brute": "2026-12-01T09:00:00 ERROR 203.0.113.7 admin tentative refusée",
    "Dictionnaire": '{"level": "CRITICAL", "code": 500, "ip": "10.0.0.5", '
    '"user": "root"}',
    "Tuple de connexion": '("192.168.1.10", 22, "SSH")',
    "Format inconnu": "42",
}


def interpreter(texte: str) -> object:
    """Texte saisi -> objet Python (dict, tuple, nombre) ou chaîne brute."""
    try:
        return ast.literal_eval(texte)
    except (ValueError, SyntaxError):
        return texte


def suivre_ligne(res: dict[str, Any]) -> None:
    """Une ligne d'un fichier, de read_lines (M1) à normalize (M2)."""
    st.subheader("Une ligne à travers le pipeline")
    fichiers = [c for c in res["fichiers"] if c.suffix.lower() in (".csv", ".txt")]
    if not fichiers:
        st.info("Aucun fichier .csv/.txt dans cette analyse.")
        return
    g, d = st.columns([3, 1])
    chemin = g.selectbox("Fichier", fichiers, format_func=lambda c: c.name)
    numero = d.number_input("Ligne n°", min_value=2, value=3, step=1)
    try:
        # Générateur : on s'arrête dès la ligne voulue, la suite n'est pas lue.
        brute = next((b for b in read_lines(chemin) if b[1] >= numero), None)
    except FormatError as erreur:
        st.error(str(erreur))
        return
    if brute is None:
        st.warning("Cette ligne n'existe pas (fin du fichier).")
        return

    c1, c2, c3 = st.columns(3)
    c1.markdown("**① Ligne brute** · `read_lines` (yield)")
    c1.json(as_json(brute))
    c2.markdown("**② LogRecord** · M1 `parse_line` + `structure_line`")
    c3.markdown("**③ LogNormalise** · M2 `normalize` (map)")
    try:
        record = structure_line(parse_line(brute))
    except ParseError as erreur:
        c2.error(f"ParseError : {erreur.raison}")
        c3.info("Ligne comptée comme invalide et sautée : le flux continue.")
    else:
        c2.json(as_json(record))
        c3.json(as_json(normalize(record)))


def onglet_pipeline(res: dict[str, Any]) -> None:
    """Une ligne suivie de M1 à M2, puis le routeur match-case."""
    suivre_ligne(res)
    st.divider()
    st.subheader("Routage par match-case (module 2)")
    exemple = st.segmented_control(
        "Format d'entrée", list(EXEMPLES_ROUTEUR), default="Chaîne brute"
    ) or "Chaîne brute"
    texte = st.text_input(
        "Entrée (texte brut, dictionnaire ou tuple Python)",
        EXEMPLES_ROUTEUR[exemple],
        key=f"routeur_{exemple}",
    )
    entree = interpreter(texte)
    st.caption(f"Type reçu par route_entry : `{type(entree).__name__}`")
    log = route_entry(entree)
    if log is None:
        st.warning("`case _` : format non reconnu → None, retiré par filter(None, …)")
    else:
        st.json(as_json(log))


# --------------------------------------------------------------------------- #
# Onglet : rapport et audit
# --------------------------------------------------------------------------- #


def auditer(resultat: dict[str, Any]) -> RapportAudit:
    """Instantané de globals() (ce module) et locals() (cette fonction)."""
    # Variables locales créées pour être visibles dans l'instantané locals().
    rapport = resultat["rapport"]
    nb_alertes = len(resultat["alertes"])  # noqa: F841
    regles_actives = tuple(rapport["alertes"]["regles"])  # noqa: F841
    return take_snapshot(globals(), locals(), contexte="app_streamlit.auditer")


def onglet_rapport(res: dict[str, Any]) -> None:
    """Rapport JSON et audit des portées."""
    rapport = res["rapport"]
    texte = json.dumps(rapport, ensure_ascii=False, indent=2, default=str)
    g, d = st.columns([1, 2])
    g.download_button("⬇ Télécharger le rapport JSON", texte.encode("utf-8"),
                      file_name="rapport.json", mime="application/json")
    for chemin in res["ecrits"]:
        d.caption(f"Écrit : `{chemin}`")
    with st.expander("Rapport JSON complet"):
        st.json(as_json(rapport), expanded=1)

    st.subheader("Audit globals() / locals()")
    if st.button("📸 Prendre un instantané"):
        st.session_state["audit"] = auditer(res)
    audit: RapportAudit | None = st.session_state.get("audit")
    if audit is None:
        return
    resume = audit["resume"]
    c = st.columns(3)
    c[0].metric("Variables globales", resume["globals"]["nombre"], border=True)
    c[1].metric("Variables locales", resume["locals"]["nombre"], border=True)
    c[2].metric("Valeurs masquées", len(resume["valeurs_masquees"]), border=True)
    g, d = st.columns(2)
    g.markdown("**globals()** — module app_streamlit")
    g.dataframe(pd.DataFrame(audit["globals"]), hide_index=True, height=300)
    d.markdown("**locals()** — fonction auditer")
    d.dataframe(pd.DataFrame(audit["locals"]), hide_index=True)
    d.download_button(
        "⬇ Télécharger l'audit (JSON)",
        json.dumps(audit, ensure_ascii=False, indent=2, default=str).encode("utf-8"),
        file_name="audit.json",
        mime="application/json",
    )


# --------------------------------------------------------------------------- #
# Page
# --------------------------------------------------------------------------- #

MODULES = (
    ("M1 · Ingestion", "yield, yield from, parsing typé, tuples immuables"),
    ("M2 · Pipeline", "filter + lambda, map, routage match-case"),
    ("M3 · Analyse", "set / frozenset, defaultdict, force brute while/for/else"),
    ("M4 · Règles & audit", "*args / **kwargs, fonctions en argument, "
     "globals() / locals()"),
)


def accueil() -> None:
    """Page affichée avant la première analyse."""
    st.title("🛡️ log-engine")
    st.markdown(
        "Moteur d'analyse de flux de logs de sécurité : les fichiers sont lus "
        "**ligne par ligne** (générateurs), filtrés, normalisés, agrégés puis "
        "passés au **moteur de règles**, en un seul passage et à mémoire constante."
    )
    st.info("Choisissez une source dans la barre latérale puis cliquez sur "
            "**▶ Lancer l'analyse**.", icon="👈")
    for colonne, (titre, contenu) in zip(st.columns(4), MODULES, strict=True):
        with colonne.container(border=True):
            st.markdown(f"**{titre}**")
            st.caption(contenu)
    st.code(
        "read_sources ─► structure_stream ─► run_pipeline ─► track_stats "
        "─► apply_security_rules ─► rapport\n"
        "    (M1)              (M1)              (M2)            (M3)"
        "               (M4)",
        language=None,
    )


ONGLETS = (
    ("📊 Vue d'ensemble", onglet_vue_ensemble),
    ("🚨 Alertes", onglet_alertes),
    ("🌐 IP & blacklist", onglet_ips),
    ("👤 Activité", onglet_activite),
    ("🧹 Qualité des données", onglet_qualite),
    ("🔬 Pipeline pas à pas", onglet_pipeline),
    ("🧾 Rapport & audit", onglet_rapport),
)


def main() -> None:
    """Point d'entrée Streamlit."""
    st.set_page_config(page_title="log-engine", page_icon="🛡️", layout="wide")
    try:
        settings = load_settings()
    except ConfigError as erreur:
        st.error(f"Configuration invalide : {erreur}")
        st.stop()

    choix = barre_laterale(settings)
    if choix is not None:
        lancer(choix, settings)

    res = st.session_state.get("resultat")
    if res is None:
        accueil()
        return

    rapport = res["rapport"]
    st.title("🛡️ Résultats de l'analyse")
    st.caption(
        f"{', '.join(rapport['fichiers'])} · règles : "
        f"{', '.join(rapport['alertes']['regles'])} · "
        f"analyse du {date_courte(rapport['genere_le'])}"
    )
    # Une fonction par onglet : elles sont passées comme des objets ordinaires.
    for onglet, afficher in zip(
        st.tabs([titre for titre, _ in ONGLETS]), [f for _, f in ONGLETS], strict=True
    ):
        with onglet:
            afficher(res)


if __name__ == "__main__":
    main()
