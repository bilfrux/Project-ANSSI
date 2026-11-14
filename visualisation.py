# ============================================================================
# MODULE : VISUALISATION DES DONNÉES CVE
# ============================================================================
# Chaque fonction graphique_XX prend le DataFrame préparé et retourne une
# figure matplotlib (ou None si les données sont insuffisantes). Elles sont
# utilisées à la fois par main.py et par le notebook.

from datetime import datetime
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from config import (
    STYLE_GRAPHIQUES,
    DPI_GRAPHIQUES,
    TAILLE_FIGURE,
    FORMAT_TIMESTAMP,
    DOSSIER_SORTIE,
    SEUIL_CVSS_CRITIQUE,
    SEUIL_EPSS_CRITIQUE,
    CRITERE_ALERTE,
)
from consolidation import ORDRE_SEVERITE, severite_cvss, charger_csv
from enrichissement_cve import SEPARATEUR

COULEURS_SEVERITE = {
    "Critique": "#b71c1c",
    "Élevée": "#ef6c00",
    "Moyenne": "#f9a825",
    "Faible": "#2e7d32",
    "Aucune": "#9e9e9e",
}


# ==================== PRÉPARATION DES DONNÉES ====================

def configurer_style_graphiques():
    """Configure le style matplotlib pour tous les graphiques."""
    plt.style.use(STYLE_GRAPHIQUES)
    plt.rcParams["figure.figsize"] = TAILLE_FIGURE


def preparer_donnees(df_cve):
    """Garantit les bons types (scores numériques, dates) et recalcule la sévérité."""
    df_plot = df_cve.copy()
    for colonne in ("CVSS_Score", "EPSS_Score", "EPSS_Percentile"):
        df_plot[colonne] = pd.to_numeric(df_plot[colonne], errors="coerce")
    df_plot["Date_Bulletin"] = pd.to_datetime(df_plot["Date_Bulletin"], errors="coerce")
    df_plot["Severite"] = df_plot["CVSS_Score"].apply(severite_cvss)
    return df_plot


def cves_uniques(df_plot):
    """Une ligne par CVE (les statistiques sur les CVE ne doivent pas compter les doublons)."""
    return df_plot.drop_duplicates("CVE_ID")


def eclater(df_in, colonne, sep=SEPARATEUR):
    """Éclate une colonne à valeurs multiples (« a | b ») en une ligne par valeur."""
    tmp = df_in.dropna(subset=[colonne]).copy()
    tmp[colonne] = tmp[colonne].astype(str).str.split(sep, regex=False)
    tmp = tmp.explode(colonne)
    tmp[colonne] = tmp[colonne].str.strip()
    return tmp[tmp[colonne] != ""]


def top_n_series(s, n=10, other_label="Autres"):
    """Retourne les n valeurs les plus fréquentes, le reste étant regroupé dans 'Autres'."""
    vc = s.dropna().value_counts()
    if len(vc) <= n:
        return vc
    return pd.concat([vc.head(n), pd.Series({other_label: vc.iloc[n:].sum()})])


def masque_critique(df_plot, critere=CRITERE_ALERTE):
    """Masque booléen des CVE critiques selon les seuils et le critère (ET / OU) de config.py."""
    cvss_ok = df_plot["CVSS_Score"] >= SEUIL_CVSS_CRITIQUE
    epss_ok = df_plot["EPSS_Score"] >= SEUIL_EPSS_CRITIQUE
    return (cvss_ok & epss_ok) if critere.upper() == "ET" else (cvss_ok | epss_ok)


def _barres_horizontales(series, titre, xlabel, ylabel):
    """Diagramme en barres horizontales, la plus grande valeur en haut."""
    fig, ax = plt.subplots()
    ax.barh(series.index[::-1], series.values[::-1], edgecolor="black")
    ax.set(title=titre, xlabel=xlabel, ylabel=ylabel)
    ax.grid(True, axis="x", alpha=0.3)
    fig.tight_layout()
    return fig


# ==================== GRAPHIQUES ====================

def graphique_01_histogramme_cvss(df_plot):
    """Histogramme des scores CVSS (distribution de la gravité)."""
    valeurs = cves_uniques(df_plot)["CVSS_Score"].dropna()
    if valeurs.empty:
        return None
    fig, ax = plt.subplots()
    ax.hist(valeurs, bins=np.arange(0, 10.5, 0.5), edgecolor="black")
    ax.axvline(SEUIL_CVSS_CRITIQUE, color="red", linestyle="--",
               label=f"Seuil d'alerte CVSS ({SEUIL_CVSS_CRITIQUE})")
    ax.set(title=f"Distribution des scores CVSS ({len(valeurs)} CVE)",
           xlabel="Score CVSS", ylabel="Nombre de CVE")
    ax.legend()
    fig.tight_layout()
    return fig


def graphique_02_repartition_severite(df_plot):
    """Nombre de CVE par niveau de sévérité."""
    cves = cves_uniques(df_plot)
    comptes = cves["Severite"].value_counts().reindex(ORDRE_SEVERITE).dropna()
    if comptes.empty:
        return None
    fig, ax = plt.subplots()
    barres = ax.bar(comptes.index, comptes.values, edgecolor="black",
                    color=[COULEURS_SEVERITE[s] for s in comptes.index])
    ax.bar_label(barres, fmt="%d")
    nb_inconnus = cves["Severite"].isna().sum()
    ax.set(title=f"Répartition par sévérité CVSS ({nb_inconnus} CVE sans score)",
           xlabel="Sévérité", ylabel="Nombre de CVE")
    ax.grid(True, axis="y", alpha=0.3)
    fig.tight_layout()
    return fig


def graphique_03_diagramme_cwe(df_plot):
    """Diagramme circulaire des 10 types de faiblesses (CWE) les plus fréquents."""
    comptes = top_n_series(cves_uniques(df_plot)["CWE_ID"], n=10, other_label="Autres CWE")
    if comptes.empty:
        return None
    fig, ax = plt.subplots()
    ax.pie(comptes.values, labels=comptes.index, autopct="%1.1f%%", startangle=90,
           wedgeprops={"edgecolor": "white"})
    ax.set_title(f"Types de vulnérabilités (CWE) - Top 10 sur {int(comptes.sum())} CVE")
    fig.tight_layout()
    return fig


def graphique_04_courbe_epss(df_plot):
    """Scores EPSS triés par ordre décroissant (échelle logarithmique)."""
    valeurs = cves_uniques(df_plot)["EPSS_Score"].dropna().sort_values(ascending=False).to_numpy()
    if len(valeurs) == 0:
        return None
    nb_au_dessus = int((valeurs >= SEUIL_EPSS_CRITIQUE).sum())
    fig, ax = plt.subplots()
    ax.plot(np.arange(1, len(valeurs) + 1), valeurs)
    ax.axhline(SEUIL_EPSS_CRITIQUE, color="red", linestyle="--",
               label=f"Seuil EPSS {SEUIL_EPSS_CRITIQUE} ({nb_au_dessus} CVE au-dessus)")
    ax.set_yscale("log")
    ax.set(title="Courbe des scores EPSS (tri décroissant)",
           xlabel="Rang de la CVE", ylabel="Probabilité d'exploitation (échelle log)")
    ax.legend()
    fig.tight_layout()
    return fig


def graphique_05_top_editeurs(df_plot):
    """Les 15 éditeurs ayant le plus de CVE."""
    comptes = eclater(cves_uniques(df_plot), "Editeur")["Editeur"].value_counts().head(15)
    if comptes.empty:
        return None
    return _barres_horizontales(comptes, "Éditeurs les plus affectés (Top 15)", "Nombre de CVE", "Éditeur")


def graphique_06_top_produits(df_plot):
    """Les 15 produits ayant le plus de CVE."""
    comptes = eclater(cves_uniques(df_plot), "Produit")["Produit"].value_counts().head(15)
    if comptes.empty:
        return None
    return _barres_horizontales(comptes, "Produits les plus affectés (Top 15)", "Nombre de CVE", "Produit")


def graphique_07_heatmap_cvss_epss(df_plot):
    """Heatmap du nombre de CVE par tranche de CVSS et d'EPSS, avec les coefficients de corrélation."""
    donnees = cves_uniques(df_plot)[["CVSS_Score", "EPSS_Score"]].dropna()
    if len(donnees) < 2:
        return None

    tranches_cvss = ["Faible\n0-3.9", "Moyenne\n4-6.9", "Élevée\n7-8.9", "Critique\n9-10"]
    tranches_epss = ["< 1 %", "1-10 %", "10-20 %", "≥ 20 %"]
    cvss = pd.cut(donnees["CVSS_Score"], [0, 4, 7, 9, 10.01], right=False, labels=tranches_cvss)
    epss = pd.cut(donnees["EPSS_Score"], [0, 0.01, 0.1, 0.2, 1.01], right=False, labels=tranches_epss)
    table = pd.crosstab(epss, cvss, dropna=False).reindex(index=tranches_epss, columns=tranches_cvss,
                                                          fill_value=0)

    pearson = donnees["CVSS_Score"].corr(donnees["EPSS_Score"])
    spearman = donnees.rank().corr().iloc[0, 1]  # Spearman = Pearson sur les rangs

    fig, ax = plt.subplots()
    image = ax.imshow(table.values, cmap="YlOrRd", origin="lower", aspect="auto")
    ax.set_xticks(range(len(tranches_cvss)), tranches_cvss)
    ax.set_yticks(range(len(tranches_epss)), tranches_epss)
    seuil_texte = table.values.max() / 2
    for i in range(table.shape[0]):
        for j in range(table.shape[1]):
            valeur = table.values[i, j]
            ax.text(j, i, str(valeur), ha="center", va="center",
                    color="white" if valeur > seuil_texte else "black")
    fig.colorbar(image, ax=ax, label="Nombre de CVE")
    ax.set(title=f"CVSS vs EPSS : nombre de CVE par tranche\n"
                 f"corrélation de Pearson = {pearson:.2f}, de Spearman = {spearman:.2f}",
           xlabel="Sévérité CVSS", ylabel="Probabilité d'exploitation (EPSS)")
    fig.tight_layout()
    return fig


def graphique_08_nuage_points(df_plot):
    """Nuage de points CVSS / EPSS, les CVE déclenchant une alerte en rouge."""
    donnees = cves_uniques(df_plot).dropna(subset=["CVSS_Score", "EPSS_Score"])
    if donnees.empty:
        return None
    critiques = masque_critique(donnees)
    fig, ax = plt.subplots()
    ax.scatter(donnees.loc[~critiques, "CVSS_Score"], donnees.loc[~critiques, "EPSS_Score"],
               alpha=0.5, label="Autres CVE")
    ax.scatter(donnees.loc[critiques, "CVSS_Score"], donnees.loc[critiques, "EPSS_Score"],
               alpha=0.8, color="red", label=f"CVE en alerte ({int(critiques.sum())})")
    ax.axvline(SEUIL_CVSS_CRITIQUE, color="gray", linestyle="--")
    ax.axhline(SEUIL_EPSS_CRITIQUE, color="gray", linestyle="--")
    ax.set(title=f"Score CVSS vs score EPSS (critère d'alerte : {CRITERE_ALERTE})",
           xlabel="Score CVSS", ylabel="EPSS", xlim=(0, 10.2), ylim=(-0.02, 1.02))
    ax.legend()
    fig.tight_layout()
    return fig


def graphique_09_courbe_cumulative(df_plot):
    """Nombre cumulé de CVE en fonction de la date de publication des bulletins."""
    donnees = df_plot.dropna(subset=["Date_Bulletin"]).sort_values("Date_Bulletin")
    if donnees.empty:
        return None
    fig, ax = plt.subplots()
    premieres = donnees.drop_duplicates("CVE_ID")
    cumul = premieres.groupby("Date_Bulletin").size().cumsum()
    ax.step(cumul.index, cumul.values, where="post", linewidth=2, label="Tous bulletins")
    for type_bulletin, groupe in donnees.groupby("Type_Bulletin"):
        cumul_type = groupe.drop_duplicates("CVE_ID").groupby("Date_Bulletin").size().cumsum()
        ax.step(cumul_type.index, cumul_type.values, where="post", linestyle="--",
                label=f"{type_bulletin}s")
    ax.set(title="Nombre cumulé de CVE publiés dans les bulletins CERT-FR",
           xlabel="Date de publication du bulletin", ylabel="Nombre cumulé de CVE")
    ax.legend()
    fig.autofmt_xdate()
    fig.tight_layout()
    return fig


def graphique_10_boxplot_editeurs(df_plot):
    """Dispersion des scores CVSS pour les 10 éditeurs les plus affectés."""
    donnees = eclater(cves_uniques(df_plot).dropna(subset=["CVSS_Score"]), "Editeur")
    if donnees.empty:
        return None
    top = donnees["Editeur"].value_counts().head(10).index.tolist()
    series = [donnees.loc[donnees["Editeur"] == e, "CVSS_Score"].to_numpy() for e in top]
    fig, ax = plt.subplots(figsize=(12, 6))
    ax.boxplot(series, tick_labels=top, showfliers=True)
    ax.axhline(SEUIL_CVSS_CRITIQUE, color="red", linestyle="--", alpha=0.6)
    ax.set(title="Dispersion des scores CVSS par éditeur (Top 10)", xlabel="Éditeur", ylabel="Score CVSS")
    ax.tick_params(axis="x", rotation=45)
    ax.grid(True, axis="y", alpha=0.3)
    fig.tight_layout()
    return fig


def graphique_11_versions_affectees(df_plot):
    """Les 20 versions de produits les plus fréquemment touchées."""
    comptes = eclater(cves_uniques(df_plot), "Versions_Affectees")["Versions_Affectees"]
    comptes = comptes.value_counts().head(20)
    if comptes.empty:
        return None
    fig = _barres_horizontales(comptes, "Versions les plus fréquemment touchées (Top 20)",
                               "Nombre de CVE", "Produit et version")
    fig.set_size_inches(11, 8)
    fig.tight_layout()
    return fig


def graphique_12_editeurs_par_type(df_plot):
    """Nombre de CVE par éditeur, en distinguant avis et alertes."""
    donnees = eclater(df_plot.drop_duplicates(["CVE_ID", "Type_Bulletin"]), "Editeur")
    if donnees.empty:
        return None
    top = eclater(cves_uniques(df_plot), "Editeur")["Editeur"].value_counts().head(12).index
    table = (pd.crosstab(donnees["Editeur"], donnees["Type_Bulletin"])
             .reindex(top).fillna(0).iloc[::-1])
    fig, ax = plt.subplots()
    gauche = np.zeros(len(table))
    for type_bulletin, couleur in (("Avis", "#1565c0"), ("Alerte", "#c62828")):
        if type_bulletin in table.columns:
            ax.barh(table.index, table[type_bulletin], left=gauche, color=couleur,
                    edgecolor="black", label=type_bulletin)
            gauche += table[type_bulletin].to_numpy()
    ax.set(title="CVE par éditeur et par type de bulletin (Top 12)", xlabel="Nombre de CVE", ylabel="Éditeur")
    ax.legend()
    ax.grid(True, axis="x", alpha=0.3)
    fig.tight_layout()
    return fig


def graphique_13_profil_cwe(df_plot):
    """CVSS moyen et EPSS moyen pour les 8 types CWE les plus fréquents."""
    cves = cves_uniques(df_plot).dropna(subset=["CWE_ID"])
    if cves.empty:
        return None
    top = cves["CWE_ID"].value_counts().head(8).index
    profil = (cves[cves["CWE_ID"].isin(top)]
              .groupby("CWE_ID")
              .agg(nb=("CVE_ID", "size"), cvss=("CVSS_Score", "mean"), epss=("EPSS_Score", "mean"))
              .reindex(top))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 6), sharey=True)
    etiquettes = [f"{cwe} (n={nb})" for cwe, nb in zip(profil.index, profil["nb"])]
    ax1.barh(etiquettes[::-1], profil["cvss"].to_numpy()[::-1], color="#ef6c00", edgecolor="black")
    ax1.axvline(SEUIL_CVSS_CRITIQUE, color="red", linestyle="--")
    ax1.set(title="CVSS moyen", xlabel="Score CVSS moyen", xlim=(0, 10))
    ax2.barh(etiquettes[::-1], profil["epss"].to_numpy()[::-1], color="#6a1b9a", edgecolor="black")
    ax2.set(title="EPSS moyen", xlabel="Probabilité d'exploitation moyenne")
    fig.suptitle("Profil des 8 types de vulnérabilités (CWE) les plus fréquents")
    fig.tight_layout()
    return fig


# Liste ordonnée des graphiques : (nom du fichier, fonction)
GRAPHIQUES = [
    ("01_histogramme_cvss", graphique_01_histogramme_cvss),
    ("02_repartition_severite", graphique_02_repartition_severite),
    ("03_diagramme_cwe", graphique_03_diagramme_cwe),
    ("04_courbe_epss", graphique_04_courbe_epss),
    ("05_top_editeurs", graphique_05_top_editeurs),
    ("06_top_produits", graphique_06_top_produits),
    ("07_heatmap_cvss_epss", graphique_07_heatmap_cvss_epss),
    ("08_nuage_points", graphique_08_nuage_points),
    ("09_courbe_cumulative", graphique_09_courbe_cumulative),
    ("10_boxplot_editeurs", graphique_10_boxplot_editeurs),
    ("11_versions_affectees", graphique_11_versions_affectees),
    ("12_editeurs_par_type", graphique_12_editeurs_par_type),
    ("13_profil_cwe", graphique_13_profil_cwe),
]


# ==================== FONCTION PRINCIPALE ====================

def generer_tous_graphiques(df_cve, dossier=DOSSIER_SORTIE, afficher=False):
    """
    Génère et sauvegarde tous les graphiques

    Paramètres:
        df_cve (pd.DataFrame): données consolidées
        dossier (Path): dossier de sortie (un sous-dossier horodaté y est créé)
        afficher (bool): si True, affiche les graphiques à la fin (fenêtres matplotlib)

    Retour:
        Path: dossier contenant les PNG
    """
    print("\n" + "=" * 80)
    print("ÉTAPE 5 : Génération des visualisations")
    print("=" * 80)

    configurer_style_graphiques()
    df_plot = preparer_donnees(df_cve)
    dossier_graphiques = Path(dossier) / "graphiques" / datetime.now().strftime(FORMAT_TIMESTAMP)
    dossier_graphiques.mkdir(parents=True, exist_ok=True)

    nb_ok = 0
    for i, (nom, fonction) in enumerate(GRAPHIQUES, 1):
        prefixe = f"  [{i:>2}/{len(GRAPHIQUES)}] {nom}"
        try:
            fig = fonction(df_plot)
        except Exception as e:  # un graphique en erreur ne doit pas bloquer les autres
            print(f"{prefixe} ⚠ erreur : {e}")
            continue
        if fig is None:
            print(f"{prefixe} — données insuffisantes, ignoré")
            continue
        fig.savefig(dossier_graphiques / f"graph_{nom}.png", dpi=DPI_GRAPHIQUES)
        nb_ok += 1
        print(f"{prefixe} ✓")
        if not afficher:
            plt.close(fig)

    print(f"\n✓ {nb_ok}/{len(GRAPHIQUES)} graphiques sauvegardés dans : {dossier_graphiques}")
    if afficher:
        plt.show()

    return dossier_graphiques


def executer_etape_5(df_cve, afficher=False):
    """Fonction principale qui exécute l'étape 5 complète (voir generer_tous_graphiques)."""
    return generer_tous_graphiques(df_cve, afficher=afficher)


# Code exécuté si ce module est lancé directement : graphiques du dernier CSV
if __name__ == "__main__":
    executer_etape_5(charger_csv())
