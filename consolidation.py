# ============================================================================
# MODULE : CONSOLIDATION DES DONNÉES CVE DANS UN DATAFRAME
# ============================================================================
# Une ligne = un couple (bulletin ANSSI, CVE). Un bulletin qui cite 30 CVE
# occupe donc 30 lignes, et un CVE cité par deux bulletins apparaît deux fois
# (comme dans l'exemple du sujet).

from datetime import datetime
from pathlib import Path

import pandas as pd

from config import FORMAT_NOM_CSV, FORMAT_TIMESTAMP, DOSSIER_SORTIE

COLONNES_BULLETIN = ["ID_ANSSI", "Titre_Bulletin", "Type_Bulletin", "Date_Bulletin", "Lien_Bulletin"]

COLONNES = COLONNES_BULLETIN + [
    "CVE_ID",
    "Description",
    "CVSS_Score",
    "CVSS_Version",
    "Severite",
    "CWE_ID",
    "CWE_Description",
    "EPSS_Score",
    "EPSS_Percentile",
    "Editeur",
    "Produit",
    "Versions_Affectees",
    "Produits_Affectes",
    "Date_Publication_CVE",
    "Statut_Enrichissement",
    "Date_Collecte",
]

ORDRE_SEVERITE = ["Critique", "Élevée", "Moyenne", "Faible", "Aucune"]


def severite_cvss(score):
    """
    Convertit un score CVSS en niveau de sévérité (barème CVSS v3)

    Retour:
        str | None: Critique (>= 9), Élevée (>= 7), Moyenne (>= 4), Faible (> 0), Aucune (0)
    """
    if score is None or pd.isna(score):
        return None
    if score >= 9.0:
        return "Critique"
    if score >= 7.0:
        return "Élevée"
    if score >= 4.0:
        return "Moyenne"
    if score > 0:
        return "Faible"
    return "Aucune"


def creer_dataframe(bulletins, infos_cve):
    """
    Crée le DataFrame (une ligne par couple bulletin / CVE)

    Paramètres:
        bulletins (list[dict]): bulletins de l'étape 2 (avec la clé "CVE")
        infos_cve (dict): {cve_id: informations} produit par l'étape 3

    Retour:
        pd.DataFrame: colonnes dans l'ordre de COLONNES
    """
    lignes = []
    for bulletin in bulletins:
        infos_bulletin = {cle: bulletin.get(cle) for cle in COLONNES_BULLETIN}
        for cve_id in bulletin.get("CVE", []):
            lignes.append({**infos_bulletin, **infos_cve.get(cve_id, {"CVE_ID": cve_id})})

    df_cve = pd.DataFrame(lignes, columns=COLONNES)
    df_cve["CVSS_Score"] = pd.to_numeric(df_cve["CVSS_Score"], errors="coerce")
    df_cve["EPSS_Score"] = pd.to_numeric(df_cve["EPSS_Score"], errors="coerce")
    df_cve["EPSS_Percentile"] = pd.to_numeric(df_cve["EPSS_Percentile"], errors="coerce")
    df_cve["Severite"] = df_cve["CVSS_Score"].apply(severite_cvss)

    return df_cve


def afficher_statistiques(df_cve):
    """Affiche un aperçu, le taux de complétude et les statistiques des scores."""
    print("\n" + "=" * 80)
    print("ÉTAPE 4 : Consolidation des données dans un DataFrame")
    print("=" * 80)

    cves = df_cve.drop_duplicates("CVE_ID")
    print(f"\nLignes (bulletin × CVE) : {len(df_cve)}")
    print(f"Bulletins : {df_cve['ID_ANSSI'].nunique()} — CVE uniques : {len(cves)}")

    if df_cve.empty:
        return

    print("\nAperçu des données :")
    with pd.option_context("display.max_columns", 8, "display.width", 120):
        print(df_cve[["ID_ANSSI", "Type_Bulletin", "CVE_ID", "CVSS_Score", "Severite",
                      "CWE_ID", "EPSS_Score", "Editeur"]].head())

    print("\nTaux de complétude (CVE uniques) :")
    for colonne in ["Description", "CVSS_Score", "CWE_ID", "EPSS_Score", "Editeur"]:
        print(f"  {colonne:<14} {cves[colonne].notna().mean():6.1%}")

    print("\nStatistiques sur les scores (CVE uniques) :")
    print(cves[["CVSS_Score", "EPSS_Score"]].describe().round(3))


def sauvegarder_csv(df_cve, dossier=DOSSIER_SORTIE):
    """
    Sauvegarde le DataFrame dans un CSV horodaté

    Retour:
        Path: chemin du fichier créé
    """
    dossier = Path(dossier)
    dossier.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime(FORMAT_TIMESTAMP)
    chemin = dossier / FORMAT_NOM_CSV.format(timestamp=timestamp)

    df_cve.to_csv(chemin, index=False, encoding="utf-8")
    print(f"\nDonnées sauvegardées dans : {chemin}")

    return chemin


def dernier_csv(dossier=DOSSIER_SORTIE):
    """
    Retourne le CSV le plus récent produit par le pipeline

    Lève:
        FileNotFoundError: si aucun CSV n'existe (lancer d'abord main.py)
    """
    fichiers = sorted(Path(dossier).glob(FORMAT_NOM_CSV.format(timestamp="*")),
                      key=lambda f: f.stat().st_mtime)
    if not fichiers:
        raise FileNotFoundError(f"Aucun CSV dans {dossier} : lancez d'abord « python main.py ».")
    return fichiers[-1]


def charger_csv(chemin=None):
    """Charge un CSV produit par le pipeline (le plus récent par défaut)."""
    df_cve = pd.read_csv(chemin or dernier_csv(), dtype={"CVSS_Version": str})
    df_cve["Date_Bulletin"] = pd.to_datetime(df_cve["Date_Bulletin"], errors="coerce")
    return df_cve


def executer_etape_4(bulletins, infos_cve):
    """
    Fonction principale qui exécute l'étape 4 complète

    Retour:
        tuple: (df_cve, chemin_csv)
    """
    df_cve = creer_dataframe(bulletins, infos_cve)
    afficher_statistiques(df_cve)
    chemin_csv = sauvegarder_csv(df_cve)
    return df_cve, chemin_csv


# Code exécuté si ce module est lancé directement : résumé du dernier CSV
if __name__ == "__main__":
    afficher_statistiques(charger_csv())
