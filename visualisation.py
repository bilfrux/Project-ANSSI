# ============================================================================
# MODULE : VISUALISATION COMPLÈTE DES DONNÉES CVE
# ============================================================================

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from datetime import datetime
from config import (
    STYLE_GRAPHIQUES, 
    DPI_GRAPHIQUES,
    FORMAT_TIMESTAMP
)


def configurer_style_graphiques():
    """Configure le style matplotlib pour tous les graphiques"""
    plt.style.use(STYLE_GRAPHIQUES)
    plt.rcParams["figure.figsize"] = (10, 6)


def score_cvss(score):
    """Convertit un score CVSS numérique en niveau de sévérité."""
    if score in (None, "Non disponible") or pd.isna(score):
        return "Non disponible"
    try:
        score = float(score)
    except (ValueError, TypeError):
        return "Non disponible"

    if score >= 9.0:
        return "Critique"
    if score >= 7.0:
        return "Élevée"
    if score >= 4.0:
        return "Moyenne"
    if score >= 0.1:
        return "Faible"
    return "Aucune"


def top_n_series(s: pd.Series, n=10, other_label="Autres"):
    """Retourne les n valeurs les plus fréquentes avec un groupe 'Autres'."""
    s = s.dropna()
    s = s[s != "Non disponible"]
    vc = s.value_counts()
    if len(vc) <= n:
        return vc
    head = vc.head(n)
    tail_sum = vc.iloc[n:].sum()
    return pd.concat([head, pd.Series({other_label: tail_sum})])


def explode_multi_col(df_in: pd.DataFrame, col: str, sep=", "):
    """Éclate une colonne contenant des valeurs multiples séparées."""
    tmp = df_in.copy()
    tmp[col] = tmp[col].fillna("Non disponible").astype(str)
    tmp = tmp[tmp[col] != "Non disponible"]
    tmp[col] = tmp[col].str.split(sep)
    tmp = tmp.explode(col)
    tmp[col] = tmp[col].astype(str).str.strip()
    tmp = tmp[(tmp[col] != "") & (tmp[col] != "Non disponible")]
    return tmp


def preparer_donnees(df_cve):
    """Prépare et nettoie les données pour les visualisations"""
    df_plot = df_cve.copy()
    
    if 'CVSS_Score_Numeric' not in df_plot.columns:
        cvss_col = 'CVSS_Score' if 'CVSS_Score' in df_plot.columns else 'Score CVSS'
        df_plot["CVSS_Score_Numeric"] = pd.to_numeric(
            df_plot.get(cvss_col, "Non disponible").replace("Non disponible", np.nan), 
            errors="coerce"
        )
    
    if 'EPSS_Score_Numeric' not in df_plot.columns:
        epss_col = 'EPSS_Score' if 'EPSS_Score' in df_plot.columns else 'EPSS'
        df_plot["EPSS_Score_Numeric"] = pd.to_numeric(
            df_plot.get(epss_col, "Non disponible").replace("Non disponible", np.nan), 
            errors="coerce"
        )
    
    if 'CVSS_Severity' not in df_plot.columns:
        sev_col = 'Sévérité CVSS' if 'Sévérité CVSS' in df_plot.columns else None
        if sev_col and sev_col in df_plot.columns:
            df_plot['CVSS_Severity'] = df_plot[sev_col]
        else:
            df_plot['CVSS_Severity'] = df_plot['CVSS_Score_Numeric'].apply(score_cvss)
    
    if 'CWE_ID' not in df_plot.columns:
        df_plot['CWE_ID'] = df_plot.get('Type CWE', df_plot.get('CWE_ID', 'Non disponible'))
    
    # Extraction du Vendor et Product depuis Affected_Products
    if 'Vendor' not in df_plot.columns and 'Affected_Products' in df_plot.columns:
        def extract_vendors(products_str):
            if pd.isna(products_str) or str(products_str) == 'Non disponible':
                return 'Non disponible'
            vendors = []
            for item in str(products_str).split('|'):
                item = item.strip()
                if ' - ' in item:
                    vendor = item.split(' - ')[0].strip()
                    if vendor and vendor not in vendors:
                        vendors.append(vendor)
            return ', '.join(vendors) if vendors else 'Non disponible'
        
        df_plot['Vendor'] = df_plot['Affected_Products'].apply(extract_vendors)
    
    if 'Product' not in df_plot.columns and 'Affected_Products' in df_plot.columns:
        def extract_products(products_str):
            if pd.isna(products_str) or str(products_str) == 'Non disponible':
                return 'Non disponible'
            products = []
            for item in str(products_str).split('|'):
                item = item.strip()
                if ' - ' in item:
                    parts = item.split(' - ')
                    if len(parts) >= 2:
                        product = parts[1].split('(')[0].strip()
                        if product and product not in products:
                            products.append(product)
            return ', '.join(products) if products else 'Non disponible'
        
        df_plot['Product'] = df_plot['Affected_Products'].apply(extract_products)
    
    if 'Affected_Versions' not in df_plot.columns and 'Affected_Products' in df_plot.columns:
        def extract_versions(products_str):
            if pd.isna(products_str) or str(products_str) == 'Non disponible':
                return 'Non disponible'
            versions = []
            for item in str(products_str).split('|'):
                item = item.strip()
                if '(' in item and ')' in item:
                    version = item[item.find('(')+1:item.find(')')].strip()
                    if version and version not in versions and version not in ['0', 'n/a']:
                        versions.append(version)
            return ', '.join(versions) if versions else 'Non disponible'
        
        df_plot['Affected_Versions'] = df_plot['Affected_Products'].apply(extract_versions)
    
    # Ajout d'une colonne Type fictive pour le graphique 12 si elle n'existe pas
    if 'Type' not in df_plot.columns:
        df_plot['Type'] = 'Avis'  # Par défaut, mettre "Avis" pour tous
    
    if 'CVE_ID' not in df_plot.columns:
        df_plot['CVE_ID'] = df_plot.get('CVE', 'Non disponible')
    
    # Gestion de la date - chercher Date_Collecte au lieu de Date
    date_col = 'Date_Collecte' if 'Date_Collecte' in df_plot.columns else ('Date' if 'Date' in df_plot.columns else None)
    if date_col and 'Date_Parsed' not in df_plot.columns:
        df_plot["Date_Parsed"] = pd.to_datetime(
            df_plot[date_col], errors="coerce", utc=True
        )
        if df_plot["Date_Parsed"].dt.tz is not None:
            df_plot["Date_Parsed"] = df_plot["Date_Parsed"].dt.tz_convert(None)
    
    return df_plot


# ==================== GRAPHIQUES ====================

def graphique_1_histogramme_cvss(df_plot, timestamp):
    """1) Histogramme des scores CVSS (distribution)"""
    cvss_vals = df_plot["CVSS_Score_Numeric"].dropna()
    if len(cvss_vals) > 0:
        plt.figure()
        plt.hist(cvss_vals, bins=np.arange(0, 10.5, 0.5), edgecolor="black")
        plt.title("Histogramme des scores CVSS")
        plt.xlabel("Score CVSS")
        plt.ylabel("Nombre de vulnérabilités")
        plt.grid(True, axis="y", alpha=0.3)
        plt.tight_layout()
        plt.savefig(f"donnees_crees/graph_01_histogramme_cvss_{timestamp}.png", dpi=DPI_GRAPHIQUES)
        plt.show()


def graphique_2_repartition_severite(df_plot, timestamp):
    """2) Répartition par sévérité CVSS (bar chart)"""
    sev_counts = df_plot["CVSS_Severity"].replace("Non disponible", np.nan).dropna().value_counts()
    if len(sev_counts) > 0:
        order = ["Critique", "Élevée", "Moyenne", "Faible", "Aucune"]
        sev_counts = sev_counts.reindex([x for x in order if x in sev_counts.index]).fillna(0)
        plt.figure()
        plt.bar(sev_counts.index, sev_counts.values, edgecolor="black")
        plt.title("Répartition des vulnérabilités par sévérité CVSS")
        plt.xlabel("Sévérité")
        plt.ylabel("Nombre de vulnérabilités")
        plt.grid(True, axis="y", alpha=0.3)
        plt.tight_layout()
        plt.savefig(f"donnees_crees/graph_02_severite_cvss_{timestamp}.png", dpi=DPI_GRAPHIQUES)
        plt.show()


def graphique_3_diagramme_cwe(df_plot, timestamp):
    """3) Diagramme circulaire des types de vulnérabilités (CWE)"""
    cwe_counts = top_n_series(df_plot["CWE_ID"], n=10, other_label="Autres (CWE)")
    if len(cwe_counts) > 0:
        plt.figure()
        plt.pie(cwe_counts.values, labels=cwe_counts.index, autopct="%1.1f%%", startangle=90)
        plt.title("Répartition des types de vulnérabilités (CWE) - Top 10")
        plt.tight_layout()
        plt.savefig(f"donnees_crees/graph_03_diagramme_cwe_{timestamp}.png", dpi=DPI_GRAPHIQUES)
        plt.show()


def graphique_4_courbe_epss(df_plot, timestamp):
    """4) Courbe des scores EPSS (probabilité d'exploitation)"""
    epss_vals = df_plot["EPSS_Score_Numeric"].dropna().sort_values(ascending=False).reset_index(drop=True)
    if len(epss_vals) > 0:
        plt.figure()
        plt.plot(epss_vals.values)
        plt.title("Courbe des scores EPSS (tri décroissant)")
        plt.xlabel("Rang (vulnérabilités triées par EPSS)")
        plt.ylabel("EPSS")
        plt.grid(True, alpha=0.3)
        plt.tight_layout()
        plt.savefig(f"donnees_crees/graph_04_courbe_epss_{timestamp}.png", dpi=DPI_GRAPHIQUES)
        plt.show()


def graphique_5_top_editeurs(df_plot, timestamp):
    """5) Classement des éditeurs les plus affectés"""
    df_vendors = explode_multi_col(df_plot, "Vendor")
    vendor_counts = df_vendors["Vendor"].value_counts().head(15)
    if len(vendor_counts) > 0:
        plt.figure()
        plt.barh(vendor_counts.index[::-1], vendor_counts.values[::-1], edgecolor="black")
        plt.title("Top éditeurs les plus affectés (Top 15)")
        plt.xlabel("Nombre de CVE")
        plt.ylabel("Éditeur")
        plt.grid(True, axis="x", alpha=0.3)
        plt.tight_layout()
        plt.savefig(f"donnees_crees/graph_05_top_editeurs_{timestamp}.png", dpi=DPI_GRAPHIQUES)
        plt.show()


def graphique_6_top_produits(df_plot, timestamp):
    """6) Classement des produits les plus affectés"""
    df_products = explode_multi_col(df_plot, "Product")
    product_counts = df_products["Product"].value_counts().head(15)
    if len(product_counts) > 0:
        plt.figure()
        plt.barh(product_counts.index[::-1], product_counts.values[::-1], edgecolor="black")
        plt.title("Top produits les plus affectés (Top 15)")
        plt.xlabel("Nombre de CVE")
        plt.ylabel("Produit")
        plt.grid(True, axis="x", alpha=0.3)
        plt.tight_layout()
        plt.savefig(f"donnees_crees/graph_06_top_produits_{timestamp}.png", dpi=DPI_GRAPHIQUES)
        plt.show()


def graphique_7_heatmap_correlation(df_plot, timestamp):
    """7) Heatmap des corrélations entre CVSS et EPSS"""
    corr_df = df_plot[["CVSS_Score_Numeric", "EPSS_Score_Numeric"]].dropna()
    if len(corr_df) > 1:
        corr = corr_df.corr(numeric_only=True)
        
        plt.figure()
        plt.imshow(corr.values, aspect="auto", cmap='coolwarm')
        plt.xticks(range(len(corr.columns)), corr.columns, rotation=45, ha="right")
        plt.yticks(range(len(corr.index)), corr.index)
        plt.title("Heatmap corrélations : CVSS vs EPSS")
        
        for i in range(corr.shape[0]):
            for j in range(corr.shape[1]):
                plt.text(j, i, f"{corr.values[i, j]:.2f}", ha="center", va="center")
        
        plt.colorbar()
        plt.tight_layout()
        plt.savefig(f"donnees_crees/graph_07_heatmap_correlation_{timestamp}.png", dpi=DPI_GRAPHIQUES)
        plt.show()


def graphique_8_nuage_points(df_plot, timestamp):
    """8) Nuage de points CVSS vs EPSS"""
    scatter_df = df_plot[["CVSS_Score_Numeric", "EPSS_Score_Numeric"]].dropna()
    if len(scatter_df) > 0:
        plt.figure()
        plt.scatter(scatter_df["CVSS_Score_Numeric"], scatter_df["EPSS_Score_Numeric"], 
                   alpha=0.6, edgecolors="none")
        plt.title("Nuage de points : Score CVSS vs Score EPSS")
        plt.xlabel("Score CVSS")
        plt.ylabel("EPSS")
        plt.grid(True, alpha=0.3)
        plt.tight_layout()
        plt.savefig(f"donnees_crees/graph_08_nuage_points_{timestamp}.png", dpi=DPI_GRAPHIQUES)
        plt.show()

def graphique_9_boxplot_editeurs(df_plot, timestamp):
    """19) Boxplot des scores CVSS par éditeur (top éditeurs)"""
    df_vendors = explode_multi_col(df_plot[["CVE_ID", "Vendor"]], "Vendor")
    df_vendors_cvss = df_vendors.merge(
        df_plot[["CVE_ID", "CVSS_Score_Numeric"]], on="CVE_ID", how="left"
    ).dropna(subset=["CVSS_Score_Numeric"])
    
    if len(df_vendors_cvss) > 0:
        top_vendors = df_vendors_cvss["Vendor"].value_counts().head(10).index.tolist()
        box_df = df_vendors_cvss[df_vendors_cvss["Vendor"].isin(top_vendors)]
        
        if len(box_df) > 0:
            data = [box_df[box_df["Vendor"] == v]["CVSS_Score_Numeric"].values for v in top_vendors]
            
            plt.figure(figsize=(12, 6))
            plt.boxplot(data, labels=top_vendors, vert=True, showfliers=True)
            plt.title("Boxplot des scores CVSS par éditeur (Top 10)")
            plt.xlabel("Éditeur")
            plt.ylabel("Score CVSS")
            plt.xticks(rotation=45, ha="right")
            plt.grid(True, axis="y", alpha=0.3)
            plt.tight_layout()
            plt.savefig(f"donnees_crees/graph_09_boxplot_editeurs_{timestamp}.png", dpi=DPI_GRAPHIQUES)
            plt.show()


def graphique_10_versions_affectees(df_plot, timestamp):
    """10) Versions les plus fréquemment touchées"""
    df_versions = explode_multi_col(df_plot, "Affected_Versions")
    ver_counts = df_versions["Affected_Versions"].value_counts().head(20)
    if len(ver_counts) > 0:
        plt.figure()
        plt.barh(ver_counts.index[::-1], ver_counts.values[::-1], edgecolor="black")
        plt.title("Versions les plus fréquemment touchées (Top 20)")
        plt.xlabel("Nombre de CVE")
        plt.ylabel("Version")
        plt.grid(True, axis="x", alpha=0.3)
        plt.tight_layout()
        plt.savefig(f"donnees_crees/graph_10_versions_affectees_{timestamp}.png", dpi=DPI_GRAPHIQUES)
        plt.show()


# ==================== FONCTION PRINCIPALE ====================

def generer_tous_graphiques(df_cve):
    """
    Génère tous les graphiques d'analyse
    
    Paramètre:
        df_cve (pd.DataFrame): DataFrame contenant les données CVE
    
    Retour:
        str: Timestamp utilisé pour nommer les fichiers
    """
    print("\n" + "="*80)
    print("ÉTAPE 5 : Génération de toutes les visualisations")
    print("="*80)
    
    configurer_style_graphiques()
    
    df_plot = preparer_donnees(df_cve)
    timestamp = datetime.now().strftime(FORMAT_TIMESTAMP)
    
    print("\nGénération des graphiques en cours...")
    
    try:
        print("  [1/10] Histogramme CVSS...")
        graphique_1_histogramme_cvss(df_plot, timestamp)
    except Exception as e:
        print(f"    ⚠ Erreur: {e}")
    
    try:
        print("  [2/10] Répartition sévérité...")
        graphique_2_repartition_severite(df_plot, timestamp)
    except Exception as e:
        print(f"    ⚠ Erreur: {e}")
    
    try:
        print("  [3/10] Diagramme CWE...")
        graphique_3_diagramme_cwe(df_plot, timestamp)
    except Exception as e:
        print(f"    ⚠ Erreur: {e}")
    
    try:
        print("  [4/10] Courbe EPSS...")
        graphique_4_courbe_epss(df_plot, timestamp)
    except Exception as e:
        print(f"    ⚠ Erreur: {e}")
    
    try:
        print("  [5/10] Top éditeurs...")
        graphique_5_top_editeurs(df_plot, timestamp)
    except Exception as e:
        print(f"    ⚠ Erreur: {e}")
    
    try:
        print("  [6/10] Top produits...")
        graphique_6_top_produits(df_plot, timestamp)
    except Exception as e:
        print(f"    ⚠ Erreur: {e}")
    
    try:
        print("  [7/10] Heatmap corrélation...")
        graphique_7_heatmap_correlation(df_plot, timestamp)
    except Exception as e:
        print(f"    ⚠ Erreur: {e}")
    
    try:
        print("  [8/10] Nuage de points...")
        graphique_8_nuage_points(df_plot, timestamp)
    except Exception as e:
        print(f"    ⚠ Erreur: {e}")
    
    try:
        print("  [9/10] Boxplot éditeurs...")
        graphique_9_boxplot_editeurs(df_plot, timestamp)
    except Exception as e:
        print(f"    ⚠ Erreur: {e}")
    
    try:
        print("  [10/10] Versions affectées...")
        graphique_10_versions_affectees(df_plot, timestamp)
    except Exception as e:
        print(f"    ⚠ Erreur: {e}")
    
    
    print("\n✓ Tous les graphiques ont été générés et sauvegardés dans 'donnees_crees/'")
    print("="*80)
    
    return timestamp


def executer_etape_5(df_cve):
    """
    Fonction principale qui exécute l'étape 5 complète
    
    Paramètre:
        df_cve (pd.DataFrame): DataFrame avec les données CVE
    
    Retour:
        str: Timestamp utilisé pour nommer les fichiers
    """
    return generer_tous_graphiques(df_cve)


# Code exécuté si ce module est lancé directement
if __name__ == "__main__":
    print("Test du module visualisation_complete.py")
    print("Ce module nécessite un DataFrame valide pour fonctionner")
