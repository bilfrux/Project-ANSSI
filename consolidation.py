# ============================================================================
# MODULE : CONSOLIDATION DES DONNÉES CVE DANS UN DATAFRAME
# ============================================================================

import pandas as pd  # Pour manipuler les données tabulaires
from datetime import datetime  # Pour l'horodatage
from config import FORMAT_NOM_CSV, FORMAT_TIMESTAMP  # Import de la configuration


def creer_dataframe(all_cve_data):
    """
    Crée un DataFrame pandas à partir des données CVE collectées
    
    Paramètre:
        all_cve_data (list): Liste de dictionnaires contenant les infos CVE
    
    Retour:
        pd.DataFrame: DataFrame structuré avec toutes les données
    """
    df_cve = pd.DataFrame(all_cve_data)
    
    return df_cve


def convertir_scores_numeriques(df_cve):
    """
    Convertit les scores en valeurs numériques pour l'analyse
    
    Paramètre:
        df_cve (pd.DataFrame): DataFrame contenant les données CVE
    
    Retour:
        pd.DataFrame: DataFrame avec colonnes numériques ajoutées
    """
    # Les scores "Non disponible" sont remplacés par NaN (Not a Number)
    df_cve['CVSS_Score_Numeric'] = pd.to_numeric(df_cve['CVSS_Score'], errors='coerce')
    df_cve['EPSS_Score_Numeric'] = pd.to_numeric(df_cve['EPSS_Score'], errors='coerce')
    
    return df_cve


def afficher_statistiques(df_cve):
    """
    Affiche les statistiques descriptives du DataFrame
    
    Paramètre:
        df_cve (pd.DataFrame): DataFrame contenant les données CVE
    """
    print("\n" + "="*80)
    print("ÉTAPE 4 : Consolidation des données dans un DataFrame")
    print("="*80)
    
    print(f"\nNombre total de CVE collectés : {len(df_cve)}")
    print("\nAperçu des données (5 premières lignes) :")
    print(df_cve.head())  
    
    print("\nInformations sur le DataFrame :")
    print(df_cve.info())
    

    print("\nStatistiques sur les scores CVSS :")
    print(df_cve['CVSS_Score_Numeric'].describe())  # Moyenne, médiane, min, max, etc.
    
    print("\nStatistiques sur les scores EPSS :")
    print(df_cve['EPSS_Score_Numeric'].describe())


def sauvegarder_csv(df_cve):
    """
    Sauvegarde le DataFrame en fichier CSV
    
    Paramètre:
        df_cve (pd.DataFrame): DataFrame à sauvegarder
    
    Retour:
        str: Nom du fichier CSV créé
    """
    timestamp = datetime.now().strftime(FORMAT_TIMESTAMP)
    csv_filename = FORMAT_NOM_CSV.format(timestamp=timestamp)
    
    df_cve.to_csv(csv_filename, index=False, encoding='utf-8')
    print(f"\nDonnées sauvegardées dans le fichier : {csv_filename}")
    
    return csv_filename


def executer_etape_4(all_cve_data):
    """
    Fonction principale qui exécute l'étape 4 complète
    
    Paramètre:
        all_cve_data (list): Liste des dictionnaires CVE
    
    Retour:
        tuple: (df_cve, csv_filename)
    """
    df_cve = creer_dataframe(all_cve_data)
    
    df_cve = convertir_scores_numeriques(df_cve)
    
    afficher_statistiques(df_cve)
    
    csv_filename = sauvegarder_csv(df_cve)
    
    return df_cve, csv_filename


# Code exécuté si ce module est lancé directement (pour tests)
if __name__ == "__main__":
    print("Test du module consolidation.py")
    # Test avec des données d'exemple
    test_data = [
        {
            "CVE_ID": "CVE-2024-0001",
            "Description": "Test description",
            "CVSS_Score": 7.5,
            "EPSS_Score": 0.3,
            "CWE_ID": "CWE-79",
            "CWE_Description": "XSS",
            "Affected_Products": "Test Product",
            "Date_Collecte": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
    ]
    executer_etape_4(test_data)
