# ============================================================================
# MODULE : ENRICHISSEMENT DES CVE AVEC LES APIS MITRE ET EPSS
# ============================================================================

import requests  
from datetime import datetime  
from config import MITRE_API_URL, EPSS_API_URL  # Import des URLs d'API


def recuperer_donnees_mitre(cve_id):
    """
    Récupère les données d'un CVE depuis l'API MITRE
    
    Paramètre:
        cve_id (str): Identifiant du CVE (ex: CVE-2024-0001)
    
    Retour:
        dict: Dictionnaire contenant toutes les données MITRE du CVE
    """
    url = f"{MITRE_API_URL}{cve_id}"
    
    response = requests.get(url)
    
    data = response.json()
    
    return data


def extraire_description(data):
    """
    Extrait la description d'un CVE depuis les données MITRE
    
    Paramètre:
        data (dict): Données JSON retournées par l'API MITRE
    
    Retour:
        str: Description de la vulnérabilité
    """
    try:
        # Elle se trouve dans containers > cna > descriptions > [0] > value
        description = data["containers"]["cna"]["descriptions"][0]["value"]
        return description
    except (KeyError, IndexError):
        return "Description non disponible"


def extraire_score_cvss(data):
    """
    Extrait le score CVSS d'un CVE
    
    Paramètre:
        data (dict): Données JSON retournées par l'API MITRE
    
    Retour:
        float or str: Score CVSS (0.0-10.0) ou "Non disponible"
    """
    cvss_score = "Non disponible"  
    
    try:
        metrics = data["containers"]["cna"].get("metrics", [])
        
        if metrics:
            if "cvssV3_1" in metrics[0]:
                cvss_score = metrics[0]["cvssV3_1"]["baseScore"]
            elif "cvssV3_0" in metrics[0]:
                cvss_score = metrics[0]["cvssV3_0"]["baseScore"]
    except (KeyError, IndexError):
        pass
    
    return cvss_score


def extraire_cwe(data):
    """
    Extrait le type CWE d'un CVE
    
    Paramètre:
        data (dict): Données JSON retournées par l'API MITRE
    
    Retour:
        tuple: (cwe_id, cwe_description)
    """
    # Le CWE identifie le type de faiblesse 
    cwe = "Non disponible"  
    cwe_desc = "Non disponible"  
    
    try:
        problemtype = data["containers"]["cna"].get("problemTypes", [])
        
        if problemtype and len(problemtype) > 0 and "descriptions" in problemtype[0]:
            cwe = problemtype[0]["descriptions"][0].get("cweId", "Non disponible")
            cwe_desc = problemtype[0]["descriptions"][0].get("description", "Non disponible")
    except (KeyError, IndexError):
        pass
    
    return cwe, cwe_desc


def extraire_produits_affectes(data):
    """
    Extrait la liste des produits affectés par un CVE
    
    Paramètre:
        data (dict): Données JSON retournées par l'API MITRE
    
    Retour:
        list: Liste de chaînes formatées "Vendor - Product (versions)"
    """
    affected_products = [] 
    
    try:
        affected = data["containers"]["cna"].get("affected", [])
        
        for product in affected:
            vendor = product.get("vendor", "Inconnu")  
            product_name = product.get("product", "Inconnu")  
            
            versions = [v["version"] for v in product.get("versions", []) 
                       if v.get("status") == "affected"]
            
            print(f"Éditeur : {vendor}, Produit : {product_name}, Versions : {', '.join(versions)}")
            
            affected_products.append(f"{vendor} - {product_name} ({', '.join(versions)})")
    except (KeyError, IndexError):
        pass
    
    return affected_products


def recuperer_score_epss(cve_id):
    """
    Récupère le score EPSS d'un CVE
    
    Paramètre:
        cve_id (str): Identifiant du CVE
    
    Retour:
        float or str: Score EPSS (0.0-1.0) ou "Non disponible"
    """
    # EPSS (Exploit Prediction Scoring System) prédit la probabilité d'exploitation
    epss_score = "Non disponible"  
    
    try:
        url_epss = f"{EPSS_API_URL}{cve_id}"
        
        response_epss = requests.get(url_epss)
        data_epss = response_epss.json()
        
        epss_data = data_epss.get("data", [])
        if epss_data:
            epss_score = float(epss_data[0]["epss"])
            print(f"Score EPSS : {epss_score:.4f} ({epss_score*100:.2f}% de probabilité)")
        else:
            print(f"Aucun score EPSS trouvé pour {cve_id}")
    except Exception as e:
        print(f"Erreur lors de la récupération EPSS pour {cve_id}: {str(e)}")
    
    return epss_score


def enrichir_cve(cve_id):
    """
    Enrichit un CVE avec toutes les données disponibles
    
    Paramètre:
        cve_id (str): Identifiant du CVE à enrichir
    
    Retour:
        dict: Dictionnaire contenant toutes les informations du CVE
    """
    print(f"\n--- Traitement de {cve_id} ---")
    
    try:
        data = recuperer_donnees_mitre(cve_id)
        
        description = extraire_description(data)
        cvss_score = extraire_score_cvss(data)
        cwe, cwe_desc = extraire_cwe(data)
        affected_products = extraire_produits_affectes(data)
        
        epss_score = recuperer_score_epss(cve_id)
        
        print(f"CVE : {cve_id}")
        print(f"Description : {description[:200]}...")  # Affiche les 200 premiers caractères
        print(f"Score CVSS : {cvss_score}")
        print(f"Type CWE : {cwe}")
        print(f"CWE Description : {cwe_desc}")
        
        cve_info = {
            "CVE_ID": cve_id,  
            "Description": description,  
            "CVSS_Score": cvss_score, 
            "EPSS_Score": epss_score,  
            "CWE_ID": cwe, 
            "CWE_Description": cwe_desc, 
            "Affected_Products": " | ".join(affected_products) if affected_products else "Non disponible", 
            "Date_Collecte": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        
        return cve_info
    
    except Exception as e:
        print(f"Erreur lors du traitement de {cve_id}: {str(e)}")
        
        return {
            "CVE_ID": cve_id,
            "Description": "Erreur de récupération",
            "CVSS_Score": "Non disponible",
            "EPSS_Score": "Non disponible",
            "CWE_ID": "Non disponible",
            "CWE_Description": "Non disponible",
            "Affected_Products": "Non disponible",
            "Date_Collecte": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }


def executer_etape_3(cve_list):
    """
    Fonction principale qui exécute l'étape 3 complète
    
    Paramètre:
        cve_list (list): Liste des identifiants CVE à enrichir
    
    Retour:
        list: Liste de dictionnaires contenant les informations de chaque CVE
    """
    print("\n" + "="*80)
    print("ÉTAPE 3 : Enrichissement des CVE avec les APIs MITRE et EPSS")
    print("="*80)
    
    all_cve_data = []
    
    for cve_id in cve_list:
        cve_info = enrichir_cve(cve_id)
        all_cve_data.append(cve_info)
    
    return all_cve_data


# Code exécuté si ce module est lancé directement (pour tests)
if __name__ == "__main__":
    print("Test du module enrichissement_cve.py")
    # Test avec un CVE d'exemple
    test_cve = ["CVE-2024-0001"]
    executer_etape_3(test_cve)
