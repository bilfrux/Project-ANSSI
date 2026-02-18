# ============================================================================
# MODULE : EXTRACTION DES CVE DEPUIS UNE ALERTE CERT-FR
# ============================================================================

import requests  
import re  
from config import CVE_PATTERN  


def recuperer_alerte_json(url):
    """
    Récupère les données JSON d'une alerte CERT-FR
    
    Paramètre:
        url (str): URL de l'API JSON de l'alerte CERT-FR
    
    Retour:
        dict: Dictionnaire Python contenant les données de l'alerte
    """
    response = requests.get(url)
    data = response.json()
    
    return data


def extraire_cve_directs(data):
    """
    Extrait les CVE directement depuis la clé "cves" du JSON
    
    Paramètre:
        data (dict): Dictionnaire contenant les données de l'alerte
    
    Retour:
        list: Liste des CVE référencés (dictionnaires avec "name" et "url")
    """
    ref_cves = list(data.get("cves", []))
    
    return ref_cves


def extraire_cve_regex(data, pattern=CVE_PATTERN):
    """
    Extrait les CVE en utilisant une expression régulière
    
    Paramètres:
        data (dict): Dictionnaire contenant les données de l'alerte
        pattern (str): Expression régulière pour identifier les CVE
    
    Retour:
        list: Liste des identifiants CVE uniques trouvés
    """
    cve_list = list(set(re.findall(pattern, str(data))))
    cve_list.sort()
    
    return cve_list


def afficher_cve_extraits(ref_cves, cve_list, url):
    """
    Affiche les CVE extraits de manière formatée
    
    Paramètres:
        ref_cves (list): CVE référencés directement
        cve_list (list): CVE extraits par regex
        url (str): URL de l'alerte/avis analysé
    """
    print("\n" + "-"*80)
    print(f"Analyse de : {url}")
    print("-"*80)
    
    print(f"CVE référencés dans l'alerte : {len(ref_cves)} CVE trouvés")
    if ref_cves:
        print("Liste des CVE :", ref_cves)
    
    print(f"\nCVE extraits par regex : {len(cve_list)} CVE uniques")
    if cve_list:
        print("Liste des CVE :", cve_list)


def extraire_cve_depuis_flux_rss(url):
    """
    Fonction principale qui exécute l'étape 2 complète
    
    Paramètre:
        url (str): URL de l'alerte à analyser
    
    Retour:
        tuple: (data, ref_cves, cve_list)
            - data: Dictionnaire JSON de l'alerte
            - ref_cves: CVE référencés directement
            - cve_list: CVE extraits par regex
    """
    try:
        data = recuperer_alerte_json(url)
        
        ref_cves = extraire_cve_directs(data)
        cve_list = extraire_cve_regex(data)
        
        afficher_cve_extraits(ref_cves, cve_list, url)
        
        return data, ref_cves, cve_list
    
    except Exception as e:
        print(f"Erreur lors de l'analyse de {url}: {e}")
        return None, [], []


def executer_etape_2(flux_data):
    """
    Extrait les CVE depuis toutes les entrées du flux RSS
    
    Paramètre:
        flux_data (dict ou list): Données du flux RSS (dict avec 'toutes_entrees' ou liste d'entrées)
    
    Retour:
        dict: Dictionnaire contenant :
            - 'resultats': liste de tuples (url, data, ref_cves, cve_list)
            - 'tous_cves': ensemble de tous les CVE uniques trouvés
            - 'nb_alertes_analysees': nombre d'alertes analysées
    """
    print("\n" + "="*80)
    print("ÉTAPE 2 : Extraction des CVE depuis toutes les alertes CERT-FR")
    print("="*80)
    
    if isinstance(flux_data, dict):
        entrees = flux_data.get('toutes_entrees', [])
    else:
        entrees = flux_data
    
    resultats = []
    tous_cves = set()
    nb_alertes_analysees = 0
    
    for entry in entrees:
        url_html = entry.link
        
        if '/avis/' in url_html:
            url_json = url_html.rstrip('/') + '/json/'
        elif '/alerte/' in url_html:
            url_json = url_html.rstrip('/') + '/json/'
        else:
            print(f"Format d'URL non reconnu : {url_html}")
            continue
        
        data, ref_cves, cve_list = extraire_cve_depuis_flux_rss(url_json)
        
        if data:
            nb_alertes_analysees += 1
            resultats.append((url_json, data, ref_cves, cve_list))
            
            tous_cves.update(cve_list)
    
    print("\n" + "="*80)
    print(f"RÉSUMÉ DE L'EXTRACTION")
    print("="*80)
    print(f"Alertes analysées : {nb_alertes_analysees}")
    print(f"CVE uniques trouvés : {len(tous_cves)}")
    print(f"Liste des CVE : {sorted(list(tous_cves))}")
    
    return {
        'resultats': resultats,
        'tous_cves': tous_cves,
        'nb_alertes_analysees': nb_alertes_analysees
    }


# Code exécuté si ce module est lancé directement (pour tests)
if __name__ == "__main__":
    print("Test du module extraction_cve.py")
    # Pour tester, utiliser une URL spécifique :
    # executer_etape_2("https://www.cert.ssi.gouv.fr/alerte/CERTFR-2024-ALE-001/json/")
    print("Pour tester l'extraction complète, utilisez : python test_extraction_complete.py")
