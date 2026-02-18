# ============================================================================
# MODULE : COLLECTE DU FLUX RSS DU CERT-FR
# ==================================e==========================================

import feedparser  
from config import RSS_CERT_FR_URL, RSS_CERT_FR_ALERTES_URL 


def recuperer_flux_rss(url=RSS_CERT_FR_URL):
    """
    Récupère et parse le flux RSS du CERT-FR
    
    Paramètre:
        url (str): URL du flux RSS à parser
    
    Retour:
        rss_feed (feedparser.FeedParserDict): Le flux RSS analysé.
    
    """
    rss_feed = feedparser.parse(url)
    return rss_feed


def afficher_flux_rss(rss_feed):
    """
    Affiche les informations du flux RSS
    
    Paramètres:
        rss_feed: Objet feedparser contenant le flux RSS
    """
    print(f"Nombre d'entrées trouvées : {len(rss_feed.entries)}\n")
    
    for entry in rss_feed.entries:
        print("Titre :", entry.title)  
        print("Description:", entry.description)  
        print("Lien :", entry.link)  
        print("Date :", entry.published) 
        print("-" * 80)


def executer_etape_1():
    """
    Fonction principale qui exécute l'étape 1 complète
    
    Retour:
        dict: Dictionnaire contenant les flux RSS des avis et alertes
    """
    print("\n" + "="*80)
    print("ÉTAPE 1 : Récupération des flux RSS du CERT-FR")
    print("="*80)
    
    rss_avis = recuperer_flux_rss(RSS_CERT_FR_URL)
    afficher_flux_rss(rss_avis)
    
    rss_alertes = recuperer_flux_rss(RSS_CERT_FR_ALERTES_URL)
    afficher_flux_rss(rss_alertes)
    
    toutes_entrees = list(rss_avis.entries) + list(rss_alertes.entries)
    
    print("\n" + "="*80)
    print(f"TOTAL : {len(toutes_entrees)} entrées (avis + alertes)")
    print("="*80)
    
    return {
        'avis': rss_avis,
        'alertes': rss_alertes,
        'toutes_entrees': toutes_entrees
    }


# Code exécuté si ce module est lancé directement (pour tests)
if __name__ == "__main__":
    print("Test du module collecte_rss.py")
    executer_etape_1()
