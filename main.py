#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# ============================================================================
# SCRIPT PRINCIPAL : Analyse et Surveillance des Vulnérabilités CVE
# ============================================================================
# Ce script orchestre toutes les étapes du projet en important les modules


from collecte_rss import executer_etape_1
from extraction_cve import executer_etape_2
from enrichissement_cve import executer_etape_3
from consolidation import executer_etape_4
from visualisation import executer_etape_5
from alertes_email import executer_etape_6


def afficher_titre():
    """
    Affiche le titre du programme de manière visuelle
    
    Fonctionnement:
        Affiche un bandeau avec le titre et la description du projet
    """
    print("\n" + "="*80)
    print(" " * 15 + "ANALYSE ET SURVEILLANCE DES VULNÉRABILITÉS CVE")
    print(" " * 25 + "CERT-FR - Système Automatisé")
    print("="*80)


def afficher_rapport_final(nb_cve_total, nb_cve_critiques, csv_file, graph_file):
    """
    Affiche un rapport final récapitulatif de l'analyse
    
    Paramètres:
        nb_cve_total (int): Nombre total de CVE analysés
        nb_cve_critiques (int): Nombre de CVE critiques détectés
        csv_file (str): Nom du fichier CSV généré
        graph_file (str): Nom du fichier graphique généré
    
    Fonctionnement:
        Affiche un résumé structuré de tous les résultats
    """
    print("\n" + "="*80)
    print("RAPPORT FINAL")
    print("="*80)
    print(f"✓ Total de CVE analysés : {nb_cve_total}")
    print(f"✓ CVE critiques détectés : {nb_cve_critiques}")
    print(f"✓ Données sauvegardées dans : {csv_file}")
    print(f"✓ Graphiques sauvegardés dans : {graph_file}")
    print("\nAnalyse terminée avec succès !")
    print("="*80 + "\n")


def main():
    """
    Fonction principale qui orchestre toutes les étapes du projet
    
    Fonctionnement:
        1. Affiche le titre
        2. Exécute séquentiellement chaque étape
        3. Passe les données d'une étape à l'autre
        4. Affiche le rapport final
        5. Gère les erreurs globales
    
    Étapes exécutées :
        Étape 1 : Récupération des flux RSS CERT-FR (avis + alertes)
        Étape 2 : Extraction des CVE depuis tous les liens trouvés
        Étape 3 : Enrichissement des CVE (MITRE + EPSS)
        Étape 4 : Consolidation dans un DataFrame
        Étape 5 : Génération des visualisations
        Étape 6 : Envoi des alertes email
    """
    try:
        afficher_titre()
        
        flux_data = executer_etape_1()
        
        resultats_extraction = executer_etape_2(flux_data)
        cve_list = sorted(list(resultats_extraction['tous_cves']))
        
        all_cve_data = executer_etape_3(cve_list)
        
        df_cve, csv_filename = executer_etape_4(all_cve_data)
        
        graph_filename = executer_etape_5(df_cve)
        
        nb_critiques = executer_etape_6(df_cve)
        
        afficher_rapport_final(
            nb_cve_total=len(df_cve),
            nb_cve_critiques=nb_critiques,
            csv_file=csv_filename,
            graph_file=graph_filename
        )
        
    except KeyboardInterrupt:
        # Si l'utilisateur interrompt le programme (Ctrl+C)
        print("\n\n⚠️  Programme interrompu par l'utilisateur")
        print("Les données partiellement collectées ont été sauvegardées.")
        
    except Exception as e:
        # En cas d'erreur critique non gérée
        print("\n\n❌ ERREUR CRITIQUE")
        print("="*80)
        print(f"Une erreur inattendue s'est produite : {str(e)}")
        print("\nVeuillez vérifier :")
        print("  - Votre connexion Internet")
        print("  - La disponibilité des APIs (CERT-FR, MITRE, EPSS)")
        print("  - Les paramètres de configuration dans config.py")
        print("="*80)
        
        # Propage l'exception pour le debugging
        raise


# Point d'entrée du programme
# Ce bloc s'exécute uniquement si le script est lancé directement
# (pas s'il est importé comme module)
if __name__ == "__main__":
    main()
