#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# ============================================================================
# SCRIPT PRINCIPAL : Analyse et Surveillance des Vulnérabilités CVE
# ============================================================================
# Orchestre les 6 étapes du projet. Exemples :
#   python main.py                      # exécution complète
#   python main.py --sans-email         # sans envoi d'email (aperçu HTML généré)
#   python main.py --limite 5           # test rapide sur 5 bulletins
#   python main.py --afficher           # ouvre aussi les graphiques à l'écran

import argparse
import sys

import reseau
from collecte_rss import executer_etape_1
from extraction_cve import executer_etape_2
from enrichissement_cve import executer_etape_3
from consolidation import executer_etape_4
from visualisation import executer_etape_5
from alertes_email import executer_etape_6
from config import DELAI_REQUETES


def lire_arguments(arguments=None):
    """Définit et lit les options de la ligne de commande."""
    parser = argparse.ArgumentParser(
        description="Collecte, enrichit et analyse les CVE des avis et alertes du CERT-FR.")
    parser.add_argument("--sans-email", action="store_true",
                        help="ne pas envoyer d'email (l'aperçu HTML est tout de même généré)")
    parser.add_argument("--limite", type=int, metavar="N",
                        help="n'analyser que les N premiers bulletins (test rapide)")
    parser.add_argument("--afficher", action="store_true",
                        help="afficher les graphiques à l'écran à la fin de l'étape 5")
    parser.add_argument("--delai", type=float, default=DELAI_REQUETES, metavar="SECONDES",
                        help=f"délai minimum entre deux requêtes (défaut : {DELAI_REQUETES} s)")
    parser.add_argument("--sans-cache", action="store_true",
                        help="ignorer le cache local et tout retélécharger")
    return parser.parse_args(arguments)


def afficher_titre():
    """Affiche le bandeau de titre du programme."""
    print("\n" + "=" * 80)
    print(" " * 15 + "ANALYSE ET SURVEILLANCE DES VULNÉRABILITÉS CVE")
    print(" " * 25 + "CERT-FR - Système Automatisé")
    print("=" * 80)


def afficher_rapport_final(df_cve, nb_cve_critiques, chemin_csv, dossier_graphiques):
    """Affiche le récapitulatif de l'exécution."""
    print("\n" + "=" * 80)
    print("RAPPORT FINAL")
    print("=" * 80)
    print(f"✓ Bulletins analysés : {df_cve['ID_ANSSI'].nunique()}")
    print(f"✓ CVE uniques analysés : {df_cve['CVE_ID'].nunique()} ({len(df_cve)} lignes bulletin × CVE)")
    print(f"✓ CVE critiques détectés : {nb_cve_critiques}")
    print(f"✓ Données sauvegardées dans : {chemin_csv}")
    print(f"✓ Graphiques sauvegardés dans : {dossier_graphiques}")
    print("\nAnalyse terminée avec succès !")
    print("=" * 80 + "\n")


def main(arguments=None):
    """
    Exécute séquentiellement les 6 étapes en transmettant les données de l'une à l'autre

    Retour:
        int: code de sortie (0 = succès)
    """
    options = lire_arguments(arguments)
    reseau.definir_delai(options.delai)
    reseau.definir_lecture_cache(not options.sans_cache)

    try:
        afficher_titre()

        bulletins = executer_etape_1()
        if options.limite:
            bulletins = bulletins[:options.limite]
            print(f"\n(Mode test : limité aux {len(bulletins)} premiers bulletins)")

        resultats_extraction = executer_etape_2(bulletins)
        if not resultats_extraction["tous_cves"]:
            print("\nAucun CVE trouvé dans les bulletins : fin du programme.")
            return 0

        infos_cve = executer_etape_3(resultats_extraction["tous_cves"])

        df_cve, chemin_csv = executer_etape_4(resultats_extraction["bulletins"], infos_cve)

        dossier_graphiques = executer_etape_5(df_cve, afficher=options.afficher)

        nb_critiques = executer_etape_6(df_cve, envoyer=not options.sans_email)

        afficher_rapport_final(df_cve, nb_critiques, chemin_csv, dossier_graphiques)
        return 0

    except KeyboardInterrupt:
        print("\n\n⚠ Programme interrompu par l'utilisateur.")
        print("Aucun CSV n'a été produit pour cette exécution ; les réponses déjà")
        print("téléchargées sont en cache et accéléreront la prochaine exécution.")
        return 130

    except Exception as e:
        print("\n\n❌ ERREUR CRITIQUE")
        print("=" * 80)
        print(f"Une erreur inattendue s'est produite : {e}")
        print("\nVeuillez vérifier :")
        print("  - Votre connexion Internet")
        print("  - La disponibilité des APIs (CERT-FR, MITRE, EPSS)")
        print("  - Les paramètres de configuration dans config.py")
        print("=" * 80)
        raise


if __name__ == "__main__":
    sys.exit(main())
