# ============================================================================
# MODULE : COLLECTE DES FLUX RSS DU CERT-FR (AVIS + ALERTES)
# ============================================================================

import time

import feedparser

from config import RSS_CERT_FR_URL, RSS_CERT_FR_ALERTES_URL
from reseau import telecharger, ErreurReseau


def recuperer_flux_rss(url=RSS_CERT_FR_URL):
    """
    Télécharge et analyse un flux RSS du CERT-FR

    Paramètre:
        url (str): URL du flux RSS

    Retour:
        feedparser.FeedParserDict: le flux RSS analysé

    Lève:
        ErreurReseau: si le flux est inaccessible ou illisible
    """
    # Le téléchargement passe par requests (timeout + délai) puis feedparser analyse le contenu
    reponse = telecharger(url)
    rss_feed = feedparser.parse(reponse.content)

    if rss_feed.bozo and not rss_feed.entries:
        raise ErreurReseau(f"flux RSS illisible : {url} ({rss_feed.get('bozo_exception')})")

    return rss_feed


def type_bulletin(lien):
    """Retourne 'Alerte' ou 'Avis' selon l'URL du bulletin."""
    return "Alerte" if "/alerte/" in lien else "Avis"


def identifiant_bulletin(lien):
    """Extrait l'identifiant ANSSI (ex : CERTFR-2025-AVI-0001) depuis l'URL du bulletin."""
    return lien.rstrip("/").split("/")[-1]


def date_bulletin(entry):
    """Retourne la date de publication d'une entrée RSS au format AAAA-MM-JJ (ou None)."""
    date_struct = entry.get("published_parsed")
    return time.strftime("%Y-%m-%d", date_struct) if date_struct else None


def entree_vers_bulletin(entry):
    """
    Convertit une entrée RSS en dictionnaire décrivant le bulletin

    Retour:
        dict: ID_ANSSI, Titre_Bulletin, Type_Bulletin, Date_Bulletin, Lien_Bulletin, Resume_Bulletin
    """
    lien = entry.get("link", "")
    return {
        "ID_ANSSI": identifiant_bulletin(lien),
        "Titre_Bulletin": entry.get("title", "").strip(),
        "Type_Bulletin": type_bulletin(lien),
        "Date_Bulletin": date_bulletin(entry),
        "Lien_Bulletin": lien,
        "Resume_Bulletin": entry.get("description", "").strip(),
    }


def afficher_bulletins(nom_flux, bulletins):
    """Affiche une ligne par bulletin : type, date, identifiant et titre."""
    print(f"\n{nom_flux} : {len(bulletins)} bulletins")
    print("-" * 80)
    for b in bulletins:
        print(f"[{b['Type_Bulletin']:<6}] {b['Date_Bulletin']}  {b['ID_ANSSI']:<24} {b['Titre_Bulletin']}")


def executer_etape_1():
    """
    Fonction principale qui exécute l'étape 1 complète

    Retour:
        list[dict]: bulletins (avis puis alertes), sans doublon

    Lève:
        RuntimeError: si aucun des deux flux n'a pu être récupéré
    """
    print("\n" + "=" * 80)
    print("ÉTAPE 1 : Récupération des flux RSS du CERT-FR")
    print("=" * 80)

    bulletins = []
    liens_vus = set()

    for nom_flux, url in (("Avis de sécurité", RSS_CERT_FR_URL), ("Alertes", RSS_CERT_FR_ALERTES_URL)):
        try:
            rss_feed = recuperer_flux_rss(url)
        except ErreurReseau as e:
            print(f"⚠ Flux « {nom_flux} » indisponible : {e}")
            continue

        lot = []
        for entry in rss_feed.entries:
            bulletin = entree_vers_bulletin(entry)
            if bulletin["Lien_Bulletin"] and bulletin["Lien_Bulletin"] not in liens_vus:
                liens_vus.add(bulletin["Lien_Bulletin"])
                lot.append(bulletin)

        afficher_bulletins(nom_flux, lot)
        bulletins.extend(lot)

    if not bulletins:
        raise RuntimeError("Aucun bulletin récupéré : vérifiez votre connexion Internet.")

    print("\n" + "=" * 80)
    print(f"TOTAL : {len(bulletins)} bulletins (avis + alertes)")
    print("=" * 80)

    return bulletins


# Code exécuté si ce module est lancé directement (pour tests)
if __name__ == "__main__":
    executer_etape_1()
