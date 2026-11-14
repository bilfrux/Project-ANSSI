# ============================================================================
# MODULE : EXTRACTION DES CVE DEPUIS LES BULLETINS CERT-FR
# ============================================================================

import re

from config import CVE_PATTERN, DOSSIER_CACHE
from reseau import recuperer_json, ErreurReseau


def url_json_bulletin(lien):
    """Construit l'URL JSON d'un bulletin à partir de son lien HTML (ajout de /json/)."""
    return lien.rstrip("/") + "/json/"


def recuperer_alerte_json(url, identifiant=None):
    """
    Récupère les données JSON d'un avis ou d'une alerte CERT-FR

    Paramètres:
        url (str): URL JSON du bulletin
        identifiant (str | None): identifiant ANSSI, utilisé pour nommer le fichier de cache

    Retour:
        dict: données du bulletin

    Lève:
        ErreurReseau: si le bulletin est inaccessible
    """
    fichier_cache = DOSSIER_CACHE / "bulletins" / f"{identifiant}.json" if identifiant else None
    return recuperer_json(url, fichier_cache)


def extraire_cve_directs(data):
    """
    Extrait les CVE listés dans la clé "cves" du JSON

    Retour:
        list[str]: identifiants CVE (la clé contient des dictionnaires {"name", "url"})
    """
    return [c["name"] for c in data.get("cves", []) or [] if isinstance(c, dict) and c.get("name")]


def extraire_cve_regex(data, pattern=CVE_PATTERN):
    """
    Extrait les CVE mentionnés n'importe où dans le bulletin à l'aide d'une regex

    Retour:
        list[str]: identifiants CVE uniques triés
    """
    return sorted(set(re.findall(pattern, str(data))))


def extraire_cve_bulletin(data):
    """Union des CVE de la clé "cves" et de ceux trouvés par la regex, sans doublon."""
    return sorted(set(extraire_cve_directs(data)) | set(extraire_cve_regex(data)))


def executer_etape_2(bulletins):
    """
    Extrait les CVE de chaque bulletin

    Paramètre:
        bulletins (list[dict]): bulletins produits par l'étape 1

    Retour:
        dict:
            - 'bulletins' : bulletins enrichis d'une clé "CVE" (liste des CVE du bulletin)
            - 'tous_cves' : liste triée des CVE uniques
            - 'nb_bulletins_analyses' : nombre de bulletins lus avec succès
    """
    print("\n" + "=" * 80)
    print("ÉTAPE 2 : Extraction des CVE depuis les bulletins CERT-FR")
    print("=" * 80)

    resultats = []
    tous_cves = set()
    nb_ok = 0

    for i, bulletin in enumerate(bulletins, 1):
        url_json = url_json_bulletin(bulletin["Lien_Bulletin"])
        try:
            data = recuperer_alerte_json(url_json, bulletin["ID_ANSSI"])
        except ErreurReseau as e:
            print(f"[{i}/{len(bulletins)}] ⚠ {bulletin['ID_ANSSI']} ignoré : {e}")
            continue

        cves = extraire_cve_bulletin(data)
        nb_ok += 1
        tous_cves.update(cves)
        resultats.append({**bulletin, "CVE": cves})
        print(f"[{i}/{len(bulletins)}] {bulletin['ID_ANSSI']:<24} {len(cves):>4} CVE")

    print("\n" + "=" * 80)
    print("RÉSUMÉ DE L'EXTRACTION")
    print("=" * 80)
    print(f"Bulletins analysés : {nb_ok}/{len(bulletins)}")
    print(f"CVE uniques trouvés : {len(tous_cves)}")

    return {
        "bulletins": resultats,
        "tous_cves": sorted(tous_cves),
        "nb_bulletins_analyses": nb_ok,
    }


# Code exécuté si ce module est lancé directement (pour tests)
if __name__ == "__main__":
    # Exemple du sujet : une alerte connue
    url = "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2024-ALE-001/json/"
    data = recuperer_alerte_json(url, "CERTFR-2024-ALE-001")
    print("CVE référencés dans la clé 'cves' :", extraire_cve_directs(data))
    print("CVE trouvés par regex :", extraire_cve_regex(data))
