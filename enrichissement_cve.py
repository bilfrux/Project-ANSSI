# ============================================================================
# MODULE : ENRICHISSEMENT DES CVE AVEC LES APIS MITRE ET EPSS
# ============================================================================
# Les valeurs absentes sont représentées par None (NaN dans le DataFrame) afin
# que les colonnes numériques restent numériques.

import re
from datetime import datetime

from config import MITRE_API_URL, EPSS_API_URL, TAILLE_LOT_EPSS, DOSSIER_CACHE
from reseau import recuperer_json, ErreurReseau

# Ordre de préférence des versions CVSS (la v3.x est la plus répandue et la plus comparable)
PRIORITE_CVSS = ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0")

# Valeurs considérées comme « non renseignées » dans les enregistrements CVE
VALEURS_VIDES = {"", "n/a", "unknown", "-", "*", "unspecified"}

CWE_REGEX = re.compile(r"CWE-\d+")

# Séparateur des valeurs multiples dans une cellule du CSV
SEPARATEUR = " | "


def est_vide(valeur):
    """Indique si une valeur texte est absente ou vaut n/a, unknown, etc."""
    return valeur is None or str(valeur).strip().lower() in VALEURS_VIDES


def conteneurs(data):
    """
    Retourne la liste des conteneurs d'un enregistrement CVE : le CNA d'abord
    (l'éditeur ou l'organisme qui a publié le CVE), puis les ADP (ex : CISA-ADP,
    qui ajoute souvent le CVSS et le CWE quand le CNA ne les fournit pas).
    """
    c = data.get("containers", {}) or {}
    return [c.get("cna", {}) or {}] + [a for a in (c.get("adp", []) or []) if isinstance(a, dict)]


def recuperer_donnees_mitre(cve_id):
    """
    Récupère l'enregistrement d'un CVE depuis l'API MITRE (avec cache local)

    Lève:
        ErreurReseau: si le CVE est introuvable ou l'API inaccessible
    """
    return recuperer_json(f"{MITRE_API_URL}{cve_id}", DOSSIER_CACHE / "mitre" / f"{cve_id}.json")


def extraire_description(data):
    """Description anglaise du CVE (ou la première disponible), None si absente."""
    descriptions = data.get("containers", {}).get("cna", {}).get("descriptions", []) or []
    for d in descriptions:
        if str(d.get("lang", "")).lower().startswith("en") and d.get("value"):
            return d["value"].strip()
    for d in descriptions:
        if d.get("value"):
            return d["value"].strip()
    return None


def extraire_score_cvss(data):
    """
    Extrait le score CVSS en cherchant dans le CNA puis dans les ADP

    Retour:
        tuple: (score: float | None, version: str | None)
    """
    for cle in PRIORITE_CVSS:
        for conteneur in conteneurs(data):
            for metrique in conteneur.get("metrics", []) or []:
                bloc = metrique.get(cle) if isinstance(metrique, dict) else None
                if isinstance(bloc, dict) and bloc.get("baseScore") is not None:
                    try:
                        score = float(bloc["baseScore"])
                    except (TypeError, ValueError):
                        continue
                    version = cle.replace("cvssV", "").replace("_", ".")
                    return score, version
    return None, None


def extraire_cwe(data):
    """
    Extrait le type CWE (CNA puis ADP). Si le champ cweId est absent, cherche
    un identifiant CWE-xxx dans le texte de la description.

    Retour:
        tuple: (cwe_id: str | None, cwe_description: str | None)
    """
    for conteneur in conteneurs(data):
        for problemtype in conteneur.get("problemTypes", []) or []:
            for d in problemtype.get("descriptions", []) or []:
                description = None if est_vide(d.get("description")) else d["description"].strip()
                cwe = d.get("cweId")
                if est_vide(cwe) and description:
                    trouve = CWE_REGEX.search(description)
                    cwe = trouve.group(0) if trouve else None
                if not est_vide(cwe):
                    return cwe, description
    return None, None


def formater_version(v):
    """
    Transforme une entrée « versions » de l'API en texte lisible.

    Exemples :
        {"version": "2.4.0", "lessThan": "2.4.62"} -> "2.4.0 à < 2.4.62"
        {"version": "0", "lessThanOrEqual": "5.1"}  -> "<= 5.1"
        {"version": "n/a"}                          -> None
    """
    version = str(v.get("version", "")).strip()
    borne, operateur = v.get("lessThan"), "<"
    if est_vide(borne):
        borne, operateur = v.get("lessThanOrEqual"), "<="

    sans_version = est_vide(version) or version == "0"
    if not est_vide(borne):
        return f"{operateur} {borne}" if sans_version else f"{version} à {operateur} {borne}"
    return None if sans_version else version


def extraire_produits_affectes(data):
    """
    Extrait les produits affectés (CNA, ou à défaut les ADP)

    Retour:
        list[dict]: [{"editeur": str, "produit": str, "versions": list[str]}, ...]
    """
    for conteneur in conteneurs(data):
        produits = []
        for p in conteneur.get("affected", []) or []:
            editeur, produit = p.get("vendor"), p.get("product")
            if est_vide(editeur) and est_vide(produit):
                continue
            versions = []
            for v in p.get("versions", []) or []:
                if v.get("status") == "affected":
                    texte = formater_version(v)
                    if texte and texte not in versions:
                        versions.append(texte)
            produits.append({
                "editeur": None if est_vide(editeur) else editeur.strip(),
                "produit": None if est_vide(produit) else produit.strip(),
                "versions": versions,
            })
        if produits:
            return produits
    return []


def joindre_uniques(valeurs):
    """Joint des valeurs uniques (ordre conservé) avec le séparateur ; None si vide."""
    uniques = list(dict.fromkeys(v for v in valeurs if v))
    return SEPARATEUR.join(uniques) if uniques else None


def resumer_produits(produits):
    """
    Construit les colonnes Editeur, Produit, Versions_Affectees et Produits_Affectes

    Les versions sont préfixées par le nom du produit (« HTTP Server < 2.4.62 »)
    pour qu'une version ait un sens hors de son contexte.
    """
    details = []
    for p in produits:
        nom = " - ".join(x for x in (p["editeur"], p["produit"]) if x)
        details.append(f"{nom} ({'; '.join(p['versions'])})" if p["versions"] else nom)

    return {
        "Editeur": joindre_uniques(p["editeur"] for p in produits),
        "Produit": joindre_uniques(p["produit"] for p in produits),
        "Versions_Affectees": joindre_uniques(
            f"{p['produit'] or p['editeur']} {v}" for p in produits for v in p["versions"]
        ),
        "Produits_Affectes": joindre_uniques(details),
    }


def enrichir_cve(cve_id):
    """
    Enrichit un CVE avec les données MITRE (description, CVSS, CWE, produits)

    Retour:
        dict: informations du CVE ; en cas d'erreur, les champs valent None et
              Statut_Enrichissement décrit l'erreur
    """
    info = {
        "CVE_ID": cve_id,
        "Description": None,
        "CVSS_Score": None,
        "CVSS_Version": None,
        "CWE_ID": None,
        "CWE_Description": None,
        "Editeur": None,
        "Produit": None,
        "Versions_Affectees": None,
        "Produits_Affectes": None,
        "Date_Publication_CVE": None,
        "Statut_Enrichissement": "OK",
    }

    try:
        data = recuperer_donnees_mitre(cve_id)
    except ErreurReseau as e:
        if e.code_http == 404:
            # CVE réservé mais pas encore publié : aucune donnée n'existe encore
            info["Statut_Enrichissement"] = "Non publié chez MITRE (404)"
        else:
            info["Statut_Enrichissement"] = f"Erreur MITRE : {e}"
        return info

    metadata = data.get("cveMetadata", {}) or {}
    if metadata.get("state") == "REJECTED":
        info["Statut_Enrichissement"] = "CVE rejeté"

    info["Description"] = extraire_description(data)
    info["CVSS_Score"], info["CVSS_Version"] = extraire_score_cvss(data)
    info["CWE_ID"], info["CWE_Description"] = extraire_cwe(data)
    info.update(resumer_produits(extraire_produits_affectes(data)))
    if metadata.get("datePublished"):
        info["Date_Publication_CVE"] = metadata["datePublished"][:10]

    return info


def recuperer_scores_epss(cve_ids):
    """
    Récupère les scores EPSS par lots (l'API accepte plusieurs CVE par appel)

    Retour:
        dict: {cve_id: (epss: float, percentile: float)}
    """
    scores = {}
    cve_ids = list(cve_ids)

    for debut in range(0, len(cve_ids), TAILLE_LOT_EPSS):
        lot = cve_ids[debut:debut + TAILLE_LOT_EPSS]
        try:
            data = recuperer_json(f"{EPSS_API_URL}{','.join(lot)}")
        except ErreurReseau as e:
            print(f"⚠ EPSS indisponible pour {len(lot)} CVE : {e}")
            continue

        for item in data.get("data", []) or []:
            try:
                scores[item["cve"]] = (float(item["epss"]), float(item["percentile"]))
            except (KeyError, TypeError, ValueError):
                continue

    return scores


def formater_score(valeur, format_texte="{:.1f}"):
    """Affiche un score ou « N/D » s'il est absent (pour la console)."""
    return format_texte.format(valeur) if valeur is not None else "N/D"


def executer_etape_3(cve_list):
    """
    Fonction principale qui exécute l'étape 3 complète

    Paramètre:
        cve_list (list[str]): identifiants CVE à enrichir

    Retour:
        dict: {cve_id: dict d'informations (MITRE + EPSS)}
    """
    print("\n" + "=" * 80)
    print("ÉTAPE 3 : Enrichissement des CVE avec les APIs MITRE et EPSS")
    print("=" * 80)

    print(f"\nRécupération des scores EPSS ({len(cve_list)} CVE, lots de {TAILLE_LOT_EPSS})...")
    scores_epss = recuperer_scores_epss(cve_list)
    print(f"{len(scores_epss)} scores EPSS obtenus")

    date_collecte = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    infos = {}

    print(f"\nRécupération des données MITRE...")
    for i, cve_id in enumerate(cve_list, 1):
        info = enrichir_cve(cve_id)
        info["EPSS_Score"], info["EPSS_Percentile"] = scores_epss.get(cve_id, (None, None))
        info["Date_Collecte"] = date_collecte
        infos[cve_id] = info

        statut = "" if info["Statut_Enrichissement"] == "OK" else f"  ⚠ {info['Statut_Enrichissement']}"
        print(f"[{i}/{len(cve_list)}] {cve_id:<18} "
              f"CVSS {formater_score(info['CVSS_Score']):>4}  "
              f"EPSS {formater_score(info['EPSS_Score'], '{:.4f}'):>6}  "
              f"{info['CWE_ID'] or 'CWE N/D':<9} {info['Editeur'] or ''}{statut}")

    nb_cvss = sum(1 for i in infos.values() if i["CVSS_Score"] is not None)
    nb_cwe = sum(1 for i in infos.values() if i["CWE_ID"] is not None)
    print(f"\nCVSS trouvés : {nb_cvss}/{len(infos)} — CWE trouvés : {nb_cwe}/{len(infos)}")

    return infos


# Code exécuté si ce module est lancé directement (pour tests)
if __name__ == "__main__":
    # Exemples du sujet
    resultats = executer_etape_3(["CVE-2023-24488", "CVE-2023-46805"])
    for info in resultats.values():
        print(info)
