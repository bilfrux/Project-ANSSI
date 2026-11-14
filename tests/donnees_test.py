# Petit jeu de données réutilisé par plusieurs tests

from consolidation import creer_dataframe


def bulletins_exemple():
    return [
        {"ID_ANSSI": "CERTFR-2025-ALE-001", "Titre_Bulletin": "Vulnérabilité Ivanti", "Type_Bulletin": "Alerte",
         "Date_Bulletin": "2025-01-10", "Lien_Bulletin": "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2025-ALE-001/",
         "CVE": ["CVE-1", "CVE-2"]},
        {"ID_ANSSI": "CERTFR-2025-AVI-002", "Titre_Bulletin": "Vulnérabilités Apache", "Type_Bulletin": "Avis",
         "Date_Bulletin": "2025-01-12", "Lien_Bulletin": "https://www.cert.ssi.gouv.fr/avis/CERTFR-2025-AVI-002/",
         "CVE": ["CVE-2", "CVE-3", "CVE-4"]},
    ]


def infos_exemple():
    def info(cve, cvss, epss, cwe, editeur, produit, description="desc"):
        return {"CVE_ID": cve, "Description": description, "CVSS_Score": cvss, "CVSS_Version": "3.1",
                "CWE_ID": cwe, "CWE_Description": cwe, "EPSS_Score": epss, "EPSS_Percentile": 0.5,
                "Editeur": editeur, "Produit": produit, "Versions_Affectees": f"{produit} 1.0",
                "Produits_Affectes": f"{editeur} - {produit} (1.0)", "Date_Publication_CVE": "2025-01-01",
                "Statut_Enrichissement": "OK", "Date_Collecte": "2025-01-13 10:00:00"}

    return {
        "CVE-1": info("CVE-1", 9.8, 0.95, "CWE-287", "Ivanti", "Connect Secure",
                      description="<script>alert(1)</script> bypass"),
        "CVE-2": info("CVE-2", 7.5, 0.01, "CWE-79", "Apache", "HTTP Server"),
        "CVE-3": info("CVE-3", 5.0, 0.30, "CWE-79", "Apache", "Tomcat"),
        "CVE-4": info("CVE-4", None, None, None, None, None),
    }


def dataframe_exemple():
    return creer_dataframe(bulletins_exemple(), infos_exemple())
