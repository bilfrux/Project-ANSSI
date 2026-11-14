from collecte_rss import identifiant_bulletin, type_bulletin
from extraction_cve import (extraire_cve_bulletin, extraire_cve_directs,
                            extraire_cve_regex, url_json_bulletin)

BULLETIN = {
    "reference": "CERTFR-2024-ALE-001",
    "cves": [{"name": "CVE-2023-46805", "url": "https://..."}, {"name": "CVE-2024-21887", "url": "..."}],
    "content": "Voir aussi CVE-2024-21888 et CVE-2023-46805 (doublon).",
}


def test_url_json_bulletin():
    assert url_json_bulletin("https://www.cert.ssi.gouv.fr/avis/CERTFR-2025-AVI-0001/") == \
        "https://www.cert.ssi.gouv.fr/avis/CERTFR-2025-AVI-0001/json/"


def test_identifiant_et_type():
    lien = "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2024-ALE-001/"
    assert identifiant_bulletin(lien) == "CERTFR-2024-ALE-001"
    assert type_bulletin(lien) == "Alerte"
    assert type_bulletin("https://www.cert.ssi.gouv.fr/avis/CERTFR-2025-AVI-0001/") == "Avis"


def test_extraire_cve_directs():
    assert extraire_cve_directs(BULLETIN) == ["CVE-2023-46805", "CVE-2024-21887"]
    assert extraire_cve_directs({}) == []


def test_extraire_cve_regex_sans_doublon():
    assert extraire_cve_regex(BULLETIN) == ["CVE-2023-46805", "CVE-2024-21887", "CVE-2024-21888"]


def test_extraire_cve_bulletin_union():
    assert extraire_cve_bulletin(BULLETIN) == ["CVE-2023-46805", "CVE-2024-21887", "CVE-2024-21888"]
