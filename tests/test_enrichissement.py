from enrichissement_cve import (extraire_cwe, extraire_description, extraire_produits_affectes,
                                extraire_score_cvss, formater_version, resumer_produits)


def enregistrement(cna=None, adp=None):
    return {"containers": {"cna": cna or {}, "adp": adp or []}}


def test_cvss_v3_1_dans_le_cna():
    data = enregistrement(cna={"metrics": [{"cvssV3_1": {"baseScore": 9.8}}]})
    assert extraire_score_cvss(data) == (9.8, "3.1")


def test_cvss_dans_un_metrique_autre_que_le_premier():
    data = enregistrement(cna={"metrics": [{"other": {}}, {"cvssV3_0": {"baseScore": 7.5}}]})
    assert extraire_score_cvss(data) == (7.5, "3.0")


def test_cvss_fourni_seulement_par_l_adp_cisa():
    data = enregistrement(adp=[{"metrics": [{"cvssV3_1": {"baseScore": 7.8}}]}])
    assert extraire_score_cvss(data) == (7.8, "3.1")


def test_cvss_v4_si_pas_de_v3():
    data = enregistrement(cna={"metrics": [{"cvssV4_0": {"baseScore": 8.7}}]})
    assert extraire_score_cvss(data) == (8.7, "4.0")


def test_cvss_absent():
    assert extraire_score_cvss(enregistrement()) == (None, None)


def test_cwe_cna_na_puis_adp():
    data = enregistrement(
        cna={"problemTypes": [{"descriptions": [{"description": "n/a"}]}]},
        adp=[{"problemTypes": [{"descriptions": [{"cweId": "CWE-77", "description": "CWE-77 Command Injection"}]}]}],
    )
    assert extraire_cwe(data) == ("CWE-77", "CWE-77 Command Injection")


def test_cwe_trouve_dans_le_texte():
    data = enregistrement(cna={"problemTypes": [{"descriptions": [{"description": "CWE-79: XSS"}]}]})
    assert extraire_cwe(data) == ("CWE-79", "CWE-79: XSS")


def test_description_anglaise_prioritaire():
    data = enregistrement(cna={"descriptions": [{"lang": "fr", "value": "Bonjour"}, {"lang": "en", "value": "Hello"}]})
    assert extraire_description(data) == "Hello"
    assert extraire_description(enregistrement()) is None


def test_formater_version():
    assert formater_version({"version": "2.4.0", "lessThan": "2.4.62"}) == "2.4.0 à < 2.4.62"
    assert formater_version({"version": "0", "lessThanOrEqual": "5.1"}) == "<= 5.1"
    assert formater_version({"version": "n/a"}) is None
    assert formater_version({"version": "1.2.3"}) == "1.2.3"


def test_produits_ignore_na_et_utilise_adp():
    data = enregistrement(
        cna={"affected": [{"vendor": "n/a", "product": "n/a", "versions": [{"version": "n/a", "status": "affected"}]}]},
        adp=[{"affected": [{"vendor": "Apache", "product": "HTTP Server",
                            "versions": [{"version": "2.4.0", "lessThan": "2.4.62", "status": "affected"},
                                         {"version": "2.4.62", "status": "unaffected"}]}]}],
    )
    produits = extraire_produits_affectes(data)
    assert produits == [{"editeur": "Apache", "produit": "HTTP Server", "versions": ["2.4.0 à < 2.4.62"]}]

    resume = resumer_produits(produits)
    assert resume["Editeur"] == "Apache"
    assert resume["Versions_Affectees"] == "HTTP Server 2.4.0 à < 2.4.62"
    assert resume["Produits_Affectes"] == "Apache - HTTP Server (2.4.0 à < 2.4.62)"


def test_resume_vide():
    assert resumer_produits([]) == {"Editeur": None, "Produit": None,
                                    "Versions_Affectees": None, "Produits_Affectes": None}
