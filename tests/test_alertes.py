import alertes_email
from alertes_email import (filtrer_pour_abonne, generer_bloc_cve, generer_email_alerte,
                           identifier_cve_critiques)
from donnees_test import dataframe_exemple


def test_critere_ou():
    critiques = identifier_cve_critiques(dataframe_exemple(), critere="OU")
    # CVE-1 (CVSS 9.8), CVE-2 (CVSS 7.5), CVE-3 (EPSS 0.30) ; tri par CVSS décroissant
    assert critiques["CVE_ID"].tolist() == ["CVE-1", "CVE-2", "CVE-3"]


def test_critere_et():
    critiques = identifier_cve_critiques(dataframe_exemple(), critere="ET")
    assert critiques["CVE_ID"].tolist() == ["CVE-1"]


def test_cve_regroupe_avec_ses_bulletins():
    critiques = identifier_cve_critiques(dataframe_exemple(), critere="OU")
    cve2 = critiques.set_index("CVE_ID").loc["CVE-2"]
    assert [b[0] for b in cve2["Bulletins"]] == ["CERTFR-2025-ALE-001", "CERTFR-2025-AVI-002"]
    assert cve2["Types_Bulletin"] == "Alerte, Avis"


def test_filtrage_par_abonne():
    critiques = identifier_cve_critiques(dataframe_exemple(), critere="OU")
    assert len(filtrer_pour_abonne(critiques, {"editeurs": [], "produits": []})) == 3
    assert filtrer_pour_abonne(critiques, {"editeurs": ["ivanti"]})["CVE_ID"].tolist() == ["CVE-1"]
    assert filtrer_pour_abonne(critiques, {"produits": ["tomcat"]})["CVE_ID"].tolist() == ["CVE-3"]
    assert filtrer_pour_abonne(critiques, {"editeurs": ["Cisco"]}).empty


def test_html_echappe():
    critiques = identifier_cve_critiques(dataframe_exemple(), critere="OU")
    bloc = generer_bloc_cve(critiques.iloc[0])
    assert "<script>" not in bloc
    assert "&lt;script&gt;" in bloc
    assert "https://www.cve.org/CVERecord?id=CVE-1" in bloc


def test_email_sans_epss_ne_plante_pas(monkeypatch):
    # CVE critique par son CVSS mais sans score EPSS : l'ancienne version levait une ValueError
    df = dataframe_exemple()
    df.loc[df["CVE_ID"] == "CVE-2", "EPSS_Score"] = float("nan")
    critiques = identifier_cve_critiques(df, critere="OU")
    sujet, html, texte = generer_email_alerte(critiques, {"editeurs": [], "produits": []})
    assert "N/D" in html and "CVE-2" in texte


def test_limite_du_nombre_de_cve(monkeypatch):
    monkeypatch.setattr(alertes_email, "NB_MAX_CVE_EMAIL", 2)
    critiques = identifier_cve_critiques(dataframe_exemple(), critere="OU")
    sujet, html, _ = generer_email_alerte(critiques, {})
    assert "top 2" in sujet
    assert html.count('class="cve-block"') == 2
