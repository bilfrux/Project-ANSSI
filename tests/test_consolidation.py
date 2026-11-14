import pandas as pd

from consolidation import COLONNES, severite_cvss
from donnees_test import dataframe_exemple


def test_une_ligne_par_couple_bulletin_cve():
    df = dataframe_exemple()
    assert list(df.columns) == COLONNES
    assert len(df) == 5                    # 2 CVE + 3 CVE
    assert df["CVE_ID"].nunique() == 4     # CVE-2 est cité par les deux bulletins
    assert set(df.loc[df["CVE_ID"] == "CVE-2", "Type_Bulletin"]) == {"Alerte", "Avis"}


def test_colonnes_numeriques_et_valeurs_absentes():
    df = dataframe_exemple()
    assert pd.api.types.is_float_dtype(df["CVSS_Score"])
    assert pd.api.types.is_float_dtype(df["EPSS_Score"])
    assert df.loc[df["CVE_ID"] == "CVE-4", "CVSS_Score"].isna().all()


def test_severite():
    assert severite_cvss(9.0) == "Critique"
    assert severite_cvss(7.0) == "Élevée"
    assert severite_cvss(4.0) == "Moyenne"
    assert severite_cvss(0.1) == "Faible"
    assert severite_cvss(0) == "Aucune"
    assert severite_cvss(float("nan")) is None
