import matplotlib.pyplot as plt

import visualisation
from donnees_test import dataframe_exemple


def test_tous_les_graphiques_sont_generes(tmp_path):
    dossier = visualisation.generer_tous_graphiques(dataframe_exemple(), dossier=tmp_path)
    fichiers = sorted(p.name for p in dossier.glob("*.png"))
    assert len(fichiers) == len(visualisation.GRAPHIQUES)
    assert plt.get_fignums() == []  # les figures sont fermées


def test_dataframe_vide_ne_plante_pas(tmp_path):
    vide = dataframe_exemple().iloc[0:0]
    dossier = visualisation.generer_tous_graphiques(vide, dossier=tmp_path)
    assert list(dossier.glob("*.png")) == []


def test_eclater_et_top_n():
    df = visualisation.preparer_donnees(dataframe_exemple())
    editeurs = visualisation.eclater(visualisation.cves_uniques(df), "Editeur")["Editeur"]
    assert editeurs.value_counts().to_dict() == {"Apache": 2, "Ivanti": 1}
    top = visualisation.top_n_series(df["CWE_ID"], n=1, other_label="Autres")
    assert top.index.tolist() == ["CWE-79", "Autres"]
