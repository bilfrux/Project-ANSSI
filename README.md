# Analyse des avis et alertes CERT-FR (ANSSI) avec enrichissement des CVE

Outil en Python qui collecte les **avis** et **alertes** publiés par le CERT-FR (ANSSI), extrait les identifiants **CVE** cités, les enrichit avec les API **MITRE** (CVSS, CWE, produits affectés) et **FIRST EPSS** (probabilité d'exploitation), consolide le tout dans un **CSV**, produit **13 graphiques** d'analyse et envoie des **alertes email personnalisées** selon les produits surveillés par chaque abonné.

## Pipeline

```
 Flux RSS CERT-FR ──► Extraction ──► Enrichissement ──► Consolidation ──► Visualisation ──► Alertes
 (avis + alertes)     des CVE        MITRE + EPSS       DataFrame / CSV    13 graphiques      email
     étape 1          étape 2          étape 3            étape 4            étape 5         étape 6
```

| Étape | Module | Rôle |
|---|---|---|
| 1 | `collecte_rss.py` | Lit les flux RSS des avis et des alertes : identifiant, titre, type, date, lien |
| 2 | `extraction_cve.py` | Télécharge le JSON de chaque bulletin (`<lien>/json/`) et extrait les CVE (clé `cves` + regex) |
| 3 | `enrichissement_cve.py` | Récupère description, CVSS, CWE, éditeurs, produits et versions (MITRE) et le score EPSS (FIRST, par lots de 100) |
| 4 | `consolidation.py` | Construit le DataFrame (une ligne par couple bulletin × CVE) et l'exporte en CSV |
| 5 | `visualisation.py` | Génère les 13 graphiques |
| 6 | `alertes_email.py` | Sélectionne les CVE critiques et envoie un email à chaque abonné pour son périmètre |

Modules transverses :
- `main.py` : orchestre les 6 étapes et lit les options de la ligne de commande ;
- `reseau.py` : toutes les requêtes HTTP (délai entre requêtes, timeout, nouvelles tentatives, cache) ;
- `config.py` : paramètres (URL, seuils, abonnés, identifiants email) — à créer depuis `config.py.example`.

## Structure du projet

```
├── main.py                    # Point d'entrée : exécute les 6 étapes
├── config.py.example          # Modèle de configuration (à copier en config.py)
├── reseau.py                  # Accès réseau responsable (délai, timeout, retries, cache)
├── collecte_rss.py            # Étape 1
├── extraction_cve.py          # Étape 2
├── enrichissement_cve.py      # Étape 3
├── consolidation.py           # Étape 4
├── visualisation.py           # Étape 5
├── alertes_email.py           # Étape 6
├── Notebook_projet_ANSSI.ipynb  # Exploration et analyse du CSV produit
├── export_notebook_html.py    # Export HTML du notebook sans nbconvert (solution de secours)
├── tests/                     # Tests automatisés (pytest, sans accès réseau)
├── requirements.txt           # Dépendances
├── requirements-dev.txt       # Dépendances pour les tests et le notebook
└── donnees_crees/             # Créé automatiquement : CSV, graphiques, aperçu email, cache
```

## Installation

**Prérequis** : Python 3.9 ou plus récent.

```bash
git clone https://github.com/bilfrux/CVE-watch-certfr.git
cd CVE-watch-certfr

python3 -m venv .venv
source .venv/bin/activate          # Windows : .venv\Scripts\activate

pip install -r requirements.txt            # exécution du pipeline
pip install -r requirements-dev.txt        # + tests et notebook (optionnel)

cp config.py.example config.py
```

Dans `config.py`, renseignez au minimum :
- `EMAIL_EXPEDITEUR` : l'adresse Gmail qui envoie les alertes ;
- `ABONNES` : les destinataires et les produits qu'ils surveillent (voir [Alertes personnalisées](#alertes-personnalisées)).

Le mot de passe se règle de préférence par variable d'environnement, pour ne jamais l'écrire dans un fichier :

```bash
export ANSSI_EMAIL_PASSWORD="xxxx xxxx xxxx xxxx"   # mot de passe d'application Gmail
```

Pour Gmail, il faut un [mot de passe d'application](https://support.google.com/accounts/answer/185833) (et non le mot de passe du compte). `config.py` est ignoré par git.

## Utilisation

### Exécution complète

```bash
python main.py
```

| Option | Effet |
|---|---|
| `--sans-email` | N'envoie aucun email (l'aperçu `donnees_crees/apercu_email.html` est tout de même généré) |
| `--limite N` | N'analyse que les N premiers bulletins (test rapide) |
| `--afficher` | Ouvre les graphiques à l'écran à la fin de l'étape 5 |
| `--delai S` | Délai minimum entre deux requêtes, en secondes (défaut : 2) |
| `--sans-cache` | Ignore le cache local et retélécharge tout |

Exemple de test rapide : `python main.py --limite 3 --sans-email`.

**Durée** : chaque CVE demande une requête à l'API MITRE, espacée de 2 s des autres. La durée dépend donc surtout du nombre de CVE cités, qui varie beaucoup d'une collecte à l'autre : un seul avis sur le noyau Linux peut citer plus de 4 000 CVE. Lors de nos tests, la collecte du 14/11/2026 comptait 6 670 CVE, soit plusieurs heures sans cache. Les réponses du CERT-FR et de MITRE sont mises en cache pendant 24 h : une nouvelle exécution le même jour ne retélécharge que ce qui manque. Pour un essai rapide, utilisez `--limite`.

### Lancer un module seul

| Commande | Effet |
|---|---|
| `python collecte_rss.py` | Affiche les bulletins des deux flux RSS |
| `python extraction_cve.py` | Extrait les CVE de l'alerte d'exemple du sujet (CERTFR-2024-ALE-001) |
| `python enrichissement_cve.py` | Enrichit deux CVE d'exemple et affiche le résultat |
| `python consolidation.py` | Affiche les statistiques du dernier CSV produit |
| `python visualisation.py` | Régénère les graphiques à partir du dernier CSV |
| `python alertes_email.py` | Génère l'aperçu de l'email à partir du dernier CSV, **sans l'envoyer** |

### Notebook

Le notebook charge le dernier CSV de `donnees_crees/`, explore le DataFrame et commente chaque graphique (il réutilise les fonctions de `visualisation.py`).

```bash
jupyter nbconvert --to notebook --execute --inplace Notebook_projet_ANSSI.ipynb   # exécution
jupyter nbconvert --to html Notebook_projet_ANSSI.ipynb                          # export HTML
```

Sans nbconvert : `python export_notebook_html.py`.

### Tests

```bash
python -m pytest
```

Les tests n'accèdent pas au réseau : ils vérifient l'extraction des CVE, la lecture des enregistrements MITRE (CVSS en v3/v4, conteneurs ADP, CWE, versions), la consolidation, la sélection des CVE critiques, le filtrage par abonné, l'échappement HTML de l'email et la génération des 13 graphiques.

## Données produites

### CSV : `donnees_crees/cve_data_AAAAMMJJ_HHMMSS.csv`

Une ligne par couple **(bulletin, CVE)** : un bulletin qui cite 30 CVE occupe 30 lignes, et un CVE cité par deux bulletins apparaît deux fois. Les valeurs absentes sont laissées vides. Dans les colonnes à valeurs multiples, le séparateur est ` | `.

| Colonne | Source | Description |
|---|---|---|
| `ID_ANSSI` | RSS | Identifiant du bulletin (ex. `CERTFR-2025-AVI-0123`) |
| `Titre_Bulletin` | RSS | Titre de l'avis ou de l'alerte |
| `Type_Bulletin` | RSS | `Avis` ou `Alerte` |
| `Date_Bulletin` | RSS | Date de publication du bulletin |
| `Lien_Bulletin` | RSS | URL du bulletin |
| `CVE_ID` | Bulletin JSON | Identifiant CVE |
| `Description` | MITRE | Description de la vulnérabilité |
| `CVSS_Score` | MITRE | Score CVSS (0-10) |
| `CVSS_Version` | MITRE | Version du CVSS utilisée (3.1, 3.0, 4.0 ou 2.0) |
| `Severite` | calculée | Critique (≥ 9), Élevée (≥ 7), Moyenne (≥ 4), Faible (> 0) |
| `CWE_ID`, `CWE_Description` | MITRE | Type de faiblesse (ex. `CWE-79`) |
| `EPSS_Score`, `EPSS_Percentile` | FIRST | Probabilité d'exploitation dans les 30 jours et rang relatif |
| `Editeur`, `Produit` | MITRE | Éditeurs et produits affectés |
| `Versions_Affectees` | MITRE | Produit + version (ex. `HTTP Server 2.4.0 à < 2.4.62`) |
| `Produits_Affectes` | MITRE | Détail « éditeur - produit (versions) » |
| `Date_Publication_CVE` | MITRE | Date de publication du CVE |
| `Statut_Enrichissement` | — | `OK`, `Non publié chez MITRE (404)`, `CVE rejeté` ou message d'erreur |
| `Date_Collecte` | — | Date de l'exécution |

Le CVSS et le CWE sont recherchés dans le conteneur de l'éditeur (CNA), puis dans les conteneurs ADP (notamment CISA), qui les complètent souvent quand l'éditeur ne les fournit pas.

### Graphiques : `donnees_crees/graphiques/<horodatage>/`

| # | Graphique | Question traitée |
|---|---|---|
| 1 | Histogramme des scores CVSS | Comment se répartit la gravité ? |
| 2 | Répartition par sévérité | Combien de CVE critiques, élevées, moyennes… ? |
| 3 | Diagramme circulaire des CWE (top 10) | Quels types de failles dominent ? |
| 4 | Courbe des scores EPSS (échelle log) | Combien de CVE ont une probabilité d'exploitation significative ? |
| 5 | Top 15 des éditeurs | Quels éditeurs sont les plus touchés ? |
| 6 | Top 15 des produits | Quels produits sont les plus touchés ? |
| 7 | Heatmap CVSS × EPSS + corrélations | Les failles graves sont-elles les plus exploitées ? |
| 8 | Nuage de points CVSS / EPSS | Quelles CVE déclenchent une alerte ? |
| 9 | Courbe cumulative dans le temps | Comment évolue le nombre de CVE publiés (avis / alertes) ? |
| 10 | Boxplot CVSS par éditeur | La gravité varie-t-elle selon l'éditeur ? |
| 11 | Top 20 des versions touchées | Quelles versions de produits mettre à jour en priorité ? |
| 12 | Éditeurs × type de bulletin | Quels éditeurs font l'objet d'alertes, et pas seulement d'avis ? |
| 13 | Profil des CWE les plus fréquents | Quels types de failles sont les plus graves et les plus exploités ? |

![Nuage de points CVSS / EPSS](docs/apercu_nuage_points.png)

## Alertes personnalisées

Une CVE est **critique** selon les seuils de `config.py` :

```python
SEUIL_CVSS_CRITIQUE = 7.0
SEUIL_EPSS_CRITIQUE = 0.2
CRITERE_ALERTE = "OU"   # "OU" : CVSS ≥ 7 ou EPSS ≥ 0.2   |   "ET" : les deux à la fois
```

Chaque abonné choisit son périmètre. Une CVE lui est envoyée si son éditeur ou son produit contient l'un des termes indiqués (insensible à la casse). Des listes vides signifient « tout recevoir » :

```python
ABONNES = {
    "rssi@entreprise.fr":   {"editeurs": [], "produits": []},
    "equipe-web@entreprise.fr": {"editeurs": ["Apache", "Microsoft"], "produits": ["Chrome"]},
}
```

L'email (HTML + version texte) présente les `NB_MAX_CVE_EMAIL` CVE les plus graves (triées par CVSS puis EPSS), avec les scores, le CWE, les produits affectés, les liens vers les bulletins CERT-FR et la fiche cve.org. Toutes les données externes sont échappées avant d'être insérées dans le HTML. L'email n'est pas envoyé si les identifiants ne sont pas configurés.

## Accès responsable aux API

Conformément au §8 du sujet :
- **délai** d'au moins 2 s entre deux requêtes (`DELAI_REQUETES`, option `--delai`) ;
- **timeout** de 20 s et jusqu'à 3 tentatives en cas d'erreur temporaire (429, 5xx), avec une pause croissante ;
- **cache local** des bulletins et des enregistrements MITRE (`donnees_crees/cache/`, valable 24 h) ;
- **EPSS par lots** de 100 CVE au lieu d'une requête par CVE.

## Limites connues

- Les CVE très récents peuvent être **réservés mais pas encore publiés** chez MITRE (réponse 404) : ils figurent dans le CSV avec le statut `Non publié chez MITRE (404)` et sans score.
- Certains CVE n'ont **ni CVSS ni CWE**, même dans les conteneurs ADP. C'est surtout le cas des CVE du noyau Linux, dont le CNA ne publie pas de score (sur la collecte du 14/11/2026, le CVSS est renseigné pour 61 % des CVE et le CWE pour 39 %). Ils sont comptés à part dans les graphiques (« CVE sans score »).
- Les flux RSS ne contiennent que les **derniers bulletins** publiés (≈ 40 par flux) : l'analyse porte sur une fenêtre récente, pas sur l'historique complet.
- Les noms d'éditeurs et de produits viennent tels quels des enregistrements CVE : un même éditeur peut apparaître sous plusieurs orthographes.

---

**Projet** : Cours de Python - ESILV A3
