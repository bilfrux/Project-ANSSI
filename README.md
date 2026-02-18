# Projet d'Analyse des Vulnérabilités CVE - CERT-FR

##  Vue d'ensemble

Système automatisé de collecte, analyse et visualisation des vulnérabilités CVE publiées par le CERT-FR (ANSSI).

### Pipeline d'analyse
Le projet traite les données en 6 étapes :
1. **Collecte RSS** : Récupération des avis et alertes CERT-FR (~80 entrées)
2. **Extraction CVE** : Identification de tous les CVE mentionnés (~250 CVE uniques)
3. **Enrichissement** : Récupération des données MITRE (CVSS, CWE) et EPSS
4. **Consolidation** : Export des données en CSV horodaté
5. **Visualisation** : Génération de 12 graphiques d'analyse
6. **Alertes** : Envoi d'emails pour les CVE critiques (CVSS ≥ 7.0, EPSS ≥ 0.2)  

##  Structure du Projet

Architecture modulaire avec un fichier par étape :

```
├── config.py                 # Configuration et constantes
├── main.py                   # Script principal orchestrant les 6 étapes
├── collecte_rss.py          # Étape 1 : Récupération RSS (avis + alertes)
├── extraction_cve.py        # Étape 2 : Extraction des CVE par regex et JSON
├── enrichissement_cve.py    # Étape 3 : Enrichissement via APIs MITRE/EPSS
├── consolidation.py         # Étape 4 : Consolidation en DataFrame et export CSV
├── visualisation.py         # Étape 5 : Génération de 12 graphiques
├── alertes_email.py         # Étape 6 : Alertes email pour CVE critiques
└── donnees_crees/           # Dossier des CSV et graphiques générés
```

Chaque module peut être testé indépendamment et expose une fonction `executer_etape_X()`.

##  Installation

**Prérequis** : Python 3.8+

### 1. Cloner le dépôt
```bash
git clone <url-du-repo>
cd Projet_ANSSI
```

### 2. Installer les dépendances
```bash
pip install -r requirements.txt
```

Les bibliothèques utilisées :
- `feedparser` : Parsing des flux RSS
- `requests` : Appels aux APIs MITRE et EPSS
- `pandas` : Manipulation et analyse des données
- `matplotlib` : Génération des graphiques
- `numpy` : Calculs numériques

### 3. Configurer les paramètres
```bash
cp config.py.example config.py
```

Puis éditez `config.py` pour ajouter vos informations email :
- `EMAIL_EXPEDITEUR` : Votre adresse Gmail
- `EMAIL_PASSWORD` : [Mot de passe d'application Gmail](https://support.google.com/accounts/answer/185833)
- `DESTINATAIRES_ALERTES` : Liste des destinataires d'alertes

##  Utilisation

### Exécution complète
Lance toutes les 6 étapes séquentiellement :
```bash
python main.py
```

### Test des modules individuels
Chaque module peut être testé séparément :
```bash
python collecte_rss.py        # Teste la collecte RSS
python extraction_cve.py      # Teste l'extraction des CVE
python enrichissement_cve.py  # Teste l'enrichissement
python visualisation.py       # Teste la génération des graphiques
```

### Sortie attendue
- **CSV** : `donnees_crees/cve_data_YYYYMMDD_HHMMSS.csv` (~250 lignes)
- **Graphiques** : 12 fichiers PNG dans `donnees_crees/`
- **Alertes** : Emails envoyés pour les CVE critiques (CVSS ≥ 7.0 et EPSS ≥ 0.2)

##  Configuration

Le fichier [config.py](config.py) contient les paramètres configurables :

### URLs des flux RSS
```python
RSS_CERT_FR_URL = "https://www.cert.ssi.gouv.fr/avis/feed/"
RSS_CERT_FR_ALERTES_URL = "https://www.cert.ssi.gouv.fr/alerte/feed/"
```

### Seuils d'alerte
```python
SEUIL_CVSS_CRITIQUE = 7.0   # Score CVSS minimum (0-10)
SEUIL_EPSS_CRITIQUE = 0.2   # Probabilité d'exploitation minimum (0-1)
```

### Configuration email
```python
EMAIL_EXPEDITEUR = "votre_email@gmail.com"
EMAIL_PASSWORD = "votre_mot_de_passe_application"
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587

DESTINATAIRES_ALERTES = [
    "destinataire1@example.com",
    "destinataire2@example.com",
]
```


##  Graphiques générés

Les 10 visualisations produites :

1. **Histogramme CVSS** : Distribution des scores de gravité
2. **Répartition par sévérité** : Nombre de CVE par niveau (Critique, Élevée, Moyenne, Faible)
3. **Diagramme CWE** : Top 10 des types de vulnérabilités
4. **Courbe EPSS** : Probabilités d'exploitation triées
5. **Top 15 éditeurs** : Vendeurs les plus affectés
6. **Top 15 produits** : Logiciels les plus vulnérables
7. **Heatmap corrélation** : Relation CVSS vs EPSS
8. **Nuage de points** : CVSS vs EPSS pour identifier les CVE critiques
9. **Boxplot éditeurs** : Distribution CVSS par vendeur (Top 10)
10. **Versions affectées** : Top 20 des versions logicielles touchées

## 📈 Données collectées

Pour chaque CVE, les informations suivantes sont récupérées :

**Depuis l'API MITRE** :
- Description de la vulnérabilité
- Score CVSS (0-10) et niveau de sévérité
- Type CWE (Common Weakness Enumeration)
- Éditeur, produit et versions affectées
- Date de publication

**Depuis l'API EPSS** :
- Score EPSS : probabilité d'exploitation dans les 30 prochains jours (0-1)
- Percentile : classement relatif du score

---

**Projet** : Cours de Python - ESILV A3
