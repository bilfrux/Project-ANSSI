# ============================================================================
# MODULE : ALERTES EMAIL PERSONNALISÉES
# ============================================================================
# Chaque abonné (config.ABONNES) reçoit les CVE critiques qui concernent les
# éditeurs / produits qu'il surveille (ou toutes si ses listes sont vides).

import smtplib
import ssl
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from html import escape
from pathlib import Path

import pandas as pd

from config import (
    EMAIL_EXPEDITEUR,
    EMAIL_PASSWORD,
    SMTP_SERVER,
    SMTP_PORT,
    ABONNES,
    SEUIL_CVSS_CRITIQUE,
    SEUIL_EPSS_CRITIQUE,
    CRITERE_ALERTE,
    NB_MAX_CVE_EMAIL,
    DOSSIER_SORTIE,
)
from consolidation import charger_csv

URL_CVE_ORG = "https://www.cve.org/CVERecord?id={}"

COLONNES_CVE = ["CVE_ID", "Description", "CVSS_Score", "Severite", "EPSS_Score", "CWE_ID",
                "CWE_Description", "Editeur", "Produit", "Produits_Affectes"]


# ==================== SÉLECTION DES CVE ====================

def regrouper_par_cve(df_cve):
    """
    Une ligne par CVE, avec la liste des bulletins ANSSI qui la citent

    Retour:
        pd.DataFrame: colonnes COLONNES_CVE + Bulletins (liste de (id, lien)) + Types_Bulletin
    """
    base = df_cve.drop_duplicates("CVE_ID").set_index("CVE_ID")[COLONNES_CVE[1:]].copy()

    bulletins, types = {}, {}
    for cve_id, identifiant, lien, type_bulletin in df_cve[
            ["CVE_ID", "ID_ANSSI", "Lien_Bulletin", "Type_Bulletin"]].itertuples(index=False):
        bulletins.setdefault(cve_id, set()).add((texte(identifiant), texte(lien, "")))
        types.setdefault(cve_id, set()).add(texte(type_bulletin))

    base["Bulletins"] = [sorted(bulletins[c]) for c in base.index]
    base["Types_Bulletin"] = [", ".join(sorted(types[c])) for c in base.index]
    return base.reset_index()


def identifier_cve_critiques(df_cve, critere=CRITERE_ALERTE):
    """
    Identifie les CVE critiques selon les seuils de config.py

    Critère "OU" : CVSS >= SEUIL_CVSS_CRITIQUE ou EPSS >= SEUIL_EPSS_CRITIQUE
    Critère "ET" : les deux conditions à la fois

    Retour:
        pd.DataFrame: CVE critiques (une ligne par CVE), triés par CVSS puis EPSS décroissants
    """
    cves = regrouper_par_cve(df_cve)
    cvss = pd.to_numeric(cves["CVSS_Score"], errors="coerce")
    epss = pd.to_numeric(cves["EPSS_Score"], errors="coerce")
    cvss_ok = cvss >= SEUIL_CVSS_CRITIQUE
    epss_ok = epss >= SEUIL_EPSS_CRITIQUE
    masque = (cvss_ok & epss_ok) if critere.upper() == "ET" else (cvss_ok | epss_ok)

    return (cves[masque]
            .sort_values(["CVSS_Score", "EPSS_Score"], ascending=False, na_position="last")
            .reset_index(drop=True))


def filtrer_pour_abonne(critiques, preferences):
    """
    Garde les CVE dont l'éditeur ou le produit contient l'un des termes surveillés

    Paramètres:
        critiques (pd.DataFrame): CVE critiques
        preferences (dict): {"editeurs": [...], "produits": [...]} — listes vides = tout

    Retour:
        pd.DataFrame: CVE retenus pour cet abonné
    """
    editeurs = [t.lower() for t in preferences.get("editeurs", []) if t]
    produits = [t.lower() for t in preferences.get("produits", []) if t]
    if not editeurs and not produits:
        return critiques

    def correspond(texte, termes):
        texte = str(texte).lower() if pd.notna(texte) else ""
        return any(terme in texte for terme in termes)

    masque = (critiques["Editeur"].apply(correspond, termes=editeurs)
              | critiques["Produit"].apply(correspond, termes=produits))
    return critiques[masque]


# ==================== CONSTRUCTION DE L'EMAIL ====================

STYLE_EMAIL = """
    body { font-family: Arial, sans-serif; line-height: 1.5; color: #333; max-width: 800px; margin: 0 auto; padding: 20px; }
    .header { background-color: #d32f2f; color: white; padding: 20px; text-align: center; border-radius: 5px; }
    .info { background-color: #fff3cd; border: 2px solid #ffc107; border-radius: 5px; padding: 12px; color: #856404; }
    .cve-block { border: 2px solid #ff5252; border-radius: 5px; padding: 15px; margin: 20px 0; background-color: #ffebee; }
    .cve-id { font-size: 1.3em; font-weight: bold; color: #d32f2f; margin-bottom: 10px; }
    .score { display: inline-block; padding: 5px 12px; border-radius: 3px; font-weight: bold; margin: 3px 5px 3px 0; color: white; }
    .critical { background-color: #b71c1c; }
    .high { background-color: #ef6c00; }
    .other { background-color: #616161; }
    .label { font-weight: bold; color: #555; }
    .description { background-color: white; padding: 10px; border-left: 4px solid #d32f2f; margin: 10px 0; }
    .footer { margin-top: 30px; padding: 15px; background-color: #f5f5f5; border-radius: 5px; font-size: 0.9em; }
"""


def texte(valeur, defaut="Non disponible"):
    """Convertit une valeur en texte (NaN / None -> défaut)."""
    return defaut if valeur is None or (isinstance(valeur, float) and pd.isna(valeur)) else str(valeur)


def formater_cvss(row):
    """Ex : « 9.8 (Critique) » ou « N/D »."""
    if pd.isna(row["CVSS_Score"]):
        return "N/D"
    return f"{row['CVSS_Score']:.1f} ({texte(row['Severite'], '')})".replace(" ()", "")


def formater_epss(row):
    """Ex : « 97.50 % » ou « N/D »."""
    return "N/D" if pd.isna(row["EPSS_Score"]) else f"{row['EPSS_Score']:.2%}"


def tronquer(chaine, longueur=400):
    """Tronque un texte en ajoutant « ... » si nécessaire."""
    return chaine if len(chaine) <= longueur else chaine[:longueur].rstrip() + "..."


def generer_bloc_cve(row):
    """
    Génère le bloc HTML d'un CVE. Toutes les données externes sont échappées
    (les descriptions de failles XSS contiennent souvent des balises <script>).
    """
    cvss = row["CVSS_Score"]
    classe = "critical" if pd.notna(cvss) and cvss >= 9.0 else ("high" if pd.notna(cvss) else "other")
    cve_id = escape(row["CVE_ID"])
    cwe = escape(texte(row["CWE_ID"]))
    if pd.notna(row["CWE_Description"]) and row["CWE_Description"] != row["CWE_ID"]:
        cwe += " - " + escape(str(row["CWE_Description"]))
    bulletins = ", ".join(
        f'<a href="{escape(lien, quote=True)}">{escape(identifiant)}</a>'
        for identifiant, lien in row["Bulletins"]
    )

    return f"""
    <div class="cve-block">
        <div class="cve-id">{cve_id}</div>
        <div>
            <span class="score {classe}">CVSS : {escape(formater_cvss(row))}</span>
            <span class="score {classe}">EPSS : {escape(formater_epss(row))}</span>
        </div>
        <div class="description">
            <p class="label">Description :</p>
            <p>{escape(tronquer(texte(row['Description'])))}</p>
        </div>
        <p><span class="label">Type de vulnérabilité (CWE) :</span> {cwe}</p>
        <p><span class="label">Produits affectés :</span><br>{escape(tronquer(texte(row['Produits_Affectes'])))}</p>
        <p><span class="label">Bulletin(s) CERT-FR ({escape(row['Types_Bulletin'])}) :</span> {bulletins}</p>
        <p><span class="label">Fiche CVE :</span>
           <a href="{URL_CVE_ORG.format(cve_id)}">{URL_CVE_ORG.format(cve_id)}</a></p>
    </div>
    """


def decrire_preferences(preferences):
    """Phrase décrivant le périmètre surveillé par un abonné."""
    termes = list(preferences.get("editeurs", [])) + list(preferences.get("produits", []))
    return "tous les produits" if not termes else "les produits suivants : " + ", ".join(termes)


def generer_email_alerte(selection, preferences):
    """
    Génère l'email (HTML + texte brut) pour une sélection de CVE critiques

    Retour:
        tuple: (sujet, html, texte_brut)
    """
    total = len(selection)
    top = selection.head(NB_MAX_CVE_EMAIL)
    date = datetime.now().strftime("%d/%m/%Y à %H:%M")
    critere = f"CVSS ≥ {SEUIL_CVSS_CRITIQUE} {CRITERE_ALERTE} EPSS ≥ {SEUIL_EPSS_CRITIQUE}"

    sujet = f"🚨 ALERTE SÉCURITÉ : {total} CVE critiques détectés"
    if total > len(top):
        sujet += f" (top {len(top)} inclus)"

    avertissement = ""
    if total > len(top):
        avertissement = (f'<p class="info">{total} CVE critiques ont été détectés. '
                         f'Seuls les {len(top)} plus graves sont détaillés ci-dessous '
                         f'(triés par CVSS puis EPSS).</p>')

    html = f"""<html>
<head><meta charset="utf-8"><style>{STYLE_EMAIL}</style></head>
<body>
    <div class="header">
        <h1>🚨 ALERTE SÉCURITÉ - CVE CRITIQUES 🚨</h1>
        <p>Bulletin automatisé à partir des avis et alertes du CERT-FR — {escape(date)}</p>
    </div>
    <p>Bonjour,</p>
    <p>Pour {escape(decrire_preferences(preferences))}, notre système a détecté
       <strong>{total} vulnérabilité(s) critique(s)</strong> (critère : {escape(critere)}).</p>
    {avertissement}
    <h2>Détails des vulnérabilités</h2>
    {''.join(generer_bloc_cve(row) for _, row in top.iterrows())}
    <div class="footer">
        <p><strong>Recommandations :</strong></p>
        <ul>
            <li>Vérifiez si vos systèmes sont concernés par ces vulnérabilités</li>
            <li>Appliquez les correctifs indiqués dans les bulletins CERT-FR dès que possible</li>
            <li>Surveillez les comportements anormaux sur vos systèmes</li>
        </ul>
        <p><em>Cet email a été généré automatiquement.</em></p>
    </div>
</body>
</html>"""

    lignes = [f"{total} CVE critiques ({critere}) pour {decrire_preferences(preferences)}.", ""]
    for _, row in top.iterrows():
        ids = ", ".join(identifiant for identifiant, _ in row["Bulletins"])
        lignes.append(f"- {row['CVE_ID']} | CVSS {formater_cvss(row)} | EPSS {formater_epss(row)} "
                      f"| {texte(row['Editeur'])} | {ids} | {URL_CVE_ORG.format(row['CVE_ID'])}")

    return sujet, html, "\n".join(lignes)


def construire_message(destinataire, sujet, html, texte_brut):
    """Assemble un email multipart (texte brut + HTML)."""
    msg = MIMEMultipart("alternative")
    msg["From"] = EMAIL_EXPEDITEUR
    msg["To"] = destinataire
    msg["Subject"] = sujet
    msg.attach(MIMEText(texte_brut, "plain", "utf-8"))
    msg.attach(MIMEText(html, "html", "utf-8"))
    return msg


# ==================== ENVOI ====================

def identifiants_configures():
    """Vérifie que l'expéditeur et le mot de passe ont été renseignés."""
    valeurs_exemple = {"", "votre_mot_de_passe_app", "votre_mot_de_passe_application"}
    return bool(EMAIL_EXPEDITEUR) and "votre" not in EMAIL_EXPEDITEUR and EMAIL_PASSWORD not in valeurs_exemple


def envoyer_emails(messages):
    """
    Envoie plusieurs emails avec une seule connexion SMTP

    Paramètre:
        messages (list[MIMEMultipart]): emails à envoyer

    Retour:
        int: nombre d'emails envoyés avec succès
    """
    nb_envoyes = 0
    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=30) as serveur:
            serveur.starttls(context=ssl.create_default_context())
            serveur.login(EMAIL_EXPEDITEUR, EMAIL_PASSWORD)
            for msg in messages:
                try:
                    serveur.send_message(msg)
                    nb_envoyes += 1
                    print(f"✓ Email envoyé à {msg['To']}")
                except smtplib.SMTPException as e:
                    print(f"✗ Échec de l'envoi à {msg['To']} : {e}")
    except (smtplib.SMTPException, OSError) as e:
        print(f"✗ Connexion au serveur SMTP impossible : {e}")
    return nb_envoyes


def sauvegarder_apercu(html, dossier=DOSSIER_SORTIE):
    """Enregistre l'email en HTML pour pouvoir le relire dans un navigateur."""
    dossier = Path(dossier)
    dossier.mkdir(parents=True, exist_ok=True)
    chemin = dossier / "apercu_email.html"
    chemin.write_text(html, encoding="utf-8")
    return chemin


def afficher_resume_critiques(critiques):
    """Affiche dans la console les CVE critiques les plus graves."""
    print(f"\nCVE critiques (critère {CRITERE_ALERTE}) : {len(critiques)}")
    for i, (_, row) in enumerate(critiques.head(NB_MAX_CVE_EMAIL).iterrows(), 1):
        print(f"  {i:>2}. {row['CVE_ID']:<18} CVSS {formater_cvss(row):<15} EPSS {formater_epss(row):>8}  "
              f"{texte(row['Editeur'], '')}")


def executer_etape_6(df_cve, envoyer=True):
    """
    Fonction principale qui exécute l'étape 6 complète

    Paramètres:
        df_cve (pd.DataFrame): données consolidées
        envoyer (bool): False pour seulement générer l'aperçu sans envoyer d'email

    Retour:
        int: nombre de CVE critiques détectés
    """
    print("\n" + "=" * 80)
    print("ÉTAPE 6 : Alertes et notifications email")
    print("=" * 80)

    critiques = identifier_cve_critiques(df_cve)
    afficher_resume_critiques(critiques)
    if critiques.empty:
        print("\n✓ Aucun CVE critique détecté. Aucune alerte à envoyer.")
        return 0

    messages = []
    apercu = None
    for adresse, preferences in ABONNES.items():
        selection = filtrer_pour_abonne(critiques, preferences)
        if selection.empty:
            print(f"- {adresse} : aucune CVE critique sur son périmètre, pas d'email")
            continue
        sujet, html, texte_brut = generer_email_alerte(selection, preferences)
        apercu = apercu or html
        messages.append(construire_message(adresse, sujet, html, texte_brut))
        print(f"- {adresse} : {len(selection)} CVE critiques ({decrire_preferences(preferences)})")

    if apercu:
        print(f"\nAperçu de l'email : {sauvegarder_apercu(apercu)}")

    if not envoyer:
        print("Envoi désactivé (--sans-email).")
    elif not messages:
        print("Aucun email à envoyer.")
    elif not identifiants_configures():
        print("⚠ Identifiants email non configurés (config.py ou ANSSI_EMAIL_PASSWORD) : envoi ignoré.")
    else:
        nb = envoyer_emails(messages)
        print(f"{nb}/{len(messages)} email(s) envoyé(s).")

    return len(critiques)


# Code exécuté si ce module est lancé directement : aperçu sans envoi
if __name__ == "__main__":
    executer_etape_6(charger_csv(), envoyer=False)
