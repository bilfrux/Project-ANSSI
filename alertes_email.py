# ============================================================================
# MODULE : SYSTÈME D'ALERTES EMAIL
# ============================================================================

import smtplib  
from email.mime.text import MIMEText  
from email.mime.multipart import MIMEMultipart 
from datetime import datetime  
from config import (
    EMAIL_EXPEDITEUR,
    EMAIL_PASSWORD,
    SMTP_SERVER,
    SMTP_PORT,
    DESTINATAIRES_ALERTES,
    SEUIL_CVSS_CRITIQUE,
    SEUIL_EPSS_CRITIQUE
)


def identifier_cve_critiques(df_cve):
    """
    Identifie les CVE critiques selon les seuils définis et retourne les 10 plus critiques
    
    Paramètre:
        df_cve (pd.DataFrame): DataFrame contenant tous les CVE
    
    Retour:
        tuple: (DataFrame des 10 CVE les plus critiques, nombre total de CVE critiques)
        
    Trie par ordre de criticité :
        1. Score CVSS décroissant
        2. Score EPSS décroissant
        3. Limite à 10 CVE maximum
    """
    critical_cves = df_cve[
        (df_cve['CVSS_Score_Numeric'] >= SEUIL_CVSS_CRITIQUE) |  
        (df_cve['EPSS_Score_Numeric'] >= SEUIL_EPSS_CRITIQUE)    
    ].copy()
    
    total_critical = len(critical_cves)
    
    if total_critical > 0:
        critical_cves = critical_cves.sort_values(
            by=['CVSS_Score_Numeric', 'EPSS_Score_Numeric'], 
            ascending=[False, False]
        )
        
        # Limite à 10 CVE maximum
        top_10_critical = critical_cves.head(10)
    else:
        top_10_critical = critical_cves
    
    return top_10_critical, total_critical


def generer_template_html():
    """
    Génère le template HTML pour les emails d'alerte
    
    Retour:
        str: Template HTML avec placeholders
    
    Fonctionnement:
        Template avec CSS intégré (inline) car beaucoup de clients email
        ne supportent pas les CSS externes
    """
    html_template = """
    <html>
    <head>
        <style>
            body {{
                font-family: Arial, sans-serif;
                line-height: 1.6;
                color: #333;
                max-width: 800px;
                margin: 0 auto;
                padding: 20px;
            }}
            .header {{
                background-color: #d32f2f;
                color: white;
                padding: 20px;
                text-align: center;
                border-radius: 5px;
            }}
            .cve-block {{
                border: 2px solid #ff5252;
                border-radius: 5px;
                padding: 15px;
                margin: 20px 0;
                background-color: #ffebee;
            }}
            .cve-id {{
                font-size: 1.3em;
                font-weight: bold;
                color: #d32f2f;
                margin-bottom: 10px;
            }}
            .score {{
                display: inline-block;
                padding: 5px 15px;
                border-radius: 3px;
                font-weight: bold;
                margin: 5px 5px 5px 0;
            }}
            .critical {{
                background-color: #d32f2f;
                color: white;
            }}
            .high {{
                background-color: #ff6f00;
                color: white;
            }}
            .info-label {{
                font-weight: bold;
                color: #555;
            }}
            .description {{
                background-color: white;
                padding: 10px;
                border-left: 4px solid #d32f2f;
                margin: 10px 0;
            }}
            .footer {{
                margin-top: 30px;
                padding: 15px;
                background-color: #f5f5f5;
                border-radius: 5px;
                text-align: center;
                font-size: 0.9em;
            }}
        </style>
    </head>
    <body>
        <div class="header">
            <h1>🚨 ALERTE SÉCURITÉ - CVE CRITIQUES DÉTECTÉS 🚨</h1>
            <p>Bulletin de sécurité automatisé - CERT-FR</p>
            <p>Date : {date}</p>
        </div>
        
        <p>Bonjour,</p>
        <p>Notre système de surveillance a détecté <strong>{count}</strong> nécessitant une attention immédiate.</p>
        
        <h2>Détails des vulnérabilités :</h2>
        
        {cve_details}
        
        <div class="footer">
            <p><strong>Recommandations :</strong></p>
            <ul style="text-align: left;">
                <li>Vérifiez si vos systèmes sont concernés par ces vulnérabilités</li>
                <li>Appliquez les correctifs de sécurité dès que possible</li>
                <li>Surveillez les comportements anormaux sur vos systèmes</li>
                <li>Consultez les liens MITRE pour plus de détails techniques</li>
            </ul>
            <p><em>Cet email a été généré automatiquement par le système de surveillance CVE.</em></p>
        </div>
    </body>
    </html>
    """
    return html_template


def generer_bloc_cve(row):
    """
    Génère un bloc HTML pour un CVE individuel
    
    Paramètre:
        row: Ligne du DataFrame (Series pandas) contenant les données d'un CVE
    
    Retour:
        str: Bloc HTML formaté pour ce CVE
    
    Fonctionnement:
        Crée un bloc visuel avec :
        - ID du CVE en gros
        - Badges de scores colorés
        - Description tronquée
        - Informations CWE et produits
        - Lien vers MITRE
    """
    # Détermine la classe CSS selon le score CVSS
    # >= 9.0 = Critique (rouge foncé), >= 7.0 = Élevé (orange)
    score_class = "critical" if row['CVSS_Score_Numeric'] >= 9.0 else "high"
    
    # Génère le bloc HTML pour ce CVE
    cve_block = f"""
    <div class="cve-block">
        <div class="cve-id">{row['CVE_ID']}</div>
        
        <div>
            <span class="score {score_class}">CVSS: {row['CVSS_Score']}</span>
            <span class="score {score_class}">EPSS: {float(row['EPSS_Score']):.2%}</span>
        </div>
        
        <div class="description">
            <p class="info-label">Description :</p>
            <p>{row['Description'][:300]}...</p>
        </div>
        
        <p><span class="info-label">Type de vulnérabilité (CWE) :</span> {row['CWE_ID']} - {row['CWE_Description']}</p>
        
        <p><span class="info-label">Produits affectés :</span><br>
        {row['Affected_Products']}</p>
        
        <p><span class="info-label">Lien MITRE :</span> 
        <a href="https://cveawg.mitre.org/api/cve/{row['CVE_ID']}">
            https://cveawg.mitre.org/api/cve/{row['CVE_ID']}
        </a></p>
    </div>
    """
    
    return cve_block


def generer_email_alerte(critical_cves_df, total_critical):
    """
    Génère un email HTML formaté contenant les CVE critiques les plus importants
    
    Paramètres:
        critical_cves_df (pd.DataFrame): DataFrame des CVE critiques à inclure (max 10)
        total_critical (int): Nombre total de CVE critiques détectés
    
    Retour:
        str: Code HTML complet pour l'email
    """
    html_template = generer_template_html()
    
    cve_details_html = ""
    
    if total_critical > 10:
        cve_details_html += f"""
        <div style="background-color: #fff3cd; border: 2px solid #ffc107; border-radius: 5px; 
                    padding: 15px; margin: 20px 0; color: #856404;">
            <p style="margin: 0; font-weight: bold;">
                ℹ️ Information : {total_critical} CVE critiques ont été détectés au total.
                Seuls les 10 plus critiques sont présentés ci-dessous (triés par CVSS puis EPSS).
            </p>
        </div>
        """
    
    for _, row in critical_cves_df.iterrows():
        cve_block = generer_bloc_cve(row)
        cve_details_html += cve_block
    
    if len(critical_cves_df) == total_critical:
        count_message = f"{total_critical} vulnérabilités critiques"
    else:
        count_message = f"{len(critical_cves_df)} vulnérabilités critiques les plus sévères (sur {total_critical} détectées)"
    
    final_html = html_template.format(
        date=datetime.now().strftime("%d/%m/%Y à %H:%M:%S"),  
        count=count_message, 
        cve_details=cve_details_html 
    )
    
    return final_html


def envoyer_email(to_email, subject, body_html):
    """
    Envoie un email HTML via SMTP Gmail
    
    Paramètres:
        to_email (str): Adresse du destinataire
        subject (str): Objet de l'email
        body_html (str): Contenu HTML de l'email
    
    Retour:
        bool: True si envoi réussi, False sinon
    
    """
    try:
        msg = MIMEMultipart('alternative')
        msg['From'] = EMAIL_EXPEDITEUR 
        msg['To'] = to_email 
        msg['Subject'] = subject
        
        html_part = MIMEText(body_html, 'html')
        msg.attach(html_part)
        
        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
        
        
        server.starttls()
        
        server.login(EMAIL_EXPEDITEUR, EMAIL_PASSWORD)
        
        server.sendmail(EMAIL_EXPEDITEUR, to_email, msg.as_string())
        
        server.quit()
        
        print(f"✓ Email envoyé avec succès à {to_email}")
        return True
    
    except Exception as e:
        print(f"✗ Erreur lors de l'envoi de l'email à {to_email} : {str(e)}")
        return False


def afficher_resume_critiques(critical_cves, total_critical):
    """
    Affiche un résumé des CVE critiques dans la console
    
    Paramètres:
        critical_cves (pd.DataFrame): DataFrame des CVE critiques à envoyer (max 10)
        total_critical (int): Nombre total de CVE critiques détectés
    """
    print("\nAnalyse des CVE critiques...")
    print(f"Nombre total de CVE critiques identifiés : {total_critical}")
    
    if total_critical > 10:
        print(f"Les 10 CVE les plus critiques seront envoyés par email (triés par CVSS puis EPSS)")
    
    if len(critical_cves) > 0:
        print(f"\nTop {len(critical_cves)} CVE critiques à envoyer :")
        
        # Affiche un résumé de chaque CVE critique dans la console
        for idx, (_, cve) in enumerate(critical_cves.iterrows(), 1):
            print(f"  {idx}. {cve['CVE_ID']} : CVSS={cve['CVSS_Score']}, EPSS={cve['EPSS_Score']}")


def executer_etape_6(df_cve):
    """
    Fonction principale qui exécute l'étape 6 complète
    
    Paramètre:
        df_cve (pd.DataFrame): DataFrame avec tous les CVE
    
    Retour:
        int: Nombre total de CVE critiques détectés
    """
    print("\n" + "="*80)
    print("ÉTAPE 6 : Génération d'alertes et envoi d'emails")
    print("="*80)
    
    top_critical_cves, total_critical = identifier_cve_critiques(df_cve)
    
    afficher_resume_critiques(top_critical_cves, total_critical)
    
    if total_critical > 0:
        email_body = generer_email_alerte(top_critical_cves, total_critical)
        
        if total_critical > 10:
            subject = f"🚨 ALERTE SÉCURITÉ : {total_critical} CVE Critiques Détectés (Top 10 inclus)"
        else:
            subject = f"🚨 ALERTE SÉCURITÉ : {total_critical} CVE Critiques Détectés"
        
        for recipient in DESTINATAIRES_ALERTES:
            print(f"\nEnvoi de l'alerte à {recipient}...")
            envoyer_email(recipient, subject, email_body)
    else:
        print("\n✓ Aucun CVE critique détecté. Aucune alerte à envoyer.")
    
    return total_critical


# Code exécuté si ce module est lancé directement (pour tests)
if __name__ == "__main__":
    print("Test du module alertes_email.py")
    print("Ce module nécessite un DataFrame valide pour fonctionner")
