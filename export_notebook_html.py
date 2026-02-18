"""
Script alternatif pour exporter le notebook en HTML sans utiliser nbconvert.
Utilise nbformat pour lire le notebook et génère un HTML simple.
"""

import json
import os
from datetime import datetime
from html import escape

def cell_to_html(cell):
    """Convertit une cellule de notebook en HTML."""
    cell_type = cell.get('cell_type', 'code')
    
    if cell_type == 'markdown':
        # Pour le markdown, on l'affiche comme du texte préformaté
        source = ''.join(cell.get('source', []))
        # Conversion basique du markdown
        html = '<div class="markdown-cell">'
        for line in source.split('\n'):
            if line.startswith('# '):
                html += f'<h1>{escape(line[2:])}</h1>'
            elif line.startswith('## '):
                html += f'<h2>{escape(line[3:])}</h2>'
            elif line.startswith('### '):
                html += f'<h3>{escape(line[4:])}</h3>'
            elif line.startswith('**') and line.endswith('**'):
                html += f'<p><strong>{escape(line[2:-2])}</strong></p>'
            elif line.startswith('- '):
                html += f'<li>{escape(line[2:])}</li>'
            elif line.strip():
                html += f'<p>{escape(line)}</p>'
        html += '</div>'
        return html
        
    elif cell_type == 'code':
        source = ''.join(cell.get('source', []))
        html = f'<div class="code-cell"><pre class="code-input"><code>{escape(source)}</code></pre>'
        
        # Ajouter les sorties si présentes
        outputs = cell.get('outputs', [])
        if outputs:
            html += '<div class="code-outputs">'
            for output in outputs:
                output_type = output.get('output_type', '')
                
                if output_type == 'stream':
                    text = ''.join(output.get('text', []))
                    html += f'<pre class="output-stream">{escape(text)}</pre>'
                    
                elif output_type == 'execute_result' or output_type == 'display_data':
                    data = output.get('data', {})
                    
                    # Image PNG
                    if 'image/png' in data:
                        png_data = data['image/png']
                        if isinstance(png_data, list):
                            png_data = ''.join(png_data)
                        html += f'<img src="data:image/png;base64,{png_data}" class="output-image"/>'
                    
                    # Texte brut
                    elif 'text/plain' in data:
                        text = ''.join(data['text/plain'])
                        html += f'<pre class="output-text">{escape(text)}</pre>'
                    
                    # HTML
                    elif 'text/html' in data:
                        html_content = ''.join(data['text/html'])
                        html += f'<div class="output-html">{html_content}</div>'
                        
                elif output_type == 'error':
                    traceback = '\n'.join(output.get('traceback', []))
                    html += f'<pre class="output-error">{escape(traceback)}</pre>'
                    
            html += '</div>'
        
        html += '</div>'
        return html
    
    return ''

def notebook_to_html(notebook_path, output_path=None):
    """Convertit un notebook Jupyter en HTML."""
    
    # Lire le notebook
    with open(notebook_path, 'r', encoding='utf-8') as f:
        notebook = json.load(f)
    
    # Extraire les cellules
    cells = notebook.get('cells', [])
    
    # Nom du fichier de sortie
    if output_path is None:
        output_path = notebook_path.replace('.ipynb', '.html')
    
    # Générer le HTML
    html_content = '''<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Projet ANSSI - Visualisation des Vulnérabilités CVE</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: #f5f5f5;
        }
        
        .markdown-cell, .code-cell {
            background-color: white;
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        
        .markdown-cell h1 {
            color: #2c3e50;
            border-bottom: 3px solid #3498db;
            padding-bottom: 10px;
            margin-top: 0;
        }
        
        .markdown-cell h2 {
            color: #34495e;
            border-bottom: 2px solid #95a5a6;
            padding-bottom: 8px;
        }
        
        .markdown-cell h3 {
            color: #555;
        }
        
        .markdown-cell p {
            margin: 10px 0;
        }
        
        .markdown-cell li {
            margin-left: 20px;
        }
        
        .code-input {
            background-color: #f8f9fa;
            border-left: 4px solid #3498db;
            padding: 15px;
            margin: 0;
            overflow-x: auto;
            font-family: "Monaco", "Menlo", "Ubuntu Mono", monospace;
            font-size: 13px;
            line-height: 1.4;
        }
        
        .code-outputs {
            margin-top: 15px;
            padding-top: 15px;
            border-top: 1px solid #e1e4e8;
        }
        
        .output-stream, .output-text, .output-error {
            background-color: #f6f8fa;
            padding: 12px;
            margin: 8px 0;
            overflow-x: auto;
            font-family: "Monaco", "Menlo", "Ubuntu Mono", monospace;
            font-size: 12px;
            border-left: 4px solid #28a745;
        }
        
        .output-error {
            border-left-color: #dc3545;
            color: #dc3545;
        }
        
        .output-image {
            max-width: 100%;
            height: auto;
            margin: 15px 0;
            border-radius: 4px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.1);
        }
        
        .output-html {
            margin: 10px 0;
        }
        
        code {
            font-family: "Monaco", "Menlo", "Ubuntu Mono", monospace;
        }
        
        .header {
            text-align: center;
            padding: 30px 0;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            border-radius: 8px;
            margin-bottom: 30px;
        }
        
        .footer {
            text-align: center;
            padding: 20px;
            color: #666;
            font-size: 14px;
            margin-top: 40px;
            border-top: 1px solid #ddd;
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>Projet ANSSI</h1>
        <p>Visualisation des Vulnérabilités CVE</p>
    </div>
'''
    
    # Ajouter toutes les cellules
    for cell in cells:
        html_content += cell_to_html(cell) + '\n'
    
    # Pied de page
    html_content += f'''
    <div class="footer">
        <p>Généré le {datetime.now().strftime("%d/%m/%Y à %H:%M:%S")}</p>
        <p>Notebook exporté : {os.path.basename(notebook_path)}</p>
    </div>
</body>
</html>
'''
    
    # Écrire le fichier HTML
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    print(f"Export réussi !")
    print(f"Fichier créé : {output_path}")
    print(f"Taille : {len(html_content):,} caractères")
    print(f"Nombre de cellules : {len(cells)}")
    
    return output_path

if __name__ == '__main__':
    notebook_file = 'Notebook_projet_ANSSI.ipynb'
    
    if os.path.exists(notebook_file):
        output = notebook_to_html(notebook_file)
        print(f"\nOuvrez le fichier dans votre navigateur : file://{os.path.abspath(output)}")
    else:
        print(f"Erreur : Le fichier {notebook_file} n'existe pas")
        print(f"Répertoire actuel : {os.getcwd()}")
