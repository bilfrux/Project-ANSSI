# ============================================================================
# MODULE : ACCÈS RÉSEAU RESPONSABLE (délai, timeout, nouvelles tentatives, cache)
# ============================================================================
# Toutes les requêtes HTTP du projet passent par ce module, ce qui garantit :
#   - un délai minimum entre deux requêtes (cf. §8 du sujet : rate limiting) ;
#   - un timeout (le programme ne peut pas rester bloqué indéfiniment) ;
#   - la vérification du code HTTP et quelques nouvelles tentatives (429, 5xx) ;
#   - un cache local optionnel des réponses JSON (relancer le script est rapide
#     et ne sollicite pas inutilement les serveurs).

import json
import time
from pathlib import Path

import requests

from config import (
    DELAI_REQUETES,
    TIMEOUT_REQUETES,
    NB_TENTATIVES,
    CACHE_DUREE_HEURES,
    USER_AGENT,
)


class ErreurReseau(Exception):
    """Erreur levée lorsqu'une ressource distante ne peut pas être récupérée."""

    def __init__(self, message, code_http=None):
        super().__init__(message)
        self.code_http = code_http


_session = requests.Session()
_session.headers["User-Agent"] = USER_AGENT

_etat = {
    "delai": float(DELAI_REQUETES),
    "lecture_cache": True,
    "derniere_requete": 0.0,
}


def definir_delai(secondes):
    """Modifie le délai minimum (en secondes) entre deux requêtes."""
    _etat["delai"] = max(0.0, float(secondes))


def definir_lecture_cache(active):
    """Active ou désactive la lecture du cache (les réponses restent enregistrées)."""
    _etat["lecture_cache"] = bool(active)


def _respecter_delai():
    """Attend si nécessaire pour respecter le délai entre deux requêtes."""
    attente = _etat["delai"] - (time.monotonic() - _etat["derniere_requete"])
    if attente > 0:
        time.sleep(attente)
    _etat["derniere_requete"] = time.monotonic()


def telecharger(url):
    """
    Effectue une requête GET en respectant le délai, le timeout et les tentatives.

    Paramètre:
        url (str): URL à télécharger

    Retour:
        requests.Response: réponse HTTP (code 2xx)

    Lève:
        ErreurReseau: si la ressource est introuvable ou inaccessible
    """
    derniere_erreur = None

    for tentative in range(1, NB_TENTATIVES + 1):
        _respecter_delai()
        try:
            reponse = _session.get(url, timeout=TIMEOUT_REQUETES)
        except requests.RequestException as e:
            derniere_erreur = e
        else:
            if reponse.ok:
                return reponse
            if reponse.status_code == 429 or reponse.status_code >= 500:
                # Erreur temporaire : on réessaie après une pause
                derniere_erreur = f"HTTP {reponse.status_code}"
            else:
                # 404, 400... : inutile de réessayer
                raise ErreurReseau(f"HTTP {reponse.status_code} pour {url}", reponse.status_code)

        if tentative < NB_TENTATIVES:
            time.sleep(2 ** tentative)

    raise ErreurReseau(f"échec après {NB_TENTATIVES} tentatives pour {url} ({derniere_erreur})")


def _cache_valide(fichier):
    """Indique si un fichier de cache existe et n'est pas trop ancien."""
    if not _etat["lecture_cache"] or fichier is None or not fichier.exists():
        return False
    age_heures = (time.time() - fichier.stat().st_mtime) / 3600
    return age_heures < CACHE_DUREE_HEURES


def recuperer_json(url, fichier_cache=None):
    """
    Récupère une ressource JSON, depuis le cache local si possible.

    Paramètres:
        url (str): URL de la ressource JSON
        fichier_cache (Path | None): fichier où mettre la réponse en cache

    Retour:
        dict | list: contenu JSON décodé

    Lève:
        ErreurReseau: si la ressource est inaccessible ou n'est pas du JSON
    """
    fichier_cache = Path(fichier_cache) if fichier_cache else None

    if _cache_valide(fichier_cache):
        try:
            return json.loads(fichier_cache.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass  # cache corrompu : on retélécharge

    reponse = telecharger(url)
    try:
        data = reponse.json()
    except ValueError as e:
        raise ErreurReseau(f"réponse non JSON pour {url}") from e

    if fichier_cache is not None:
        try:
            fichier_cache.parent.mkdir(parents=True, exist_ok=True)
            fichier_cache.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass  # le cache est une optimisation : une erreur d'écriture n'est pas bloquante

    return data
