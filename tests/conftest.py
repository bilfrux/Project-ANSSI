# Configuration commune des tests : rend les modules du projet importables et
# utilise config.py.example si config.py n'existe pas (dépôt fraîchement cloné).

import importlib.machinery
import importlib.util
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # pas de fenêtre pendant les tests

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))

if not (RACINE / "config.py").exists() and "config" not in sys.modules:
    chargeur = importlib.machinery.SourceFileLoader("config", str(RACINE / "config.py.example"))
    spec = importlib.util.spec_from_loader("config", chargeur)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sys.modules["config"] = module
