"""
Bébitre — Bac à sable (la copie jetable).

L'étape 3 attaque pour vrai : elle exécute le code du projet. Pour ne jamais
toucher à ton vrai projet, on travaille sur une COPIE jetable, dans un dossier
temporaire. Si une attaque casse ou efface un fichier du projet, c'est la
copie qui y goûte, pas ton LexCore.

La copie est faite à la main (pas shutil.copytree) pour trois raisons :
  - elle ne plante pas sur un lien cassé ou illisible (liens WSL sous Windows) ;
  - elle ne suit pas les liens (rien n'est copié depuis l'extérieur du projet) ;
  - elle respecte les dossiers exclus (pas la peine de copier externe/).

Ce que la copie NE fait PAS : elle n'empêche pas, à elle seule, le code
attaqué d'écrire ailleurs sur le disque. Voir bebitre/_garde_fous.py et la
section « Limites honnêtes » du README.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

from .config import DOSSIERS_IGNORES, ConfigBebitre

# On ne copie pas les très gros fichiers (données, images disque…).
TAILLE_MAX_COPIE = 20 * 1024 * 1024


class BacASable:
    """Copie jetable du projet. À utiliser avec `with`."""

    def __init__(self, cfg: ConfigBebitre):
        self.cfg = cfg
        self.chemin: Path | None = None
        self.travail: Path | None = None   # dossier de travail jetable (cwd du code attaqué)
        self.non_copies: int = 0

    def __enter__(self) -> Path:
        tmp = Path(tempfile.mkdtemp(prefix="bebitre_bac_"))
        cible = tmp / self.cfg.racine.name
        self._copier(self.cfg.racine, cible)
        self.travail = tmp / "_travail"
        self.travail.mkdir(exist_ok=True)
        self.chemin = cible
        return cible

    def _copier(self, source: Path, cible: Path) -> None:
        cible.mkdir(parents=True, exist_ok=True)
        for dossier, sous, fichiers in os.walk(source, followlinks=False,
                                               onerror=lambda e: None):
            rel = os.path.relpath(dossier, source).replace("\\", "/")
            gardes = []
            for d in sous:
                if d in DOSSIERS_IGNORES:
                    continue
                rel_d = d if rel in (".", "") else f"{rel}/{d}"
                if self.cfg.est_exclu(rel_d) or os.path.islink(os.path.join(dossier, d)):
                    continue
                gardes.append(d)
            sous[:] = gardes
            dest = cible if rel in (".", "") else cible / rel
            try:
                dest.mkdir(parents=True, exist_ok=True)
            except OSError:
                continue
            for nom in fichiers:
                src = os.path.join(dossier, nom)
                try:
                    if os.path.islink(src) or not os.path.isfile(src):
                        self.non_copies += 1
                        continue
                    if os.path.getsize(src) > TAILLE_MAX_COPIE:
                        self.non_copies += 1
                        continue
                    shutil.copy2(src, dest / nom)
                except OSError:
                    self.non_copies += 1

    def __exit__(self, *exc) -> None:
        if self.chemin and self.chemin.exists():
            shutil.rmtree(self.chemin.parent, ignore_errors=True)
        self.chemin = None
        self.travail = None
