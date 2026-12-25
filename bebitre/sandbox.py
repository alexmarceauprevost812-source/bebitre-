"""
Bébitre — Bac à sable.

L'étape 3 attaque pour vrai : elle exécute le code du projet. Pour ne jamais
toucher à ton vrai projet, on travaille sur une COPIE jetable, dans un dossier
temporaire. Si une attaque casse ou efface quelque chose, c'est la copie qui
y goûte, pas ton LexCore.
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from .config import DOSSIERS_IGNORES, ConfigBebitre


def _ignorer(dossier, noms):
    return [n for n in noms if n in DOSSIERS_IGNORES]


class BacASable:
    """Copie jetable du projet. À utiliser avec `with`."""

    def __init__(self, cfg: ConfigBebitre):
        self.cfg = cfg
        self.chemin: Path | None = None

    def __enter__(self) -> Path:
        tmp = Path(tempfile.mkdtemp(prefix="bebitre_bac_"))
        cible = tmp / self.cfg.racine.name
        shutil.copytree(
            self.cfg.racine, cible,
            ignore=_ignorer, symlinks=False, ignore_dangling_symlinks=True,
        )
        self.chemin = cible
        return cible

    def __exit__(self, *exc) -> None:
        if self.chemin and self.chemin.exists():
            shutil.rmtree(self.chemin.parent, ignore_errors=True)
        self.chemin = None
