"""
Bébitre — Petits outils partagés : parcourir les fichiers, lire du texte
sans planter, mesurer l'« entropie » (le désordre) d'une chaîne.
"""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path
from typing import Iterator

from .config import (
    DOSSIERS_IGNORES,
    EXTENSIONS_BINAIRES,
    TAILLE_MAX_FICHIER,
    ConfigBebitre,
)


def parcourir_fichiers(cfg: ConfigBebitre) -> Iterator[Path]:
    """
    Donne tous les fichiers texte du projet, un par un, en sautant les
    dossiers de bruit (node_modules, .git, venv, ...) et les binaires.
    """
    racine = cfg.racine
    for chemin in racine.rglob("*"):
        # On saute tout ce qui est dans un dossier ignoré.
        if any(part in DOSSIERS_IGNORES for part in chemin.parts):
            continue
        if not chemin.is_file():
            continue
        if chemin.suffix.lower() in EXTENSIONS_BINAIRES:
            continue
        try:
            if chemin.stat().st_size > TAILLE_MAX_FICHIER:
                continue
        except OSError:
            continue
        # Garde-fou : jamais hors de la portée autorisée.
        if not cfg.chemin_autorise(chemin):
            continue
        yield chemin


def lire_texte(chemin: Path) -> str | None:
    """Lit un fichier comme du texte. Retourne None si c'est du binaire."""
    try:
        data = chemin.read_bytes()
    except OSError:
        return None
    # Un octet nul = probablement binaire.
    if b"\x00" in data[:4096]:
        return None
    for encodage in ("utf-8", "latin-1"):
        try:
            return data.decode(encodage)
        except UnicodeDecodeError:
            continue
    return None


def chemin_relatif(chemin: Path, racine: Path) -> str:
    """Chemin lisible, relatif à la racine du projet."""
    try:
        return str(Path(chemin).resolve().relative_to(Path(racine).resolve()))
    except ValueError:
        return str(chemin)


def entropie_shannon(texte: str) -> float:
    """
    Mesure le « désordre » d'une chaîne (0 = très régulier, ~6+ = très aléatoire).
    Les clés et jetons ont une entropie haute. Un mot de passe « motdepasse »
    a une entropie basse ; « Gx9$kL2p... » a une entropie haute.
    """
    if not texte:
        return 0.0
    compte = Counter(texte)
    n = len(texte)
    return -sum((c / n) * math.log2(c / n) for c in compte.values())


def masquer(secret: str, debut: int = 4, fin: int = 2) -> str:
    """
    Cache un secret pour le rapport : on montre juste le début et la fin.
    ghp_ABCDEFGHIJKLMNOP  ->  ghp_…OP
    """
    secret = secret.strip()
    if len(secret) <= debut + fin:
        return "…" * len(secret)
    return f"{secret[:debut]}…{secret[-fin:]}"
