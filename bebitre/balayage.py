"""
Bébitre — BALAYAGE des fichiers (robuste).

Leçon dure apprise : sous Windows, un lien fait par WSL peut être illisible
pour Python et faire tomber TOUTE l'étape — le résumé a alors l'air propre
(« aucune faille ») alors que RIEN n'a été lu. C'est le pire des mensonges :
le faux calme.

Ici, la règle est simple : un fichier illisible est **sauté et compté**, il
n'arrête jamais le balayage. On garde la liste de ce qui a été lu et de ce
qui a été sauté (avec la raison), pour que le rapport dise toujours la vérité.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .config import (
    DOSSIERS_IGNORES,
    EXTENSIONS_BINAIRES,
    TAILLE_MAX_FICHIER,
    ConfigBebitre,
)


@dataclass
class ResultatBalayage:
    fichiers: list[Path] = field(default_factory=list)   # fichiers texte lisibles
    sautes: list[tuple[str, str]] = field(default_factory=list)  # (chemin, raison)
    nb_binaires: int = 0

    @property
    def lus(self) -> int:
        return len(self.fichiers)


def _rel(chemin: Path, racine: Path) -> str:
    try:
        return str(chemin.resolve().relative_to(racine.resolve()))
    except (ValueError, OSError):
        return str(chemin)


def balayer(cfg: ConfigBebitre) -> ResultatBalayage:
    """Parcourt le projet SANS jamais planter. Compte tout ce qui est sauté."""
    res = ResultatBalayage()
    racine = cfg.racine

    def sur_erreur(err: OSError) -> None:
        # Un dossier illisible : on le note et on continue.
        nom = getattr(err, "filename", "") or "(dossier)"
        res.sautes.append((str(nom), f"dossier illisible ({type(err).__name__})"))

    for dossier, sous_dossiers, fichiers in os.walk(racine, onerror=sur_erreur, followlinks=False):
        # On élague les dossiers de bruit (en place, pour ne pas y descendre).
        sous_dossiers[:] = [d for d in sous_dossiers if d not in DOSSIERS_IGNORES]
        for nom in fichiers:
            chemin = Path(dossier) / nom
            if chemin.suffix.lower() in EXTENSIONS_BINAIRES:
                res.nb_binaires += 1
                continue
            rel = _rel(chemin, racine)
            # stat() peut lever sous Windows (lien WSL illisible, WinError 1920).
            try:
                st = chemin.stat()
            except OSError as e:
                res.sautes.append((rel, f"illisible ({type(e).__name__})"))
                continue
            if not os.path.isfile(chemin):
                continue
            if st.st_size > TAILLE_MAX_FICHIER:
                res.sautes.append((rel, f"trop gros ({st.st_size // 1024} Ko)"))
                continue
            if not cfg.chemin_autorise(chemin):
                res.sautes.append((rel, "hors de la portée autorisée"))
                continue
            # Petite sonde : le fichier s'ouvre-t-il vraiment ? (droits, lien cassé)
            try:
                with open(chemin, "rb") as f:
                    f.read(1)
            except OSError as e:
                res.sautes.append((rel, f"illisible ({type(e).__name__})"))
                continue
            res.fichiers.append(chemin)

    return res
