"""
Bébitre — BALAYAGE des fichiers (robuste).

Leçon dure apprise : sous Windows, un lien fait par WSL peut être illisible
pour Python et faire tomber TOUTE l'étape — le résumé a alors l'air propre
(« aucune faille ») alors que RIEN n'a été lu. C'est le pire des mensonges :
le faux calme.

Ici, la règle est simple : un fichier illisible est **sauté et compté**, il
n'arrête jamais le balayage. On garde la liste de ce qui a été lu et de ce
qui a été sauté (avec la raison), pour que le rapport dise toujours la vérité.

Le projet est parcouru UNE seule fois ; tout le monde réutilise ce résultat.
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

# Fichiers dont le NOM seul mérite un coup d'œil (souvent pleins de secrets).
NOMS_SENSIBLES = (".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", ".pem")


@dataclass
class ResultatBalayage:
    fichiers: list[Path] = field(default_factory=list)   # fichiers texte lisibles
    sautes: list[tuple[str, str]] = field(default_factory=list)  # (chemin, raison)
    sensibles: list[Path] = field(default_factory=list)  # .env, id_rsa, .pem…
    exclus: list[str] = field(default_factory=list)      # dossiers exclus à la demande
    nb_binaires: int = 0

    @property
    def lus(self) -> int:
        return len(self.fichiers)


def _rel(chemin, racine: Path) -> str:
    try:
        return os.path.relpath(chemin, racine).replace("\\", "/")
    except ValueError:
        return str(chemin)


def balayer(cfg: ConfigBebitre) -> ResultatBalayage:
    """Parcourt le projet SANS jamais planter. Compte tout ce qui est sauté."""
    res = ResultatBalayage()
    racine = cfg.racine

    def sur_erreur(err: OSError) -> None:
        nom = getattr(err, "filename", "") or "(dossier)"
        res.sautes.append((_rel(nom, racine), f"dossier illisible ({type(err).__name__})"))

    for dossier, sous_dossiers, fichiers in os.walk(racine, onerror=sur_erreur, followlinks=False):
        rel_dossier = _rel(dossier, racine)
        cfg.progres(f"balayage : {rel_dossier}")

        # On élague (en place) : dossiers de bruit + dossiers exclus à la demande.
        gardes = []
        for d in sous_dossiers:
            if d in DOSSIERS_IGNORES:
                continue
            rel_d = d if rel_dossier in (".", "") else f"{rel_dossier}/{d}"
            if cfg.est_exclu(rel_d):
                res.exclus.append(rel_d)
                continue
            gardes.append(d)
        sous_dossiers[:] = gardes

        for nom in fichiers:
            chemin = Path(dossier) / nom
            if nom.endswith(NOMS_SENSIBLES) or nom in NOMS_SENSIBLES:
                res.sensibles.append(chemin)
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


def obtenir(cfg: ConfigBebitre) -> ResultatBalayage:
    """Le balayage de cet audit (fait une fois, gardé en cache sur cfg)."""
    bal = getattr(cfg, "_balayage", None)
    if bal is None:
        bal = balayer(cfg)
        cfg._balayage = bal
    return bal
