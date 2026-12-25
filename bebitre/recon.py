"""
Bébitre — RECONNAISSANCE (le flow intelligent).

Avant de frapper, la bébitte regarde TOUT le projet et dresse un plan :
- quels fichiers ont des points dangereux (eval, os.system, réseau, fichiers…) ;
- quelles fonctions existent et combien d'entrées elles prennent ;
- par où commencer l'attaque (les fichiers les plus « juteux » en premier).

Ce plan sert à ordonner l'étape 3 : on attaque d'abord là où ça peut faire mal.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from .config import ConfigBebitre, DOSSIERS_IGNORES, GRAVITE_INFO
from .trouvaille import Trouvaille
from .utils import chemin_relatif, lire_texte, parcourir_fichiers


# Modules / appels qui rendent un fichier « juteux » à attaquer.
SINKS = {
    "eval": 5, "exec": 5, "compile": 3,
    "os": 2, "subprocess": 4, "socket": 3, "pickle": 4,
    "marshal": 4, "ctypes": 4, "yaml": 2, "requests": 1, "urllib": 1,
    "open": 1, "shutil": 2, "sqlite3": 2,
}


@dataclass
class InfoFichier:
    chemin: Path
    rel: str
    fonctions: list[str] = field(default_factory=list)
    nb_classes: int = 0
    sinks: list[str] = field(default_factory=list)
    a_point_entree: bool = False
    score: int = 0
    taille: int = 0


@dataclass
class ReconResultat:
    fichiers: list[InfoFichier] = field(default_factory=list)
    trouvailles: list[Trouvaille] = field(default_factory=list)

    def cibles_ordonnees(self) -> list[Path]:
        """Fichiers Python à attaquer : les plus juteux d'abord, puis les plus
        petits fichiers ensuite (comme l'a demandé le plan de l'araignée)."""
        py = [f for f in self.fichiers if f.chemin.suffix == ".py"]
        py.sort(key=lambda f: (-f.score, f.taille))
        return [f.chemin for f in py]


def _analyser_fichier_py(contenu: str, chemin: Path, rel: str) -> InfoFichier:
    info = InfoFichier(chemin=chemin, rel=rel)
    try:
        info.taille = chemin.stat().st_size
    except OSError:
        info.taille = len(contenu)
    try:
        arbre = ast.parse(contenu)
    except SyntaxError:
        return info

    for noeud in ast.walk(arbre):
        if isinstance(noeud, ast.FunctionDef) and not noeud.name.startswith("_"):
            info.fonctions.append(noeud.name)
        elif isinstance(noeud, ast.ClassDef):
            info.nb_classes += 1
        elif isinstance(noeud, ast.Import):
            for a in noeud.names:
                racine_mod = a.name.split(".")[0]
                if racine_mod in SINKS:
                    info.sinks.append(racine_mod)
        elif isinstance(noeud, ast.ImportFrom):
            if noeud.module:
                racine_mod = noeud.module.split(".")[0]
                if racine_mod in SINKS:
                    info.sinks.append(racine_mod)
        elif isinstance(noeud, (ast.Name,)) and noeud.id in ("eval", "exec", "compile"):
            info.sinks.append(noeud.id)

    # Point d'entrée : if __name__ == "__main__"
    if '__main__' in contenu and '__name__' in contenu:
        info.a_point_entree = True

    # Score de « jutosité »
    score = len(info.fonctions) * 1
    for s in set(info.sinks):
        score += SINKS.get(s, 0)
    if info.a_point_entree:
        score += 1
    info.score = score
    return info


def analyser(cfg: ConfigBebitre) -> ReconResultat:
    res = ReconResultat()
    for chemin in parcourir_fichiers(cfg):
        rel = chemin_relatif(chemin, cfg.racine)
        if chemin.suffix == ".py":
            contenu = lire_texte(chemin)
            if contenu is None:
                continue
            res.fichiers.append(_analyser_fichier_py(contenu, chemin, rel))

    # Une trouvaille INFO qui résume le plan (apparaît dans le rapport).
    nb_fonctions = sum(len(f.fonctions) for f in res.fichiers)
    chauds = sorted(res.fichiers, key=lambda f: -f.score)[:5]
    plan = "; ".join(f"{f.rel} (score {f.score})" for f in chauds if f.score > 0)
    res.trouvailles.append(Trouvaille(
        etape="recon",
        categorie="Plan d'attaque (reconnaissance)",
        gravite=GRAVITE_INFO,
        description=(
            f"Bébitre a cartographié {len(res.fichiers)} fichier(s) Python et "
            f"{nb_fonctions} fonction(s). Il attaquera d'abord les fichiers les "
            "plus juteux (ceux qui touchent au système, au réseau ou exécutent "
            "du code)."
        ),
        reparation="",
        preuve=f"Cibles prioritaires : {plan}" if plan else "Aucune cible à risque repérée.",
    ))
    return res
