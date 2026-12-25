"""
Bébitre — ÉTAPE 3 : VRAIES ATTAQUES (fuzzing)  🕷️

L'araignée brasse le code pour trouver ce qui plante (crash), ce qui fige
(gel / jam) et ce qui s'écroule sous la charge (résistance). Et quand elle
trouve une faille, elle met le poids dessus (acharnement) au lieu de passer
à la suivante.

Le flow :
  1. Reconnaissance : regarder TOUT le projet, décider par où commencer
     (les gros fichiers juteux d'abord, puis les plus petits).
  2. Attaquer les fichiers, plusieurs en parallèle, chacun dans un
     sous-processus isolé.

Tout tourne sur une COPIE (bac à sable), jamais sur l'original.

⚠️ L'étape 3 EXÉCUTE le code du projet. Ne la lance que sur TES projets.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .. import recon
from ..config import (
    ConfigBebitre,
    DOSSIERS_IGNORES,
    GRAVITE_HAUTE,
    GRAVITE_MOYENNE,
    GRAVITE_INFO,
)
from ..sandbox import BacASable
from ..trouvaille import Trouvaille
from ..utils import chemin_relatif


_WORKER = Path(__file__).resolve().parent.parent / "_fuzz_worker.py"


def _cibles(racine_bac: Path) -> list[Path]:
    """Ordre d'attaque décidé par la reconnaissance (juteux d'abord)."""
    cfg_bac = ConfigBebitre(racine=racine_bac, etapes=(2,))
    plan = recon.analyser(cfg_bac)
    cibles = [
        c for c in plan.cibles_ordonnees()
        if not c.name.startswith("test_")
        and c.name not in {"setup.py", "conftest.py"}
        and not any(part in DOSSIERS_IGNORES for part in c.parts)
    ]
    return cibles


def _attaquer_fichier(cfg: ConfigBebitre, fichier: Path, racine_bac: Path) -> list[Trouvaille]:
    config_json = json.dumps({
        "nb_essais": cfg.nb_essais_par_fonction,
        "timeout": cfg.timeout_attaque,
        "graine": cfg.graine,
        "escalade": cfg.secondes_acharnement,
        "stress": cfg.tests_resistance,
        "budget_fichier": cfg.budget_par_fichier,
    })
    with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False,
                                     encoding="utf-8") as f:
        fichier_res = f.name
    rel = chemin_relatif(fichier, racine_bac)
    budget = int(cfg.budget_par_fichier + 20)

    tue = False
    try:
        subprocess.run(
            [sys.executable, "-I", str(_WORKER),
             fichier_res, str(fichier), str(racine_bac), config_json],
            capture_output=True, timeout=budget, check=False,
        )
    except subprocess.TimeoutExpired:
        tue = True
    except OSError:
        return []

    try:
        with open(fichier_res, "r", encoding="utf-8") as f:
            lignes = f.read().splitlines()
    except OSError:
        lignes = []
    finally:
        try:
            Path(fichier_res).unlink()
        except OSError:
            pass

    trouvailles: list[Trouvaille] = []
    for ligne in lignes:
        try:
            d = json.loads(ligne)
        except json.JSONDecodeError:
            continue
        trouvailles.append(_trouvaille_depuis(d, rel))
    trouvailles = [t for t in trouvailles if t is not None]

    if tue and not any("Gel" in t.categorie for t in trouvailles):
        trouvailles.append(Trouvaille(
            etape="attaques", categorie=f"Processus tué : {rel}", gravite=GRAVITE_HAUTE,
            fichier=rel,
            description=("L'attaque de ce fichier a dépassé le temps limite et a été "
                         "coupée. Ça sent la boucle infinie ou une attente sans fin."),
            reparation=("Cherche une boucle sans sortie ou une attente sans délai. "
                        "Ajoute une limite de temps ou de taille."),
        ))
    return trouvailles


def _trouvaille_depuis(d: dict, rel: str) -> Trouvaille | None:
    genre = d.get("type")
    fonction = d.get("fonction", "?")
    detail = d.get("detail", "")
    entree = d.get("entree", "")
    ligne = d.get("ligne")

    if genre == "crash":
        return Trouvaille(
            etape="attaques", categorie=f"Plante : {fonction}()",
            gravite=GRAVITE_MOYENNE, fichier=rel, ligne=ligne,
            description=(f"La fonction {fonction}() plante sur une entrée inattendue "
                        f"({detail.split(':')[0]}). Quelqu'un peut faire tomber ce code "
                        "avec la bonne entrée."),
            reparation=("Valide les entrées au début de la fonction (type, bornes, "
                        "longueur) et renvoie une erreur propre (raise ValueError). "
                        "Rejoue l'entrée ci-dessous pour reproduire."),
            preuve=f"entrée: {entree}\n{detail}",
            extra={"trace": d.get("trace", "")},
        )
    if genre == "gel":
        return Trouvaille(
            etape="attaques", categorie=f"Gel / jam : {fonction}()",
            gravite=GRAVITE_HAUTE, fichier=rel, ligne=ligne,
            description=(f"La fonction {fonction}() fige (ne répond plus) sur une "
                        "certaine entrée. Dans un noyau ou un service, c'est un blocage "
                        "— un déni de service."),
            reparation=("Trouve la boucle ou la récursion sans limite. Ajoute une borne "
                        "(taille max, profondeur max, délai)."),
            preuve=f"entrée: {entree}",
        )
    if genre == "acharnement":
        return Trouvaille(
            etape="attaques", categorie=f"Acharnement : {fonction}()",
            gravite=GRAVITE_HAUTE if d.get("gel") else GRAVITE_MOYENNE,
            fichier=rel, ligne=ligne,
            description="🕷️ " + detail,
            reparation=("La faille n'est pas isolée : plusieurs entrées proches cassent "
                        "cette fonction. Blinde ses entrées en premier — c'est un point "
                        "chaud. Voici le plus petit cas qui casse encore."),
            preuve=f"entrée minimale: {d.get('entree_minimale', '')}",
        )
    if genre == "resistance":
        mesures = d.get("mesures", {})
        detail_mesures = ", ".join(f"{k} car.→{v}s" for k, v in mesures.items())
        return Trouvaille(
            etape="attaques", categorie=f"Résistance : {fonction}()",
            gravite=GRAVITE_HAUTE, fichier=rel, ligne=ligne,
            description=detail,
            reparation=("Mets une limite de taille sur l'entrée (rejette ce qui est trop "
                        "gros) et évite les algorithmes qui explosent avec la taille "
                        "(ex. du O(n²) dans une boucle)."),
            preuve=f"temps selon la taille de l'entrée: {detail_mesures}",
        )
    if genre == "non_testable":
        return Trouvaille(
            etape="attaques", categorie=f"Non testé : {rel}", gravite=GRAVITE_INFO,
            fichier=rel,
            description=("Bébitre n'a pas pu attaquer ce fichier (dépendance manquante "
                        "ou il ne s'importe pas seul)."),
            reparation=("Installe les dépendances du projet avant de relancer pour que "
                        "ce fichier soit testé aussi."),
            preuve=detail,
        )
    return None


def executer(cfg: ConfigBebitre) -> list[Trouvaille]:
    if not cfg.bac_a_sable:
        return [Trouvaille(
            etape="attaques", categorie="Attaques sautées", gravite=GRAVITE_INFO,
            description="Les attaques ont été désactivées (bac à sable obligatoire).",
            reparation="Garde bac_a_sable=True pour exécuter l'étape 3 en sécurité.",
        )]

    trouvailles: list[Trouvaille] = []
    with BacASable(cfg) as racine_bac:
        cibles = _cibles(racine_bac)
        if not cibles:
            return [Trouvaille(
                etape="attaques", categorie="Rien à attaquer", gravite=GRAVITE_INFO,
                description=("Aucun fichier Python importable trouvé. Le fuzzing vise "
                            "le Python pour l'instant (C/noyau à venir)."),
                reparation="",
            )]
        n = max(1, min(cfg.parallele, 4))
        with ThreadPoolExecutor(max_workers=n) as ex:
            futurs = [ex.submit(_attaquer_fichier, cfg, f, racine_bac) for f in cibles]
            for fut in futurs:
                try:
                    trouvailles.extend(fut.result())
                except Exception:
                    pass
    return trouvailles
