"""
Bébitre — ÉTAPE 3 : VRAIES ATTAQUES (fuzzing)

But : ne plus seulement LIRE le code, mais le BRASSER. On envoie des milliers
d'entrées méchantes aux fonctions du projet pour trouver ce qui plante (crash)
ou ce qui fige (gel / jam) — exactement ce qu'on veut éviter dans un noyau.

Tout tourne :
  - sur une COPIE du projet (bac à sable), jamais sur l'original ;
  - dans des sous-processus isolés avec des limites de mémoire et de temps,
    pour qu'un bug du code cible ne fasse pas tomber Bébitre.

⚠️  L'étape 3 EXÉCUTE le code du projet. Ne la lance que sur TES projets,
    dans un environnement que tu peux jeter. C'est la règle de l'outil.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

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


def _fichiers_python(racine: Path) -> list[Path]:
    fichiers = []
    for chemin in racine.rglob("*.py"):
        if any(part in DOSSIERS_IGNORES for part in chemin.parts):
            continue
        # On saute les fichiers de tests et les points d'entrée bruyants.
        if chemin.name.startswith("test_") or chemin.name in {"setup.py", "conftest.py"}:
            continue
        fichiers.append(chemin)
    return fichiers


def _attaquer_fichier(cfg: ConfigBebitre, fichier: Path, racine_bac: Path,
                      racine_vraie: Path) -> list[Trouvaille]:
    config_json = json.dumps({
        "nb_essais": cfg.nb_essais_par_fonction,
        "timeout": cfg.timeout_attaque,
        "graine": cfg.graine,
    })
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".jsonl", delete=False, encoding="utf-8"
    ) as f:
        fichier_res = f.name

    # Chemin du fichier tel qu'il apparaît dans le VRAI projet (pour le rapport).
    rel = chemin_relatif(fichier, racine_bac)

    # Temps max pour tout le fichier : généreux, car un fichier = plusieurs
    # fonctions × plusieurs essais.
    budget = int(cfg.timeout_attaque * 20 + 45)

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

    trouvailles: list[Trouvaille] = []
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

    for ligne in lignes:
        try:
            d = json.loads(ligne)
        except json.JSONDecodeError:
            continue
        genre = d.get("type")
        fonction = d.get("fonction", "?")
        detail = d.get("detail", "")
        entree = d.get("entree", "")
        ligne_src = d.get("ligne")

        if genre == "crash":
            trouvailles.append(Trouvaille(
                etape="attaques", categorie=f"Plante : {fonction}()",
                gravite=GRAVITE_MOYENNE, fichier=rel, ligne=ligne_src,
                description=(
                    f"La fonction {fonction}() plante sur une entrée inattendue "
                    f"({detail.split(':')[0]}). Un utilisateur ou un attaquant peut "
                    "faire tomber ce bout de code avec la bonne entrée."
                ),
                reparation=(
                    "Valide les entrées au début de la fonction (type, bornes, "
                    "longueur) et renvoie une erreur propre (raise ValueError) "
                    "au lieu de laisser Python planter. Rejoue l'entrée ci-dessous "
                    "pour reproduire."
                ),
                preuve=f"entrée: {entree}\n{detail}",
                extra={"trace": d.get("trace", "")},
            ))
        elif genre == "gel":
            trouvailles.append(Trouvaille(
                etape="attaques", categorie=f"Gel / jam : {fonction}()",
                gravite=GRAVITE_HAUTE, fichier=rel, ligne=ligne_src,
                description=(
                    f"La fonction {fonction}() fige (ne répond plus) sur une "
                    "certaine entrée. Dans un noyau ou un service, ça veut dire "
                    "blocage — c'est un déni de service."
                ),
                reparation=(
                    "Cherche la boucle ou la récursion qui n'a pas de limite. "
                    "Ajoute une borne (taille max, profondeur max, délai) pour "
                    "que ça s'arrête au lieu de figer."
                ),
                preuve=f"entrée: {entree}",
            ))
        elif genre == "non_testable":
            trouvailles.append(Trouvaille(
                etape="attaques", categorie=f"Non testé : {rel}",
                gravite=GRAVITE_INFO, fichier=rel,
                description=(
                    "Bébitre n'a pas pu attaquer ce fichier (une dépendance "
                    "manque ou il ne s'importe pas tout seul)."
                ),
                reparation=(
                    "Installe les dépendances du projet dans l'environnement avant "
                    "de relancer, pour que ce fichier soit testé lui aussi."
                ),
                preuve=detail,
            ))

    if tue and not any(t.categorie.startswith("Gel") for t in trouvailles):
        trouvailles.append(Trouvaille(
            etape="attaques", categorie=f"Processus tué : {rel}",
            gravite=GRAVITE_HAUTE, fichier=rel,
            description=(
                "L'attaque de ce fichier a dépassé le temps limite et a été "
                "coupée de force. Ça sent la boucle infinie ou une attente qui "
                "ne finit jamais."
            ),
            reparation=(
                "Regarde ce fichier pour une boucle sans sortie ou une attente "
                "sans délai. Ajoute une limite de temps ou de taille."
            ),
        ))
    return trouvailles


def executer(cfg: ConfigBebitre) -> list[Trouvaille]:
    """Lance l'étape 3 au complet (sur une copie bac à sable)."""
    if not cfg.bac_a_sable:
        # Par sécurité, on exige le bac à sable. On ne touche jamais l'original.
        return [Trouvaille(
            etape="attaques", categorie="Attaques sautées",
            gravite=GRAVITE_INFO,
            description="Les attaques ont été désactivées (bac à sable obligatoire).",
            reparation="Garde bac_a_sable=True pour exécuter l'étape 3 en sécurité.",
        )]

    trouvailles: list[Trouvaille] = []
    with BacASable(cfg) as racine_bac:
        fichiers = _fichiers_python(racine_bac)
        if not fichiers:
            return [Trouvaille(
                etape="attaques", categorie="Rien à attaquer",
                gravite=GRAVITE_INFO,
                description=(
                    "Aucun fichier Python importable trouvé. Le fuzzing de "
                    "Bébitre vise le Python pour l'instant (C/noyau à venir)."
                ),
                reparation="",
            )]
        for fichier in fichiers:
            trouvailles.extend(
                _attaquer_fichier(cfg, fichier, racine_bac, cfg.racine)
            )
    return trouvailles
