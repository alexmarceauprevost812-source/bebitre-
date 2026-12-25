"""
Bébitre — ÉTAPE 3 : VRAIES ATTAQUES (fuzzing)  🕷️  — multiplateforme

Le flow :
  1. Reconnaissance : regarder TOUT le projet, décider par où commencer.
  2. Pour chaque fichier : lister ses fonctions (un sous-processus), puis
     attaquer CHAQUE fonction dans son propre sous-processus.

Détection des GELS partout (Windows compris) : pas de SIGALRM. C'est le
parent qui coupe un sous-processus qui dépasse le délai, et il lit le
« battement de cœur » pour savoir exactement quelle entrée figeait.

Tout tourne sur une COPIE (bac à sable), jamais sur l'original.

⚠️ L'étape 3 EXÉCUTE le code du projet. Ne la lance que sur TES projets.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import time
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

# Sous-processus en cours : pour pouvoir tous les couper si on arrête l'audit.
_ENFANTS: set = set()
_VERROU = threading.Lock()
_ARRET = threading.Event()


def couper_tout() -> None:
    """Coupe tous les sous-processus d'attaque (arrêt demandé ou temps max)."""
    _ARRET.set()
    with _VERROU:
        enfants = list(_ENFANTS)
    for p in enfants:
        try:
            p.kill()
        except OSError:
            pass


def _cibles(racine_bac: Path, cfg: ConfigBebitre) -> list[Path]:
    cfg_bac = ConfigBebitre(racine=racine_bac, etapes=(2,), exclure=cfg.exclure)
    plan = recon.analyser(cfg_bac)
    return [
        c for c in plan.cibles_ordonnees()
        if not c.name.startswith("test_")
        and c.name not in {"setup.py", "conftest.py"}
        and not any(part in DOSSIERS_IGNORES for part in c.parts)
    ]


def _run(cfg, fichier, bac, battement, f_res, mode, budget, travail=None) -> bool:
    """Lance le worker ; retourne True s'il a été coupé (délai dépassé)."""
    config_json = json.dumps({
        "nb_essais": cfg.nb_essais_par_fonction,
        "graine": cfg.graine,
        "escalade": cfg.secondes_acharnement,
        "stress": cfg.tests_resistance,
        "timeout": cfg.timeout_attaque,
    })
    if _ARRET.is_set():
        return False
    try:
        p = subprocess.Popen(
            [sys.executable, "-I", str(_WORKER),
             f_res, str(fichier), str(bac), config_json, battement, mode],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            cwd=str(travail) if travail else None,
        )
    except OSError:
        return False
    with _VERROU:
        _ENFANTS.add(p)
    try:
        p.wait(timeout=budget)
        return False
    except subprocess.TimeoutExpired:
        try:
            p.kill()
            p.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            pass
        return True
    finally:
        with _VERROU:
            _ENFANTS.discard(p)


def _lire_battement(battement: str) -> dict:
    try:
        with open(battement, "r", encoding="utf-8") as b:
            d = json.load(b)
        return d if isinstance(d, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _vider_resultats(f_res: str) -> list[dict]:
    try:
        with open(f_res, "r", encoding="utf-8") as f:
            lignes = f.read().splitlines()
    except OSError:
        return []
    # On repart à zéro pour ne pas relire deux fois.
    try:
        open(f_res, "w").close()
    except OSError:
        pass
    out = []
    for ligne in lignes:
        try:
            out.append(json.loads(ligne))
        except json.JSONDecodeError:
            pass
    return out


def _attaquer_fichier(cfg, fichier, bac, limites: dict, debut: float, travail=None) -> list[Trouvaille]:
    rel = chemin_relatif(fichier, bac)
    trouvailles: list[Trouvaille] = []

    # Temps maximum de l'étape atteint ? On le dit, on n'attaque pas en silence.
    if _ARRET.is_set() or cfg.temps_ecoule():
        return [Trouvaille(
            etape="attaques", categorie=f"Non attaqué (temps max atteint) : {rel}",
            gravite=GRAVITE_INFO, fichier=rel,
            description="L'étape 3 s'est arrêtée avant ce fichier : il n'a PAS été attaqué.",
            reparation="Augmente --temps-max ou exclus des dossiers (--exclure).")]
    cfg.progres(f"attaque : {rel}")

    with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False,
                                     encoding="utf-8") as f:
        f_res = f.name
    with tempfile.NamedTemporaryFile(mode="w", suffix=".battement", delete=False,
                                     encoding="utf-8") as b:
        battement = b.name

    # 1) Lister les fonctions (le chargement du module peut geler → coupé ici).
    budget_lister = int(cfg.timeout_attaque * 3 + 15)
    coupe = _run(cfg, fichier, bac, battement, f_res, "--lister", budget_lister, travail)
    lignes = _vider_resultats(f_res)

    fonctions = []
    for d in lignes:
        if d.get("type") == "limites":
            limites.update(d)
        elif d.get("type") == "fonctions":
            fonctions = d.get("liste", [])
        else:
            t = _trouvaille_depuis(d, rel)
            if t:
                trouvailles.append(t)

    if coupe and not fonctions:
        trouvailles.append(Trouvaille(
            etape="attaques", categorie=f"Gel au chargement : {rel}", gravite=GRAVITE_HAUTE,
            fichier=rel,
            description=("Le fichier fige juste en se chargeant (le délai a été dépassé "
                        "pendant l'import). Boucle ou attente sans fin au niveau du module ?"),
            reparation="Évite le travail lourd ou les boucles au chargement d'un module."))
        for tmp in (f_res, battement):
            try:
                Path(tmp).unlink()
            except OSError:
                pass
        return trouvailles

    # 2) Attaquer chaque fonction dans son propre sous-processus.
    budget_fct = int(min(cfg.budget_par_fichier,
                         cfg.secondes_acharnement + cfg.timeout_attaque * 8 + 10))
    for k, info in enumerate(fonctions):
        nom = info.get("nom", "?")
        ligne = info.get("ligne")
        if _ARRET.is_set() or cfg.temps_ecoule():
            trouvailles.append(Trouvaille(
                etape="attaques", categorie=f"Attaque écourtée (temps max atteint) : {rel}",
                gravite=GRAVITE_INFO, fichier=rel,
                description=(f"{len(fonctions) - k} fonction(s) de ce fichier n'ont PAS été "
                            "attaquées : le temps maximum était écoulé."),
                reparation="Augmente --temps-max."))
            break
        cfg.progres(f"attaque : {rel} → {nom}()")
        coupe = _run(cfg, fichier, bac, battement, f_res, f"--fonction:{nom}", budget_fct, travail)
        for d in _vider_resultats(f_res):
            t = _trouvaille_depuis(d, rel)
            if t:
                trouvailles.append(t)
        if coupe:
            # Le parent a coupé : le battement de cœur dit ce qui figeait.
            bat = _lire_battement(battement)
            phase = bat.get("phase", "")
            entree = bat.get("entree", "")
            if phase == "resistance":
                trouvailles.append(Trouvaille(
                    etape="attaques", categorie=f"Résistance : {nom}()", gravite=GRAVITE_HAUTE,
                    fichier=rel, ligne=bat.get("ligne") or ligne,
                    description=(f"La fonction {nom}() devient trop lente (le délai a été "
                                "dépassé) sous une grosse entrée — risque de blocage."),
                    reparation="Mets une limite de taille sur l'entrée et évite les algos qui explosent.",
                    preuve=f"a figé sur : {entree}"))
            else:
                trouvailles.append(Trouvaille(
                    etape="attaques", categorie=f"Gel / jam : {nom}()", gravite=GRAVITE_HAUTE,
                    fichier=rel, ligne=bat.get("ligne") or ligne,
                    description=(f"La fonction {nom}() fige (ne répond plus) sur une certaine "
                                "entrée. Dans un noyau ou un service, c'est un blocage — un "
                                "déni de service."),
                    reparation="Trouve la boucle ou la récursion sans limite ; ajoute une borne (taille, profondeur, délai).",
                    preuve=f"a figé sur : {entree}"))

    for tmp in (f_res, battement):
        try:
            Path(tmp).unlink()
        except OSError:
            pass
    return trouvailles


def _trouvaille_depuis(d: dict, rel: str):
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
                        f"({detail.split(':')[0]}). Quelqu'un peut faire tomber ce code."),
            reparation=("Valide les entrées au début (type, bornes, longueur) et renvoie "
                        "une erreur propre (raise ValueError). Rejoue l'entrée pour reproduire."),
            preuve=f"entrée: {entree}\n{detail}",
            extra={"trace": d.get("trace", "")})
    if genre == "gel":
        return Trouvaille(
            etape="attaques", categorie=f"Gel / jam : {fonction}()",
            gravite=GRAVITE_HAUTE, fichier=rel, ligne=ligne,
            description=(f"La fonction {fonction}() fige (ne répond plus) sur une certaine "
                        "entrée. Dans un noyau ou un service, c'est un blocage — un déni "
                        "de service."),
            reparation="Trouve la boucle ou la récursion sans limite ; ajoute une borne (taille, profondeur, délai).",
            preuve=f"a figé sur : {entree}")
    if genre == "acharnement":
        return Trouvaille(
            etape="attaques", categorie=f"Acharnement : {fonction}()",
            gravite=GRAVITE_MOYENNE, fichier=rel, ligne=ligne,
            description="🕷️ " + detail,
            reparation=("La faille n'est pas isolée : plusieurs entrées proches cassent cette "
                        "fonction. Blinde-la en premier. Voici le plus petit cas qui casse."),
            preuve=f"entrée minimale: {d.get('entree_minimale', '')}")
    if genre == "resistance":
        mesures = d.get("mesures", {})
        dm = ", ".join(f"{k} car.→{v}s" for k, v in mesures.items())
        return Trouvaille(
            etape="attaques", categorie=f"Résistance : {fonction}()",
            gravite=GRAVITE_HAUTE, fichier=rel, ligne=ligne,
            description=detail,
            reparation="Mets une limite de taille sur l'entrée et évite les algos qui explosent.",
            preuve=f"temps selon la taille: {dm}")
    if genre == "non_testable":
        return Trouvaille(
            etape="attaques", categorie=f"Non testé : {rel}", gravite=GRAVITE_INFO, fichier=rel,
            description=("Bébitre n'a pas pu attaquer ce fichier (dépendance manquante ou il "
                        "ne s'importe pas seul)."),
            reparation="Installe les dépendances du projet avant de relancer.",
            preuve=detail)
    return None


def executer(cfg: ConfigBebitre) -> list[Trouvaille]:
    if not cfg.bac_a_sable:
        return [Trouvaille(
            etape="attaques", categorie="Attaques sautées", gravite=GRAVITE_INFO,
            description="Les attaques ont été désactivées (bac à sable obligatoire).",
            reparation="Garde bac_a_sable=True pour exécuter l'étape 3 en sécurité.")]

    trouvailles: list[Trouvaille] = cfg.tampon()
    limites: dict = {}
    debut = time.time()
    _ARRET.clear()
    cfg.progres("attaque : copie du projet dans le bac à sable…")
    bas = BacASable(cfg)
    with bas as bac:
        cibles = _cibles(bac, cfg)
        if not cibles:
            return [Trouvaille(
                etape="attaques", categorie="Rien à attaquer", gravite=GRAVITE_INFO,
                description=("Aucun fichier Python importable trouvé. Le fuzzing vise le "
                            "Python pour l'instant (C/noyau à venir)."), reparation="")]
        n = max(1, min(int(cfg.parallele or 1), 4))
        with ThreadPoolExecutor(max_workers=n) as ex:
            futurs = [ex.submit(_attaquer_fichier, cfg, f, bac, limites, debut, bas.travail)
                      for f in cibles]
            for fut in futurs:
                try:
                    trouvailles.extend(fut.result())
                except KeyboardInterrupt:
                    couper_tout()
                    raise
                except Exception as e:  # un fichier qui fait planter l'attaque : on le DIT
                    trouvailles.append(Trouvaille(
                        etape="attaques", categorie="⚠️ Attaque interrompue sur un fichier",
                        gravite=GRAVITE_HAUTE,
                        description=f"L'attaque d'un fichier s'est arrêtée sur une erreur : {e}",
                        reparation="Relance ; si ça persiste, signale-le."))

    # Rapport honnête des limites actives (morceau 2).
    if limites:
        actives = ["coupure du sous-processus par le parent (toutes plateformes)"]
        actives.append("limite mémoire : " + ("oui" if limites.get("resource") else "non (Windows)"))
        actives.append("alarme par appel : " + ("oui" if limites.get("alarm") else "non (Windows)"))
        trouvailles.append(Trouvaille(
            etape="attaques", categorie="Limites actives pendant les attaques",
            gravite=GRAVITE_INFO,
            description="Protections réellement en place pendant le fuzzing.",
            preuve="; ".join(actives)))
    return trouvailles
