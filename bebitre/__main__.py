"""
Bébitre — Ligne de commande.

Exemples :
    python -m bebitre /chemin/vers/LexCore
    python -m bebitre . --etapes 1,2              (secrets + défenses, aucune attaque)
    python -m bebitre . --exclure externe,build   (ne pas descendre dans ces dossiers)
    python -m bebitre . --temps-max 120           (2 minutes maximum par étape)
    python -m bebitre . --essais 100              (fuzzing plus poussé)

Codes de sortie (pas de faux ✅) :
    0  audit complet
    2  mauvaise commande ou dossier refusé
    3  résultat NON FIABLE (rien n'a été lu, ou une étape a planté)
    4  résultat PARTIEL (temps maximum atteint ou audit arrêté avant la fin)
"""

from __future__ import annotations

import argparse
import datetime as _dt
import signal
import sys
import time
from pathlib import Path

from .config import ConfigBebitre
from .core import auditer
from .rapport import ecrire_rapports, resume_terminal


BANNIERE = r"""
  🕷️  B É B I T R E
  une araignée dans ton code — audit de sécurité
"""


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bebitre",
        description="Bébitre — trouve les secrets, les failles, et attaque pour "
                    "trouver où ton projet casse ou gèle. Pour TES projets.",
    )
    p.add_argument("projet", help="Dossier du projet à auditer.")
    p.add_argument("--etapes", default="1,2,3,4",
                   help="Étapes à faire, séparées par des virgules (défaut 1,2,3,4).")
    p.add_argument("--exclure", default="",
                   help="Dossiers à ne pas regarder, séparés par des virgules. "
                        "Un nom (externe) ou un chemin (externe/mingw).")
    p.add_argument("--temps-max", type=float, default=300.0,
                   help="Secondes maximum PAR ÉTAPE (défaut 300 ; 0 = sans limite). "
                        "Au-delà, l'étape s'arrête et le rapport est marqué partiel.")
    p.add_argument("--essais", type=int, default=60,
                   help="Nombre d'entrées envoyées à chaque fonction (étape 3).")
    p.add_argument("--timeout", type=float, default=5.0,
                   help="Secondes avant de déclarer une fonction « gelée ».")
    p.add_argument("--acharnement", type=float, default=25.0,
                   help="Secondes max d'acharnement sur une faille trouvée (jusqu'à 120).")
    p.add_argument("--parallele", type=int, default=2,
                   help="Nombre de fichiers attaqués en parallèle (défaut 2).")
    p.add_argument("--budget", type=float, default=90.0,
                   help="Temps max (secondes) pour attaquer un fichier.")
    p.add_argument("--sans-resistance", action="store_true",
                   help="Ne fait pas les tests de montée en charge (étape 3).")
    p.add_argument("--rapports", default=None,
                   help="Dossier où écrire les rapports (défaut : <projet>/.bebitre).")
    p.add_argument("--sans-attaque", action="store_true",
                   help="Raccourci : ne fait pas l'étape 3 (aucune exécution de code).")
    p.add_argument("--silencieux", action="store_true",
                   help="N'affiche pas le fichier en cours.")
    p.add_argument("--graine", type=int, default=1994,
                   help="Graine aléatoire (même graine = mêmes attaques).")
    return p


class _Progression:
    """Affiche le fichier en cours, sans noyer le terminal.

    Dans un vrai terminal : une seule ligne qui se réécrit.
    Dans un journal (sortie redirigée) : une ligne aux 2 secondes au plus."""

    def __init__(self, actif: bool):
        self.actif = actif
        self.tty = sys.stdout.isatty()
        self.dernier = 0.0
        self.compte = 0
        self.debut = time.time()

    def __call__(self, message: str) -> None:
        if not self.actif:
            return
        self.compte += 1
        maintenant = time.time()
        if maintenant - self.dernier < (0.1 if self.tty else 2.0):
            return
        self.dernier = maintenant
        ecoule = int(maintenant - self.debut)
        texte = f"    [{ecoule:>4}s] {message}"
        try:
            if self.tty:
                sys.stdout.write("\r" + texte[:110].ljust(110))
            else:
                sys.stdout.write(texte[:200] + "\n")
            sys.stdout.flush()
        except (OSError, ValueError, UnicodeError):
            pass

    def fin_ligne(self) -> None:
        if self.actif and self.tty:
            try:
                sys.stdout.write("\r" + " " * 110 + "\r")
                sys.stdout.flush()
            except (OSError, ValueError):
                pass


def _sur_sigterm(signum, frame):
    # Un arrêt demandé de l'extérieur (ex. la commande `timeout`) est traité
    # comme un Ctrl+C : on écrit ce qu'on a trouvé avant de partir.
    raise KeyboardInterrupt()


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # Windows
    except (AttributeError, ValueError):
        pass
    print(BANNIERE)

    try:
        etapes = tuple(int(x) for x in args.etapes.split(",") if x.strip())
    except ValueError:
        print("Erreur : --etapes doit être des nombres, ex. 1,2,3,4")
        return 2
    if args.sans_attaque:
        etapes = tuple(e for e in etapes if e != 3)

    progression = _Progression(actif=not args.silencieux)
    cfg = ConfigBebitre(
        racine=Path(args.projet),
        etapes=etapes,
        nb_essais_par_fonction=args.essais,
        timeout_attaque=args.timeout,
        secondes_acharnement=min(max(args.acharnement, 0), 120),
        tests_resistance=not args.sans_resistance,
        budget_par_fichier=args.budget,
        budget_etape=(args.temps_max if args.temps_max and args.temps_max > 0 else None),
        exclure=tuple(x for x in args.exclure.split(",") if x.strip()),
        parallele=args.parallele,
        graine=args.graine,
        dossier_rapports=Path(args.rapports) if args.rapports else None,
        sur_fichier=progression,
    )

    try:
        cfg.verifier_portee()
    except ValueError as e:
        print(f"⛔  {e}")
        return 2

    try:
        signal.signal(signal.SIGTERM, _sur_sigterm)
    except (ValueError, OSError, AttributeError):
        pass

    def sur_etape(numero: int, nom: str) -> None:
        progression.fin_ligne()
        print(f"  → Étape {numero} : {nom}…" if numero else f"  → {nom}…")

    horodatage = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    chemins: dict = {}

    def sauvegarder(resultat) -> None:
        # Le rapport est réécrit après CHAQUE étape : si l'audit est arrêté,
        # ce qui a déjà été trouvé est déjà sur le disque.
        try:
            chemins.update(ecrire_rapports(cfg, resultat.trouvailles, horodatage))
        except OSError as e:
            print(f"  (impossible d'écrire le rapport : {e})")

    print(f"Projet : {cfg.racine}")
    if cfg.exclure:
        print(f"Exclus : {', '.join(cfg.exclure)}")
    if cfg.budget_etape:
        print(f"Temps max par étape : {int(cfg.budget_etape)} s")
    print()

    resultat = auditer(cfg, sur_etape=sur_etape, apres_etape=sauvegarder)
    progression.fin_ligne()
    sauvegarder(resultat)

    print(resume_terminal(cfg, resultat.trouvailles))
    print()
    if chemins:
        print(f"📄  Rapport complet : {chemins['markdown']}")
        print(f"📄  Version JSON    : {chemins['json']}")

    # Bilan de fiabilité — on refuse le faux calme.
    if not resultat.fiable:
        print()
        print("=" * 62)
        if resultat.zero_lu:
            print("  ⚠️  AUCUN FICHIER LU — « aucune faille » ne veut RIEN dire")
        if resultat.interrompu:
            print("  ⚠️  UNE ÉTAPE A PLANTÉ — résultat incomplet")
        print("=" * 62)
        return 3
    if resultat.partiel:
        print()
        print("=" * 62)
        print("  ⚠️  RÉSULTAT PARTIEL — l'audit n'est pas allé au bout.")
        print("      Ce qui est dans le rapport est réel ; le reste n'a pas")
        print("      été regardé. (--temps-max plus grand, ou --exclure)")
        print("=" * 62)
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
