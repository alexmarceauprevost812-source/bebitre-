"""
Bébitre — Ligne de commande.

Exemples :
    python -m bebitre /chemin/vers/LexCore
    python -m bebitre . --etapes 1,2          (juste secrets + défenses, pas d'attaque)
    python -m bebitre . --essais 100          (fuzzing plus poussé)
    python -m bebitre . --rapports ./audits   (où écrire les rapports)
"""

from __future__ import annotations

import argparse
import sys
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
    p.add_argument("--graine", type=int, default=1994,
                   help="Graine aléatoire (même graine = mêmes attaques).")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    print(BANNIERE)

    try:
        etapes = tuple(int(x) for x in args.etapes.split(",") if x.strip())
    except ValueError:
        print("Erreur : --etapes doit être des nombres, ex. 1,2,3,4")
        return 2
    if args.sans_attaque:
        etapes = tuple(e for e in etapes if e != 3)

    cfg = ConfigBebitre(
        racine=Path(args.projet),
        etapes=etapes,
        nb_essais_par_fonction=args.essais,
        timeout_attaque=args.timeout,
        secondes_acharnement=min(max(args.acharnement, 0), 120),
        tests_resistance=not args.sans_resistance,
        budget_par_fichier=args.budget,
        parallele=args.parallele,
        graine=args.graine,
        dossier_rapports=Path(args.rapports) if args.rapports else None,
    )

    try:
        cfg.verifier_portee()
    except ValueError as e:
        print(f"⛔  {e}")
        return 2

    def progression(numero: int, nom: str) -> None:
        print(f"  → Étape {numero} : {nom}…")

    print(f"Projet : {cfg.racine}\n")
    resultat = auditer(cfg, sur_etape=progression)

    chemins = ecrire_rapports(cfg, resultat.trouvailles)
    print(resume_terminal(cfg, resultat.trouvailles))
    print()
    print(f"📄  Rapport complet : {chemins['markdown']}")
    print(f"📄  Version JSON    : {chemins['json']}")

    # Bilan de fiabilité — on refuse le faux calme.
    if not resultat.fiable:
        print()
        print("╔══════════════════════════════════════════════════════════╗")
        if resultat.zero_lu:
            print("║  ⚠️  AUCUN FICHIER LU — « aucune faille » ne veut RIEN dire  ║")
        if resultat.interrompu:
            print("║  ⚠️  UNE ÉTAPE S'EST INTERROMPUE — résultat incomplet        ║")
        print("╚══════════════════════════════════════════════════════════╝")
        return 3

    return 0


if __name__ == "__main__":
    sys.exit(main())
