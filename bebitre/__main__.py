"""
Bébitre — Ligne de commande.

Exemples :
    python -m bebitre /chemin/vers/LexCore
    python -m bebitre . --etapes 1,2              (secrets + défenses, aucune attaque)
    python -m bebitre . --exclure externe,build   (ne pas descendre dans ces dossiers)
    python -m bebitre . --temps-max 120           (2 minutes maximum par étape)
    python -m bebitre . --essais 100              (fuzzing plus poussé)

La veille (elle se lance toute seule à chaque enregistrement Git) :
    bebitre -start [projet]      l'installer (mode « avertir » : elle dit, elle ne bloque pas)
    bebitre -off [projet]        l'enlever, le projet redevient comme avant
    bebitre mode bloquer         un secret CRITIQUE arrête l'enregistrement
    bebitre etat                 où elle en est
    bebitre carte                écrire un modèle de carte du projet, à remplir
    bebitre langages             la liste exacte des langages lus

Le deuxième regard (une IA LOCALE relit les alertes ; 127.0.0.1 seulement) :
    python -m bebitre . --sans-attaque --ia qwen2.5-coder:7b
    bebitre examen --ia qwen2.5-coder:7b                      (il passe l'examen de l'école)
    bebitre banc /chemin/vers/LexCore --ia qwen2.5-coder:7b   (son score sur les 41 alertes de LexCore)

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
    p.add_argument("--sans-carte", action="store_true",
                   help="Ne pas suivre la carte du projet (.bebitre/carte.md).")
    p.add_argument("--ia", default=None, metavar="MODÈLE",
                   help="Deuxième regard : un modèle LOCAL (Ollama ou llama.cpp) relit les "
                        "alertes de l'étape 2 et donne un avis. Sans cette option : comme avant.")
    p.add_argument("--ia-adresse", default="http://127.0.0.1:11434",
                   help="Adresse du serveur local. 127.0.0.1 seulement (défaut : Ollama, port 11434 ; "
                        "llama.cpp : http://127.0.0.1:8080).")
    p.add_argument("--ia-delai", type=float, default=60.0,
                   help="Secondes maximum pour UN avis de l'IA (défaut 60).")
    p.add_argument("--ia-contexte", type=int, default=12288,
                   help="Jetons de contexte demandés à Ollama à chaque requête (défaut 12288).")
    p.add_argument("--ia-contre-verification", action="store_true",
                   help="Deuxième passe sur chaque alerte jugée « fausse » : le modèle doit chercher ce "
                        "qui cloche dans sa preuve. Un désaccord, et l'alerte reste en haut.")
    p.add_argument("--ia-sans-memoire", action="store_true",
                   help="Repose toutes les questions, même celles déjà gardées dans .bebitre/avis_ia.json.")
    p.add_argument("--sarif", action="store_true",
                   help="Écrit aussi le rapport au format SARIF 2.1.0 (lisible par GitHub, VS Code…).")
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


COMMANDES = {
    "installer": "installer", "-start": "installer", "--start": "installer", "start": "installer",
    "-stat": "installer", "-on": "installer",
    "desinstaller": "desinstaller", "désinstaller": "desinstaller", "-off": "desinstaller",
    "--off": "desinstaller", "off": "desinstaller",
    "veille": "veille", "carte": "carte", "mode": "mode", "accepter": "accepter",
    "etat": "etat", "état": "etat", "-etat": "etat", "statut": "etat", "langages": "langages",
    "banc": "banc", "examen": "examen",
}


def _commande(argv: list[str]) -> int:
    """Les commandes de la veille et de la carte (tout ce qui n'est pas un audit)."""
    from . import veille
    nom, reste = COMMANDES[argv[0]], argv[1:]
    p = argparse.ArgumentParser(prog=f"bebitre {argv[0]}")
    if nom == "installer":
        p.add_argument("projet", nargs="?", default=".")
        p.add_argument("--mode", choices=("avertir", "bloquer"), default="avertir")
        p.add_argument("--discret", action="store_true",
                       help="N'écrit rien dans un fichier suivi par Git (.git/info/exclude au lieu de .gitignore).")
        p.add_argument("--sans-base", action="store_true",
                       help="Ne fait pas l'état des lieux du projet à l'installation.")
        a = p.parse_args(reste)
        return veille.installer(a.projet, a.mode, a.discret, a.sans_base)
    if nom == "desinstaller":
        p.add_argument("projet", nargs="?", default=".")
        p.add_argument("--tout", action="store_true",
                       help="Enlève aussi ce qui a été écrit à la main dans .bebitre/ (la carte).")
        a = p.parse_args(reste)
        return veille.desinstaller(a.projet, a.tout)
    if nom == "mode":
        p.add_argument("arguments", nargs="+", help="[projet] avertir|bloquer")
        a = p.parse_args(reste)
        projet = a.arguments[0] if len(a.arguments) > 1 else "."
        return veille.changer_mode(projet, a.arguments[-1])
    if nom == "accepter":
        p.add_argument("arguments", nargs="+", help="[projet] empreinte")
        p.add_argument("--raison", default="")
        a = p.parse_args(reste)
        projet = a.arguments[0] if len(a.arguments) > 1 else "."
        return veille.accepter(projet, a.arguments[-1], a.raison)
    if nom == "banc":
        p.add_argument("projet", help="Le dossier de LexCore (le banc est fait de ses 41 alertes).")
        p.add_argument("--ia", required=True, metavar="MODÈLE")
        p.add_argument("--ia-adresse", default="http://127.0.0.1:11434")
        p.add_argument("--ia-delai", type=float, default=60.0)
        a = p.parse_args(reste)
        return _banc(a)
    if nom == "examen":
        p.add_argument("projet", nargs="?", default=".")
        p.add_argument("--ia", required=True, metavar="MODÈLE")
        p.add_argument("--ia-adresse", default="http://127.0.0.1:11434")
        p.add_argument("--ia-delai", type=float, default=60.0)
        a = p.parse_args(reste)
        return _examen(a)
    if nom == "langages":
        from .etapes.lecture_motifs import tableau_langages
        print("\n  Ce que Bébitre sait lire (étape 2). Tout le reste n'est PAS analysé.\n")
        for langage, fichiers, profondeur in tableau_langages():
            print(f"    {langage:32} {profondeur:14} {fichiers}")
        print("\n  « par motifs » = des indices à vérifier, pas des preuves.\n")
        return 0
    p.add_argument("projet", nargs="?", default=".")
    a = p.parse_args(reste)
    if nom == "veille":
        return veille.veiller(a.projet)
    if nom == "carte":
        return veille.ecrire_carte(a.projet)
    return veille.etat(a.projet)


def _examen(a) -> int:
    """bebitre examen [projet] --ia <modèle> : le modèle (re)passe l'examen de
    l'école maintenant. 0 = reçu, 1 = sous la note de passage, 3 = impossible."""
    from . import ecole_ia, ia
    ecole = ecole_ia.charger()
    try:
        serveur = ia.Serveur(a.ia_adresse, a.ia, ConfigBebitre(racine=a.projet).graine, a.ia_delai)
        serveur.avant = ecole.messages()
        serveur.reconnaitre()
        print(f"\n  « {a.ia} » passe l'examen ({len(ecole.examen)} cas). Le premier est plus long : "
              "le modèle se charge.", flush=True)
        compteur = iter(range(1, len(ecole.examen) + 1))
        resultat = ecole_ia.passer_examen(
            serveur, ecole,
            progres=lambda message: print(f"    cas {next(compteur)}/{len(ecole.examen)}…", flush=True))
    except ia.AdresseRefusee as e:
        print(f"⛔  {e}")
        return 2
    except ia.ServeurMuet as e:
        print(f"⚠️  Le serveur local ne répond pas ({e}). Examen impossible : aucune note.")
        return 3
    print(f"\n  Examen de l'école — modèle « {a.ia} » — école {ecole.empreinte} "
          f"({len(ecole.lecons)} leçons)\n")
    for d in resultat["detail"]:
        print(f"    {'✅' if d['point'] else '❌'} {d['cas']:32} attendu « {d['attendu']} » → "
              f"« {d['repondu']} »" + ("" if d["point"] else f"   ({d['commentaire']})"))
    for probleme in ecole.problemes:
        print(f"    ⚠️  École : {probleme}.")
    print(f"\n  {ecole_ia.phrase_de_note(resultat)}")
    print("  → " + ("REÇU : Bébitre lui demandera son avis." if resultat["passe"]
                    else "SOUS LA NOTE DE PASSAGE : Bébitre travaillera sans lui."))
    garde = ecole_ia.garder_note(Path(a.projet).resolve() / ".bebitre", resultat)
    print("  Note gardée dans .bebitre/examen_ia.json." if garde else "  (note non gardée : dossier pas inscriptible)")
    return 0 if resultat["passe"] else 1


def _banc(a) -> int:
    """bebitre banc <LexCore> --ia <modèle> : le modèle passe sur des alertes
    dont on connaît la réponse. 0 = accepté, 1 = refusé, 3 = banc impossible."""
    from . import banc, ia
    progression = _Progression(actif=True)
    try:
        bilan = banc.passer_le_banc(a.projet, a.ia, a.ia_adresse, a.ia_delai, progres=progression)
    except ia.AdresseRefusee as e:
        print(f"⛔  {e}")
        return 2
    except ValueError as e:                # dossier refusé
        print(f"⛔  {e}")
        return 2
    except ia.ServeurMuet as e:
        print(f"⚠️  Le serveur local ne répond pas ({e}). Banc impossible : aucun score.")
        return 3
    progression.fin_ligne()
    texte = banc.texte_du_bilan(bilan)
    print(texte)
    try:
        dossier = Path(a.projet).resolve() / ".bebitre"
        dossier.mkdir(parents=True, exist_ok=True)
        (dossier / "banc_ia.md").write_text("```\n" + texte + "\n```\n", encoding="utf-8")
    except OSError:
        pass
    if bilan["refuse"]:
        return 1
    return 0 if bilan["valide"] else 3


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # Windows
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    if argv and argv[0] in COMMANDES:
        return _commande(argv)
    args = _parser().parse_args(argv)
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
        sans_carte=args.sans_carte, sarif=args.sarif,
        ia=args.ia, ia_adresse=args.ia_adresse, ia_delai=args.ia_delai,
        ia_contexte=args.ia_contexte, ia_sans_memoire=args.ia_sans_memoire,
        ia_contre=args.ia_contre_verification,
        sur_fichier=progression,
    )
    if cfg.ia:
        from . import ia
        try:
            ia.adresse_locale(cfg.ia_adresse)
        except ia.AdresseRefusee as e:
            print(f"⛔  {e}")
            return 2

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
    if cfg.ia:
        print(f"IA locale : {cfg.ia} sur {cfg.ia_adresse} (un avis, pas une preuve)")
    print()

    resultat = auditer(cfg, sur_etape=sur_etape, apres_etape=sauvegarder)
    progression.fin_ligne()
    sauvegarder(resultat)

    print(resume_terminal(cfg, resultat.trouvailles))
    print()
    if chemins:
        print(f"📄  Rapport complet : {chemins['markdown']}")
        print(f"📄  Version JSON    : {chemins['json']}")
        if chemins.get("sarif"):
            print(f"📄  Version SARIF   : {chemins['sarif']}")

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
