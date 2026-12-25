"""
Bébitre — ELLE VEILLE  (crochet Git pre-commit)

Une fois installée dans un projet (bebitre -start), elle se lance toute seule à
chaque enregistrement Git, regarde SEULEMENT les fichiers nouveaux ou modifiés,
et laisse sa trace.

Les règles (codées ici) :
  a) Seulement les fichiers de l'enregistrement. Quelques secondes au plus :
     passé le temps accordé, elle s'arrête et laisse passer.
  b) Jamais d'attaque en automatique : étapes 1 et 2 seulement (lecture, rien
     n'est exécuté). L'étape 3 reste lancée à la main.
  c) Elle ne bloque que le grave : un secret CRITIQUE. Le reste est noté.
  d) Seulement le nouveau : ce qui a déjà été signalé est gardé dans
     .bebitre/connu.json et n'est pas répété. Un CRITIQUE n'y entre jamais tout
     seul (seulement par « bebitre accepter »).
  e) La trace : .bebitre/journal.md, une ligne par passage. Jamais un secret
     dedans (seulement la catégorie, le fichier et la ligne).
  f) Premier mode : « avertir » — elle dit, elle ne bloque pas. Le blocage du
     CRITIQUE s'active ensuite, à la main (bebitre mode bloquer).
  g) Facile à enlever : bebitre -off remet le projet comme avant. Un crochet
     pre-commit qui existe déjà n'est JAMAIS écrasé : elle le dit et s'arrête.

Si Bébitre elle-même a un problème, l'enregistrement passe quand même : un
outil de veille ne doit jamais empêcher de travailler.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from . import carte as carte_projet
from .config import ConfigBebitre, GRAVITE_CRITIQUE, GRAVITE_INFO, EXTENSIONS_BINAIRES
from .trouvaille import Trouvaille, trier

MARQUE = "BEBITRE-VEILLE"
LIGNE_IGNORE = ".bebitre/"
COMMENTAIRE_IGNORE = "# Bébitre (rapports et mémoire locale)"
TAILLE_MAX = 1024 * 1024
SECONDES_MAX = 10.0


def _dire(texte: str = "") -> None:
    try:
        sys.stderr.write(texte + "\n")
        sys.stderr.flush()
    except (OSError, ValueError, UnicodeError):
        pass


def _git(racine, *args, timeout: float = 20, brut: bool = False):
    """Lance git. Retourne (code, sortie). (-1, "") si git manque ou plante."""
    try:
        r = subprocess.run(["git", "-C", str(racine), *args], capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return -1, (b"" if brut else "")
    return r.returncode, (r.stdout if brut else r.stdout.decode("utf-8", "replace"))


def racine_git(dossier) -> Path | None:
    code, sortie = _git(dossier, "rev-parse", "--show-toplevel")
    return Path(sortie.strip()) if code == 0 and sortie.strip() else None


def dossier_crochets(racine: Path) -> Path:
    code, sortie = _git(racine, "rev-parse", "--git-path", "hooks")
    chemin = Path(sortie.strip() or ".git/hooks")
    return chemin if chemin.is_absolute() else (racine / chemin)


def _lire_json(chemin: Path, defaut):
    try:
        return json.loads(chemin.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return defaut


def _ecrire_json(chemin: Path, donnees) -> None:
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_text(json.dumps(donnees, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _maintenant() -> str:
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M")


# ─────────────────────────── l'empreinte d'une trouvaille ────────────────────
def empreinte(t: Trouvaille, ligne_texte: str = "") -> str:
    """Un identifiant court et stable : catégorie + fichier + texte de la ligne.
    Il ne dépend pas du numéro de ligne (le code bouge) et ne contient aucun
    secret (c'est un hachage)."""
    categorie = re.sub(r" \(×\d+[^)]*\)$", "", t.categorie).replace("⚠️ Faille réparée de retour ? ", "")
    matiere = "|".join([categorie, (t.fichier or "").replace("\\", "/"), " ".join(ligne_texte.split())])
    return hashlib.sha256(matiere.encode("utf-8", "replace")).hexdigest()[:12]


def _ligne(lignes: list[str], numero) -> str:
    return lignes[numero - 1] if numero and 0 < numero <= len(lignes) else ""


# ─────────────────────────────── le crochet ──────────────────────────────────
def _texte_crochet() -> str:
    python = sys.executable.replace("\\", "/")
    source = str(Path(__file__).resolve().parent.parent).replace("\\", "/")
    return f"""#!/bin/sh
# {MARQUE} — installé par « bebitre -start ». Pour l'enlever : « bebitre -off ».
# Lecture seule (secrets + défenses) sur les fichiers de cet enregistrement.
# Ne lance JAMAIS d'attaque. Si Bébitre a un problème, l'enregistrement passe.
BEBITRE_PY="{python}"
BEBITRE_SRC="{source}"
[ -x "$BEBITRE_PY" ] || BEBITRE_PY="$(command -v python3 || command -v python)"
if [ -z "$BEBITRE_PY" ]; then
    echo "Bébitre : Python introuvable, veille sautée." >&2
    exit 0
fi
"$BEBITRE_PY" -c "import sys; sys.path.insert(0, sys.argv[1]); from bebitre.__main__ import main; sys.exit(main(['veille', sys.argv[2]]))" "$BEBITRE_SRC" "$(git rev-parse --show-toplevel)"
# 1 = un secret CRITIQUE en mode « bloquer ». Tout autre code : on laisse passer.
[ "$?" -eq 1 ] && exit 1
exit 0
"""


def _est_ignore(racine: Path) -> bool:
    code, _ = _git(racine, "check-ignore", "-q", ".bebitre/x")
    return code == 0


def _ajouter_ignore(racine: Path, discret: bool) -> dict:
    """Fait ignorer .bebitre/ par Git. Retourne ce qui a été fait (pour le défaire)."""
    if _est_ignore(racine):
        return {"ou": "deja"}
    if discret:
        code, sortie = _git(racine, "rev-parse", "--git-path", "info/exclude")
        cible = Path(sortie.strip() or ".git/info/exclude")
        cible = cible if cible.is_absolute() else racine / cible
        ou = "exclude"
    else:
        cible, ou = racine / ".gitignore", "gitignore"
    cree = not cible.exists()
    # En OCTETS : on ne touche pas aux fins de ligne du fichier (CRLF sous Windows).
    ancien = b"" if cree else cible.read_bytes()
    nl = b"\r\n" if b"\r\n" in ancien else b"\n"
    ajout = ((b"" if not ancien or ancien.endswith((b"\n", b"\r")) else nl)
             + COMMENTAIRE_IGNORE.encode("utf-8") + nl + LIGNE_IGNORE.encode("utf-8") + nl)
    cible.parent.mkdir(parents=True, exist_ok=True)
    cible.write_bytes(ancien + ajout)
    return {"ou": ou, "fichier": str(cible), "cree": cree, "ajout": ajout.decode("utf-8")}


def _retirer_ignore(info: dict) -> str | None:
    """Défait _ajouter_ignore. Si personne n'a touché à la fin du fichier, il
    redevient EXACTEMENT ce qu'il était, à l'octet près."""
    if info.get("ou") not in ("gitignore", "exclude"):
        return None
    cible = Path(info.get("fichier", ""))
    try:
        contenu = cible.read_bytes()
    except OSError:
        return None
    ajout = info.get("ajout", "").encode("utf-8")
    if ajout and contenu.endswith(ajout):
        reste = contenu[:-len(ajout)]
    else:                       # le fichier a changé depuis : on retire seulement nos deux lignes
        nos_lignes = (COMMENTAIRE_IGNORE.encode("utf-8"), LIGNE_IGNORE.encode("utf-8"))
        reste = b"".join(l for l in contenu.splitlines(keepends=True) if l.strip() not in nos_lignes)
    suivi = _git(cible.parent, "ls-files", "--error-unmatch", cible.name)[0] == 0
    note = " — il a été enregistré dans Git entre-temps : enregistre ce changement" if suivi else ""
    if info.get("cree") and not reste.strip():
        cible.unlink()
        return f"{cible.name} supprimé (c'est l'installation qui l'avait créé){note}"
    cible.write_bytes(reste)
    return f"ligne « {LIGNE_IGNORE} » retirée de {cible.name}{note}"


def installer(dossier=".", mode: str = "avertir", discret: bool = False, sans_base: bool = False) -> int:
    racine = racine_git(dossier)
    if racine is None:
        print(f"⛔  {Path(dossier).resolve()} n'est pas un projet Git. La veille s'accroche à Git "
              "(git init d'abord). Tu peux toujours lancer un audit à la main.")
        return 2
    crochets = dossier_crochets(racine)
    crochet = crochets / "pre-commit"
    deja_la = crochet.exists()
    if deja_la and MARQUE not in crochet.read_text(encoding="utf-8", errors="replace"):
        print(f"⛔  Un crochet pre-commit existe déjà et il n'est pas de Bébitre :\n      {crochet}\n"
              "    Je ne l'écrase pas. Si tu veux les deux, ajoute cette ligne à la fin de ton crochet :\n"
              "      python -m bebitre veille \"$(git rev-parse --show-toplevel)\"\n"
              "    Rien n'a été installé.")
        return 2

    dot = racine / ".bebitre"
    ancienne = _lire_json(dot / "veille.json", {})
    dot.mkdir(exist_ok=True)
    ignore = ancienne.get("ignore") or _ajouter_ignore(racine, discret)
    crochets.mkdir(parents=True, exist_ok=True)
    with open(crochet, "w", encoding="utf-8", newline="\n") as f:
        f.write(_texte_crochet())
    try:
        os.chmod(crochet, 0o755)
    except OSError:
        pass
    _ecrire_json(dot / "veille.json", {
        "version": 1, "mode": mode if mode in ("avertir", "bloquer") else "avertir",
        "installe_le": ancienne.get("installe_le") or _maintenant(),
        "ignore": ignore, "secondes_max": SECONDES_MAX,
    })

    print("\n  🕷️  Bébitre veille sur ce projet." + ("  (déjà installée : mise à jour)" if deja_la else ""))
    print(f"      projet  : {racine}")
    print(f"      crochet : {crochet}")
    print(f"      mode    : {mode} — "
          + ("elle dit ce qu'elle voit, elle ne bloque rien." if mode != "bloquer"
             else "un secret CRITIQUE arrête l'enregistrement."))
    if ignore.get("ou") == "gitignore":
        print("      .bebitre/ ajouté au .gitignore")
    elif ignore.get("ou") == "exclude":
        print("      .bebitre/ ignoré en mode discret (.git/info/exclude : rien d'écrit dans un fichier suivi)")

    # Elle prend un café et lit le projet : README, dossiers, langages, carte.
    cfg = ConfigBebitre(racine=racine, etapes=(1, 2), budget_etape=60.0)
    try:
        _faire_connaissance(cfg, dot, sans_base)
    except Exception as e:   # la veille est installée même si la lecture du projet échoue
        print(f"      (la lecture du projet a échoué : {e} — la veille est installée quand même)")
    print("\n      Pour l'enlever : bebitre -off      Pour bloquer les secrets : bebitre mode bloquer\n")
    return 0


def _faire_connaissance(cfg: ConfigBebitre, dot: Path, sans_base: bool) -> None:
    from . import balayage
    from .core import auditer
    from .rapport import ecrire_rapports
    from .utils import lire_texte

    fichiers = balayage.balayer(cfg).fichiers
    p = carte_projet.portrait(cfg, fichiers)
    print(f"\n      Ce qu'elle a lu : « {p['titre']} »" + (f" — {p['phrase'][:150]}" if p["phrase"] else ""))
    if p["langages"]:
        print("      Langages qu'elle sait lire : "
              + ", ".join(f"{n} {e}" for e, n in sorted(p["langages"].items(), key=lambda x: -x[1])[:8]))
    if p["non_lus"]:
        print("      Langages qu'elle NE sait PAS lire : "
              + ", ".join(f"{n} {e}" for e, n in sorted(p["non_lus"].items(), key=lambda x: -x[1])))
    carte = carte_projet.charger(cfg.racine)
    if carte is None:
        print("      Pas de carte du projet. « bebitre carte » écrit un modèle que Claude peut remplir\n"
              "      (dossiers à nous / venus d'ailleurs, portes d'entrée, essais…).")
    else:
        print(f"      Carte du projet trouvée (datée du {carte.date})"
              + (" — encore vide." if carte.vide() else "."))
    if sans_base:
        return

    # État des lieux : ce qui est déjà là est noté une fois, pour ne reparler que du nouveau.
    res = auditer(cfg)
    ecrire_rapports(cfg, res.trouvailles)
    connu = _lire_json(dot / "connu.json", {"version": 1, "connus": {}})
    textes: dict[str, list[str]] = {}
    critiques = 0
    for t in res.trouvailles:
        if t.gravite == GRAVITE_INFO or not t.fichier or t.etape not in ("secrets", "defenses"):
            continue
        if t.gravite == GRAVITE_CRITIQUE:
            critiques += 1
            continue
        if t.fichier not in textes:
            contenu = lire_texte(cfg.racine / t.fichier) or ""
            textes[t.fichier] = contenu.split("\n")
        connu["connus"].setdefault(empreinte(t, _ligne(textes[t.fichier], t.ligne)), {
            "categorie": t.categorie, "fichier": t.fichier,
            "raison": "déjà là à l'installation", "le": _maintenant()})
    _ecrire_json(dot / "connu.json", connu)
    print(f"      État des lieux : {len(connu['connus'])} indice(s) déjà là, notés une fois "
          f"(rapport : {dot / 'dernier_rapport.md'}).")
    if critiques:
        print(f"      ⚠️  {critiques} secret(s) CRITIQUE(S) déjà dans le projet : voir le rapport. "
              "Ils seront redits tant qu'ils sont là.")


def desinstaller(dossier=".", tout: bool = False) -> int:
    racine = racine_git(dossier) or Path(dossier).resolve()
    dot = racine / ".bebitre"
    crochet = dossier_crochets(racine) / "pre-commit"
    fait, reste = [], []
    if crochet.exists():
        if MARQUE in crochet.read_text(encoding="utf-8", errors="replace"):
            crochet.unlink()
            fait.append("crochet pre-commit enlevé")
        else:
            reste.append(f"{crochet} (ce crochet n'est pas de Bébitre : je n'y touche pas)")
    config = _lire_json(dot / "veille.json", {})
    for nom in ("veille.json", "connu.json", "journal.md", "dernier_rapport.md",
                "examen_ia.json", "banc_ia.md", "avis_ia.json", "avis_ia.tmp"):
        f = dot / nom
        if f.exists():
            f.unlink()
            fait.append(f".bebitre/{nom} supprimé")
    if dot.is_dir():
        rapports = sorted(dot.glob("rapport_*.*"))
        for f in rapports:
            f.unlink()
        if rapports:
            fait.append(f"{len(rapports)} ancien(s) rapport(s) supprimé(s)")
        if tout:
            import shutil
            shutil.rmtree(dot, ignore_errors=True)
            fait.append(".bebitre/ supprimé en entier (--tout)")
        else:
            restants = sorted(p.name for p in dot.iterdir())
            if restants:
                reste.append(".bebitre/" + ", .bebitre/".join(restants)
                             + " (écrit à la main : gardé ; « bebitre -off --tout » pour l'enlever aussi)")
            else:
                dot.rmdir()
                fait.append(".bebitre/ supprimé (vide)")
    if not dot.exists():
        retire = _retirer_ignore(config.get("ignore", {}))
        if retire:
            fait.append(retire)
    elif config.get("ignore", {}).get("ou") in ("gitignore", "exclude"):
        reste.append(f"la ligne « {LIGNE_IGNORE} » du fichier d'ignorés (tant que .bebitre/ existe)")
    print("\n  🕷️  Bébitre est partie." if fait else "\n  🕷️  Bébitre n'était pas installée ici.")
    for ligne in fait:
        print(f"      - {ligne}")
    if reste:
        print("      Il reste :")
        for ligne in reste:
            print(f"      - {ligne}")
    elif fait:
        print("      Le projet est comme avant.")
    print()
    return 0


def changer_mode(dossier, mode: str) -> int:
    racine = racine_git(dossier) or Path(dossier).resolve()
    f = racine / ".bebitre" / "veille.json"
    config = _lire_json(f, None)
    if config is None:
        print("⛔  La veille n'est pas installée ici (bebitre -start).")
        return 2
    if mode not in ("avertir", "bloquer"):
        print("⛔  Le mode est « avertir » ou « bloquer ».")
        return 2
    config["mode"] = mode
    _ecrire_json(f, config)
    print(f"  🕷️  Mode : {mode} — "
          + ("un secret CRITIQUE arrête maintenant l'enregistrement." if mode == "bloquer"
             else "elle dit ce qu'elle voit, elle ne bloque rien."))
    return 0


def accepter(dossier, code: str, raison: str = "") -> int:
    racine = racine_git(dossier) or Path(dossier).resolve()
    f = racine / ".bebitre" / "connu.json"
    connu = _lire_json(f, {"version": 1, "connus": {}})
    if not re.fullmatch(r"[0-9a-f]{12}", code or ""):
        print("⛔  Donne l'empreinte affichée par la veille (12 caractères), ex. : bebitre accepter 3fa9c01b77de")
        return 2
    connu["connus"][code] = {"raison": "accepté à la main" + (f" : {raison}" if raison else ""),
                             "le": _maintenant()}
    _ecrire_json(f, connu)
    print(f"  🕷️  {code} noté comme connu : elle n'en reparlera plus.")
    return 0


def etat(dossier=".") -> int:
    racine = racine_git(dossier) or Path(dossier).resolve()
    dot = racine / ".bebitre"
    config = _lire_json(dot / "veille.json", None)
    crochet = dossier_crochets(racine) / "pre-commit"
    la = crochet.exists() and MARQUE in crochet.read_text(encoding="utf-8", errors="replace")
    print(f"\n  🕷️  Bébitre — {racine}")
    print(f"      veille  : {'installée' if la and config else 'pas installée'}"
          + (f" (mode {config.get('mode')}, depuis le {config.get('installe_le')})" if la and config else ""))
    connus = _lire_json(dot / "connu.json", {"connus": {}}).get("connus", {})
    print(f"      mémoire : {len(connus)} indice(s) déjà connus")
    carte = carte_projet.charger(racine)
    print("      carte   : " + (f"datée du {carte.date}" + (" (vide)" if carte.vide() else "")
                               if carte else "aucune (bebitre carte)"))
    try:
        lignes = [l for l in (dot / "journal.md").read_text(encoding="utf-8").splitlines()
                  if l.startswith("- ")]
        print(f"      journal : {len(lignes)} passage(s)")
        for l in lignes[-3:]:
            print(f"        {l[:150]}")
    except OSError:
        print("      journal : aucun passage")
    print()
    return 0


def ecrire_carte(dossier=".") -> int:
    from . import balayage
    racine = racine_git(dossier) or Path(dossier).resolve()
    cible = racine / ".bebitre" / carte_projet.NOM_CARTE
    if cible.exists():
        print(f"⛔  Une carte existe déjà : {cible}\n    Je ne l'écrase pas. Modifie-la (et change sa date).")
        return 2
    cfg = ConfigBebitre(racine=racine, etapes=(1, 2))
    try:
        cfg.verifier_portee()
    except ValueError as e:
        print(f"⛔  {e}")
        return 2
    texte = carte_projet.modele(cfg, balayage.balayer(cfg).fichiers)
    cible.parent.mkdir(parents=True, exist_ok=True)
    with open(cible, "w", encoding="utf-8", newline="\n") as f:
        f.write(texte)
    print(f"\n  🗺️  Modèle de carte écrit : {cible}\n"
          "      Il liste les dossiers trouvés. Claude (ou toi) le remplit après avoir lu le projet.\n"
          "      Tant qu'il est vide, il ne change rien.\n")
    return 0


# ─────────────────────────────── le passage ──────────────────────────────────
def _fichiers_de_l_enregistrement(racine: Path) -> list[str]:
    code, sortie = _git(racine, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    if code != 0:
        return []
    return [n for n in sortie.split("\0") if n and not n.startswith(".bebitre/")]


def _contenu_enregistre(racine: Path, rel: str):
    """Le contenu tel qu'il VA être enregistré (l'index de Git), pas celui du disque."""
    code, brut = _git(racine, "show", f":{rel}", brut=True)
    if code != 0 or len(brut) > TAILLE_MAX or b"\x00" in brut[:4096]:
        return None
    for encodage in ("utf-8", "latin-1"):
        try:
            return brut.decode(encodage)
        except UnicodeDecodeError:
            continue
    return None


def examiner(racine: Path, fichiers: list[str], secondes_max: float = SECONDES_MAX):
    """Étapes 1 et 2 sur ces fichiers seulement. Retourne (trouvailles avec empreinte,
    fichiers regardés, fichiers sautés, partiel)."""
    from .balayage import NOMS_SENSIBLES
    from .etapes import etape1_secrets as e1
    from .etapes import etape2_defenses as e2
    from .etapes.lecture_c import EXT_C

    debut = time.time()
    carte = carte_projet.charger(racine)
    contenus: dict[str, str] = {}
    sautes: list[str] = []
    for rel in fichiers:
        if Path(rel).suffix.lower() in EXTENSIONS_BINAIRES:
            continue
        contenu = _contenu_enregistre(racine, rel)
        if contenu is None:
            sautes.append(rel)
        else:
            contenus[rel] = contenu

    # Les #define pour calculer les tailles : ceux des fichiers C enregistrés, et ceux
    # du reste du projet si on a le temps.
    macros = None
    if any(Path(r).suffix.lower() in EXT_C for r in contenus):
        macros = e2.Macros()
        code, sortie = _git(racine, "ls-files", "-z")
        for nom in (sortie.split("\0") if code == 0 else []):
            if time.time() - debut > min(2.0, secondes_max / 4):
                break
            if Path(nom).suffix.lower() in EXT_C and nom not in contenus:
                try:
                    macros.ajouter((racine / nom).read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    pass
        for contenu in contenus.values():
            macros.ajouter(contenu)

    trouvailles: list[Trouvaille] = []
    regardes: list[str] = []
    partiel = False
    for rel, contenu in contenus.items():
        if time.time() - debut > secondes_max:
            partiel = True
            break
        regardes.append(rel)
        nom = rel.rsplit("/", 1)[-1]
        ailleurs = carte.est_ailleurs(rel) if carte else None
        nouvelles = e1._scanner_texte(contenu, rel)
        if nom.endswith(NOMS_SENSIBLES) or nom in NOMS_SENSIBLES:
            nouvelles.append(Trouvaille(
                etape="secrets", categorie="Fichier sensible", gravite=GRAVITE_CRITIQUE, fichier=rel,
                description=f"« {nom} » contient souvent des secrets, et il est sur le point d'entrer dans Git.",
                reparation="Retire-le de l'enregistrement (git restore --staged) et ajoute-le à .gitignore."))
        if ailleurs:
            nouvelles = [t for t in nouvelles if t.gravite == GRAVITE_CRITIQUE]   # la carte ne cache pas un CRITIQUE
        else:
            ext = Path(rel).suffix.lower()
            if not ext and contenu.startswith("#!"):
                premiere = contenu.split("\n", 1)[0]
                ext = next((e for mot, e in e2._SHEBANGS
                            if re.search(r"(?:/|\s)" + mot + r"[\d.]*(?:\s|$)", premiere)), "")
            if e2.sait_lire(ext, nom):
                nouvelles.extend(e2.analyser_contenu(contenu, rel, ext, macros)[0])
        lignes = contenu.split("\n")
        for t in nouvelles:
            t.extra["empreinte"] = empreinte(t, _ligne(lignes, t.ligne))
        trouvailles.extend(nouvelles)
    if carte:
        carte_projet.ajuster(carte, trouvailles)
    return trouvailles, regardes, sautes, partiel


def _journal(dot: Path, ligne: str) -> None:
    f = dot / "journal.md"
    try:
        dot.mkdir(parents=True, exist_ok=True)
        nouveau = not f.exists()
        with open(f, "a", encoding="utf-8", newline="\n") as j:
            if nouveau:
                j.write("# Journal de Bébitre\n\nUne ligne par passage. Aucun secret n'est écrit ici : "
                        "seulement la catégorie, le fichier et la ligne.\n\n")
            j.write(ligne + "\n")
    except OSError:
        pass


def _court(t: Trouvaille) -> str:
    return f"[{t.gravite}] {t.categorie} — {t.fichier}" + (f":{t.ligne}" if t.ligne else "")


def veiller(dossier=".") -> int:
    """Le passage du crochet. Retourne 1 SEULEMENT pour bloquer un secret CRITIQUE
    en mode « bloquer ». Tout le reste (y compris un problème de Bébitre) : 0."""
    try:
        return _veiller(dossier)
    except Exception as e:   # un outil de veille ne doit jamais empêcher de travailler
        _dire(f"🕷️  Bébitre a eu un problème ({type(e).__name__}: {e}). L'enregistrement continue.")
        try:
            racine = racine_git(dossier) or Path(dossier).resolve()
            _journal(racine / ".bebitre", f"- {_maintenant()} · ⚠️ Bébitre a eu un problème : {type(e).__name__}")
        except Exception:
            pass
        return 0


def _veiller(dossier) -> int:
    debut = time.time()
    racine = racine_git(dossier) or Path(dossier).resolve()
    dot = racine / ".bebitre"
    config = _lire_json(dot / "veille.json", {})
    mode = config.get("mode", "avertir")
    fichiers = _fichiers_de_l_enregistrement(racine)
    if not fichiers:
        return 0

    trouvailles, regardes, sautes, partiel = examiner(
        racine, fichiers, float(config.get("secondes_max", SECONDES_MAX)))
    connu = _lire_json(dot / "connu.json", {"version": 1, "connus": {}})
    connus = connu.setdefault("connus", {})

    alertes = [t for t in trouvailles if t.gravite != GRAVITE_INFO]
    nouvelles = trier([t for t in alertes if t.extra.get("empreinte") not in connus])
    deja = len(alertes) - len(nouvelles)
    critiques = [t for t in nouvelles if t.gravite == GRAVITE_CRITIQUE]

    # Ce qui vient d'être dit une fois est noté : elle n'en reparlera pas.
    # Un CRITIQUE n'entre JAMAIS tout seul dans la mémoire.
    for t in nouvelles:
        if t.gravite != GRAVITE_CRITIQUE:
            connus[t.extra["empreinte"]] = {"categorie": t.categorie, "fichier": t.fichier,
                                            "raison": "signalé une fois", "le": _maintenant()}
    if nouvelles:
        _ecrire_json(dot / "connu.json", connu)

    duree = time.time() - debut
    noms = ", ".join(regardes[:6]) + (f"… (+{len(regardes) - 6})" if len(regardes) > 6 else "")
    quoi = "; ".join(_court(t) for t in nouvelles[:6]) + (f"… (+{len(nouvelles) - 6})" if len(nouvelles) > 6 else "")
    bloque = bool(critiques) and mode == "bloquer"
    _journal(dot, f"- {_maintenant()} · {len(regardes)} fichier(s) : {noms or '—'} · "
                  f"nouveau : {len(nouvelles)}" + (f" ({quoi})" if quoi else "")
                  + f" · déjà connu : {deja}"
                  + (f" · sautés : {len(sautes)}" if sautes else "")
                  + (" · PARTIEL (temps max)" if partiel else "")
                  + f" · {duree:.1f} s · mode {mode}"
                  + (" · ENREGISTREMENT ARRÊTÉ" if bloque else ""))

    if not nouvelles and not partiel:
        return 0
    _dire(f"\n🕷️  Bébitre veille — {len(regardes)} fichier(s) regardé(s) en {duree:.1f} s (lecture seule)")
    for t in nouvelles[:12]:
        _dire(f"   {_court(t)}")
        if t.gravite == GRAVITE_CRITIQUE:
            _dire(f"      empreinte {t.extra['empreinte']}")
    if len(nouvelles) > 12:
        _dire(f"   … et {len(nouvelles) - 12} autre(s) (voir .bebitre/journal.md)")
    if deja:
        _dire(f"   ({deja} déjà connu(s), pas répété(s))")
    if partiel:
        _dire("   ⚠️ Temps maximum atteint : tous les fichiers n'ont pas été regardés.")
    if critiques and not bloque:
        _dire("   ⚠️ En mode « bloquer », cet enregistrement aurait été ARRÊTÉ (secret CRITIQUE).")
    if bloque:
        _dire("\n⛔  Enregistrement ARRÊTÉ : un secret est sur le point d'entrer dans Git.\n"
              "    Enlève-le du fichier (et révoque-le s'il a déjà servi), puis recommence.\n"
              "    Fausse alerte ? bebitre accepter <empreinte>   (puis recommence)\n")
        return 1
    _dire("")
    return 0
