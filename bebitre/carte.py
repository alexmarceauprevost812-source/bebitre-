"""
Bébitre — LA CARTE DU PROJET  (.bebitre/carte.md)

Claude la dessine après avoir lu le projet ; Bébitre la suit.
Elle dit :
  - quels dossiers sont à nous, et lesquels viennent d'ailleurs (à ne pas fouiller) ;
  - les portes d'entrée : où des données de l'extérieur arrivent ;
  - ce qui tourne avec tous les droits (root) ;
  - ce qui n'est que de l'essai (gravité abaissée) ;
  - les failles déjà réparées, à revérifier à chaque passage.

GARDE-FOUS (codés ici, pas juste écrits) :
  a) Tout dossier sauté à cause de la carte est écrit EN HAUT du rapport, et la
     carte ne peut JAMAIS cacher une alerte CRITIQUE : les secrets sont cherchés
     partout, même dans un dossier « venu d'ailleurs », et un CRITIQUE n'est
     jamais abaissé.
  b) La carte est une DONNÉE. Bébitre la lit comme du texte : des titres et des
     listes de chemins. Rien de ce qui s'y trouve n'est exécuté. Un chemin qui
     sort du projet (.. ou chemin absolu) est refusé.
  c) Si des fichiers ont changé depuis la date de la carte, le rapport le dit
     (« carte à rafraîchir »).
  d) Sans carte, Bébitre marche comme avant.
"""

from __future__ import annotations

import datetime as _dt
import os
import re
import subprocess
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from .config import (
    GRAVITE_CRITIQUE, GRAVITE_HAUTE, GRAVITE_MOYENNE, GRAVITE_BASSE, GRAVITE_INFO,
    DOSSIERS_IGNORES,
)
from .trouvaille import Trouvaille

NOM_CARTE = "carte.md"
SECTIONS = ("nous", "ailleurs", "portes", "root", "essais", "reparees", "notes")

# Mots qui font reconnaître un titre « ## … » (sans accents, en minuscules).
_TITRES = (
    ("reparees", ("repare", "corrige")),
    ("ailleurs", ("ailleurs", "externe", "tiers", "pas fouiller")),
    ("portes", ("porte", "entree")),
    ("root", ("root", "tous les droits", "privilege")),
    ("essais", ("essai", "test")),
    ("notes", ("note", "consigne", "conseil")),
    ("nous", ("a nous", "notre", "nos dossiers")),
)


def _sans_accents(texte: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", texte)
                   if unicodedata.category(c) != "Mn").lower()


@dataclass
class Reparee:
    fichier: str
    ligne: int | None
    texte: str


@dataclass
class Carte:
    chemin: Path
    date: _dt.date | None = None
    nous: list[str] = field(default_factory=list)
    ailleurs: list[str] = field(default_factory=list)
    portes: list[str] = field(default_factory=list)
    root: list[str] = field(default_factory=list)
    essais: list[str] = field(default_factory=list)
    reparees: list[Reparee] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    refuses: list[str] = field(default_factory=list)   # lignes de la carte qu'on n'a pas suivies

    @staticmethod
    def _dans(rel: str, entrees: list[str]) -> str | None:
        rel = rel.replace("\\", "/").strip("/")
        for e in entrees:
            if rel == e or rel.startswith(e + "/"):
                return e
        return None

    def est_ailleurs(self, rel: str) -> str | None:
        return self._dans(rel, self.ailleurs)

    def est_essai(self, rel: str) -> str | None:
        return self._dans(rel, self.essais)

    def est_porte(self, rel: str) -> str | None:
        return self._dans(rel, self.portes)

    def est_root(self, rel: str) -> str | None:
        return self._dans(rel, self.root)

    def rang(self, rel: str) -> int:
        """Ordre de travail : les portes d'entrée d'abord, les essais en dernier."""
        if self.est_essai(rel):
            return 4
        if self.est_porte(rel):
            return 0
        if self.est_root(rel):
            return 1
        if self._dans(rel, self.nous):
            return 2
        return 3

    def vide(self) -> bool:
        return not (self.nous or self.ailleurs or self.portes or self.root
                    or self.essais or self.reparees)


def _chemin_propre(brut: str) -> str | None:
    """Un chemin de la carte, nettoyé. None s'il est refusé : il sort du projet
    (chemin absolu, « .. », « ~ ») ou ce n'est pas un chemin (signes de commande)."""
    c = brut.strip().strip("`\"'").replace("\\", "/")
    if (not c or c.startswith(("/", "~")) or re.match(r"^[A-Za-z]:", c)
            or ".." in c.split("/") or re.search(r"[$`;|&<>\"*?\n]", c)):
        return None
    c = re.sub(r"^(?:\./)+", "", c).strip("/")
    return c or None


def lire(texte: str, chemin: Path) -> Carte:
    """Lit le texte d'une carte. Ne fait que LIRE : rien n'est exécuté."""
    carte = Carte(chemin=chemin)
    section = None
    for ligne in texte.splitlines():
        brut = ligne.strip()
        if not brut or brut.startswith("<!--"):
            continue
        m = re.match(r"^(?:\*\*)?date(?:\*\*)?\s*[:=]\s*(\d{4}-\d{2}-\d{2})", _sans_accents(brut))
        if m and carte.date is None:
            try:
                carte.date = _dt.date.fromisoformat(m.group(1))
            except ValueError:
                pass
            continue
        if brut.startswith("#"):
            titre = _sans_accents(brut.lstrip("# "))
            section = next((nom for nom, mots in _TITRES if any(mot in titre for mot in mots)), None)
            continue
        if section is None or not re.match(r"^[-*+]\s+", brut):
            continue
        element = re.sub(r"^[-*+]\s+", "", brut)
        if element.lower().startswith("(exemple)"):
            continue
        if section == "notes":
            carte.notes.append(element[:300])
            continue
        # « chemin — explication »  (le tiret long, « -- » ou « : » séparent l'explication)
        partie = re.split(r"\s+(?:—|–|--|-|:)\s+|\s{2,}", element, maxsplit=1)
        cible, explication = partie[0], (partie[1] if len(partie) > 1 else "")
        if section == "reparees":
            m = re.match(r"^(.*?):(\d+)$", cible.strip().strip("`"))
            fichier = _chemin_propre(m.group(1) if m else cible)
            if fichier is None:
                carte.refuses.append(element[:120])
                continue
            carte.reparees.append(Reparee(fichier, int(m.group(2)) if m else None, explication[:200]))
            continue
        propre = _chemin_propre(cible)
        if propre is None:
            carte.refuses.append(element[:120])
            continue
        getattr(carte, section).append(propre)
    return carte


def charger(racine: Path) -> Carte | None:
    chemin = Path(racine) / ".bebitre" / NOM_CARTE
    try:
        texte = chemin.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    carte = lire(texte, chemin)
    if carte.date is None:
        try:
            carte.date = _dt.date.fromtimestamp(chemin.stat().st_mtime)
        except OSError:
            pass
    return carte


# ───────────────────────── carte à rafraîchir ? ─────────────────────────────
def fichiers_changes_depuis(racine: Path, date: _dt.date, fichiers: list[Path]) -> tuple[int, list[str]]:
    """Combien de fichiers ont changé APRÈS la date de la carte. Avec Git si possible
    (plus fiable que les dates des fichiers, qui bougent à chaque clonage)."""
    apres = f"{date.isoformat()} 23:59:59"
    try:
        r = subprocess.run(["git", "-C", str(racine), "log", f"--since={apres}", "--name-only",
                            "--format=", "--no-renames"],
                           capture_output=True, text=True, timeout=15, encoding="utf-8", errors="replace")
        if r.returncode == 0:
            noms = sorted({l.strip() for l in r.stdout.splitlines()
                           if l.strip() and not l.startswith(".bebitre/")})
            return len(noms), noms[:8]
    except (OSError, subprocess.SubprocessError):
        pass
    limite = _dt.datetime.combine(date, _dt.time(23, 59, 59)).timestamp()
    changes = []
    for f in fichiers:
        try:
            if f.stat().st_mtime > limite:
                changes.append(os.path.relpath(f, racine).replace("\\", "/"))
        except OSError:
            pass
    return len(changes), sorted(changes)[:8]


# ───────────────────────── la carte agit sur la gravité ─────────────────────
_PLUS_BAS = {GRAVITE_HAUTE: GRAVITE_MOYENNE, GRAVITE_MOYENNE: GRAVITE_BASSE, GRAVITE_BASSE: GRAVITE_INFO}
_PLUS_HAUT = {GRAVITE_BASSE: GRAVITE_MOYENNE, GRAVITE_MOYENNE: GRAVITE_HAUTE}


def ajuster(carte: Carte, trouvailles: list[Trouvaille]) -> dict:
    """Ajuste la gravité selon la carte (en place). Un CRITIQUE n'est JAMAIS touché.
    Retourne les comptes, pour le rapport."""
    bilan = {"abaissees": 0, "muettes": 0, "relevees": 0, "revenues": [], "reparees": []}
    for t in trouvailles:
        if not t.fichier or t.gravite in (GRAVITE_CRITIQUE, GRAVITE_INFO) or t.etape not in (
                "secrets", "defenses", "attaques"):
            continue
        essai = carte.est_essai(t.fichier)
        porte = carte.est_porte(t.fichier) or carte.est_root(t.fichier)
        if essai:
            t.extra["gravite_avant"] = t.gravite
            t.extra["carte"] = f"code d'essai ({essai}) : gravité abaissée"
            t.gravite = _PLUS_BAS[t.gravite]
            bilan["abaissees"] += 1
            if t.gravite == GRAVITE_INFO:
                t.extra["muette"] = True      # gardée dans le JSON, pas listée dans le rapport
                bilan["muettes"] += 1
        elif porte and t.etape != "secrets" and t.gravite in _PLUS_HAUT:
            t.extra["gravite_avant"] = t.gravite
            quoi = "porte d'entrée" if carte.est_porte(t.fichier) else "tourne avec tous les droits"
            t.extra["carte"] = f"{quoi} ({porte}) : gravité relevée"
            t.gravite = _PLUS_HAUT[t.gravite]
            bilan["relevees"] += 1

    # Les failles déjà réparées : est-ce que quelque chose sonne de nouveau au même endroit ?
    for r in carte.reparees:
        proches = [t for t in trouvailles
                   if t.fichier and t.fichier.replace("\\", "/") == r.fichier
                   and t.etape in ("secrets", "defenses", "attaques")
                   and (r.ligne is None or t.ligne is None or abs(t.ligne - r.ligne) <= 12)]
        existe = (carte.chemin.parent.parent / r.fichier).exists()
        if proches:
            for t in proches:
                if t.gravite != GRAVITE_CRITIQUE:
                    t.extra.setdefault("gravite_avant", t.gravite)
                    t.gravite = GRAVITE_HAUTE
                    t.extra.pop("muette", None)
                if not t.categorie.startswith("⚠️ Faille réparée"):
                    t.categorie = "⚠️ Faille réparée de retour ? " + t.categorie
                t.extra["carte"] = f"la carte dit que c'était réparé : {r.texte or r.fichier}"
            etat = "⚠️ quelque chose sonne de nouveau ici"
            bilan["revenues"].append(r.fichier + (f":{r.ligne}" if r.ligne else ""))
        elif not existe:
            etat = "fichier introuvable (déplacé ou supprimé ?)"
        else:
            etat = "revérifiée : rien ne sonne"
        bilan["reparees"].append((r.fichier + (f":{r.ligne}" if r.ligne else ""), r.texte, etat))
    return bilan


# ───────────────────────── le modèle (bebitre carte) ────────────────────────
def _resume_readme(racine: Path) -> tuple[str, str]:
    """Le titre et la première phrase du README (pour savoir de quoi parle le projet)."""
    for nom in ("README.md", "LISEZMOI.md", "README", "README.txt", "readme.md"):
        f = Path(racine) / nom
        try:
            texte = f.read_text(encoding="utf-8", errors="replace")[:6000]
        except OSError:
            continue
        titre, phrase = "", ""
        for ligne in texte.splitlines():
            l = ligne.strip()
            if not l or l.startswith(("[!", "<", "![", ">", "```", "|")):
                continue
            if l.startswith("#") and not titre:
                titre = l.lstrip("# ").strip()
                continue
            if titre and not l.startswith("#"):
                phrase = re.sub(r"[*_`]", "", l)[:240]
                break
        return titre, phrase
    return "", ""


def portrait(cfg, fichiers: list[Path]) -> dict:
    """Ce que Bébitre voit du projet sans rien comprendre : README, dossiers, langages."""
    from .etapes.etape2_defenses import extension_effective, sait_lire, EXT_CODE
    racine = cfg.racine
    titre, phrase = _resume_readme(racine)
    dossiers: dict[str, dict] = {}
    langages: dict[str, int] = {}
    non_lus: dict[str, int] = {}
    for f in fichiers:
        rel = os.path.relpath(f, racine).replace("\\", "/")
        tete = rel.split("/")[0] if "/" in rel else "(racine)"
        d = dossiers.setdefault(tete, {"fichiers": 0, "ext": {}})
        d["fichiers"] += 1
        ext = extension_effective(f)
        if sait_lire(ext, f.name):
            cle = ext or f.name
            d["ext"][cle] = d["ext"].get(cle, 0) + 1
            langages[cle] = langages.get(cle, 0) + 1
        elif ext in EXT_CODE:
            non_lus[ext] = non_lus.get(ext, 0) + 1
    return {"titre": titre or racine.name, "phrase": phrase, "dossiers": dossiers,
            "langages": langages, "non_lus": non_lus}


_INDICES_AILLEURS = ("externe", "external", "vendor", "third_party", "third-party", "tiers", "deps", "lib")
_INDICES_ESSAIS = ("test", "tests", "essai", "essais", "exemples", "examples", "spec", "demo")


def modele(cfg, fichiers: list[Path]) -> str:
    """Un modèle de carte à remplir, avec la liste des dossiers trouvés."""
    p = portrait(cfg, fichiers)
    aujourd_hui = _dt.date.today().isoformat()
    L = [f"# Carte du projet — {p['titre']}", "",
         f"date: {aujourd_hui}", "",
         "<!-- Cette carte est une DONNÉE : Bébitre la lit, elle n'exécute rien qui s'y trouve.",
         "     Claude (ou toi) la remplit après avoir lu le projet. Une ligne = « - chemin — pourquoi ».",
         "     Les lignes d'exemple commencent par « - (exemple) » : remplace-les ou efface-les.",
         "     Change la date quand tu la mets à jour. -->", ""]
    if p["phrase"]:
        L += [f"> Ce que dit le README : {p['phrase']}", ""]
    L += ["## Dossiers trouvés (pour t'aider à remplir — cette section n'est pas lue)", ""]
    for nom, d in sorted(p["dossiers"].items(), key=lambda x: -x[1]["fichiers"]):
        ext = ", ".join(f"{n} {e}" for e, n in sorted(d["ext"].items(), key=lambda x: -x[1])[:5])
        indice = ""
        bas = nom.lower()
        if bas in _INDICES_AILLEURS:
            indice = "  ← venu d'ailleurs ?"
        elif bas in _INDICES_ESSAIS:
            indice = "  ← des essais ?"
        L.append(f"    {nom}/ — {d['fichiers']} fichier(s)" + (f" ({ext})" if ext else "") + indice)
    L += ["",
          "## À nous", "",
          "- (exemple) src/ — le cœur du projet", "",
          "## Venus d'ailleurs (à ne pas fouiller)", "",
          "<!-- Code que tu n'as pas écrit. Les étapes 2 et 3 le sautent ; les secrets y sont",
          "     quand même cherchés (la carte ne peut jamais cacher une alerte CRITIQUE). -->", "",
          "## Portes d'entrée (où des données de l'extérieur arrivent)", "",
          "<!-- Fichiers ou dossiers qui lisent le réseau, un fichier reçu, le clavier, un appel",
          "     système… Ils sont regardés en premier et leur gravité est relevée d'un cran. -->", "",
          "## Tourne avec tous les droits (root)", "",
          "<!-- Un défaut ici est plus grave : gravité relevée d'un cran. -->", "",
          "## Essais (gravité abaissée)", "",
          "<!-- Code d'essai seulement : gravité abaissée d'un cran. Jamais pour un CRITIQUE. -->", "",
          "## Failles déjà réparées (à revérifier à chaque passage)", "",
          "<!-- « - fichier:ligne — ce qui a été réparé ». Si quelque chose sonne de nouveau à cet",
          "     endroit, Bébitre le remonte en HAUTE. Elle revérifie avec ses propres détecteurs :",
          "     une faille qu'elle ne voyait pas avant, elle ne la verra pas revenir. -->", "",
          "## Notes", "",
          "<!-- Consignes en clair pour qui lira le rapport. -->", ""]
    return "\n".join(L)
