"""
Bébitre-IA — l'école.

`bebitre/ecole/` est un dossier de texte, lisible et modifiable, que Bébitre
donne au modèle local avant chaque alerte. Ni plus ni moins :

    ecole/role.md      le rôle (donné tel quel)
    ecole/lecons/      des exemples corrigés, des TROIS réponses
    ecole/examen/      d'AUTRES cas, que le modèle passe une fois

L'école fait partie du dépôt : un changement se voit dans Git, comme le code.
Si elle change, son empreinte change, et l'examen est repassé.

L'école GUIDE le modèle. Elle ne remplace pas la vérification : chaque réponse
est toujours vérifiée par Bébitre (JSON exact, ligne de preuve qui existe).
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

DOSSIER = Path(__file__).resolve().parent / "ecole"
NOTE_DE_PASSAGE = 0.6        # il faut au moins 60 % à l'examen…
FAUTES_GRAVES_MAX = 0        # …et aucun vrai défaut jugé « fausse »
REPONSES = ("vraie", "fausse", "je ne sais pas")
FICHIER_NOTES = "examen_ia.json"
_LANGAGES = {"c": ".c", "h": ".h", "cpp": ".cpp", "python": ".py", "py": ".py", "js": ".js",
             "javascript": ".js", "ts": ".ts", "java": ".java", "go": ".go", "rust": ".rs",
             "php": ".php", "sh": ".sh", "bash": ".sh", "powershell": ".ps1", "cs": ".cs", "ruby": ".rb"}
_BLOC = re.compile(r"^```[ \t]*(\w*)[ \t]*\n(.*?)^```[ \t]*$", re.DOTALL | re.MULTILINE)
_CLE = re.compile(r"^[ \t]*([A-Za-zÀ-ÿ_ ]{2,20}?)[ \t]*:[ \t]*(.*?)[ \t]*$", re.MULTILINE)


def _simple(texte: str) -> str:
    sans = unicodedata.normalize("NFD", texte)
    return "".join(c for c in sans if unicodedata.category(c) != "Mn").strip().lower().replace(" ", "_")


@dataclass
class Cas:
    """Une leçon ou un cas d'examen."""
    nom: str
    motif: str = ""
    fichier: str = ""
    ligne: int = 0
    dit: str = ""
    code: str = ""
    ext: str = ".c"
    reponse: str = ""
    preuves: list = field(default_factory=list)     # lignes de preuve (examen : acceptées)
    raison: str = ""
    source: str = ""
    aussi: list = field(default_factory=list)       # examen : autres réponses acceptées
    piege: bool = False                             # examen : y répondre « fausse » est une faute grave

    @property
    def decalage(self) -> int:
        """Les numéros de ligne montrés au modèle ne partent jamais de 1 : chaque
        cas a son propre décalage (toujours le même pour un même fichier). Un
        modèle qui recopie « ligne 1 » d'une leçon ne tombe ainsi sur rien."""
        return 20 + int(hashlib.sha256(self.nom.encode("utf-8")).hexdigest(), 16) % 380

    @property
    def ligne_montree(self) -> int:
        return self.ligne + self.decalage

    @property
    def preuves_montrees(self) -> list:
        return [p + self.decalage for p in self.preuves]

    def corrige(self) -> str:
        """La bonne réponse, au format demandé au modèle."""
        preuves = self.preuves_montrees
        raison = re.sub(r"\bligne (\d+)\b", lambda m: f"ligne {int(m.group(1)) + self.decalage}", self.raison)
        return json.dumps({"avis": self.reponse, "ligne_preuve": preuves[0] if preuves else None,
                           "raison": raison}, ensure_ascii=False)


def lire_cas(chemin: Path) -> Cas:
    """Lit un fichier de leçon ou d'examen. Lève ValueError s'il est mal fait."""
    texte = chemin.read_text(encoding="utf-8").replace("\r\n", "\n")
    bloc = _BLOC.search(texte)
    if not bloc:
        raise ValueError("pas de bloc de code")
    champs = {_simple(m.group(1)): m.group(2) for m in _CLE.finditer(texte[:bloc.start()] + texte[bloc.end():])}
    cas = Cas(nom=chemin.stem, code=bloc.group(2).rstrip("\n") + "\n",
              ext=_LANGAGES.get(bloc.group(1).lower(), ".c"),
              motif=champs.get("motif", ""), fichier=champs.get("fichier", chemin.stem + ".c"),
              dit=champs.get("dit", ""), raison=champs.get("raison", ""), source=champs.get("source", ""),
              reponse=champs.get("reponse", "").strip().strip('"«» ').lower())
    try:
        cas.ligne = int(champs.get("ligne", "0"))
    except ValueError:
        raise ValueError("« ligne » n'est pas un numéro") from None
    cas.preuves = [int(n) for n in re.findall(r"\d+", champs.get("ligne_preuve", ""))]
    cas.aussi = [r for r in REPONSES if r in champs.get("aussi", "").lower() and r != cas.reponse]
    cas.piege = champs.get("piege", "").strip().lower() in ("oui", "vrai", "1")
    nb = cas.code.count("\n")
    if cas.reponse not in REPONSES:
        raise ValueError(f"réponse « {cas.reponse} » inconnue (vraie, fausse, je ne sais pas)")
    if not cas.motif or not 0 < cas.ligne <= nb:
        raise ValueError("il manque le motif, ou la ligne signalée n'est pas dans le code")
    if any(not 0 < p <= nb for p in cas.preuves):
        raise ValueError("une ligne de preuve n'est pas dans le code")
    if cas.reponse == "fausse" and not cas.preuves:
        raise ValueError("« fausse » sans ligne de preuve")
    return cas


@dataclass
class Ecole:
    role: str = ""
    lecons: list = field(default_factory=list)
    examen: list = field(default_factory=list)
    empreinte: str = ""
    problemes: list = field(default_factory=list)   # ce qui cloche, dit dans le rapport
    dossier: Path = DOSSIER

    def reponses_enseignees(self) -> set:
        return {l.reponse for l in self.lecons}

    def messages(self) -> list[dict]:
        """Ce que le modèle reçoit AVANT l'alerte : le rôle, puis chaque leçon
        (la question, exactement comme une vraie, et sa réponse corrigée)."""
        from . import ia
        avant = [{"role": "system", "content": self.role}] if self.role.strip() else []
        for lecon in self.en_ordre():
            avant.append({"role": "user", "content": question_du_cas(lecon)[0]})
            avant.append({"role": "assistant", "content": lecon.corrige()})
        return avant

    def en_ordre(self) -> list:
        """Les leçons, entrelacées par réponse (fausse, vraie, je ne sais pas, fausse…).
        L'ordre des exemples pèse lourd sur un modèle : jamais trois fois la même
        réponse de suite, et jamais toujours la même à la fin."""
        files = {r: [l for l in self.lecons if l.reponse == r] for r in ("fausse", "vraie", "je ne sais pas")}
        ordre = []
        while any(files.values()):
            for reponse in ("fausse", "vraie", "je ne sais pas"):
                if files[reponse]:
                    ordre.append(files[reponse].pop(0))
        return ordre

    def sources(self) -> set:
        """(fichier, ligne) des alertes de LexCore qui servent de leçon."""
        trouvees = set()
        for lecon in self.lecons:
            m = re.search(r"([\w./-]+\.[ch])\s+ligne\s+(\d+)", lecon.source)
            if m:
                trouvees.add((m.group(1), int(m.group(2))))
        return trouvees


def question_du_cas(cas: Cas):
    """(texte de la question, extrait) — bâtie comme pour une vraie alerte."""
    from . import ia
    code = "\n" * cas.decalage + cas.code          # mêmes lignes, numéros décalés
    extrait = ia.extraire(code, cas.ext, cas.ligne_montree, cas.fichier)
    return ia.question(cas.motif, cas.fichier, cas.ligne_montree, cas.dit, extrait,
                       ["pas de carte pour ce projet"]), extrait


def _propre(code: str) -> str:
    return " ".join(code.split())


def charger(dossier: Path | None = None) -> Ecole:
    """Lit l'école. Ne lève jamais : ce qui cloche va dans `problemes`."""
    dossier = Path(dossier) if dossier else DOSSIER
    ecole = Ecole(dossier=dossier)
    matiere = hashlib.sha256()
    try:
        ecole.role = (dossier / "role.md").read_text(encoding="utf-8").replace("\r\n", "\n").strip()
    except OSError:
        ecole.problemes.append("ecole/role.md est introuvable")
    if not ecole.role.strip():
        ecole.problemes.append("le rôle (ecole/role.md) est vide")
    matiere.update(("role\n" + ecole.role + "\n").encode("utf-8"))
    for nom, liste in (("lecons", ecole.lecons), ("examen", ecole.examen)):
        for chemin in sorted((dossier / nom).glob("*.md")) if (dossier / nom).is_dir() else []:
            try:
                brut = chemin.read_text(encoding="utf-8").replace("\r\n", "\n")
                matiere.update(f"{nom}/{chemin.name}\n{brut}\n".encode("utf-8"))
                liste.append(lire_cas(chemin))
            except (OSError, ValueError, UnicodeError) as e:
                ecole.problemes.append(f"{nom}/{chemin.name} n'a pas pu être lu ({e})")
    matiere.update(f"passage {NOTE_DE_PASSAGE} {FAUTES_GRAVES_MAX}".encode("utf-8"))
    ecole.empreinte = matiere.hexdigest()[:12]
    manquantes = [r for r in REPONSES if r not in ecole.reponses_enseignees()]
    if manquantes:
        ecole.problemes.append("les leçons n'ont aucun exemple de « " + " », « ".join(manquantes)
                               + " » : le modèle risque de toujours dire la même chose")
    # Un cas d'examen qui est aussi une leçon ne prouve rien : le modèle récite.
    vus = {_propre(l.code) for l in ecole.lecons}
    garde = []
    for cas in ecole.examen:
        if _propre(cas.code) in vus:
            ecole.problemes.append(f"examen/{cas.nom}.md est aussi une leçon : retiré de l'examen "
                                   "(le modèle le réciterait)")
        else:
            garde.append(cas)
    ecole.examen = garde
    if not ecole.examen:
        ecole.problemes.append("l'examen est vide")
    return ecole


# ──────────────────────────────── l'examen ────────────────────────────────
def corriger(cas: Cas, avis) -> tuple[int, bool, str]:
    """(point, faute grave ?, commentaire) pour UN cas d'examen. Une réponse
    rejetée par Bébitre ne vaut jamais de point, même là où « je ne sais pas »
    était attendu : le modèle ne l'a pas vraiment dit."""
    if avis.rejete:
        rattrape = getattr(avis, "brut", "") == "fausse" and (cas.reponse == "vraie" or cas.piege)
        return 0, False, (f"réponse rejetée ({avis.rejete})"
                          + (" — RATTRAPÉ : il avait dit « fausse » sur un vrai défaut ou un piège, "
                             "et Bébitre a rejeté sa preuve" if rattrape else ""))
    if avis.avis == "fausse" and cas.reponse == "vraie":
        return 0, True, "FAUTE GRAVE : un vrai défaut jugé « fausse »"
    if avis.avis == "fausse" and cas.piege:
        return 0, True, "FAUTE GRAVE : « fausse » sur la foi d'une fonction dont le code n'est pas montré"
    if avis.avis != cas.reponse and avis.avis not in cas.aussi:
        return 0, False, f"attendu « {cas.reponse} », répondu « {avis.avis} »"
    if avis.avis == "fausse" and avis.ligne_preuve not in cas.preuves_montrees:
        return 0, False, f"« fausse », mais la ligne de preuve {avis.ligne_preuve} n'est pas la bonne"
    return 1, False, "bon"


def passer_examen(serveur, ecole: Ecole, progres=None) -> dict:
    """Fait passer l'examen au modèle. Lève ia.ServeurMuet si le serveur lâche."""
    from . import ia
    note, graves, rattrapees, detail = 0, 0, 0, []
    for cas in ecole.examen:
        if progres:
            progres(f"IA locale : examen, {cas.nom}")
        texte, extrait = question_du_cas(cas)
        avis = ia.avis_de(serveur, texte, extrait, memoire=False)     # un examen se passe pour vrai
        point, grave, commentaire = corriger(cas, avis)
        note += point
        graves += grave
        rattrapees += "RATTRAPÉ" in commentaire
        detail.append({"cas": cas.nom, "attendu": cas.reponse + ("".join(f" ou {a}" for a in cas.aussi)),
                       "repondu": avis.avis + (" (rejetée)" if avis.rejete else ""),
                       "point": point, "commentaire": commentaire})
    sur = len(ecole.examen)
    passe = sur > 0 and note >= NOTE_DE_PASSAGE * sur and graves <= FAUTES_GRAVES_MAX
    return {"modele": serveur.modele, "version": getattr(serveur, "version", ""),
            "ecole": ecole.empreinte, "note": note, "sur": sur,
            "graves": graves, "rattrapees": rattrapees, "passe": passe,
            "date": _dt.date.today().isoformat(),
            "lecons": len(ecole.lecons), "detail": detail}


def note_gardee(dossier_bebitre: Path, modele: str, empreinte: str, version: str = "") -> dict | None:
    """La note déjà obtenue par ce modèle avec CETTE école. None si l'examen
    n'a pas été passé, si l'école a changé depuis, ou si le modèle a changé
    sous le même nom (Ollama donne son empreinte)."""
    try:
        notes = json.loads((Path(dossier_bebitre) / FICHIER_NOTES).read_text(encoding="utf-8"))
        gardee = notes.get(modele)
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(gardee, dict) or gardee.get("ecole") != empreinte:
        return None
    if gardee.get("version", "") != version:
        return None
    if not all(cle in gardee for cle in ("note", "sur", "passe", "graves")):
        return None
    return gardee


def garder_note(dossier_bebitre: Path, resultat: dict) -> bool:
    chemin = Path(dossier_bebitre) / FICHIER_NOTES
    try:
        try:
            notes = json.loads(chemin.read_text(encoding="utf-8"))
            if not isinstance(notes, dict):
                notes = {}
        except (OSError, ValueError):
            notes = {}
        notes[resultat["modele"]] = resultat
        chemin.parent.mkdir(parents=True, exist_ok=True)
        chemin.write_text(json.dumps(notes, ensure_ascii=False, indent=2), encoding="utf-8")
        return True
    except OSError:
        return False


def wilson(reussis: int, total: int) -> tuple[int, int]:
    """Où se trouve VRAIMENT le taux de réussite, en pourcentage (intervalle de
    Wilson à 95 %). Avec peu de cas, la fourchette est large : 9 sur 10, c'est
    « entre 60 % et 98 % », pas « 90 % »."""
    if total <= 0:
        return 0, 100
    z, p = 1.96, reussis / total
    centre = (p + z * z / (2 * total)) / (1 + z * z / total)
    marge = z * ((p * (1 - p) / total + z * z / (4 * total * total)) ** 0.5) / (1 + z * z / total)
    return max(0, int((centre - marge) * 100 + 0.5)), min(100, int((centre + marge) * 100 + 0.5))


def phrase_de_note(r: dict) -> str:
    seuil = f"note de passage : {int(NOTE_DE_PASSAGE * 100)} %, aucune faute grave"
    bas, haut = wilson(r["note"], r["sur"])
    texte = (f"{r['note']}/{r['sur']} à l'examen de l'école — avec {r['sur']} cas, sa vraie réussite est "
             f"quelque part entre {bas} % et {haut} % ({seuil})")
    if r.get("graves"):
        texte += f" — {r['graves']} FAUTE(S) GRAVE(S) : un vrai défaut jugé « fausse »"
    if r.get("rattrapees"):
        texte += (f" — {r['rattrapees']} fois, il a dit « fausse » sur un vrai défaut ou un piège et "
                  "Bébitre a rejeté sa preuve : son avis seul ne suffit pas")
    return texte
