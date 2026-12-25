"""
Bébitre — ÉTAPE 2 : CARTE DES DÉFENSES

But : lire le projet et dresser la carte de ses protections.
- Ce qui défend déjà (gestion d'erreurs, validation, hachage fort...).
- Et SURTOUT les trous : les endroits dangereux et sans défense.

C'est la carte qu'on donne à l'étape 3 pour savoir où frapper.

Pour le Python, on utilise l'analyseur `ast` (on comprend vraiment le code).
Pour les autres langages, on utilise des motifs (regex).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from ..config import (
    ConfigBebitre,
    GRAVITE_HAUTE,
    GRAVITE_MOYENNE,
    GRAVITE_BASSE,
    GRAVITE_INFO,
)
from ..trouvaille import Trouvaille
from ..utils import chemin_relatif, lire_texte, parcourir_fichiers
from . import lecture_motifs
from .lecture_c import EXT_C, Macros, analyser_c_detail


# ---------------------------------------------------------------------------
# Analyse Python avec AST
# ---------------------------------------------------------------------------
APPELS_DANGEREUX = {
    "eval": (GRAVITE_HAUTE, "exécute du texte comme du code Python",
             "Évite eval(). Utilise ast.literal_eval() pour lire des données, "
             "ou un vrai parseur. eval() sur une entrée extérieure = porte ouverte."),
    "exec": (GRAVITE_HAUTE, "exécute du texte comme du code Python",
             "Enlève exec(). Si tu dois charger du code, passe par un plugin "
             "contrôlé, jamais par du texte venu de l'extérieur."),
    "compile": (GRAVITE_MOYENNE, "compile du texte en code",
                "Vérifie d'où vient le texte. Jamais depuis une entrée utilisateur."),
}

APPELS_ATTR_DANGEREUX = {
    ("os", "system"): (GRAVITE_HAUTE, "lance une commande shell",
                       "Utilise subprocess.run([...], shell=False) avec une LISTE "
                       "d'arguments. Jamais la chaîne complète dans le shell."),
    ("pickle", "load"): (GRAVITE_HAUTE, "désérialise des données (pickle)",
                         "pickle peut exécuter du code en se chargeant. Utilise json "
                         "pour des données, ou ne charge que des pickles de confiance."),
    ("pickle", "loads"): (GRAVITE_HAUTE, "désérialise des données (pickle)",
                          "Remplace par json.loads pour des données venues de l'extérieur."),
    ("yaml", "load"): (GRAVITE_MOYENNE, "charge du YAML (peut exécuter du code)",
                       "Utilise yaml.safe_load() à la place de yaml.load()."),
    ("marshal", "loads"): (GRAVITE_HAUTE, "désérialise du marshal",
                           "N'utilise pas marshal sur des données extérieures."),
}

HACHAGE_FAIBLE = {"md5", "sha1"}


class _VisiteurPython(ast.NodeVisitor):
    def __init__(self, fichier_rel: str, lignes: list | None = None):
        self.fichier_rel = fichier_rel
        self.lignes = lignes or []
        self.trouvailles: list[Trouvaille] = []
        self.nb_try = 0
        self.nb_validation = 0
        self.utilise_secrets = False
        self.utilise_subprocess_liste = False

    def _ajouter(self, categorie, gravite, ligne, desc, rep):
        preuve = ""
        if ligne and 0 < ligne <= len(self.lignes):
            preuve = self.lignes[ligne - 1].strip()[:140]
        self.trouvailles.append(Trouvaille(
            etape="defenses", categorie=categorie, gravite=gravite,
            fichier=self.fichier_rel, ligne=ligne, description=desc, reparation=rep,
            preuve=preuve,
        ))

    def visit_Try(self, node):
        self.nb_try += 1
        # except: nu ou except Exception qui ne fait que passer -> avale les erreurs
        for h in node.handlers:
            corps_passe = len(h.body) == 1 and isinstance(h.body[0], ast.Pass)
            nu = h.type is None
            if nu or corps_passe:
                self._ajouter(
                    "Erreurs avalées", GRAVITE_BASSE, h.lineno,
                    "Un bloc except attrape tout et ne fait rien (ou `pass`). "
                    "Les vraies erreurs passent inaperçues.",
                    "Attrape une erreur précise (except ValueError:) et journalise-la. "
                    "Un except nu cache les bugs et les attaques.",
                )
        self.generic_visit(node)

    def visit_Call(self, node):
        # eval / exec / compile
        if isinstance(node.func, ast.Name) and node.func.id in APPELS_DANGEREUX:
            grav, quoi, rep = APPELS_DANGEREUX[node.func.id]
            self._ajouter(
                f"Appel dangereux : {node.func.id}()", grav, node.lineno,
                f"{node.func.id}() {quoi}. Si l'entrée vient de l'extérieur, "
                "quelqu'un peut faire exécuter n'importe quoi.", rep,
            )
        # os.system, pickle.load, yaml.load, ...
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            cle = (node.func.value.id, node.func.attr)
            if cle in APPELS_ATTR_DANGEREUX:
                grav, quoi, rep = APPELS_ATTR_DANGEREUX[cle]
                self._ajouter(
                    f"Appel dangereux : {cle[0]}.{cle[1]}()", grav, node.lineno,
                    f"{cle[0]}.{cle[1]}() {quoi}.", rep,
                )
            # hachage faible : hashlib.md5 / hashlib.sha1
            if node.func.value.id == "hashlib" and node.func.attr in HACHAGE_FAIBLE:
                self._ajouter(
                    f"Hachage faible : {node.func.attr}", GRAVITE_MOYENNE, node.lineno,
                    f"{node.func.attr} est cassé pour la sécurité (surtout pour "
                    "des mots de passe).",
                    "Pour des mots de passe, utilise bcrypt, scrypt ou argon2. "
                    "Pour une empreinte, utilise SHA-256.",
                )
            # random pour des jetons
            if node.func.value.id == "random":
                self._ajouter(
                    "Aléatoire non sécurisé", GRAVITE_MOYENNE, node.lineno,
                    "Le module random est prévisible : mauvais pour des jetons, "
                    "mots de passe ou identifiants de session.",
                    "Utilise le module `secrets` (secrets.token_hex, secrets.choice) "
                    "pour tout ce qui touche la sécurité.",
                )
            if node.func.value.id == "secrets":
                self.utilise_secrets = True

        # subprocess(..., shell=True)
        est_subprocess = (
            (isinstance(node.func, ast.Attribute)
             and isinstance(node.func.value, ast.Name)
             and node.func.value.id == "subprocess")
            or (isinstance(node.func, ast.Name) and node.func.id in {"run", "Popen", "call"})
        )
        if est_subprocess:
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._ajouter(
                        "Injection de commande (shell=True)", GRAVITE_HAUTE, node.lineno,
                        "subprocess avec shell=True : si une partie de la commande "
                        "vient de l'extérieur, on peut y glisser d'autres commandes.",
                        "Passe une LISTE d'arguments et shell=False (le défaut). "
                        "Ex : subprocess.run(['git', 'clone', url]).",
                    )
            else:
                self.utilise_subprocess_liste = True

        # app.run(debug=True) / host="0.0.0.0"
        for kw in node.keywords:
            if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self._ajouter(
                    "Mode debug activé", GRAVITE_MOYENNE, node.lineno,
                    "Le mode debug (ex. Flask) expose une console qui exécute du code.",
                    "Mets debug=False en dehors du développement local.",
                )
            if kw.arg == "host" and isinstance(kw.value, ast.Constant) and kw.value.value == "0.0.0.0":
                self._ajouter(
                    "Écoute sur toutes les interfaces", GRAVITE_BASSE, node.lineno,
                    "Le service écoute sur toutes les interfaces réseau (accessible de l'extérieur).",
                    "Si c'est local, écoute sur 127.0.0.1. Sinon, protège l'accès.",
                )

        # requests(..., verify=False)
        for kw in node.keywords:
            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                self._ajouter(
                    "Vérification TLS désactivée (verify=False)", GRAVITE_HAUTE, node.lineno,
                    "La connexion ne vérifie plus le certificat : on peut écouter "
                    "ou modifier le trafic (attaque de l'homme du milieu).",
                    "Enlève verify=False. Si c'est un certificat maison, fournis-le "
                    "avec verify='/chemin/vers/ca.pem'.",
                )
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        # Compte un peu de « validation » : présence de if/raise au début.
        for stmt in node.body[:4]:
            if isinstance(stmt, ast.If):
                self.nb_validation += 1
                break
        self.generic_visit(node)

    def visit_Assert(self, node):
        # Les assert sont partout dans les scripts d'essai, et c'est très bien.
        # Le vrai risque : une vérification de SÉCURITÉ faite en assert, qui
        # disparaît avec « python -O ». On ne sonne que dans ce cas-là.
        noms = " ".join(
            n.id if isinstance(n, ast.Name) else n.attr
            for n in ast.walk(node.test) if isinstance(n, (ast.Name, ast.Attribute))).lower()
        if _MOTS_SECURITE.search(noms):
            self._ajouter(
                "assert pour une vérification de sécurité", GRAVITE_MOYENNE, node.lineno,
                "Cette vérification (droits, identité, permission) est faite avec assert. "
                "Les assert disparaissent quand Python tourne en mode optimisé (python -O) : "
                "la vérification saute.",
                "Remplace par un vrai if … : raise PermissionError(…).",
            )
        self.generic_visit(node)


_MOTS_SECURITE = re.compile(
    r"admin|auth|perm|allow|autoris|droit|role|token|jeton|password|passe|owner|"
    r"proprietaire|login|connecte|signature|verif|csrf|is_staff|is_superuser")


def _analyser_python(contenu: str, fichier_rel: str) -> list[Trouvaille]:
    try:
        arbre = ast.parse(contenu)
    except SyntaxError as e:
        return [Trouvaille(
            etape="defenses", categorie="Code Python invalide", gravite=GRAVITE_INFO,
            fichier=fichier_rel, ligne=getattr(e, "lineno", None),
            description="Bébitre n'a pas pu analyser ce fichier (erreur de syntaxe).",
            reparation="Corrige la syntaxe pour que l'analyse puisse se faire.",
        )]
    v = _VisiteurPython(fichier_rel, contenu.splitlines())
    v.visit(arbre)
    return v.trouvailles


# ---------------------------------------------------------------------------
# SQL assemblé à la main — détection STRICTE
# ---------------------------------------------------------------------------
# Leçon du terrain : « xclock -update 1 » dans un script shell a été pris pour
# du SQL parce que le mot « update » suffisait. Maintenant il faut LES DEUX :
#   1. une vraie forme SQL (SELECT … FROM, INSERT INTO, UPDATE … SET, DELETE FROM)
#   2. un signe d'assemblage (concaténation, f-string, .format, %, ${var})
FORME_SQL = re.compile(
    r"\b(SELECT\s+.+?\s+FROM\s+\w|INSERT\s+INTO\s+\w|UPDATE\s+\w+\s+SET\s+\w|DELETE\s+FROM\s+\w)",
    re.IGNORECASE,
)
ASSEMBLAGE_SQL = re.compile(
    r"""(['"]\s*\+|\+\s*['"]|['"]\s*%\s*[\w(]|\.format\s*\(|\bf['"][^'"]*\{|\$\{?\w)"""
)
_APRES_TEXTE = re.compile(r"\s*(?:\+|%\s*[\w(]|\.format\s*\(|\.\s*\$)")


def est_sql_assemble(ligne: str) -> bool:
    """Vrai seulement si la ligne a une vraie forme SQL ET un assemblage qui
    touche CE texte-là : une valeur glissée dedans (${id}, $id, #{id}, f"…{id}")
    ou collée juste après (" + id, " % id, ".format(id), " . $id).
    Une variable ailleurs sur la ligne ne compte pas (en PHP, tout a un $)."""
    m = FORME_SQL.search(ligne)
    if not m:
        return False
    # Le texte entre guillemets qui contient la requête.
    debut = max(ligne.rfind(q, 0, m.start()) for q in "\"'`")
    if debut == -1:
        return bool(ASSEMBLAGE_SQL.search(ligne))
    guillemet = ligne[debut]
    fin = ligne.find(guillemet, m.end())
    if fin == -1:
        fin = len(ligne)
    dedans, avant, apres = ligne[debut + 1:fin], ligne[max(0, debut - 2):debut], ligne[fin + 1:]
    if re.search(r"\$\{?\w|#\{", dedans):
        return True
    if "{" in dedans and (avant[-1:].lower() == "f" or avant[-1:] == "$" or avant[-2:].lower() in ("rf", "fr")):
        return True
    return bool(_APRES_TEXTE.match(apres))


DESC_SQL = "Une requête SQL assemblée en collant des variables : risque d'injection SQL."
REP_SQL = ("Utilise des requêtes paramétrées (placeholders ?, %s, $1 passés à part) au "
           "lieu de coller des variables dans la requête.")

# ---------------------------------------------------------------------------
# Analyse par motifs (autres langages). Chaque motif ne s'applique QU'AUX
# langages où il a du sens, pour éviter les fausses alertes.
# (nom, regex, gravité, description, réparation, extensions)
# ---------------------------------------------------------------------------
JS = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}
WEB = JS | {".html", ".htm", ".vue", ".svelte"}

# (Tous les motifs par langage sont dans bebitre/etapes/lecture_motifs.py.
#  Il ne reste ici que le SQL assemblé, commun à plusieurs langages.)
MOTIFS_TEXTE: list[tuple[str, re.Pattern, str, str, str, set]] = []

# Langages où on cherche du SQL assemblé (en plus du Python).
EXT_SQL = JS | {".php", ".rb", ".go", ".java", ".kt", ".sh", ".bash", ".cs"}
EXT_MOTIFS = set(EXT_SQL)


def _analyser_texte(contenu: str, fichier_rel: str, ext: str) -> list[Trouvaille]:
    trouvailles: list[Trouvaille] = []
    for num, ligne in enumerate(contenu.splitlines(), start=1):
        for cat, motif, grav, desc, rep, exts in MOTIFS_TEXTE:
            if ext in exts and motif.search(ligne):
                trouvailles.append(Trouvaille(
                    etape="defenses", categorie=cat, gravite=grav,
                    fichier=fichier_rel, ligne=num, description=desc, reparation=rep,
                    preuve=ligne.strip()[:120],
                ))
        if ext in EXT_SQL and est_sql_assemble(ligne):
            trouvailles.append(Trouvaille(
                etape="defenses", categorie="SQL assemblé à la main", gravite=GRAVITE_HAUTE,
                fichier=fichier_rel, ligne=num, description=DESC_SQL, reparation=REP_SQL,
                preuve=ligne.strip()[:120],
            ))
    return trouvailles


def _sql_dans_python(contenu: str, fichier_rel: str) -> list[Trouvaille]:
    """Le SQL assemblé se cherche aussi dans le Python (l'AST ne le voit pas)."""
    return [
        Trouvaille(
            etape="defenses", categorie="SQL assemblé à la main", gravite=GRAVITE_HAUTE,
            fichier=fichier_rel, ligne=num, description=DESC_SQL, reparation=REP_SQL,
            preuve=ligne.strip()[:120],
        )
        for num, ligne in enumerate(contenu.splitlines(), start=1)
        if est_sql_assemble(ligne)
    ]


# ---------------------------------------------------------------------------
# Couverture : ce que l'étape 2 sait analyser, et ce qu'elle ne sait PAS.
# ---------------------------------------------------------------------------
# Leçon du terrain : sur un dossier tout en C, l'outil disait « Aucun problème
# trouvé 🎉 » en 2 secondes… sans avoir analysé un seul fichier. On compte donc
# les fichiers de code qu'on ne sait pas analyser, et on le dit.
EXT_CODE = {
    ".py", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".rs", ".cs", ".swift",
    ".kt", ".kts", ".m", ".mm", ".s", ".asm", ".lua", ".pl", ".pm", ".dart", ".scala",
    ".zig", ".ps1", ".psm1", ".nasm", ".bat", ".cmd", ".sql", ".r", ".jl", ".ex", ".exs", ".erl", ".hs",
    ".ml", ".nim", ".v", ".sv", ".vhd", ".java", ".go", ".rb", ".php", ".sh", ".bash",
    ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html", ".htm",
}


def extensions_analysees() -> set:
    """Les langages que l'étape 2 sait vraiment regarder."""
    return {".py"} | EXT_MOTIFS | EXT_C | lecture_motifs.extensions_lues()


def sait_lire(ext: str, nom: str = "") -> bool:
    """Vrai si l'étape 2 sait analyser ce fichier (par son extension ou son nom)."""
    return ext in extensions_analysees() or nom in lecture_motifs.noms_lus()


def analyser_contenu(contenu: str, rel: str, ext: str, macros=None):
    """Analyse UN fichier déjà lu. Retourne (trouvailles, appels_tus).
    Sert à l'étape 2 et à la veille (crochet pre-commit)."""
    if ext == ".py":
        return _analyser_python(contenu, rel) + _sql_dans_python(contenu, rel), []
    if ext in EXT_C:
        return analyser_c_detail(contenu, rel, macros)
    trouvailles = _analyser_texte(contenu, rel, ext) if ext in EXT_MOTIFS else []
    langage = lecture_motifs.langage_de(ext, nom=re.split(r"[\\/]", rel)[-1])
    if langage:
        trouvailles.extend(lecture_motifs.analyser(contenu, rel, langage))
    return trouvailles, []


# Scripts sans extension : on regarde leur première ligne (#!/bin/sh, #!/usr/bin/env python3…).
_SHEBANGS = (("python", ".py"), ("pwsh", ".ps1"), ("powershell", ".ps1"), ("node", ".js"),
             ("ruby", ".rb"), ("php", ".php"), ("perl", ".pl"), ("lua", ".lua"),
             ("bash", ".sh"), ("dash", ".sh"), ("zsh", ".sh"), ("ksh", ".sh"), ("sh", ".sh"))


def extension_effective(chemin) -> str:
    """L'extension du fichier, ou celle que dit sa première ligne s'il n'en a pas."""
    ext = chemin.suffix.lower()
    if ext:
        return ext
    try:
        with open(chemin, "rb") as f:
            debut = f.read(80)
    except OSError:
        return ""
    if not debut.startswith(b"#!"):
        return ""
    ligne = debut.split(b"\n", 1)[0].decode("ascii", "replace")
    for mot, extension in _SHEBANGS:
        if re.search(r"(?:/|\s)" + mot + r"[\d.]*(?:\s|$)", ligne):
            return extension
    return ""


def macros_du_projet(cfg: ConfigBebitre, fichiers) -> Macros:
    """Ramasse les #define de tous les fichiers C, pour calculer les tailles."""
    macros = Macros()
    for chemin in fichiers:
        if chemin.suffix.lower() not in EXT_C or cfg.temps_ecoule():
            continue
        contenu = lire_texte(chemin)
        if contenu:
            macros.ajouter(contenu)
    return macros


def executer(cfg: ConfigBebitre) -> list[Trouvaille]:
    """Lance l'étape 2 au complet."""
    trouvailles: list[Trouvaille] = cfg.tampon()
    analyses: dict[str, int] = {}
    non_analyses: dict[str, int] = {}
    tus: list[dict] = []
    sait, noms = extensions_analysees(), lecture_motifs.noms_lus()
    fichiers = list(parcourir_fichiers(cfg))
    carte = getattr(cfg, "_carte", None)
    if carte:
        fichiers.sort(key=lambda f: carte.rang(chemin_relatif(f, cfg.racine)))
    cfg.progres("défenses : lecture des #define…")
    macros = macros_du_projet(cfg, fichiers)
    for i, chemin in enumerate(fichiers):
        if cfg.temps_ecoule():
            trouvailles.append(Trouvaille(
                etape="defenses", categorie="Étape 2 arrêtée (temps max atteint)",
                gravite=GRAVITE_INFO,
                description=(f"Temps maximum atteint après {i} fichier(s) sur {len(fichiers)}. "
                            f"Les {len(fichiers) - i} restants n'ont PAS été analysés ; ce qui "
                            "précède est réel."),
                reparation="Augmente --temps-max ou exclus des dossiers (--exclure)."))
            break
        if carte:
            ailleurs = carte.est_ailleurs(chemin_relatif(chemin, cfg.racine))
            if ailleurs:
                cfg._carte_sautes[ailleurs] = cfg._carte_sautes.get(ailleurs, 0) + 1
                continue
        ext = extension_effective(chemin)
        if not (ext in sait or chemin.name in noms):
            if ext in EXT_CODE:
                non_analyses[ext] = non_analyses.get(ext, 0) + 1
            continue
        contenu = lire_texte(chemin)
        if contenu is None:
            continue
        cle = ext if ext in sait else chemin.name
        analyses[cle] = analyses.get(cle, 0) + 1
        rel = chemin_relatif(chemin, cfg.racine)
        cfg.progres(f"défenses : {rel}")
        nouvelles, tus_ici = analyser_contenu(contenu, rel, ext, macros)
        trouvailles.extend(nouvelles)
        tus.extend(tus_ici)

    def _liste(d: dict) -> str:
        return ", ".join(f"{n} {e}" for e, n in sorted(d.items(), key=lambda x: -x[1])) or "aucun"

    total_non = sum(non_analyses.values())
    par_motifs = {e: n for e, n in analyses.items() if e != ".py"}
    nb_c = sum(n for e, n in analyses.items() if e in EXT_C)
    trouvailles.append(Trouvaille(
        etape="couverture",
        categorie=("⚠️ Code NON analysé par l'étape 2" if total_non
                   else "Couverture de l'étape 2"),
        gravite=GRAVITE_INFO,
        description=(
            f"Fichiers de code analysés : {_liste(analyses)}. "
            + (f"Fichiers de code NON analysés (langage que Bébitre ne sait pas lire) : "
               f"{_liste(non_analyses)}. Pour eux, « aucune faille » ne veut RIEN dire."
               if total_non else "Aucun fichier de code laissé de côté.")
        ),
        reparation=("" if not total_non else
                    "Ces fichiers demandent une relecture humaine ou un outil fait pour ce "
                    "langage. Bébitre ne peut pas se prononcer dessus."),
        extra={"analyses": analyses, "non_analyses": non_analyses,
               "par_motifs": sum(par_motifs.values()), "par_motifs_detail": par_motifs,
               "c": nb_c, "tus": len(tus), "tus_detail": tus[:500]},
    ))
    return trouvailles
