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
    def __init__(self, fichier_rel: str):
        self.fichier_rel = fichier_rel
        self.trouvailles: list[Trouvaille] = []
        self.nb_try = 0
        self.nb_validation = 0
        self.utilise_secrets = False
        self.utilise_subprocess_liste = False

    def _ajouter(self, categorie, gravite, ligne, desc, rep):
        self.trouvailles.append(Trouvaille(
            etape="defenses", categorie=categorie, gravite=gravite,
            fichier=self.fichier_rel, ligne=ligne, description=desc, reparation=rep,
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
        self._ajouter(
            "assert pour une vérification", GRAVITE_BASSE, node.lineno,
            "Les assert disparaissent quand Python tourne en mode optimisé "
            "(python -O). Une vérification de sécurité en assert peut sauter.",
            "Remplace par un vrai if ... : raise ... pour les contrôles importants.",
        )
        self.generic_visit(node)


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
    v = _VisiteurPython(fichier_rel)
    v.visit(arbre)
    return v.trouvailles


# ---------------------------------------------------------------------------
# Analyse par motifs (autres langages : JS/TS, web, etc.)
# ---------------------------------------------------------------------------
MOTIFS_TEXTE: list[tuple[str, re.Pattern, str, str, str]] = [
    ("Exécution dynamique (eval)",
     re.compile(r"\beval\s*\("), GRAVITE_HAUTE,
     "eval() exécute du texte comme du code. Dangereux avec une entrée extérieure.",
     "Évite eval(). Utilise JSON.parse pour des données, ou une vraie logique."),
    ("innerHTML (risque XSS)",
     re.compile(r"\.innerHTML\s*="), GRAVITE_MOYENNE,
     "Écrire dans innerHTML avec du contenu non nettoyé permet d'injecter du HTML/JS (XSS).",
     "Utilise textContent, ou nettoie le HTML (DOMPurify) avant de l'insérer."),
    ("child_process avec shell",
     re.compile(r"\bexec\s*\(|child_process"), GRAVITE_HAUTE,
     "exec() lance une commande shell : risque d'injection de commande.",
     "Utilise execFile/spawn avec une liste d'arguments, pas une chaîne shell."),
    ("SQL assemblé à la main",
     re.compile(r"(select|insert|update|delete)\s+.*\+\s*\w+|query\s*\(\s*[`'\"].*\$\{", re.IGNORECASE), GRAVITE_HAUTE,
     "Une requête SQL assemblée par concaténation : risque d'injection SQL.",
     "Utilise des requêtes paramétrées (placeholders ?, $1) au lieu de coller des variables."),
    ("Flask en mode debug",
     re.compile(r"debug\s*=\s*True"), GRAVITE_MOYENNE,
     "Le mode debug expose une console qui exécute du code. À bannir hors de ton poste.",
     "Mets debug=False en dehors du développement local."),
    ("Écoute sur toutes les interfaces",
     re.compile(r"0\.0\.0\.0"), GRAVITE_BASSE,
     "Le service écoute sur toutes les interfaces réseau (accessible de l'extérieur).",
     "Si c'est local, écoute sur 127.0.0.1. Sinon, protège l'accès (pare-feu, auth)."),
]


def _analyser_texte(contenu: str, fichier_rel: str) -> list[Trouvaille]:
    trouvailles: list[Trouvaille] = []
    lignes = contenu.splitlines()
    for num, ligne in enumerate(lignes, start=1):
        for cat, motif, grav, desc, rep in MOTIFS_TEXTE:
            if motif.search(ligne):
                trouvailles.append(Trouvaille(
                    etape="defenses", categorie=cat, gravite=grav,
                    fichier=fichier_rel, ligne=num, description=desc, reparation=rep,
                    preuve=ligne.strip()[:120],
                ))
    return trouvailles


def executer(cfg: ConfigBebitre) -> list[Trouvaille]:
    """Lance l'étape 2 au complet."""
    trouvailles: list[Trouvaille] = []
    for chemin in parcourir_fichiers(cfg):
        contenu = lire_texte(chemin)
        if contenu is None:
            continue
        rel = chemin_relatif(chemin, cfg.racine)
        if chemin.suffix == ".py":
            trouvailles.extend(_analyser_python(contenu, rel))
        elif chemin.suffix.lower() in {".js", ".ts", ".jsx", ".tsx", ".php", ".rb", ".go", ".java", ".html", ".sql", ".sh"}:
            trouvailles.extend(_analyser_texte(contenu, rel))
    return trouvailles
