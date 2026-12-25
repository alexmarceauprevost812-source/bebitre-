"""
Bébitre — LECTURE DU C (et C++) PAR MOTIFS.

⚠️ Ce que c'est, et ce que ce n'est pas :
   C'est une lecture PAR MOTIFS, sans exécuter et sans vraiment comprendre le
   programme. Elle repère des appels connus pour être risqués. Chaque
   trouvaille est un INDICE à vérifier à l'œil, PAS une preuve : Bébitre ne
   sait pas si le tampon est assez grand ou si l'entrée vient de l'extérieur.
   Et l'inverse est vrai aussi : ne rien trouver ici ne veut PAS dire que le
   code C est sûr (une faille de logique, un dépassement fait à la main, une
   course entre deux fils… rien de ça n'est vu).

Ce qui est cherché :
  - gets, strcpy, strcat, sprintf, vsprintf, scanf("%s") : écriture sans borne
  - system, popen : commande système
  - alloca avec une taille variable
  - memcpy / memmove dont la taille n'a pas de borne visible
  - open en création/écriture sans O_EXCL ni O_NOFOLLOW
  - fichiers dans /tmp, mktemp / tmpnam / tempnam
  - printf(variable) : chaîne de format contrôlable

Pour limiter les fausses alertes : les commentaires sont ignorés, les
déclarations et définitions de fonctions aussi (ex. « char *strcpy(char *d,
const char *s); » dans un en-tête), ainsi que les #define.
"""

from __future__ import annotations

import bisect
import re

from ..config import GRAVITE_HAUTE, GRAVITE_MOYENNE, GRAVITE_BASSE
from ..trouvaille import Trouvaille

EXT_C = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"}

NOTE = " (Lecture par motifs : un indice à vérifier, pas une preuve.)"

# Bouts de texte qui doivent être là pour que ça vaille la peine de regarder.
MOTS_CLES = ("strcpy", "strcat", "sprintf", "gets", "scanf", "system", "popen", "alloca",
             "memcpy", "memmove", "open", "/tmp", "mktemp", "tmpnam", "tempnam", "printf",
             "syslog")

# Commentaires, chaînes et caractères, reconnus en une passe.
_JETONS = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.DOTALL)
_PAS_SAUT = re.compile(r"[^\n]")


def _nettoyer(contenu: str) -> tuple[str, str]:
    """Retourne (sans_commentaires, sans_chaines), de MÊME longueur que l'original
    (les positions et les numéros de ligne restent bons)."""
    def sans_com(m):
        t = m.group(0)
        return _PAS_SAUT.sub(" ", t) if t[0] == "/" else t

    def sans_tout(m):
        t = m.group(0)
        if t[0] == "/":
            return _PAS_SAUT.sub(" ", t)
        return t[0] + " " * (len(t) - 2) + t[-1] if len(t) >= 2 else t

    return _JETONS.sub(sans_com, contenu), _JETONS.sub(sans_tout, contenu)


def _arguments(structure: str, texte: str, ouvrante: int, limite: int = 800):
    """Découpe les arguments d'un appel dont la parenthèse ouvrante est à `ouvrante`.
    `structure` a ses chaînes vidées (pas de piège avec les virgules dans du texte) ;
    les arguments sont pris dans `texte`. Retourne None si l'appel n'est pas fermé."""
    profondeur, debut, args = 0, ouvrante + 1, []
    fin = min(len(structure), ouvrante + limite)
    for i in range(ouvrante, fin):
        c = structure[i]
        if c in "([{":
            profondeur += 1
        elif c in ")]}":
            profondeur -= 1
            if profondeur == 0:
                args.append(texte[debut:i].strip())
                return [a for a in args] if args != [""] else []
        elif c == "," and profondeur == 1:
            args.append(texte[debut:i].strip())
            debut = i + 1
    return None


_LITTERAL = re.compile(r'^(?:L?"(?:\\.|[^"\\])*"\s*)+$', re.DOTALL)
_TYPE = re.compile(
    r"^\s*(?:const|volatile|register|restrict|void|char|short|int|long|unsigned|signed|float|"
    r"double|size_t|ssize_t|off_t|mode_t|struct|union|enum|FILE|va_list|bool|_Bool|"
    r"u?int(?:8|16|32|64|ptr|max)?_t|wchar_t)\b")
_BORNE_VISIBLE = re.compile(r"sizeof|^\s*\(?\s*\d+\s*\)?\s*$|^\s*[A-Z][A-Z0-9_]*\s*$|\bMIN\s*\(|\bmin\s*\(")
_CONSTANTE = re.compile(r"^\s*(?:\d+|[A-Z][A-Z0-9_]*|sizeof\b.*)\s*$")

# Appels à regarder. (?<![\w.>]) évite obj.open( , ptr->open( et mon_open( .
_APPELS = re.compile(
    r"(?<![\w.>])(gets|strcpy|strcat|sprintf|vsprintf|scanf|sscanf|fscanf|system|popen|alloca|"
    r"memcpy|memmove|open|mktemp|tmpnam|tempnam|printf|fprintf|syslog)\s*\(")
_TMP = re.compile(r'"(?:\\.|[^"\\\n])*/tmp/(?:\\.|[^"\\\n])*"')


def _est_declaration(args: list[str], avant: str) -> bool:
    """Vrai si c'est une déclaration/définition de fonction, pas un appel."""
    if any(_TYPE.match(a) for a in args):
        return True
    # « int open(…) » ou « static char *strcpy(…) » : un type juste avant le nom.
    return bool(re.search(r"(?:^|[;{}\n])\s*(?:[A-Za-z_]\w*[\s\*]+)+$", avant[-80:])
                and not re.search(r"\b(?:return|else|do|case)\s*$", avant[-12:]))


def analyser_c(contenu: str, fichier_rel: str) -> list[Trouvaille]:
    if not any(mot in contenu for mot in MOTS_CLES):
        return []
    texte, structure = _nettoyer(contenu)

    debuts = [0]
    p = contenu.find("\n")
    while p != -1:
        debuts.append(p + 1)
        p = contenu.find("\n", p + 1)

    def ligne_de(pos: int) -> int:
        return bisect.bisect_right(debuts, pos)

    def ligne_source(pos: int) -> str:
        n = ligne_de(pos)
        fin = debuts[n] - 1 if n < len(debuts) else len(contenu)
        return contenu[debuts[n - 1]:fin].strip()[:140]

    def est_define(pos: int) -> bool:
        n = ligne_de(pos)
        return structure[debuts[n - 1]:pos].lstrip().startswith("#")

    trouvailles: list[Trouvaille] = []

    def ajouter(pos, categorie, gravite, description, reparation):
        trouvailles.append(Trouvaille(
            etape="defenses", categorie="C : " + categorie, gravite=gravite,
            fichier=fichier_rel, ligne=ligne_de(pos),
            description=description + NOTE, reparation=reparation,
            preuve=ligne_source(pos), extra={"par_motifs": True}))

    for m in _APPELS.finditer(structure):
        nom, pos = m.group(1), m.start(1)
        if est_define(pos):
            continue
        args = _arguments(structure, texte, m.end() - 1)
        if args is None or _est_declaration(args, structure[max(0, pos - 80):pos]):
            continue
        n = len(args)
        lit = [bool(_LITTERAL.match(a)) for a in args]

        if nom == "gets":
            ajouter(pos, "gets()", GRAVITE_HAUTE,
                    "gets() lit sans aucune limite de taille : un débordement de tampon est "
                    "toujours possible. Elle a été retirée du langage C pour ça.",
                    "Remplace par fgets(tampon, sizeof tampon, stdin).")
        elif nom in ("strcpy", "strcat") and n == 2:
            if lit[1]:
                ajouter(pos, f"{nom}() d'un texte fixe", GRAVITE_BASSE,
                        f"{nom}() copie sans vérifier la place. Ici le texte est fixe : "
                        "c'est sûr seulement si le tampon de destination est assez grand.",
                        "Vérifie la taille de la destination, ou utilise snprintf / strlcpy.")
            else:
                ajouter(pos, f"{nom}() sans borne", GRAVITE_MOYENNE,
                        f"{nom}() copie jusqu'au zéro final sans connaître la taille de la "
                        "destination. Si la source est plus longue, ça déborde.",
                        "Utilise snprintf(dst, sizeof dst, \"%s\", src) ou strlcpy, et "
                        "vérifie la longueur avant.")
        elif nom in ("sprintf", "vsprintf") and n >= 2:
            fixe_sans_s = lit[1] and "%s" not in args[1] and "%[" not in args[1]
            ajouter(pos, f"{nom}() sans borne", GRAVITE_BASSE if fixe_sans_s else GRAVITE_MOYENNE,
                    f"{nom}() écrit sans connaître la taille du tampon. Avec un %s ou un "
                    "format variable, la sortie peut dépasser.",
                    "Utilise snprintf(tampon, sizeof tampon, …) et vérifie la valeur retournée.")
        elif nom in ("scanf", "sscanf", "fscanf"):
            fmt = args[0] if nom == "scanf" and n >= 1 else (args[1] if n >= 2 else "")
            if re.search(r"%(?:s|\[)", fmt):
                ajouter(pos, f"{nom}() avec %s sans largeur", GRAVITE_MOYENNE,
                        "Un %s (ou %[…]) sans largeur maximale lit sans limite dans le tampon.",
                        "Mets une largeur : %63s pour un tampon de 64, ou lis avec fgets.")
        elif nom in ("system", "popen") and n >= 1:
            if lit[0]:
                ajouter(pos, f"{nom}() avec une commande fixe", GRAVITE_BASSE,
                        f"{nom}() passe par le shell. La commande est fixe ici, mais elle "
                        "dépend du PATH et de l'environnement.",
                        "Préfère fork + execv avec un chemin complet, sans shell.")
            else:
                ajouter(pos, f"{nom}() avec une commande construite", GRAVITE_HAUTE,
                        f"{nom}() lance une commande shell qui n'est pas un texte fixe. Si "
                        "une partie vient de l'extérieur, c'est une injection de commande.",
                        "N'utilise pas le shell : fork + execv avec une liste d'arguments, "
                        "et valide ce qui vient de l'extérieur.")
        elif nom == "alloca" and n == 1:
            if not _CONSTANTE.match(args[0]):
                ajouter(pos, "alloca() de taille variable", GRAVITE_MOYENNE,
                        "alloca() réserve sur la pile. Avec une taille variable trop grande, "
                        "la pile déborde — sans erreur à vérifier.",
                        "Borne la taille avant, ou utilise malloc et vérifie le retour.")
        elif nom in ("memcpy", "memmove") and n == 3:
            if not _BORNE_VISIBLE.search(args[2]):
                ajouter(pos, f"{nom}() sans borne visible", GRAVITE_BASSE,
                        f"La taille passée à {nom}() est une variable ({args[2][:40]}). Rien "
                        "sur cette ligne ne montre qu'elle est bornée par la destination.",
                        "Vérifie plus haut que la taille ne dépasse pas la destination "
                        "(if (n > sizeof dst) …).")
        elif nom == "open" and n >= 2:
            drapeaux = args[1]
            if "O_" not in drapeaux:
                continue
            if "O_CREAT" in drapeaux and "O_EXCL" not in drapeaux:
                ajouter(pos, "open() en création sans O_EXCL", GRAVITE_MOYENNE,
                        "Création de fichier sans O_EXCL : si un fichier ou un lien "
                        "symbolique est déjà là, il est ouvert tel quel — quelqu'un peut "
                        "faire écrire ailleurs.",
                        "Ajoute O_EXCL (échoue si ça existe) et O_NOFOLLOW ; choisis des "
                        "droits serrés (0600).")
            elif re.search(r"O_(?:WRONLY|RDWR|TRUNC|APPEND)", drapeaux) and "O_NOFOLLOW" not in drapeaux:
                ajouter(pos, "open() en écriture sans O_NOFOLLOW", GRAVITE_BASSE,
                        "Ouverture en écriture qui suit les liens symboliques : si le chemin "
                        "est dans un dossier où d'autres peuvent écrire, on peut te faire "
                        "écrire ailleurs.",
                        "Ajoute O_NOFOLLOW quand le chemin n'est pas entièrement à toi.")
        elif nom in ("mktemp", "tmpnam", "tempnam"):
            ajouter(pos, f"{nom}()", GRAVITE_MOYENNE,
                    f"{nom}() donne un nom de fichier temporaire que quelqu'un d'autre peut "
                    "créer avant toi (course).",
                    "Utilise mkstemp() (crée et ouvre d'un coup) ou mkdtemp().")
        elif nom in ("printf", "fprintf", "syslog"):
            idx = 0 if nom == "printf" else 1
            if n == idx + 1 and re.match(r"^[a-z_]\w*$", args[idx]):
                ajouter(pos, f"{nom}() avec un format variable", GRAVITE_MOYENNE,
                        f"Le format de {nom}() est une variable. Si son contenu vient de "
                        "l'extérieur, des %x / %n permettent de lire ou d'écrire la mémoire.",
                        f"Écris {nom}({'' if idx == 0 else '…, '}\"%s\", variable).")

    # Fichiers dans /tmp (une trouvaille par ligne)
    if "/tmp/" in contenu:
        vues = set()
        for m in _TMP.finditer(texte):
            n_ligne = ligne_de(m.start())
            if n_ligne in vues:
                continue
            vues.add(n_ligne)
            ajouter(m.start(), "fichier dans /tmp", GRAVITE_MOYENNE,
                    "Un chemin fixe dans /tmp : tout le monde peut y écrire, donc quelqu'un "
                    "peut créer ce fichier (ou un lien) avant ton programme.",
                    "Utilise mkstemp() / mkdtemp(), ou un dossier privé (droits 0700).")

    return trouvailles
