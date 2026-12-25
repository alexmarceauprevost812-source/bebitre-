"""
Bébitre — LECTURE DU C (et C++) PAR MOTIFS.

⚠️ Ce que c'est, et ce que ce n'est pas :
   C'est une lecture PAR MOTIFS, sans exécuter et sans vraiment comprendre le
   programme. Elle repère des appels connus pour être risqués. Chaque
   trouvaille est un INDICE à vérifier à l'œil, PAS une preuve. Et ne rien
   trouver ne veut PAS dire que le code C est sûr (une faille de logique, un
   dépassement fait à la main, une course entre deux fils… rien de ça n'est vu).

MOINS DE BRUIT (v0.4) — un outil qui crie pour rien, on arrête de le lire.
   Avant de sonner, Bébitre regarde les lignes juste au-dessus. Elle se TAIT
   quand la borne est visible :
     - la taille est comparée ou plafonnée :  if (n >= LONG) n = LONG - 1;
     - la borne est sur la même ligne :       … && c <= 768) memcpy(palette, d, c);
     - le tampon est alloué avec la même variable (malloc(ligne * h)) ;
     - le texte fixe tient dans le tableau déclaré (tailles calculées, #define compris) ;
     - un strcat de texte fixe est dans une boucle bornée, vers un tampon parti vide ;
     - la source a été mesurée (strlen) ou remplie avec une borne (fgets, snprintf).
   Chaque appel tu est COMPTÉ et gardé avec sa raison (dans le JSON), pour
   qu'un humain puisse vérifier que Bébitre s'est tue pour une bonne raison.
   « Borne visible » veut dire : quelqu'un y a pensé. Ça ne prouve pas que la
   borne est la bonne.
"""

from __future__ import annotations

import bisect
import re

from ..config import GRAVITE_HAUTE, GRAVITE_MOYENNE, GRAVITE_BASSE
from ..trouvaille import Trouvaille

EXT_C = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"}

NOTE = " (Lecture par motifs : un indice à vérifier, pas une preuve.)"
FENETRE = 15   # nombre de lignes regardées au-dessus d'un appel
FRONTIERE_DE_FONCTION = True   # la fenêtre s'arrête au début de la fonction

MOTS_CLES = ("strcpy", "strcat", "sprintf", "gets", "scanf", "system", "popen", "alloca",
             "memcpy", "memmove", "open", "/tmp", "mktemp", "tmpnam", "tempnam", "printf",
             "syslog", "creat", "mkdir", "mkfifo")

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


# ─────────────────────────── les #define (tailles) ───────────────────────────
_DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)[ \t]+(.+?)[ \t]*$", re.MULTILINE)
_COMMENTAIRE = re.compile(r"/\*.*?\*/|//.*")
_LITTERAL = re.compile(r'^(?:L?"(?:\\.|[^"\\])*"\s*)+$', re.DOTALL)
_CAST = re.compile(r"\(\s*(?:const\s+)?(?:unsigned|signed|int|long|short|char|size_t|ssize_t|"
                   r"u?int\d+_t)(?:\s+(?:int|long|char))*\s*\)")


def _octets_litteral(litteral: str) -> int:
    """Nombre d'octets d'un texte C "…" (sans le zéro final)."""
    total = 0
    for m in re.finditer(r'"((?:\\.|[^"\\])*)"', litteral, re.DOTALL):
        corps = re.sub(r"\\(x[0-9A-Fa-f]{1,2}|[0-7]{1,3}|.)", "X", m.group(1), flags=re.DOTALL)
        total += len(corps.encode("utf-8"))
    return total


class Macros:
    """Les constantes #define (nombres et textes), pour calculer les tailles.
    Un nom défini avec deux valeurs différentes dans le projet est « ambigu » :
    on ne s'en sert pas (sauf si le fichier lu le définit lui-même)."""

    def __init__(self, parent: "Macros | None" = None):
        self.parent = parent
        self.brut: dict[str, str] = {}
        self.ambigus: set[str] = set()

    def ajouter(self, contenu: str) -> None:
        if "define" not in contenu:
            return
        for m in _DEFINE.finditer(contenu):
            nom, valeur = m.group(1), _COMMENTAIRE.sub("", m.group(2)).strip()
            if not valeur:
                continue
            if nom in self.brut and self.brut[nom] != valeur:
                self.ambigus.add(nom)
            self.brut[nom] = valeur

    def pour_fichier(self, contenu: str) -> "Macros":
        """Les macros du fichier lu passent avant celles du reste du projet."""
        locales = Macros(parent=self)
        locales.ajouter(contenu)
        return locales

    def _brut(self, nom: str):
        if nom in self.brut:
            return None if nom in self.ambigus else self.brut[nom]
        return self.parent._brut(nom) if self.parent else None

    def octets_texte(self, nom: str):
        v = self._brut(nom)
        return _octets_litteral(v) if v is not None and _LITTERAL.match(v) else None

    def entier(self, expression: str, _prof: int = 0):
        """Calcule une expression entière simple (LONG + 8, CODE_MAX * 3 + 1). None si inconnu."""
        if _prof > 8 or not expression or len(expression) > 200:
            return None
        e = _CAST.sub("", expression)
        e = re.sub(r"(?<=[0-9a-fA-F])[uUlL]+\b", "", e)

        def remplacer(m):
            brut = self._brut(m.group(0))
            v = self.entier(brut, _prof + 1) if brut is not None else None
            if v is None:
                raise KeyError(m.group(0))
            return str(v)

        try:
            e = re.sub(r"(?<![0-9a-zA-Z_])[A-Za-z_]\w*", remplacer, e)
        except KeyError:
            return None
        if not e.strip() or "**" in e or not re.fullmatch(r"[0-9a-fA-FxX+\-*/%()\s]+", e):
            return None
        try:
            v = eval(e.replace("/", "//"), {"__builtins__": {}}, {})  # chiffres et opérateurs seulement
        except Exception:
            return None
        return v if isinstance(v, int) and 0 <= v < 2 ** 40 else None


# ─────────────────────────── découpage des appels ───────────────────────────
def _arguments(structure: str, texte: str, ouvrante: int, limite: int = 800):
    """Découpe les arguments d'un appel. None si l'appel n'est pas fermé."""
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
                return args if args != [""] else []
        elif c == "," and profondeur == 1:
            args.append(texte[debut:i].strip())
            debut = i + 1
    return None


_TYPE = re.compile(
    r"^\s*(?:const|volatile|register|restrict|void|char|short|int|long|unsigned|signed|float|"
    r"double|size_t|ssize_t|off_t|mode_t|struct|union|enum|FILE|va_list|bool|_Bool|"
    r"u?int(?:8|16|32|64|ptr|max)?_t|wchar_t)\b")
_APPELS = re.compile(
    r"(?<![\w.>])(gets|strcpy|strcat|sprintf|vsprintf|scanf|sscanf|fscanf|system|popen|alloca|"
    r"memcpy|memmove|open|mktemp|tmpnam|tempnam|printf|fprintf|syslog|fopen|freopen|creat|"
    r"mkdir|mkfifo)\s*\(")
_MOTS_NEUTRES = {"sizeof", "size_t", "ssize_t", "unsigned", "signed", "int", "long", "short",
                 "char", "const", "void", "float", "double", "struct", "uintptr_t", "off_t"}
_CONSTANTE_NOM = re.compile(r"[A-Z][A-Z0-9_]*")
_TYPE_ENTIER = re.compile(r"u?int\d+_t")


def _est_declaration(args: list[str], avant: str) -> bool:
    """Vrai si c'est une déclaration/définition de fonction, pas un appel."""
    if any(_TYPE.match(a) for a in args):
        return True
    return bool(re.search(r"(?:^|[;{}\n])\s*(?:[A-Za-z_]\w*[\s\*]+)+$", avant[-80:])
                and not re.search(r"\b(?:return|else|do|case)\s*$", avant[-12:]))


# ─────────────────────────── « la borne est-elle visible ? » ─────────────────
_OPERATEUR = re.compile(r"(?<![<>=!\-])(<=|>=|<|>)(?![<>=])")
_ENTETE = re.compile(r"\b(for|while)\s*\(")


def _fragment(s: str, i: int, sens: int) -> str:
    """Le morceau d'expression à gauche (sens=-1) ou à droite (sens=1) de la position i."""
    ouvre, ferme = ("([", ")]") if sens == 1 else (")]", "([")
    j, prof = i, 0
    while 0 <= j < len(s):
        c = s[j]
        if c in ouvre:
            prof += 1
        elif c in ferme:
            if prof == 0:
                break
            prof -= 1
        elif prof == 0:
            if c in ";{},?:!":
                break
            if c in "&|" and 0 <= j + sens < len(s) and s[j + sens] == c:
                break
            if c == "=" and not (0 < j < len(s) - 1 and (s[j - 1] in "<>=!" or s[j + 1] == "=")):
                break
        j += sens
    return s[i:j] if sens == 1 else s[j + 1:i + 1]


def _motif_variable(variable: str) -> re.Pattern:
    return re.compile(r"(?<![\w.>])" + re.escape(variable) + r"(?!\w|\.|->|\()")


def _entetes(fenetre: str) -> list[tuple[int, int]]:
    """Les (début, fin) des parenthèses de for(...) / while(...) dans la fenêtre."""
    zones = []
    for m in _ENTETE.finditer(fenetre):
        prof, i = 0, m.end() - 1
        while i < len(fenetre):
            if fenetre[i] == "(":
                prof += 1
            elif fenetre[i] == ")":
                prof -= 1
                if prof == 0:
                    break
            i += 1
        zones.append((m.end() - 1, i))
    return zones


def _tout_constant(expression: str) -> bool:
    e = _CAST.sub("", expression)
    noms = [n for n in re.findall(r"(?<![0-9])[A-Za-z_]\w*", e)
            if n not in _MOTS_NEUTRES and not _TYPE_ENTIER.fullmatch(n)]
    return bool(e.strip()) and all(_CONSTANTE_NOM.fullmatch(n) for n in noms)


_SORT = re.compile(r"\s*\{?\s*(?:return|continue|break|goto|exit|abort)\b")


def _apres_condition(fenetre: str, pos: int) -> str:
    """Ce qui suit la parenthèse fermante de la condition qui contient `pos`
    (« if (n < MAX) return; » → « return; »). "" si on n'est pas dans une condition."""
    niveau = 0
    for i in range(pos, min(len(fenetre), pos + 300)):
        c = fenetre[i]
        if c == "(":
            niveau += 1
        elif c == ")":
            if niveau == 0:
                return fenetre[i + 1:i + 81]
            niveau -= 1
        elif c in ";{" and niveau == 0:
            return ""
    return ""


def _plafond(variable: str, fenetre: str, macros: "Macros"):
    """La plus grande valeur que `variable` peut garder après un plafonnement
    visible :  if (n > 64) n = 64;  → 64     if (n >= LONG) return;  → LONG - 1.
    None si on ne sait pas la calculer."""
    trouve = None
    for m in re.finditer(r"(?<![\w.>])" + re.escape(variable) + r"\s*(>=|>)\s*([^;()&|?]+)\)", fenetre):
        limite = macros.entier(m.group(2).strip())
        if limite is None:
            continue
        suite = fenetre[m.end():m.end() + 160]
        affecte = re.match(r"\s*\{?\s*" + re.escape(variable) + r"\s*=\s*([^;]+);", suite)
        if affecte:
            valeur = macros.entier(affecte.group(1).strip())
            if valeur is not None:
                trouve = valeur
        elif _SORT.match(suite):
            trouve = limite if m.group(1) == ">" else limite - 1
    return trouve


def _borne_variable(variable: str, fenetre: str):
    """Cherche, dans les lignes au-dessus, une borne visible sur `variable`.
    Retourne un court texte (la preuve vue) ou None."""
    motif = _motif_variable(variable)
    # (les deux : sans les espaces, « size_t n = … » devient « size_tn » et n disparaît)
    if not motif.search(re.sub(r"\s+", "", fenetre)) and not motif.search(fenetre):
        return None

    # 1) une comparaison. Deux cas bien différents :
    #    « v est DESSOUS »  (v < X, X >= v)  : une garde — on n'arrive ici que si v est petit.
    #    « v est DESSUS »   (v > X, X <= v)  : ça ne borne v que si c'est suivi d'un
    #                       plafonnement ou d'une sortie :  if (n > MAX) n = MAX;
    #                                                       if (c > place) return 0;
    #    Sinon « cy + y < h » ou « i < n » borneraient h et n, ce qui est faux.
    sortie = re.compile(r"\b(?:return|continue|break|goto|exit|abort)\b|(?<![\w.>])"
                        + re.escape(variable) + r"\s*=(?!=)")
    for m in _OPERATEUR.finditer(fenetre):
        gauche = _fragment(fenetre, m.start() - 1, -1).strip()
        droite = _fragment(fenetre, m.end(), 1).strip()
        g, d = re.sub(r"\s+", "", gauche), re.sub(r"\s+", "", droite)
        a_gauche, a_droite = bool(motif.search(g)), bool(motif.search(d))
        if a_gauche == a_droite:
            continue                      # absente, ou des deux côtés : ça ne dit rien
        autre = d if a_gauche else g
        if re.fullmatch(r"\(?0[uUlL]*\)?", autre):
            continue                      # comparé à zéro : c'est le signe, pas la taille
        petit_a_gauche = m.group(1) in ("<", "<=")
        dessous = (a_gauche and petit_a_gauche) or (a_droite and not petit_a_gauche)
        if dessous and _SORT.match(_apres_condition(fenetre, m.end())):
            continue      # « if (n < MAX) return; » : on ne continue que si n est GRAND. Pas une borne.
        if not dessous:
            suite = fenetre[m.end():m.end() + 240]
            accolade, point_virgule = suite.find("{"), suite.find(";")
            if accolade != -1 and (point_virgule == -1 or accolade < point_virgule):
                fin = suite.find("}", accolade)
                suite = suite[:fin if fin != -1 else len(suite)]
            elif point_virgule != -1:
                suite = suite[:point_virgule + 1]
            if not sortie.search(suite):
                continue
        return f"{gauche} {m.group(1)} {droite}"[:70]

    # 2) une affectation bornée :  n = MIN(n, MAX)   c = petit ? PETITE : ICONE   n = TAILLE
    for m in re.finditer(r"(?<![\w.>])" + re.escape(variable) + r"\s*=(?!=)", fenetre):
        droite = _fragment(fenetre, m.end(), 1).strip()
        if re.search(r"\b(?:MIN|min)\s*\(", droite):
            return f"{variable} = {droite}"[:70]
        ternaire = re.match(r"\s*[^;?]*\?\s*([^:;]+):\s*([^;,]+)", fenetre[m.end():m.end() + 200])
        if ternaire and _tout_constant(ternaire.group(1)) and _tout_constant(ternaire.group(2)):
            return f"{variable} = … ? {ternaire.group(1).strip()} : {ternaire.group(2).strip()}"[:70]
        # le « plus petit des deux » écrit à la main :  n = t < MAX ? t : MAX   ou   n = t > MAX ? MAX : t
        mini = re.match(r"\s*\(?\s*([^;?<>=]+?)\s*(<=|>=|<|>)\s*([^;?<>=]+?)\s*\)?\s*\?\s*([^:;]+?)\s*:\s*([^;,]+?)\s*;",
                        fenetre[m.end():m.end() + 200])
        if mini:
            gauche_c, op, droite_c, si_vrai, si_faux = (g.strip() for g in mini.groups())
            constante = droite_c if _tout_constant(droite_c) else gauche_c if _tout_constant(gauche_c) else None
            if constante is not None:
                # quand la variable dépasse la constante, c'est la constante qui doit être prise
                variable_grande = (op in (">", ">=")) == (constante == droite_c)
                prise = si_vrai if variable_grande else si_faux
                if prise == constante:
                    return f"{variable} = le plus petit de {gauche_c} et {droite_c}"[:70]
        if droite and _tout_constant(droite):
            return f"{variable} = {droite}"[:70]

    # 3) le tampon est alloué avec la même variable :  malloc(ligne * h)
    for m in re.finditer(r"\b\w*alloc\w*\s*\(", fenetre):
        dedans = _fragment(fenetre, m.end(), 1)
        if motif.search(re.sub(r"\s+", "", dedans)):
            return f"alloué avec : {m.group(0)}{dedans.strip()})"[:70]
    return None


def _variables(expression: str) -> list[str]:
    """Les variables d'une expression de taille (pas les CONSTANTES ni les types)."""
    e = re.sub(r"sizeof\s*(?:\([^()]*\)|\w+)", " ", expression)
    trouvees = []
    for m in re.finditer(r"(?<![0-9])[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*", e):
        nom = re.sub(r"\s+", "", m.group(0))
        if e[m.end():].lstrip()[:1] == "(":
            continue                      # appel de fonction : ses arguments sont vus à part
        if nom in _MOTS_NEUTRES or _TYPE_ENTIER.fullmatch(nom) or _CONSTANTE_NOM.fullmatch(nom):
            continue
        if nom not in trouvees:
            trouvees.append(nom)
    return trouvees


def _taille_bornee(expression: str, fenetre: str):
    """Retourne la raison si la taille est visiblement bornée, sinon None."""
    if re.search(r"sizeof", expression) or _tout_constant(expression):
        return "taille fixe"
    variables = _variables(expression)
    if not variables:
        return "taille fixe"
    raisons = []
    for v in variables:
        r = _borne_variable(v, fenetre)
        if r is None:
            return None
        raisons.append(r)
    return "borne vue : " + " ; ".join(raisons)


def _taille_tableau(nom: str, avant: str, macros: Macros):
    """Taille d'un tableau déclaré plus haut :  char parent[LONG];  → 1024. None si inconnue."""
    trouve = None
    for m in re.finditer(r"\b(?:char|uint8_t|int8_t|u_char|BYTE)\b[^;{}()]*?(?<![\w.>])"
                         + re.escape(nom) + r"\s*\[([^\[\]]*)\]", avant):
        trouve = m.group(1)
    return macros.entier(trouve) if trouve else None


def _octets_source(expression: str, macros: Macros):
    """Longueur d'un texte fixe : "abc", une CONSTANTE, ou cond ? "a" : CONSTANTE. None sinon."""
    e = expression.strip()
    if "?" in e and ":" in e:
        tailles = [_octets_source(b, macros) for b in e.split("?", 1)[1].rsplit(":", 1)]
        return None if None in tailles else max(tailles)
    if _LITTERAL.match(e):
        return _octets_litteral(e)
    if _CONSTANTE_NOM.fullmatch(e.strip("() ")):
        return macros.octets_texte(e.strip("() "))
    return None


def _texte_fixe(expression: str) -> bool:
    e = expression.strip()
    if "?" in e and ":" in e:
        return all(_texte_fixe(b) for b in e.split("?", 1)[1].rsplit(":", 1))
    return bool(_LITTERAL.match(e) or _CONSTANTE_NOM.fullmatch(e.strip("() ")))


def _boucle_autour(structure: str, pos: int, debut: int):
    """L'en-tête de la boucle for/while qui entoure la position `pos` (ou None)."""
    trouvee = None
    for m in _ENTETE.finditer(structure, debut, pos):
        prof, i = 0, m.end() - 1
        while i < pos:
            if structure[i] == "(":
                prof += 1
            elif structure[i] == ")":
                prof -= 1
                if prof == 0:
                    break
            i += 1
        if i >= pos:
            continue                      # on est DANS l'en-tête, pas dans le corps
        j = i + 1
        while j < pos and structure[j] in " \t\n":
            j += 1
        if j < pos and structure[j] == "{":
            prof, k = 0, j
            while k < pos:
                if structure[k] == "{":
                    prof += 1
                elif structure[k] == "}":
                    prof -= 1
                    if prof == 0:
                        break
                k += 1
            if k >= pos:
                trouvee = structure[m.start():i + 1]
        elif ";" not in structure[j:pos]:
            trouvee = structure[m.start():i + 1]     # corps d'une seule instruction
    return trouvee


def _tours_de_boucle(entete: str, macros: Macros):
    """Nombre maximum de tours si la boucle a une borne chiffrée (i < 40). None sinon.
    Retourne -1 si une borne constante est là mais qu'on ne sait pas la calculer."""
    for m in re.finditer(r"[a-z_]\w*\s*(<=|<)\s*([A-Z0-9_][A-Za-z0-9_ +\-*/()]*?)\s*(?:[;)&|]|$)", entete):
        if not _tout_constant(m.group(2)):
            continue
        n = macros.entier(m.group(2))
        if n is None:
            return -1
        return n + 1 if m.group(1) == "<=" else n
    return None


def _borne_au_dessus(source: str, fenetre: str) -> bool:
    """La SOURCE est-elle mesurée (strlen) ou remplie avec une borne (fgets, snprintf…) ?"""
    noms = re.findall(r"[A-Za-z_]\w*", source)
    if not noms:
        return False
    nom = re.escape(noms[-1])
    return bool(
        re.search(rf"strn?len\s*\(\s*(?:\w+\s*(?:->|\.)\s*)*{nom}\s*[,)]", fenetre)
        or re.search(rf"(?:snprintf|fgets|strlcpy|strncpy|read|recv)\s*\(\s*(?:\w+\s*,\s*)?{nom}\s*,", fenetre))


def _meme_taille(destination: str, source: str, avant: str) -> bool:
    """char dit[sizeof message];  →  strcpy(dit, message) ne peut pas déborder."""
    d = re.findall(r"[A-Za-z_]\w*", destination)
    o = re.findall(r"[A-Za-z_]\w*", source)
    if not d or not o:
        return False
    d, o = re.escape(d[-1]), re.escape(o[-1])
    return bool(re.search(rf"\b{d}\s*\[\s*sizeof\s*\(?\s*{o}\b", avant)
                or re.search(rf"\b{o}\s*\[\s*sizeof\s*\(?\s*{d}\b", avant))


# ─────────────────────────────── l'analyse ───────────────────────────────────
def analyser_c_detail(contenu: str, fichier_rel: str, macros: Macros | None = None):
    """Retourne (trouvailles, tus). `tus` = les appels d'apparence risquée que
    Bébitre n'a PAS signalés, avec la raison (pour qu'on puisse la vérifier)."""
    if not any(mot in contenu for mot in MOTS_CLES):
        return [], []
    texte, structure = _nettoyer(contenu)
    macros = (macros or Macros()).pour_fichier(contenu)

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

    # La fenêtre « au-dessus » ne remonte JAMAIS dans la fonction d'avant : une
    # borne posée dans une autre fonction ne protège pas celle-ci. limite[i] =
    # première ligne après la dernière accolade qui a refermé un bloc de niveau 0.
    limite, niveau, derniere_fin = [], 0, 0
    for i, texte_ligne in enumerate(structure.split("\n")):
        limite.append(derniere_fin)
        for c in texte_ligne:
            if c == "{":
                niveau += 1
            elif c == "}" and niveau > 0:
                niveau -= 1
                if niveau == 0:
                    derniere_fin = i + 1

    def debut_fenetre(pos: int, nb: int = FENETRE) -> int:
        n = ligne_de(pos) - 1
        return debuts[min(n, max(0, n - nb, limite[n] if FRONTIERE_DE_FONCTION else 0))]

    def au_dessus(pos: int, nb: int = FENETRE) -> str:
        return structure[debut_fenetre(pos, nb):pos]

    def est_define(pos: int) -> bool:
        n = ligne_de(pos)
        return structure[debuts[n - 1]:pos].lstrip().startswith("#")

    trouvailles: list[Trouvaille] = []
    tus: list[dict] = []

    def ajouter(pos, categorie, gravite, description, reparation):
        trouvailles.append(Trouvaille(
            etape="defenses", categorie="C : " + categorie, gravite=gravite,
            fichier=fichier_rel, ligne=ligne_de(pos),
            description=description + NOTE, reparation=reparation,
            preuve=ligne_source(pos), extra={"par_motifs": True}))

    def taire(pos, appel, raison):
        tus.append({"fichier": fichier_rel, "ligne": ligne_de(pos), "appel": appel, "raison": raison})

    for m in _APPELS.finditer(structure):
        nom, pos = m.group(1), m.start(1)
        if est_define(pos):
            continue
        args = _arguments(structure, texte, m.end() - 1)
        if args is None or _est_declaration(args, structure[max(0, pos - 80):pos]):
            continue
        n = len(args)
        lit = [bool(_LITTERAL.match(a)) for a in args]
        fen = au_dessus(pos)

        if nom == "gets":
            ajouter(pos, "gets()", GRAVITE_HAUTE,
                    "gets() lit sans aucune limite de taille : un débordement de tampon est "
                    "toujours possible. Elle a été retirée du langage C pour ça.",
                    "Remplace par fgets(tampon, sizeof tampon, stdin).")

        elif nom in ("strcpy", "strcat") and n == 2:
            dst, src = args[0], args[1]
            simple = re.fullmatch(r"[A-Za-z_]\w*", dst)
            decale = re.fullmatch(r"([A-Za-z_]\w*)\s*\+\s*(.+)", dst)
            place = _taille_tableau(dst, structure[:pos], macros) if simple else None

            if _texte_fixe(src):
                octets = _octets_source(src, macros)
                if nom == "strcpy":
                    if simple and place is not None and octets is not None:
                        if octets + 1 <= place:
                            taire(pos, f"strcpy({dst}, texte fixe)",
                                  f"le texte ({octets} octets) tient dans le tableau de {place}")
                        else:
                            ajouter(pos, "strcpy() d'un texte trop long", GRAVITE_HAUTE,
                                    f"Le texte fait {octets} octets (plus le zéro final) et le "
                                    f"tableau « {dst} » en a {place} : ça déborde à coup sûr.",
                                    "Agrandis le tableau ou raccourcis le texte.")
                    elif decale and _taille_bornee(decale.group(2), fen):
                        taire(pos, f"strcpy({dst}, texte fixe)",
                              "la position d'écriture est bornée — " + _taille_bornee(decale.group(2), fen))
                    else:
                        ajouter(pos, "strcpy() d'un texte fixe", GRAVITE_BASSE,
                                "strcpy() copie sans vérifier la place. Le texte est fixe, mais "
                                "la taille de la destination n'est pas visible d'ici.",
                                "Vérifie la taille de la destination, ou utilise snprintf / strlcpy.")
                else:   # strcat d'un texte fixe
                    boucle = _boucle_autour(structure, pos, debut_fenetre(pos, 8))
                    part_vide = bool(simple and re.search(
                        rf"(?<![\w.>]){re.escape(dst)}\s*\[[^\]]*\]\s*=\s*(?:\"\"|\{{\s*0?\s*\}})", fen))
                    vient_de_remplir = bool(simple and re.search(
                        rf"\w+\s*\(\s*{re.escape(dst)}\s*,\s*sizeof\s*\(?\s*{re.escape(dst)}\b", fen))
                    if boucle is not None:
                        tours = _tours_de_boucle(boucle, macros)
                        if tours is None:
                            ajouter(pos, "strcat() dans une boucle sans borne", GRAVITE_MOYENNE,
                                    "strcat() ajoute du texte à chaque tour, et rien dans la "
                                    "condition de la boucle ne limite le nombre de tours.",
                                    "Ajoute une borne chiffrée à la boucle (i < N) et dimensionne "
                                    "le tampon en fonction de N.")
                        elif tours >= 0 and place is not None and octets is not None:
                            if tours * octets + 1 <= place:
                                taire(pos, f"strcat({dst}, texte fixe) en boucle",
                                      f"{tours} tours × {octets} octets tiennent dans le tableau de {place}")
                            else:
                                ajouter(pos, "strcat() en boucle : le tampon est trop petit", GRAVITE_MOYENNE,
                                        f"La boucle peut faire {tours} tours et ajoute {octets} "
                                        f"octets à chaque fois, mais « {dst} » n'en a que {place}.",
                                        "Agrandis le tampon ou baisse la borne de la boucle.")
                        elif part_vide:
                            taire(pos, f"strcat({dst}, texte fixe) en boucle",
                                  "boucle bornée, vers un tampon parti vide déclaré juste au-dessus")
                        else:
                            ajouter(pos, "strcat() d'un texte fixe", GRAVITE_BASSE,
                                    "strcat() ajoute sans vérifier la place qui reste.",
                                    "Vérifie la place restante, ou construis le texte avec snprintf.")
                    elif vient_de_remplir:
                        ajouter(pos, "strcat() après un remplissage à pleine taille", GRAVITE_MOYENNE,
                                f"« {dst} » vient d'être rempli avec sa pleine taille (sizeof) juste "
                                "au-dessus : il ne reste pas forcément de place pour ajouter ce texte. "
                                "Si le contenu était déjà au maximum, ça déborde.",
                                "Construis tout d'un coup : snprintf(tampon, sizeof tampon, \"%s…\", …) "
                                "et vérifie la valeur retournée.")
                    elif part_vide:
                        taire(pos, f"strcat({dst}, texte fixe)",
                              "tampon parti vide, déclaré juste au-dessus")
                    else:
                        ajouter(pos, "strcat() d'un texte fixe", GRAVITE_BASSE,
                                "strcat() ajoute sans vérifier la place qui reste.",
                                "Vérifie la place restante, ou construis le texte avec snprintf.")
            else:
                source_simple = re.fullmatch(r"[A-Za-z_]\w*", src)
                place_src = _taille_tableau(src, structure[:pos], macros) if source_simple else None
                if nom == "strcpy" and place is not None and place_src is not None and place_src > place:
                    ajouter(pos, "strcpy() vers un tampon plus petit", GRAVITE_MOYENNE,
                            f"« {src} » peut contenir {place_src} octets et « {dst} » seulement "
                            f"{place}. Si la source est pleine, ça déborde.",
                            "Donne la même taille aux deux, ou copie avec snprintf(dst, sizeof dst, \"%s\", src).")
                elif nom == "strcpy" and place is not None and place_src is not None:
                    taire(pos, f"strcpy({dst}, {src})",
                          f"la source ({place_src}) tient dans la destination ({place})")
                elif nom == "strcpy" and _meme_taille(dst, src, structure[:pos]):
                    taire(pos, f"strcpy({dst}, {src})", "tampons déclarés de même taille (sizeof)")
                elif _borne_au_dessus(src, fen):
                    taire(pos, f"{nom}({dst}, {src})",
                          "la source est mesurée (strlen) ou remplie avec une borne juste au-dessus")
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
            raison = _taille_bornee(args[0], fen)
            if raison:
                if raison != "taille fixe":
                    taire(pos, f"alloca({args[0][:40]})", raison)
            else:
                ajouter(pos, "alloca() de taille variable", GRAVITE_MOYENNE,
                        "alloca() réserve sur la pile. Avec une taille variable trop grande, "
                        "la pile déborde — sans erreur à vérifier.",
                        "Borne la taille avant, ou utilise malloc et vérifie le retour.")

        elif nom in ("memcpy", "memmove") and n == 3:
            raison = _taille_bornee(args[2], fen)
            destination, taille_v = args[0].strip(), args[2].strip()
            place = (_taille_tableau(destination, texte[debut_fenetre(pos, 80):pos], macros)
                     if re.fullmatch(r"[A-Za-z_]\w*", destination) else None)
            plafond = (_plafond(taille_v, fen, macros)
                       if raison and place is not None and re.fullmatch(r"[A-Za-z_]\w*", taille_v) else None)
            if plafond is not None and plafond > place:
                # Une borne existe, mais elle est plus grande que le tableau : elle ne protège pas.
                ajouter(pos, f"{nom}() : la borne dépasse le tableau", GRAVITE_HAUTE,
                        f"« {taille_v} » est plafonné à {plafond}, mais « {destination} » n'a que "
                        f"{place} octets : la copie peut déborder.",
                        f"Plafonne « {taille_v} » à la taille de « {destination} » (sizeof {destination}).")
            elif raison:
                if raison != "taille fixe":
                    taire(pos, f"{nom}(…, {args[2][:40]})", raison)
            else:
                ajouter(pos, f"{nom}() sans borne visible", GRAVITE_BASSE,
                        f"La taille passée à {nom}() dépend d'une variable ({args[2][:40]}) et "
                        "rien dans les lignes juste au-dessus ne montre qu'elle est bornée.",
                        "Vérifie plus haut que la taille ne dépasse pas la destination "
                        "(if (n > sizeof dst) …).")

        elif nom == "open" and n >= 2:
            drapeaux = args[1]
            if "O_" not in drapeaux or "O_NOCTTY" in drapeaux:
                continue   # pas un open() de fichier ordinaire (O_NOCTTY : un terminal)
            if re.match(r'^L?"/(?:dev|proc|sys)/', args[0]):
                continue   # périphériques et pseudo-fichiers du système
            dans_tmp = "/tmp/" in args[0]
            if "O_CREAT" in drapeaux and "O_EXCL" not in drapeaux:
                ajouter(pos, "open() en création sans O_EXCL", GRAVITE_MOYENNE,
                        "Création de fichier sans O_EXCL : si un fichier ou un lien "
                        "symbolique est déjà là, il est ouvert tel quel — quelqu'un peut "
                        "faire écrire ailleurs."
                        + (" En plus, le chemin est dans /tmp, où tout le monde peut écrire."
                           if dans_tmp else ""),
                        "Ajoute O_EXCL (échoue si ça existe) et O_NOFOLLOW ; choisis des "
                        "droits serrés (0600).")
            elif (re.search(r"O_(?:WRONLY|RDWR|TRUNC|APPEND)", drapeaux)
                  and "O_NOFOLLOW" not in drapeaux
                  and not ("O_CREAT" in drapeaux and "O_EXCL" in drapeaux)):
                ajouter(pos, "open() en écriture sans O_NOFOLLOW", GRAVITE_BASSE,
                        "Ouverture en écriture qui suit les liens symboliques : si le chemin "
                        "est dans un dossier où d'autres peuvent écrire, on peut te faire "
                        "écrire ailleurs.",
                        "Ajoute O_NOFOLLOW quand le chemin n'est pas entièrement à toi.")

        elif nom in ("fopen", "freopen", "creat", "mkdir", "mkfifo") and n >= 1:
            # Un fichier CRÉÉ à un nom fixe dans /tmp (fonctions standard seulement).
            if not (lit[0] and "/tmp/" in args[0]):
                continue
            if nom in ("fopen", "freopen") and not (n >= 2 and re.search(r'"[^"]*[wa]', args[1])):
                continue   # ouvert en lecture : pas concerné
            ajouter(pos, f"fichier créé dans /tmp ({nom})", GRAVITE_MOYENNE,
                    "Un fichier est créé à un nom fixe dans /tmp. Tout le monde peut y écrire : "
                    "quelqu'un peut créer ce fichier (ou un lien) avant ton programme, qui "
                    "écrira alors là où l'autre l'a décidé.",
                    "Utilise mkstemp() / mkdtemp(), ou un dossier privé (droits 0700).")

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

    # Plusieurs fois le même problème sur la même ligne → une seule trouvaille « ×N ».
    fusion: dict = {}
    for t in trouvailles:
        cle = (t.categorie, t.ligne)
        if cle in fusion:
            fusion[cle].extra["fois"] = fusion[cle].extra.get("fois", 1) + 1
        else:
            fusion[cle] = t
    for t in fusion.values():
        if t.extra.get("fois", 1) > 1:
            t.categorie += f" (×{t.extra['fois']} sur la ligne)"
    return list(fusion.values()), tus


def analyser_c(contenu: str, fichier_rel: str, macros: Macros | None = None) -> list[Trouvaille]:
    return analyser_c_detail(contenu, fichier_rel, macros)[0]
