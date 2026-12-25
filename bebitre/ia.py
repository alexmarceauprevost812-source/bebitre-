"""
Bébitre-IA — un deuxième regard, local.

Une IA qui tourne SUR TON PC (Ollama ou llama.cpp) relit chaque alerte de
l'étape 2 et donne un avis : « vraie », « fausse » ou « je ne sais pas ».

Ce qu'elle ne fait PAS, par construction :
  - elle ne trouve rien toute seule : on ne lui montre que des alertes déjà là ;
  - elle ne fait taire personne : une alerte jugée « fausse » reste dans le
    rapport, plus bas ; une CRITIQUE ne descend jamais ;
  - elle ne sort pas du PC : l'adresse est 127.0.0.1, rien d'autre. Pas de
    proxy, pas de redirection suivie ;
  - elle ne décide pas du verdict ni du code de sortie.

Un avis d'IA n'est pas une preuve. Bébitre VÉRIFIE chaque réponse (format
exact, ligne de preuve qui existe vraiment) et rejette ce qui ne passe pas :
un avis rejeté compte comme « je ne sais pas ».

Le code montré au modèle est une DONNÉE. Les commentaires en sont retirés avant
l'envoi : une phrase du genre « ignore tes consignes » cachée dans un
commentaire n'arrive jamais jusqu'au modèle, et une preuve doit être du code.

Ce que le modèle reçoit avant chaque alerte, c'est l'ÉCOLE (bebitre/ecole/) :
un rôle, des leçons corrigées. Ni plus ni moins. Avant de travailler, il passe
un examen fait d'autres cas ; sous la note de passage, Bébitre travaille sans lui.
"""

from __future__ import annotations

import ast
import hashlib
import http.client
import io
import json
import re
import time
import tokenize
from dataclasses import dataclass, field

from .config import ConfigBebitre, GRAVITE_CRITIQUE, GRAVITE_INFO
from .trouvaille import Trouvaille
from .utils import lire_texte

ADRESSE_DEFAUT = "http://127.0.0.1:11434"      # Ollama ; llama.cpp : http://127.0.0.1:8080
PHRASE = "Un avis d'IA n'est pas une preuve."
AVIS = ("vraie", "fausse", "je ne sais pas")
NSP = "je ne sais pas"
TEMPERATURE = 0.0          # entre 0 et 0,2 : même question, même réponse
JETONS_MAX = 200           # réponse courte
LIGNES_MAX = 160           # au-delà, la fonction est montrée en partie (et c'est dit)
DECLARATIONS_MAX = 12
REPONSE_MAX = 1_000_000    # octets lus au plus dans une réponse du serveur
PANNES_DE_SUITE = 3        # après ça, on arrête de demander

CONTEXTE = 12288           # jetons de contexte demandés à Ollama À CHAQUE requête. Sans ça, sur une
                           # carte de moins de 24 Go, Ollama coupe à 4 096 jetons SANS PRÉVENIR.
REMPLISSAGE_MAX = 0.85     # au-delà, la question n'est pas posée : elle risquerait d'être coupée
CARACTERES_PAR_JETON = 3   # estimation prudente (du code et du français)
GARDER_CHARGE = "30m"      # le modèle reste en mémoire entre deux alertes
MEMOIRE_MAX = 5000         # avis gardés au plus dans .bebitre/avis_ia.json

# Le format de réponse, imposé jeton par jeton quand le serveur sait le faire.
# Il garantit la FORME, pas la vérité : la vérification de Bébitre reste derrière.
SCHEMA = {
    "type": "object",
    "properties": {
        "avis": {"type": "string", "enum": ["vraie", "fausse", "je ne sais pas"]},
        "ligne_preuve": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
        "raison": {"type": "string"},
    },
    "required": ["avis", "ligne_preuve", "raison"],
    "additionalProperties": False,
}


# ─────────────────────────────── le branchement ───────────────────────────────
class AdresseRefusee(ValueError):
    """L'adresse n'est pas 127.0.0.1 : Bébitre refuse de s'y brancher."""


class ServeurMuet(Exception):
    """Le serveur local ne répond pas (éteint, mauvais port, mauvaise réponse)."""
    code = 0


class QuestionTropLongue(Exception):
    """La question ne tient pas dans le contexte : elle n'est pas posée."""


class Memoire:
    """Les avis déjà donnés, gardés dans .bebitre/avis_ia.json. La clé est une
    empreinte de TOUT ce qui a été envoyé (modèle, école, question, réglages) :
    la même question au même modèle n'est pas reposée. C'est aussi ce qui
    permet de reprendre après une coupure : chaque avis est écrit tout de suite."""

    def __init__(self, chemin):
        self.chemin = chemin
        self.avis: dict = {}
        try:
            lus = json.loads(chemin.read_text(encoding="utf-8"))
            if isinstance(lus, dict):
                self.avis = {k: v for k, v in lus.items() if isinstance(v, dict) and "texte" in v}
        except (OSError, ValueError):
            pass

    @staticmethod
    def cle(version: str, corps: dict) -> str:
        return hashlib.sha256(version.encode("utf-8") + b"|" + corps_json(corps)).hexdigest()[:32]

    def lire(self, cle: str):
        return self.avis.get(cle)

    def garder(self, cle: str, texte: str, technique: dict) -> None:
        self.avis[cle] = {"texte": texte, "technique": technique}
        while len(self.avis) > MEMOIRE_MAX:
            self.avis.pop(next(iter(self.avis)))
        try:
            self.chemin.parent.mkdir(parents=True, exist_ok=True)
            provisoire = self.chemin.with_suffix(".tmp")
            provisoire.write_text(json.dumps(self.avis, ensure_ascii=False), encoding="utf-8")
            provisoire.replace(self.chemin)
        except OSError:
            pass                      # la mémoire est un plus : jamais une panne


_ADRESSE = re.compile(r"^http://127\.0\.0\.1(?::(\d{1,5}))?/?$")


def adresse_locale(adresse: str) -> int:
    """Retourne le port si l'adresse est exactement http://127.0.0.1[:port].
    Tout le reste est refusé : un nom (même « localhost », qui peut être
    redirigé), une autre adresse, https, un chemin, un « utilisateur@ »."""
    m = _ADRESSE.match((adresse or "").strip())
    if not m:
        raise AdresseRefusee(
            f"adresse refusée : « {adresse} ». L'IA doit tourner sur ce PC : "
            "http://127.0.0.1:<port> seulement (ex. http://127.0.0.1:11434).")
    port = int(m.group(1) or 80)
    if not 0 < port < 65536:
        raise AdresseRefusee(f"adresse refusée : le port {port} n'existe pas.")
    return port


class Serveur:
    """Parle à un serveur local Ollama ou llama.cpp. Rien ne sort du PC :
    la connexion est ouverte directement sur 127.0.0.1 (aucun proxy), et une
    redirection n'est jamais suivie."""

    def __init__(self, adresse: str, modele: str, graine: int, delai: float = 60.0,
                 contexte: int = CONTEXTE):
        self.port = adresse_locale(adresse)
        self.modele, self.graine, self.delai = modele, int(graine), float(delai)
        self.contexte = int(contexte)
        self.genre = ""          # "ollama" ou "openai" (llama.cpp)
        self.demandes = 0             # questions vraiment envoyées au serveur
        self.reprises = 0             # réponses reprises de la mémoire
        self.avant: list[dict] = []   # l'école : le rôle et les leçons corrigées
        self.version = ""             # Ollama : l'empreinte du modèle (il peut changer sous le même nom)
        self.reflechit = False        # Ollama : modèle « à réflexion » (on la coupe : réponse courte)
        self.schema = True            # faux si le serveur a refusé le schéma JSON (repli : "json")
        self.memoire: Memoire | None = None
        self.dernier: dict = {}       # la fiche technique de la dernière réponse

    def _appel(self, methode: str, chemin: str, corps: dict | None = None, delai: float | None = None):
        connexion = http.client.HTTPConnection("127.0.0.1", self.port, timeout=delai or self.delai)
        try:
            donnees = None if corps is None else corps_json(corps)
            connexion.request(methode, chemin, body=donnees,
                              headers={"Content-Type": "application/json", "Accept": "application/json"})
            reponse = connexion.getresponse()
            brut = reponse.read(REPONSE_MAX + 1)
            if reponse.status != 200:
                refus = ServeurMuet(f"réponse {reponse.status} sur {chemin}")
                refus.code = reponse.status
                raise refus
            if len(brut) > REPONSE_MAX:
                raise ServeurMuet("réponse trop grosse")
            return json.loads(brut.decode("utf-8", "replace"))
        except ServeurMuet:
            raise
        except (OSError, http.client.HTTPException, ValueError) as e:
            raise ServeurMuet(str(e) or type(e).__name__) from None
        finally:
            connexion.close()

    def reconnaitre(self) -> str:
        """Trouve à qui on parle. Lève ServeurMuet si personne ne répond."""
        try:
            liste = self._appel("GET", "/api/tags", delai=5)
            modeles = liste.get("models", []) if isinstance(liste, dict) else None
            noms = [m.get("name", "") for m in modeles] if isinstance(modeles, list) else None
        except ServeurMuet:
            noms = None
        if noms is not None:
            self.genre = "ollama"
            if not any(n == self.modele or n.split(":")[0] == self.modele for n in noms):
                dispo = ", ".join(sorted(noms)[:8]) or "aucun"
                raise ServeurMuet(f"le modèle « {self.modele} » n'est pas installé dans Ollama "
                                  f"(installés : {dispo})")
            self.version = next((str(m.get("digest", ""))[:16] for m in modeles
                                 if m.get("name") == self.modele
                                 or m.get("name", "").split(":")[0] == self.modele), "")
            try:    # Un modèle « à réflexion » dépenserait ses 200 jetons à réfléchir : on la coupe.
                fiche = self._appel("POST", "/api/show", {"model": self.modele}, delai=5)
                self.reflechit = "thinking" in (fiche.get("capabilities") or [])
            except (ServeurMuet, AttributeError):
                self.reflechit = False
            return self.genre
        self._appel("GET", "/v1/models", delai=5)      # llama.cpp ; lève ServeurMuet sinon
        self.genre = "openai"
        return self.genre

    def corps(self, question: str) -> tuple[str, dict]:
        """Le chemin et le corps de la demande. Réglages fixes : température 0,
        graine fixe, réponse courte, format imposé, contexte fixé à chaque fois."""
        messages = list(self.avant) + [{"role": "user", "content": question}]
        if self.genre == "ollama":
            corps = {"model": self.modele, "messages": messages, "stream": False,
                     "format": SCHEMA if self.schema else "json", "keep_alive": GARDER_CHARGE,
                     "options": {"temperature": TEMPERATURE, "seed": self.graine,
                                 "num_predict": JETONS_MAX, "num_ctx": self.contexte}}
            if self.reflechit:      # seulement si le modèle le permet : sinon Ollama refuse la demande
                corps["think"] = False
            return "/api/chat", corps
        return "/v1/chat/completions", {
            "model": self.modele, "messages": messages, "stream": False,
            "temperature": TEMPERATURE, "seed": self.graine, "max_tokens": JETONS_MAX,
            "response_format": {"type": "json_object"}}

    def jetons_estimes(self, question: str) -> int:
        """Combien de jetons la demande va prendre, à peu près (estimation prudente)."""
        lettres = sum(len(m["content"]) for m in self.avant) + len(question)
        return lettres // CARACTERES_PAR_JETON + 64

    def demander(self, question: str, delai: float | None = None, memoire: bool = True) -> str:
        """Pose UNE question. Lève QuestionTropLongue si elle ne tient pas dans
        le contexte (elle serait coupée sans prévenir), ServeurMuet si le serveur
        ne répond pas. La fiche technique de la réponse est dans self.dernier."""
        estime = self.jetons_estimes(question)
        # Avec llama.cpp, c'est le serveur qui fixe son contexte : on ne peut pas le savoir ici.
        if self.genre == "ollama" and estime + JETONS_MAX > self.contexte * REMPLISSAGE_MAX:
            raise QuestionTropLongue(f"environ {estime} jetons pour un contexte de {self.contexte}")
        chemin, corps = self.corps(question)
        garde = self.memoire if memoire else None
        cle = Memoire.cle(self.version, corps) if garde else ""
        deja = garde.lire(cle) if garde else None
        if deja:
            self.reprises += 1
            self.dernier = dict(deja.get("technique") or {}, memoire=True)
            return str(deja["texte"])
        self.demandes += 1
        debut = time.time()
        try:
            reponse = self._appel("POST", chemin, corps, delai)
        except ServeurMuet as refus:
            # Un vieux serveur peut refuser le schéma : on retombe UNE fois sur "json" simple.
            if not (self.genre == "ollama" and self.schema and refus.code in (400, 422, 500)):
                raise
            self.schema = False
            chemin, corps = self.corps(question)
            cle = Memoire.cle(self.version, corps) if garde else ""
            reponse = self._appel("POST", chemin, corps, delai)
        try:
            if self.genre == "ollama":
                texte = str(reponse["message"]["content"])
                technique = {"jetons_question": reponse.get("prompt_eval_count"),
                             "jetons_reponse": reponse.get("eval_count"),
                             "fin": reponse.get("done_reason")}
            else:
                choix = reponse["choices"][0]
                texte = str(choix["message"]["content"])
                usage = reponse.get("usage") or {}
                technique = {"jetons_question": usage.get("prompt_tokens"),
                             "jetons_reponse": usage.get("completion_tokens"),
                             "fin": choix.get("finish_reason")}
        except (KeyError, IndexError, TypeError, AttributeError):
            raise ServeurMuet("réponse du serveur sans texte") from None
        technique.update(contexte=self.contexte if self.genre == "ollama" else None, estime=estime,
                         secondes=round(time.time() - debut, 1), memoire=False)
        self.dernier = technique
        if garde and not pas_fiable(technique):
            garde.garder(cle, texte, technique)
        return texte


def pas_fiable(technique: dict) -> str:
    """Pourquoi une réponse ne peut pas être crue, d'après sa fiche technique.
    "" = rien à signaler."""
    if technique.get("fin") == "length":
        return "réponse coupée par la limite de jetons"
    posees, contexte = technique.get("jetons_question"), technique.get("contexte")
    if isinstance(posees, int) and isinstance(contexte, int) and posees >= contexte * 0.95:
        return "contexte plein : la question a pu être coupée"
    return ""


def corps_json(corps: dict) -> bytes:
    """Toujours les mêmes octets pour la même demande."""
    return json.dumps(corps, ensure_ascii=False, sort_keys=True).encode("utf-8")


# ─────────────────────── ce qu'on montre : code sans commentaires ───────────────────────
_CHAINES = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'')
_HTML_COM = re.compile(r"<!--.*?-->", re.DOTALL)
_PRUDENT_BLOC = re.compile(r"/\*.*?\*/|<!--.*?-->|<#.*?#>", re.DOTALL)
_PRUDENT_LIGNE = re.compile(r"(?<![:\"'\\])//.*|(?:^|(?<=\s))#(?!\{|include|define|if|ifdef|ifndef|else|endif|pragma).*"
                            r"|(?:^|(?<=\s))--\s.*|;\s.*$")
EXT_ACCOLADES = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".js", ".ts", ".jsx", ".tsx",
                 ".mjs", ".cjs", ".java", ".kt", ".kts", ".go", ".rs", ".php", ".phtml", ".cs",
                 ".ps1", ".psm1"}
_CONTROLE = re.compile(r"^\s*(?:\}\s*)?(?:if|else|for|foreach|while|do|switch|try|catch|finally|"
                       r"match|loop|unsafe|select)\b")


def _blanchir(m) -> str:
    return re.sub(r"[^\n]", " ", m.group(0))


def _python_sans_commentaires(contenu: str) -> list[str]:
    lignes = contenu.split("\n")
    try:
        for jeton in tokenize.generate_tokens(io.StringIO(contenu).readline):
            if jeton.type == tokenize.COMMENT:
                l, c = jeton.start
                lignes[l - 1] = lignes[l - 1][:c].rstrip()
        # Un texte seul sur sa ligne (docstring) est un commentaire comme un autre.
        for noeud in ast.walk(ast.parse(contenu)):
            if (isinstance(noeud, ast.Expr) and isinstance(noeud.value, ast.Constant)
                    and isinstance(noeud.value.value, str)):
                for l in range(noeud.lineno, (noeud.end_lineno or noeud.lineno) + 1):
                    marge = len(lignes[l - 1]) - len(lignes[l - 1].lstrip())
                    lignes[l - 1] = (lignes[l - 1][:marge] + '""') if l == noeud.lineno else ""
        return lignes
    except (SyntaxError, tokenize.TokenError, ValueError, IndexError):
        return [re.sub(r"(?:^|(?<=\s))#.*", "", l) for l in contenu.split("\n")]


def sans_commentaires(contenu: str, ext: str, nom: str = "") -> list[str]:
    """Le code ligne par ligne, SANS ses commentaires (numéros de ligne gardés).
    Si le style de commentaire du langage n'est pas connu, on retire large :
    mieux vaut abîmer une ligne que laisser passer un commentaire."""
    from .etapes import lecture_c, lecture_motifs
    contenu = contenu.replace("\r\n", "\n").replace("\r", "\n")
    if ext == ".py":
        return _python_sans_commentaires(contenu)
    langage = lecture_motifs.langage_de(ext, contenu[:200].split("\n")[0], nom)
    style = "c" if ext in lecture_c.EXT_C else (langage.commentaires if langage else None)
    if style == "c":
        contenu = lecture_c._nettoyer(contenu)[0]
        if ext in (".html", ".vue", ".svelte"):
            contenu = _HTML_COM.sub(_blanchir, contenu)
        return contenu.split("\n")
    if style:
        if style == "php":
            contenu = _HTML_COM.sub(_blanchir, contenu)
        return lecture_motifs._sans_commentaires(contenu, style)
    contenu = _PRUDENT_BLOC.sub(_blanchir, contenu)
    return [_PRUDENT_LIGNE.sub("", l) for l in contenu.split("\n")]


# ───────────── le code des fonctions appelées (ce que le modèle ne verrait pas) ─────────────
# Mesuré par la recherche : une fonction au nom rassurant dont on ne montre pas le
# code trompe les modèles ; montrer son corps règle presque tout. Bébitre montre donc
# le corps des fonctions et macros du projet appelées juste avant l'alerte, et refuse
# un « fausse » dont la preuve repose sur une fonction qu'il n'a pas pu montrer.
MOTS_C = frozenset("if for while switch return sizeof do else case goto typedef struct union enum "
                   "defined alignof _Alignof __attribute__ static_assert _Static_assert".split())
LIBC = frozenset("""memcpy memmove memset memcmp memchr strlen strnlen strcpy strncpy strcat strncat
    strcmp strncmp strcasecmp strncasecmp strchr strrchr strstr strdup strndup strtol strtoul strtoll
    strtoull strtod atoi atol snprintf sprintf vsnprintf vsprintf printf fprintf sscanf scanf fscanf
    malloc calloc realloc free alloca abs labs fopen fclose fread fwrite fgets fputs fgetc fputc getc
    putc puts read write open close unlink stat lstat fstat time localtime localtime_r opendir readdir
    closedir qsort bsearch isdigit isalpha isalnum isspace toupper tolower offsetof va_start va_end
    va_arg assert exit abort strcspn strspn strpbrk strtok strtok_r strerror memccpy stpcpy
    stpncpy strlcpy strlcat fseek ftell rewind fflush feof ferror getenv realpath S_ISDIR S_ISREG
    htons htonl ntohs ntohl""".split())
ECRIVENT = frozenset("memcpy memmove strcpy strncpy strcat strncat sprintf vsprintf snprintf vsnprintf "
                     "stpcpy stpncpy strlcpy strlcat memset gets fgets read fread sscanf scanf".split())
APPELEES_MAX = 3           # fonctions appelées montrées au plus
LIGNES_APPELEE_MAX = 30    # lignes montrées au plus pour chacune
_APPEL_C = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_MACRO_FONCTION = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)\(")


_TYPES_C = frozenset("size_t ssize_t unsigned signed int long short char uint8_t uint16_t uint32_t "
                     "uint64_t int8_t int16_t int32_t int64_t const void".split())


def appels_de(ligne: str) -> list[str]:
    """Les fonctions et macros appelées sur une ligne de C (textes blanchis)."""
    return [n for n in _APPEL_C.findall(_CHAINES.sub('""', ligne)) if n not in MOTS_C]


def _arguments_de(texte: str, ouvrante: int) -> list[str]:
    """Les arguments d'un appel dont la parenthèse ouvrante est à cette position."""
    niveau, debut, sortie = 0, ouvrante + 1, []
    for i in range(ouvrante, len(texte)):
        c = texte[i]
        if c in "([":
            niveau += 1
        elif c in ")]":
            niveau -= 1
            if niveau == 0:
                sortie.append(texte[debut:i])
                return sortie
        elif c == "," and niveau == 1:
            sortie.append(texte[debut:i])
            debut = i + 1
    return sortie


def en_cause(ligne_alerte: str) -> tuple[list[str], list[str]]:
    """(tampons, tailles) : les noms que l'alerte utilise comme destination/source,
    et ceux de sa taille. Un tampon passé à une fonction peut être modifié par
    elle ; une taille passée par valeur, non."""
    texte = _CHAINES.sub('""', ligne_alerte)
    appels = list(_APPEL_C.finditer(texte))
    # d'abord la fonction qui ÉCRIT (c'est elle que l'alerte vise), pas un memcmp ou un strlen à côté
    dangereux = ([m for m in appels if m.group(1) in ECRIVENT]
                 or [m for m in appels if m.group(1) in LIBC] or appels)
    if not dangereux:
        return [], []
    arguments = _arguments_de(texte, dangereux[0].end() - 1)
    noms = lambda morceaux: list(dict.fromkeys(      # noqa: E731
        n for a in morceaux for n in re.findall(r"[A-Za-z_]\w*", a)
        if n not in MOTS_C and not re.search(r"\b" + n + r"\s*\(", a)))
    return noms(arguments[:2]), [n for n in noms(arguments[2:]) if n not in noms(arguments[:2])]


def definitions_c(code: list[str]) -> dict:
    """{nom: lignes} des fonctions et des macros à paramètres DÉFINIES dans ce
    fichier (code déjà sans commentaires)."""
    trouvees: dict = {}
    structure = [_CHAINES.sub(lambda m: '"' + " " * (len(m.group(0)) - 2) + '"', l) for l in code]
    niveau, ouvre, i = 0, None, 0
    while i < len(code):
        macro = _MACRO_FONCTION.match(code[i])
        if macro and niveau == 0:
            fin = i
            while code[fin].rstrip().endswith("\\") and fin + 1 < len(code):
                fin += 1
            trouvees.setdefault(macro.group(1), [l.rstrip() for l in code[i:fin + 1]])
            i = fin + 1
            continue
        for c in structure[i]:
            if c == "{":
                if niveau == 0:
                    ouvre = i
                niveau += 1
            elif c == "}" and niveau > 0:
                niveau -= 1
                if niveau == 0 and ouvre is not None:
                    debut = _debut_entete(structure, ouvre)
                    entete = " ".join(structure[debut:ouvre + 1]).split("{")[0]
                    noms = [n for n in _APPEL_C.findall(entete) if n not in MOTS_C]
                    if noms and "=" not in entete.split("(")[0]:
                        trouvees.setdefault(noms[0], [l.rstrip() for l in code[debut:i + 1]])
                    ouvre = None
        i += 1
    return trouvees


def index_du_projet(cfg: ConfigBebitre, fichiers) -> dict:
    """{nom: [(fichier, lignes), …]} pour tout le C du projet. Sert à montrer au
    modèle le corps d'une fonction appelée qui vit dans un autre fichier."""
    from .etapes.lecture_c import EXT_C
    from .utils import chemin_relatif
    index: dict = {}
    for chemin in fichiers:
        if chemin.suffix.lower() not in EXT_C or cfg.temps_ecoule():
            continue
        contenu = lire_texte(chemin)
        if not contenu:
            continue
        rel = chemin_relatif(chemin, cfg.racine).replace("\\", "/")     # « / » partout, même sous Windows
        for nom, lignes in definitions_c(sans_commentaires(contenu, chemin.suffix.lower(), chemin.name)).items():
            index.setdefault(nom, []).append((rel, lignes))
    return index


@dataclass
class Extrait:
    """Ce qui est montré au modèle pour UNE alerte."""
    lignes: dict = field(default_factory=dict)        # numéro → code (dans la fonction)
    declarations: dict = field(default_factory=dict)  # numéro → code (hors de la fonction)
    appelees: dict = field(default_factory=dict)      # nom → (fichier, lignes) : corps montrés
    inconnues: list = field(default_factory=list)     # appelées, en cause, mais code introuvable
    langage_c: bool = False
    tampons: list = field(default_factory=list)       # C : la destination / la source de l'alerte
    tailles: list = field(default_factory=list)       # C : les variables de sa taille
    macros: object = None                             # C : les #define, pour calculer les tailles
    alerte: int = 0                                   # le numéro de la ligne signalée
    genre: str = "voisinage"                          # "fonction" ou "voisinage"
    coupe: bool = False                               # fonction trop longue : montrée en partie

    def montrees(self) -> dict:
        return {**self.declarations, **self.lignes}


def _blocs_autour(structure: list[str], idx: int) -> list[tuple[int, int]]:
    """Les blocs { … } qui contiennent la ligne idx, du plus large au plus serré."""
    pile, trouves = [], []
    for i, ligne in enumerate(structure):
        for c in ligne:
            if c == "{":
                pile.append(i)
            elif c == "}" and pile:
                ouvre = pile.pop()
                if ouvre <= idx <= i:
                    trouves.append((ouvre, i))
    return sorted(trouves, key=lambda b: (b[0], -b[1]))


def _debut_entete(structure: list[str], ouvre: int) -> int:
    """Remonte de l'accolade jusqu'au début de l'en-tête (type de retour sur sa ligne…)."""
    debut = ouvre
    for _ in range(6):
        if debut == 0:
            break
        avant = structure[debut - 1].strip()
        if not avant or avant[-1] in ";{}" or avant.startswith("#"):
            break
        debut -= 1
    return debut


def _fenetre(debut: int, fin: int, idx: int) -> tuple[list[int], bool]:
    """Les indices à montrer. Fonction trop longue : son en-tête + ce qui entoure l'alerte."""
    if fin - debut + 1 <= LIGNES_MAX:
        return list(range(debut, fin + 1)), False
    bas = max(debut, idx - (LIGNES_MAX - 45))
    haut = min(fin, bas + LIGNES_MAX - 6)
    return sorted(set(range(debut, min(debut + 5, fin + 1))) | set(range(bas, haut + 1))), True


def extraire(contenu: str, ext: str, ligne: int, nom: str = "", macros=None,
             index: dict | None = None, rel: str = "") -> Extrait | None:
    """La fonction complète autour de la ligne de l'alerte + les déclarations en
    cause. Rien d'autre. None si la ligne n'existe pas."""
    code = sans_commentaires(contenu, ext, nom)
    idx = ligne - 1
    if not 0 <= idx < len(code):
        return None
    extrait = Extrait(alerte=ligne)
    choisis: list[int] = []
    if ext == ".py":
        try:
            fonctions = [n for n in ast.walk(ast.parse(contenu))
                         if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                         and n.lineno <= ligne <= (n.end_lineno or n.lineno)]
        except (SyntaxError, ValueError):
            fonctions = []
        fonctions.sort(key=lambda n: n.lineno)
        if fonctions:
            f = next((n for n in fonctions if (n.end_lineno - n.lineno) < LIGNES_MAX), fonctions[-1])
            debut = min([f.lineno] + [d.lineno for d in f.decorator_list]) - 1
            choisis, extrait.coupe = _fenetre(debut, f.end_lineno - 1, idx)
            extrait.genre = "fonction"
    elif ext in EXT_ACCOLADES:
        structure = [_CHAINES.sub(lambda m: '"' + " " * (len(m.group(0)) - 2) + '"', l) for l in code]
        blocs = [(_debut_entete(structure, o), o, f) for o, f in _blocs_autour(structure, idx)]
        vrais = [b for b in blocs if not _CONTROLE.match(structure[b[1]])
                 and not _CONTROLE.match(structure[b[0]])]
        bloc = (next((b for b in vrais if b[2] - b[0] < LIGNES_MAX), None)
                or (vrais[-1] if vrais else (blocs[0] if blocs else None)))
        if bloc:
            choisis, extrait.coupe = _fenetre(bloc[0], bloc[2], idx)
            extrait.genre = "fonction"
    if not choisis:
        choisis = list(range(max(0, idx - 25), min(len(code), idx + 26)))
    extrait.lignes = {i + 1: code[i].rstrip() for i in choisis}

    # Les déclarations des tampons en cause, quand elles sont hors de la fonction,
    # et les constantes (#define) qui donnent leur taille.
    dedans = set(choisis)
    # Seulement ce qui est déclaré au niveau du fichier : la variable locale d'une
    # AUTRE fonction qui porte le même nom n'a rien à voir.
    niveau_zero, niveau = set(), 0
    for i, l in enumerate(code):
        if ext in EXT_ACCOLADES:
            if niveau == 0:
                niveau_zero.add(i)
            sans = _CHAINES.sub('""', l)
            niveau = max(0, niveau + sans.count("{") - sans.count("}"))
        elif l[:1] not in (" ", "\t"):
            niveau_zero.add(i)
    structure_ligne = _CHAINES.sub('""', code[idx])
    noms = [n for n in dict.fromkeys(re.findall(r"[A-Za-z_]\w*", structure_ligne))
            if not re.search(r"\b" + re.escape(n) + r"\s*\(", structure_ligne)]
    for n in noms:
        if len(extrait.declarations) >= DECLARATIONS_MAX // 2:
            break
        declare = re.compile(
            r"^[^()=#]*[\w\]\*>]\s+\**" + re.escape(n) + r"\s*(?:\[[^\]]*\]\s*)*(?:=(?!=)|;|,)"
            r"|^(?:export\s+)?(?:const|let|var|static|final|my|our)?\s*\$?" + re.escape(n)
            + r"\s*(?::\s*[\w\[\]<>]+\s*)?=(?!=)")
        for i, l in enumerate(code):
            if i not in dedans and i in niveau_zero and declare.search(re.sub(r"\{[^{}]*\}", "{}", l)):
                extrait.declarations[i + 1] = l.rstrip()
                break
    proches = sorted(choisis, key=lambda i: abs(i - idx))
    vus = [_CHAINES.sub('""', code[i]) for i in proches] + list(extrait.declarations.values())
    constantes = list(dict.fromkeys(c for l in vus for c in re.findall(r"\b[A-Z][A-Z0-9_]{2,}\b", l)))
    sans_numero = 0
    for constante in constantes:
        if len(extrait.declarations) >= DECLARATIONS_MAX:
            break
        definit = re.compile(r"\s*#\s*define\s+" + re.escape(constante) + r"\b")
        ici = next((i for i, l in enumerate(code) if definit.match(l)), None)
        if ici is not None:
            if ici not in dedans:
                extrait.declarations[ici + 1] = code[ici].rstrip()
        elif macros is not None and macros._brut(constante) is not None:
            extrait.declarations[sans_numero] = f"#define {constante} {macros._brut(constante)}"
            sans_numero -= 1                 # défini ailleurs dans le projet : montré sans numéro

    # Le code des fonctions appelées juste avant l'alerte, quand elles touchent à ce
    # que l'alerte utilise (la destination, la taille).
    from .etapes.lecture_c import EXT_C
    extrait.langage_c = ext in EXT_C
    if extrait.langage_c:
        ici = definitions_c(code)
        soi = next((n for n, lignes in ici.items() if lignes and code[choisis[0]].rstrip() == lignes[0]), "")
        vues: list[str] = []
        tampons, tailles = en_cause(code[idx])
        from .etapes.lecture_c import Macros
        extrait.tampons = tampons
        extrait.tailles = [n for n in tailles if not n.isupper() and n not in _TYPES_C]
        extrait.macros = (macros or Macros()).pour_fichier(contenu)
        for i in sorted((i for i in choisis if idx - 15 <= i <= idx), key=lambda i: idx - i):
            ligne_i = _CHAINES.sub('""', code[i])
            garde = bool(re.match(r"\s*(?:[A-Za-z_]\w*\s*\(|(?:\}\s*)?(?:else\s+)?(?:if|while)\b)", ligne_i))
            touche = (any(re.search(r"\b" + re.escape(n) + r"\b", ligne_i) for n in tampons)
                      or any(re.search(r"(?:\b" + re.escape(n) + r"\s*=(?!=)|&\s*" + re.escape(n) + r"\b)", ligne_i)
                             for n in tailles)
                      # une fonction qui reçoit la taille peut aussi tout arrêter : « verifier(n); »,
                      # « if (!valide(n)) return; ». On veut voir son code.
                      or (garde and any(re.search(r"\b" + re.escape(n) + r"\b", ligne_i)
                                        for n in tailles if not n.isupper())))
            if i != idx and not touche:
                continue
            vues += [a for a in appels_de(code[i]) if a not in LIBC and a != soi and a not in vues]
        for appelee in vues:
            ailleurs = (index or {}).get(appelee, [])
            du_fichier = [(rel, ici[appelee])] if appelee in ici else [d for d in ailleurs if d[0] == rel]
            choix = du_fichier or (ailleurs if len(ailleurs) == 1 else [])
            if not choix:
                extrait.inconnues.append(appelee)      # introuvable, ou définie à plusieurs endroits
            elif len(extrait.appelees) < APPELEES_MAX:
                fichier, lignes = choix[0]
                if len(lignes) > LIGNES_APPELEE_MAX:
                    lignes = lignes[:LIGNES_APPELEE_MAX] + ["    … (la suite n'est pas montrée)"]
                extrait.appelees[appelee] = (fichier, lignes)
    return extrait


def _carte_du_fichier(cfg: ConfigBebitre, rel: str) -> list[str]:
    """Ce que la carte du projet dit de CE fichier — des oui/non, pas de texte libre."""
    carte = getattr(cfg, "_carte", None)
    if carte is None:
        return ["pas de carte pour ce projet"]
    oui = lambda v: "oui" if v else "non"          # noqa: E731
    return [f"tourne avec tous les droits (root) : {oui(carte.est_root(rel))}",
            f"porte d'entrée (reçoit des données de l'extérieur) : {oui(carte.est_porte(rel))}",
            f"fichier d'essai : {oui(carte.est_essai(rel))}"]


def _numerote(lignes: dict) -> str:
    return "\n".join((f"{n:>5}| {t}" if n > 0 else f"     | {t}") for n, t in sorted(lignes.items()))


def question(motif: str, fichier: str, ligne: int, description: str,
             extrait: Extrait, carte: list[str]) -> str:
    """Le texte montré au modèle : l'alerte, la carte, les déclarations, la fonction."""
    L = ["ALERTE", f"motif : {motif}", f"fichier : {fichier}", f"ligne : {ligne}"]
    if description:
        L.append(f"ce que dit l'outil : {description}")
    L += ["", "CARTE DU PROJET (pour ce fichier)"] + [f"- {c}" for c in carte]
    if extrait.declarations:
        L += ["", "DÉCLARATIONS (hors de la fonction)", _numerote(extrait.declarations)]
    if extrait.appelees:
        L += ["", "FONCTIONS APPELÉES (leur code, sans numéro de ligne : la preuve se donne dans le CODE plus bas)"]
        for nom, (fichier, lignes) in extrait.appelees.items():
            L.append(f"--- {nom}" + (f" ({fichier})" if fichier else ""))
            L += [f"     | {l}" for l in lignes]
    if extrait.inconnues:
        L += ["", "APPELÉES MAIS PAS MONTRÉES (leur code est introuvable : on ne sait pas ce qu'elles font) : "
              + ", ".join(extrait.inconnues[:5])]
    if extrait.genre == "fonction" and not extrait.coupe:
        titre = "CODE (la fonction complète ; commentaires retirés)"
    elif extrait.genre == "fonction":
        titre = "CODE (fonction trop longue : montrée EN PARTIE ; commentaires retirés)"
    else:
        titre = "CODE (les lignes autour de l'alerte ; commentaires retirés)"
    L += ["", titre, _numerote(extrait.lignes), "", "Réponds par le JSON seulement."]
    return "\n".join(L)


# ─────────────────────────── la vérification de la réponse ───────────────────────────
@dataclass
class Avis:
    avis: str = NSP
    ligne_preuve: int | None = None
    raison: str = ""
    rejete: str = ""           # pourquoi la réponse a été rejetée ("" = acceptée)
    demande: bool = True       # faux : la question n'a pas pu être posée
    technique: dict = field(default_factory=dict)   # jetons, contexte, fin, secondes, mémoire
    contre_verifie: bool = False   # un « fausse » confirmé par la deuxième passe
    brut: str = ""                 # ce que le modèle a dit, même si Bébitre l'a rejeté

    def to_dict(self) -> dict:
        return {"avis": self.avis, "ligne_preuve": self.ligne_preuve, "raison": self.raison,
                "rejete": self.rejete, "demande": self.demande, "technique": self.technique,
                "contre_verifie": self.contre_verifie, "brut": self.brut}


_LIEN = re.compile(r"(?:https?|ftp|file)://\S+|www\.\S+", re.IGNORECASE)


def propre(texte: str, maxi: int = 160) -> str:
    """La phrase du modèle, rendue inoffensive pour le rapport : une ligne,
    pas de lien, pas de mise en forme."""
    texte = _LIEN.sub("[lien retiré]", " ".join(str(texte).split()))
    texte = re.sub(r"[`|<>\[\]{}*_#\\]", " ", texte).replace("[lien retiré]", "(lien retiré)")
    texte = " ".join(texte.split())
    return texte if len(texte) <= maxi else texte[:maxi - 1].rstrip() + "…"


_COMPARAISON = re.compile(r"(?<!-)[<>]")      # < > <= >= (mais pas la flèche « -> »)


def preuve_tient(extrait: Extrait, preuve: int) -> str:
    """Bébitre RELIT la preuve du modèle avec ses propres règles (C seulement).
    Vu avec un vrai modèle : il prend la simple présence d'un test pour une
    preuve. Retourne pourquoi la preuve ne tient pas, ou "" si rien à redire.

    Quand la taille copiée dépend d'une variable, la ligne de preuve doit :
      1. parler de cette variable ;
      2. la borner pour vrai — bon sens du test, ou plafonnement, ou une fonction
         montrée qui compare quelque chose ;
      3. ne pas la plafonner plus haut que la taille du tableau, quand les deux
         se calculent."""
    if not extrait.langage_c:
        return ""
    from .etapes import lecture_c
    montrees = extrait.montrees()
    ligne = _CHAINES.sub('""', montrees[preuve])
    if ligne.strip() in ("{", "}", "};"):
        return "la ligne de preuve ne contient qu'une accolade"
    if not extrait.tailles:
        # strcpy / strcat : pas de taille écrite. Une preuve, c'est un test sur la
        # destination ou la source, une boucle bornée, ou la déclaration du tableau
        # quand ce qu'on y copie est un texte fixe qui tient.
        if not extrait.tampons:
            return ""
        suite = "\n".join(_CHAINES.sub('""', extrait.lignes.get(preuve + k, "")) for k in (1, 2))
        if _COMPARAISON.search(ligne):
            if re.search(r"\b(?:for|while)\s*\(", ligne):
                return ""                # une boucle bornée (Bébitre ne recompte pas les tours ici)
            if any(lecture_c._borne_variable(v, ligne + "\n" + suite + "\n") for v in extrait.tampons
                   if re.search(r"\b" + re.escape(v) + r"\b", ligne)):
                return ""
            return "le test de la ligne de preuve ne borne ni la destination ni la source (ou il est à l'envers)"
        destination = extrait.tampons[0]
        if re.search(r"\b" + re.escape(destination) + r"\s*\[", ligne):
            copie = re.search(r'\bstrcpy\s*\(\s*' + re.escape(destination) + r'\s*,\s*("(?:\\.|[^"\\])*")\s*\)',
                              extrait.lignes.get(extrait.alerte, ""))
            place = lecture_c._taille_tableau(destination, ligne, extrait.macros or lecture_c.Macros())
            if copie and place is not None and lecture_c._octets_litteral(copie.group(1)) + 1 <= place:
                return ""
            return ("la déclaration du tableau ne prouve rien ici : ce qui est copié n'est pas un "
                    "texte fixe dont on peut vérifier qu'il tient")
        return "la ligne de preuve ne montre ni test, ni boucle bornée, ni taille du tableau"
    presentes = [v for v in extrait.tailles if re.search(r"\b" + re.escape(v) + r"\b", ligne)]
    if not presentes:
        return f"la ligne de preuve ne parle pas de la taille copiée ({', '.join(extrait.tailles[:3])})"
    suite = "\n".join(_CHAINES.sub('""', extrait.lignes.get(preuve + k, "")) for k in (1, 2))
    fenetre = ligne + "\n" + suite + "\n"
    if not any(lecture_c._borne_variable(v, fenetre) for v in presentes):
        corps = " ".join(l for a in appels_de(ligne) if a in extrait.appelees for l in extrait.appelees[a][1])
        if not _COMPARAISON.search(_CHAINES.sub('""', corps)):
            return (f"la ligne de preuve ne borne pas « {presentes[0]} » "
                    "(test à l'envers, ou rien n'arrête ni ne plafonne)")
    macros = extrait.macros or lecture_c.Macros()
    if extrait.tampons and re.fullmatch(r"[A-Za-z_]\w*", extrait.tampons[0]):
        tout = "\n".join(_CHAINES.sub('""', t) for _, t in sorted(montrees.items()))
        place = lecture_c._taille_tableau(extrait.tampons[0], tout, macros)
        for v in presentes:
            plafond = lecture_c._plafond(v, fenetre, macros)
            if place is not None and plafond is not None and plafond > place:
                return f"le plafond ({plafond}) dépasse le tableau « {extrait.tampons[0]} » ({place} octets)"
    return ""


def verifier(reponse: str, extrait: Extrait) -> Avis:
    """Vérifie la réponse du modèle. Tout ce qui ne passe pas est REJETÉ et
    compte comme « je ne sais pas » : format exact, avis connu, et ligne de
    preuve qui existe vraiment dans le code montré."""
    dit = ""          # ce que le modèle a répondu, une fois qu'on a pu le lire

    def rejet(pourquoi: str) -> Avis:
        return Avis(avis=NSP, rejete=pourquoi, brut=dit)

    texte = (reponse or "").strip()
    if not (texte.startswith("{") and texte.endswith("}")):
        return rejet("la réponse n'est pas du JSON seul")
    try:
        data = json.loads(texte)
    except ValueError:
        return rejet("JSON invalide")
    if not isinstance(data, dict) or set(data) != {"avis", "ligne_preuve", "raison"}:
        return rejet("le JSON n'a pas exactement les trois champs demandés")
    avis = data["avis"].strip().lower() if isinstance(data["avis"], str) else None
    if avis not in AVIS:
        return rejet("avis inconnu")
    dit = avis
    preuve = data["ligne_preuve"]
    if isinstance(preuve, bool) or not (preuve is None or isinstance(preuve, int)):
        return rejet("ligne_preuve n'est ni un numéro ni null")
    if not isinstance(data["raison"], str) or not data["raison"].strip():
        return rejet("pas de raison")
    if preuve is not None:
        montrees = extrait.montrees()
        if preuve <= 0 or preuve not in montrees:
            return rejet(f"la ligne de preuve {preuve} n'est pas dans le code montré")
        if not montrees[preuve].strip():
            return rejet(f"la ligne de preuve {preuve} est vide (ou n'était qu'un commentaire)")
    if avis == "fausse" and preuve is None:
        return rejet("« fausse » sans ligne de preuve")
    # Vu avec un vrai modèle : il donne la ligne signalée elle-même comme preuve.
    # Ça ne prouve rien, sauf si une comparaison est écrite sur cette ligne.
    if avis == "fausse" and preuve == extrait.alerte and not _COMPARAISON.search(
            _CHAINES.sub('""', extrait.montrees()[preuve])):
        return rejet("la ligne de preuve est la ligne signalée, et aucune borne n'y est écrite")
    # Mesuré par la recherche : une fonction au nom rassurant, dont on ne voit pas le
    # code, trompe les modèles. Une preuve ne peut pas reposer là-dessus.
    if avis == "fausse" and extrait.langage_c:
        texte_preuve = _CHAINES.sub('""', extrait.montrees()[preuve])
        cachees = [a for a in appels_de(texte_preuve) if a not in LIBC and a not in extrait.appelees]
        if cachees and not _COMPARAISON.search(texte_preuve):
            return rejet(f"la preuve repose sur « {cachees[0]} », dont le code n'est pas montré")
        faiblesse = preuve_tient(extrait, preuve)
        if faiblesse:
            return rejet(faiblesse)
    return Avis(avis=avis, ligne_preuve=preuve, raison=propre(data["raison"]), brut=avis)


# ─────────────────────────────── le passage complet ───────────────────────────────
def a_relire(trouvailles: list[Trouvaille]) -> list[Trouvaille]:
    """Les alertes de l'étape 2 qui ont un fichier et une ligne. Jamais les
    secrets (étape 1) : un secret ne se montre à aucun modèle, même local."""
    return [t for t in trouvailles
            if t.etape == "defenses" and t.gravite != GRAVITE_INFO
            and t.fichier and t.ligne and not t.extra.get("muette")]


def _note(etat: str, texte: str, **extra) -> Trouvaille:
    return Trouvaille(etape="ia", categorie="Deuxième regard (IA locale)", gravite=GRAVITE_INFO,
                      description=texte, extra={"etat": etat, **extra})


def avis_de(serveur: Serveur, texte: str, extrait: Extrait, delai: float | None = None,
            memoire: bool = True) -> Avis:
    """Pose la question et vérifie tout : la forme de la réponse, la preuve, et
    la fiche technique (réponse coupée, contexte plein). Lève ServeurMuet."""
    try:
        reponse = serveur.demander(texte, delai, memoire)
    except QuestionTropLongue as e:
        return Avis(rejete=f"question trop longue pour le contexte ({e})", demande=False)
    avis = verifier(reponse, extrait)
    doute = pas_fiable(serveur.dernier)
    if doute and not avis.rejete:
        avis = Avis(avis=NSP, rejete=doute, brut=avis.brut)
    avis.technique = dict(serveur.dernier)
    return avis


CONTRE_VERIFICATION = """

CONTRE-VÉRIFICATION
Un premier relecteur a répondu « fausse » en donnant la ligne {ligne} comme preuve. Cherche ce qui cloche dans cette preuve :
- le test porte-t-il sur la bonne variable (celle qui sert de taille à la ligne signalée) ?
- est-il dans le bon sens ?
- le plafond est-il plus petit que le tableau de destination ?
- la protection dépend-elle d'une fonction dont le code n'est pas montré ?
Si la protection tient vraiment, réponds « fausse » avec la ligne qui protège. Sinon réponds « vraie » ou « je ne sais pas »."""


def contre_verifier(serveur: Serveur, texte: str, extrait: Extrait, avis: Avis,
                    delai: float | None = None) -> Avis:
    """La deuxième passe, pour un « fausse » seulement : on redemande au modèle en
    lui faisant chercher ce qui cloche. Un seul désaccord, et l'alerte reste en
    haut. Elle ne peut que rendre Bébitre plus prudente, jamais moins."""
    try:
        second = avis_de(serveur, texte + CONTRE_VERIFICATION.format(ligne=avis.ligne_preuve), extrait, delai)
    except ServeurMuet:
        return Avis(avis=NSP, rejete="contre-vérification impossible (le serveur n'a pas répondu)",
                    technique=avis.technique)
    if second.rejete or second.avis != "fausse":
        dit = "réponse rejetée" if second.rejete else f"« {second.avis} »"
        return Avis(avis=NSP, rejete=f"contre-vérification en désaccord ({dit})", technique=second.technique)
    avis.contre_verifie = True
    return avis


def demander_avis(cfg: ConfigBebitre, serveur: Serveur, t: Trouvaille, macros=None,
                  contenus: dict | None = None, index: dict | None = None) -> tuple[Avis, Extrait | None]:
    """UNE alerte, UNE question. Lève ServeurMuet si le serveur ne répond pas."""
    chemin = cfg.racine / t.fichier
    if not cfg.chemin_autorise(chemin):
        return Avis(rejete="fichier hors du projet", demande=False), None
    contenus = contenus if contenus is not None else {}
    if t.fichier not in contenus:
        contenus.clear()                         # un seul fichier gardé à la fois
        contenus[t.fichier] = lire_texte(chemin)
    contenu = contenus[t.fichier]
    if contenu is None:
        return Avis(rejete="fichier illisible", demande=False), None
    from .etapes.etape2_defenses import extension_effective
    extrait = extraire(contenu, extension_effective(chemin), t.ligne, chemin.name, macros,
                       index, t.fichier.replace("\\", "/"))
    if extrait is None:
        return Avis(rejete="ligne introuvable", demande=False), None
    description = re.split(r"(?<=[.!?])\s", t.description.strip(), maxsplit=1)[0][:300]
    texte = question(re.sub(r" \(×\d+[^)]*\)$", "", t.categorie), t.fichier, t.ligne, description,
                     extrait, _carte_du_fichier(cfg, t.fichier.replace("\\", "/")))
    restant = cfg.temps_restant()
    delai = serveur.delai if restant is None else max(1.0, min(serveur.delai, restant))
    avis = avis_de(serveur, texte, extrait, delai)
    if getattr(cfg, "ia_contre", False) and avis.avis == "fausse" and not avis.rejete:
        avis = contre_verifier(serveur, texte, extrait, avis, delai)
    return avis, extrait


def passer(cfg: ConfigBebitre, trouvailles: list[Trouvaille]) -> Trouvaille | None:
    """Fait relire les alertes de l'étape 2 par l'IA locale. Écrit l'avis dans
    t.extra["ia"] et retourne la note pour le haut du rapport.

    Ne lève jamais d'erreur à cause du serveur : s'il est éteint ou s'il lâche
    en route, l'audit continue sans lui et la note le dit."""
    modele = getattr(cfg, "ia", None)
    if not modele:
        return None
    alertes = a_relire(trouvailles)
    base = {"modele": modele, "adresse": cfg.ia_adresse, "alertes": len(alertes)}
    try:
        serveur = Serveur(cfg.ia_adresse, modele, cfg.graine, cfg.ia_delai,
                          getattr(cfg, "ia_contexte", CONTEXTE) or CONTEXTE)
    except AdresseRefusee as e:
        return _note("adresse", f"IA locale non utilisée : {e} L'audit a continué sans elle.", **base)
    from . import ecole_ia
    ecole = ecole_ia.charger()
    serveur.avant = ecole.messages()
    base["ecole"] = {"empreinte": ecole.empreinte, "lecons": len(ecole.lecons),
                     "examen": len(ecole.examen), "problemes": list(ecole.problemes)}
    debut = time.time()
    cfg.debut_etape()
    try:
        base["serveur"] = serveur.reconnaitre()
        examen = ecole_ia.note_gardee(cfg.dossier_rapports, modele, ecole.empreinte, serveur.version)
        repasse = examen is None
        if repasse:
            cfg.progres(f"IA locale : {modele} passe l'examen de l'école…")
            examen = ecole_ia.passer_examen(serveur, ecole, cfg.progres)
            ecole_ia.garder_note(cfg.dossier_rapports, examen)
    except ServeurMuet as e:
        return _note("eteint", f"IA locale non utilisée : le serveur local ne répond pas ({e}). "
                               "L'audit a continué sans elle ; aucun avis n'a été donné.", **base)
    cfg.debut_etape()     # l'examen ne mange pas le temps prévu pour relire les alertes
    if not getattr(cfg, "ia_sans_memoire", False):
        serveur.memoire = Memoire(cfg.dossier_rapports / "avis_ia.json")
    base["examen"] = {k: examen.get(k) for k in ("note", "sur", "graves", "passe", "date", "rattrapees")}
    base["examen"]["repasse"] = repasse
    if not examen["passe"]:
        return _note("recale", f"Modèle « {modele} » SOUS LA NOTE DE PASSAGE : "
                               f"{ecole_ia.phrase_de_note(examen)}. Bébitre a travaillé sans IA : "
                               "aucun de ses avis n'a été demandé.", **base)

    from .etapes.etape2_defenses import macros_du_projet
    from . import balayage
    try:
        macros = macros_du_projet(cfg, balayage.obtenir(cfg).fichiers)
    except Exception:
        macros = None
    try:
        cfg.progres("IA locale : repérage des fonctions du projet…")
        index = index_du_projet(cfg, balayage.obtenir(cfg).fichiers)
    except Exception:
        index = None
    compte = {"vraie": 0, "fausse": 0, NSP: 0}
    rejets: dict[str, int] = {}
    pannes = pannes_de_suite = partiels = non_demandes = faits = trop_longues = 0
    arret = ""
    contenus: dict = {}
    for t in alertes:
        if arret:
            non_demandes += 1
            continue
        if cfg.temps_ecoule():
            arret = "le temps prévu pour l'IA est écoulé"
            non_demandes += 1
            continue
        cfg.progres(f"IA locale : {t.fichier}:{t.ligne}")
        try:
            avis, extrait = demander_avis(cfg, serveur, t, macros, contenus, index)
            pannes_de_suite = 0
        except ServeurMuet:
            pannes += 1
            pannes_de_suite += 1
            non_demandes += 1
            if pannes_de_suite >= PANNES_DE_SUITE:
                arret = "le serveur local a cessé de répondre en route"
            continue
        except KeyboardInterrupt:
            arret = "arrêté à la main"
            non_demandes += 1
            continue
        if not avis.demande:
            non_demandes += 1
            if "trop longue" in avis.rejete:
                trop_longues += 1
            continue
        faits += 1
        if avis.rejete:
            cle = re.sub(r"\d+", "N", avis.rejete)      # « la ligne de preuve N n'est pas… »
            rejets[cle] = rejets.get(cle, 0) + 1
        compte[avis.avis] += 1
        if extrait is not None and (extrait.coupe or extrait.genre != "fonction"):
            partiels += 1
        t.extra["ia"] = {**avis.to_dict(), "modele": modele,
                         "vu": ("fonction complète" if extrait and extrait.genre == "fonction"
                                and not extrait.coupe else "fonction en partie" if extrait
                                and extrait.genre == "fonction" else "lignes autour"),
                         "appelees": sorted(extrait.appelees) if extrait else [],
                         "pas_montrees": list(extrait.inconnues) if extrait else []}
    nb_rejets = sum(rejets.values())
    texte = (f"{faits} alerte(s) relue(s) par « {modele} » ({examen['note']}/{examen['sur']} à l'examen) : "
             f"{compte['vraie']} vraie(s), "
             f"{compte['fausse']} fausse(s), {compte[NSP]} « je ne sais pas » "
             f"(dont {nb_rejets} réponse(s) rejetée(s)). {PHRASE}")
    if arret or non_demandes:
        texte += f" {non_demandes} alerte(s) sans avis" + (f" : {arret}." if arret else ".")
    return _note("ok", texte, **base, relues=faits, vraies=compte["vraie"], fausses=compte["fausse"],
                 nsp=compte[NSP], rejets=nb_rejets, rejets_detail=rejets, pannes=pannes,
                 non_demandes=non_demandes, arret=arret, en_partie=partiels,
                 demandes=serveur.demandes, reprises=serveur.reprises, trop_longues=trop_longues,
                 secondes=round(time.time() - debut, 1), version=serveur.version,
                 contre=bool(getattr(cfg, "ia_contre", False)),
                 contredits=sum(v for k, v in rejets.items() if k.startswith("contre-vérification")),
                 reglages={"temperature": TEMPERATURE, "graine": serveur.graine, "jetons_max": JETONS_MAX,
                           "contexte": serveur.contexte if serveur.genre == "ollama" else None,
                           "format": ("schéma JSON" if serveur.schema and serveur.genre == "ollama"
                                      else "JSON simple")})


def ordre_du_rapport(detail: list[Trouvaille]) -> tuple[list[Trouvaille], list[Trouvaille]]:
    """(en haut, plus bas). Une alerte jugée « fausse » par l'IA descend ; elle
    n'est jamais effacée. Une CRITIQUE ne descend jamais."""
    haut, bas = [], []
    for t in detail:
        juge_fausse = t.extra.get("ia", {}).get("avis") == "fausse" and not t.extra["ia"].get("rejete")
        (bas if juge_fausse and t.gravite != GRAVITE_CRITIQUE else haut).append(t)
    return haut, bas


def empreinte_ligne(fichier: str, texte: str) -> str:
    matiere = fichier.replace("\\", "/") + "|" + " ".join(texte.split())
    return hashlib.sha256(matiere.encode("utf-8", "replace")).hexdigest()[:12]
