"""
Bébitre — LECTURE PAR MOTIFS des langages autres que Python et C.

⚠️ Des indices, pas des preuves.
   Pour ces langages, Bébitre ne comprend pas le programme : elle cherche des
   écritures connues pour être risquées, ligne par ligne, sans rien exécuter.
   Chaque trouvaille est à vérifier à l'œil. Et ne rien trouver ne veut PAS
   dire que le fichier est sûr.

La liste exacte des langages lus est dans LANGAGES ci-dessous (et dans le
README). Un langage qui n'y est pas n'est PAS analysé, et le rapport le dit.
On n'écrit jamais « tous les langages ».

Pour ajouter un langage : une entrée dans LANGAGES, des motifs serrés (peu de
fausses alertes), et sa contre-épreuve (un piège à trouver, un fichier propre
où se taire) dans tests/test_contre_epreuves.py.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Optional

from ..config import GRAVITE_HAUTE, GRAVITE_MOYENNE, GRAVITE_BASSE
from ..trouvaille import Trouvaille

NOTE = " (Lecture par motifs : un indice à vérifier, pas une preuve.)"


@dataclass
class Motif:
    nom: str
    regex: re.Pattern
    gravite: str
    description: str
    reparation: str
    # Si fourni : la ligne ne compte que si verifier(lignes, i, m) est vrai
    # (pour regarder les lignes au-dessus, par exemple).
    verifier: Optional[Callable] = None
    # Si la ligne contient ceci, on se tait (ex. la valeur est déjà nettoyée).
    sauf: Optional[re.Pattern] = None
    # Le motif ne vaut que si le FICHIER contient ceci (ex. « child_process »).
    si_fichier: Optional[re.Pattern] = None
    # Une seule trouvaille par fichier (« ×N dans le fichier ») au lieu d'une par ligne.
    regrouper: bool = False


@dataclass
class Langage:
    nom: str                      # le nom affiché (« PowerShell »)
    extensions: set
    commentaires: str             # "c" (// et /* */), "diese" (#), "asm", "powershell"
    motifs: list = field(default_factory=list)
    shebangs: tuple = ()          # pour les scripts sans extension (#!/bin/sh)
    noms: tuple = ()              # fichiers reconnus par leur nom (AndroidManifest.xml)
    _filtre: Optional[re.Pattern] = None

    def filtre(self) -> re.Pattern:
        if self._filtre is None:
            self._filtre = re.compile("|".join(f"(?:{m.regex.pattern})" for m in self.motifs),
                                      re.IGNORECASE | re.MULTILINE)
        return self._filtre


def R(motif: str, drapeaux: int = 0) -> re.Pattern:
    return re.compile(motif, drapeaux)


I = re.IGNORECASE


# ─────────────────────────────── ASSEMBLEUR ──────────────────────────────────
def _au_dessus(lignes: list, i: int, nb: int) -> str:
    return "\n".join(lignes[max(0, i - nb):i])


def _asm_rep_sans_borne(lignes, i, m) -> bool:
    """rep movs / rep stos : la longueur est dans (e/r)cx. On se tait si, juste
    au-dessus, ce registre reçoit une constante ou est comparé / masqué."""
    haut = _au_dessus(lignes, i, 8)
    borne = (re.search(r"\b(?:cmp|and|test)\w*\b[^\n]*%?\b[er]?cx\b", haut, I)
             or re.search(r"\bmov\w*\s+\$[\w()+\-*/ ]+,\s*%[er]?cx\b", haut, I)      # AT&T : mov $N, %ecx
             or re.search(r"\bmov\s+[er]?cx\s*,\s*(?:\d|0x|[A-Z_]{2,})", haut))       # Intel : mov ecx, N
    return not borne


def _asm_table_sans_borne(lignes, i, m) -> bool:
    """Saut ou appel par une table indexée par un registre : on se tait si ce
    registre est comparé juste au-dessus (cmp … ; ja/jae …)."""
    registre = next((g for g in m.groups() if g), None)
    if not registre:
        return False
    haut = _au_dessus(lignes, i, 10)
    return not re.search(r"\bcmp\w*\b[^\n]*%?\b" + re.escape(registre) + r"\b", haut, I)


def _asm_section_w_et_x(lignes, i, m) -> bool:
    drapeaux = (m.group(1) or "") if m.groups() else ""
    ligne = lignes[i].lower()
    return ("w" in drapeaux and "x" in drapeaux) or ("write" in ligne and "exec" in ligne)


ASSEMBLEUR = Langage(
    nom="Assembleur", extensions={".s", ".asm", ".nasm"}, commentaires="asm",
    motifs=[
        Motif("rep movs / rep stos sans borne visible",
              R(r"\brep(?:n?[ez])?\s*;?\s+(?:movs|stos)[bwlqd]?\b", I), GRAVITE_BASSE,
              "Copie ou remplissage en boucle : la longueur est dans le registre (e/r)cx, et "
              "rien dans les lignes juste au-dessus ne montre qu'elle est bornée. Si elle vient "
              "d'un programme ou de l'extérieur, c'est à l'appelant de l'avoir vérifiée.",
              "Vérifie que TOUS les appelants bornent la longueur avant d'arriver ici, et "
              "écris-le en commentaire à côté de l'instruction.",
              _asm_rep_sans_borne),
        Motif("saut par table sans borne visible",
              R(r"\b(?:call|jmp)\w*\s+\*\s*[\w.$]*\(\s*(?:%\w+)?\s*,\s*%(\w+)\s*,\s*[1248]\s*\)"
                r"|\b(?:call|jmp)\s+(?:(?:d|q)?word\s+)?(?:ptr\s+)?\[[^\]\n]*\b([er]?[a-ds][xi]|r\d+)\s*\*\s*[1248][^\]\n]*\]", I),
              GRAVITE_MOYENNE,
              "Saut ou appel par une table, indexée par un registre, sans comparaison visible "
              "juste au-dessus. Si l'index vient de l'extérieur (numéro d'appel système, par "
              "exemple) et dépasse la table, le processeur saute n'importe où.",
              "Compare l'index à la taille de la table juste avant (cmp $N, %reg ; jae erreur).",
              _asm_table_sans_borne),
        Motif("section à la fois inscriptible et exécutable",
              R(r"\.section\s+[^,\n]+,\s*\"([a-zA-Z]*)\"|^\s*section\s+\S+[^\n]*\b(?:write|exec)\b", I),
              GRAVITE_MOYENNE,
              "Une section où on peut à la fois écrire et exécuter : si quelqu'un arrive à y "
              "écrire, il peut y faire exécuter son code.",
              "Sépare le code (lecture + exécution) des données (lecture + écriture).",
              _asm_section_w_et_x),
    ])


# ─────────────────────────────── POWERSHELL ──────────────────────────────────
_PS_VAR = r"\$(?:env:)?\w"

POWERSHELL = Langage(
    nom="PowerShell", extensions={".ps1", ".psm1"}, commentaires="powershell",
    shebangs=("pwsh", "powershell"),
    motifs=[
        Motif("télécharge puis exécute",
              R(r"(?:DownloadString|DownloadFile|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|\bcurl\b|\bwget\b)"
                r"[^\n]*\|\s*(?:Invoke-Expression|iex)\b"
                r"|\b(?:Invoke-Expression|iex)\b[^\n]*(?:DownloadString|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)", I),
              GRAVITE_HAUTE,
              "Le script télécharge du code sur Internet et l'exécute aussitôt. Celui qui "
              "contrôle le serveur (ou le réseau) contrôle la machine.",
              "Télécharge dans un fichier, vérifie son empreinte (Get-FileHash), puis exécute."),
        Motif("Invoke-Expression sur une variable",
              R(r"\b(?:Invoke-Expression|iex)\b(?![^\n]*(?:DownloadString|Invoke-WebRequest|Invoke-RestMethod))[^\n]*" + _PS_VAR, I),
              GRAVITE_HAUTE,
              "Invoke-Expression exécute du texte comme du code. Avec une variable, si son "
              "contenu vient de l'extérieur, on peut faire exécuter n'importe quoi.",
              "Appelle la commande directement avec ses arguments (& $commande @arguments) "
              "au lieu de fabriquer du texte à exécuter."),
        Motif("vérification TLS désactivée",
              R(r"-SkipCertificateCheck\b|ServerCertificateValidationCallback\s*=\s*\{\s*\$true|"
                r"CheckCertificateRevocationList\s*=\s*\$false", I),
              GRAVITE_HAUTE,
              "La connexion ne vérifie plus le certificat du serveur : on peut écouter ou "
              "modifier le trafic.",
              "Enlève ce contournement ; installe le certificat racine si c'est un serveur maison."),
        Motif("mot de passe en clair (ConvertTo-SecureString -AsPlainText)",
              R(r"ConvertTo-SecureString\b[^\n]*-AsPlainText", I), GRAVITE_MOYENNE,
              "Un mot de passe est transformé depuis du texte en clair : il est donc écrit "
              "quelque part en clair (dans le script ou une variable).",
              "Demande-le avec Read-Host -AsSecureString ou Get-Credential, ou lis-le d'un coffre."),
        Motif("variable collée dans une commande d'un autre shell",
              R(r"\b(?:bash|sh|cmd(?:\.exe)?|wsl(?:\.exe)?)\b[^\n\"']*(?:-c|/c)\s+\"[^\"\n]*" + _PS_VAR, I),
              GRAVITE_BASSE,
              "Une variable PowerShell est collée dans une commande passée à un autre shell "
              "(bash -c, cmd /c). Si elle contient une apostrophe, un espace ou un point-virgule "
              "(un nom d'utilisateur, un chemin), la commande change de sens.",
              "Passe la valeur en argument séparé plutôt que dans le texte de la commande, ou "
              "valide-la avant (lettres, chiffres, tirets seulement)."),
        Motif("politique d'exécution contournée",
              R(r"-ExecutionPolicy\s+(?:Bypass|Unrestricted)\b|Set-ExecutionPolicy\s+(?:-ExecutionPolicy\s+)?(?:Bypass|Unrestricted)\b", I),
              GRAVITE_BASSE,
              "Le script enlève la protection qui empêche d'exécuter des scripts non signés.",
              "Signe tes scripts, ou limite le contournement à -Scope Process pour une seule commande."),
        Motif("suppression récursive forcée d'un chemin variable",
              R(r"\bRemove-Item\b(?=[^\n]*-Recurse)(?=[^\n]*-Force)[^\n]*" + _PS_VAR, I), GRAVITE_BASSE,
              "Suppression récursive et forcée d'un chemin tenu dans une variable. Si la "
              "variable est vide ou mal formée, ça peut effacer bien plus que prévu.",
              "Vérifie le chemin avant (Test-Path, pas vide, sous le dossier attendu) et "
              "utilise -LiteralPath."),
    ])


# ───────────────────────────────── SHELL ─────────────────────────────────────
SHELL = Langage(
    nom="Shell", extensions={".sh", ".bash", ".zsh"}, commentaires="diese",
    shebangs=("sh", "bash", "dash", "zsh", "ksh"),
    motifs=[
        Motif("télécharge puis exécute",
              R(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
                r"|\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:\$\(|<\()\s*(?:curl|wget)\b"),
              GRAVITE_HAUTE,
              "Le script télécharge du code sur Internet et le donne aussitôt au shell. Celui "
              "qui contrôle le serveur (ou le réseau) contrôle la machine.",
              "Télécharge dans un fichier, vérifie son empreinte (sha256sum -c), puis exécute."),
        Motif("mot de passe donné à sudo par un tube",
              R(r"\becho\b[^\n|]*\|\s*sudo\s+(?:-\w+\s+)*-\w*S"), GRAVITE_HAUTE,
              "Un mot de passe est écrit dans le script (ou une variable) et passé à sudo. "
              "Il est lisible par quiconque lit le script ou la liste des processus.",
              "Configure sudoers pour cette commande précise, ou lance le script avec sudo."),
        Motif("eval sur une variable",
              R(r"(?:^|[;&|]\s*|\bthen\s+|\bdo\s+)eval\s+(?![\"']?\$\()[^\n]*\$\{?[A-Za-z_]"),
              GRAVITE_MOYENNE,
              "eval exécute une chaîne comme une commande. Si la variable contient quelque "
              "chose venu de l'extérieur, c'est une injection de commande.",
              "Évite eval : appelle la commande directement, arguments entre guillemets, ou "
              "utilise un tableau (\"${cmd[@]}\")."),
        Motif("rm -r sur une variable sans guillemets",
              R(r"\brm\s+-\w*[rR]\w*(?:\s+-\w+)*\s+(?:\"[^\"\n]*\"\s+|'[^'\n]*'\s+|[^\s\"'$;|&]+\s+)*\$\{?\w"),
              GRAVITE_MOYENNE,
              "Suppression récursive d'un chemin tenu dans une variable SANS guillemets. Si la "
              "variable est vide ou contient un espace, rm efface autre chose que prévu.",
              "Mets des guillemets et une garde : rm -rf -- \"${dossier:?}\" (s'arrête si vide).",
              sauf=R(r"\$\{\w+:\?")),
        Motif("vérification TLS désactivée",
              R(r"\bcurl\b[^\n]*\s(?:--insecure\b|-[a-jl-zA-Z]*k[a-zA-Z]*(?=\s|$))|\bwget\b[^\n]*--no-check-certificate\b"),
              GRAVITE_MOYENNE,
              "Le téléchargement ne vérifie pas le certificat du serveur : on peut te servir "
              "un autre fichier que celui attendu.",
              "Enlève -k / --insecure / --no-check-certificate ; installe le bon certificat."),
        Motif("droits ouverts à tous (chmod 777)",
              R(r"\bchmod\s+(?:-\w+\s+)*(?:0?777|a\+rwx|ugo\+rwx)\b"), GRAVITE_MOYENNE,
              "Le fichier ou dossier devient modifiable par tout le monde sur la machine.",
              "Donne le minimum : 755 pour un dossier ou un programme, 644 pour un fichier."),
    ])


# ─────────────────────────── JAVASCRIPT / TYPESCRIPT ─────────────────────────
JAVASCRIPT = Langage(
    nom="JavaScript/TypeScript",
    extensions={".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html", ".htm"},
    commentaires="c", shebangs=("node", "deno", "bun"),
    motifs=[
        Motif("eval / new Function",
              R(r"(?<![.\w])eval\s*\((?!\s*[\"'`][^\"'`\n$]*[\"'`]\s*\))|\bnew\s+Function\s*\("),
              GRAVITE_HAUTE,
              "Du texte est exécuté comme du code. Si une partie vient de l'extérieur (page, "
              "URL, réseau), on peut faire exécuter n'importe quoi.",
              "Utilise JSON.parse pour des données, ou une vraie logique à la place."),
        Motif("commande shell construite (child_process)",
              R(r"(?:(?<![.\w])|\b(?:child_process|cp|childProcess)\.)exec(?:Sync)?\s*\(\s*"
                r"(?:`[^`\n]*\$\{|[\"'][^\"'\n]*[\"']\s*\+|[A-Za-z_$][\w$.]*\s*[,)])"),
              GRAVITE_HAUTE,
              "Une commande shell est construite avec une variable. Si elle vient de "
              "l'extérieur, c'est une injection de commande.",
              "Utilise execFile / spawn avec une LISTE d'arguments, sans shell.",
              si_fichier=R(r"child_process")),
        Motif("spawn avec shell: true",
              R(r"\bshell\s*:\s*true\b"), GRAVITE_MOYENNE,
              "L'option shell: true fait passer la commande par le shell : les arguments "
              "peuvent alors contenir d'autres commandes.",
              "Enlève shell: true et passe les arguments dans un tableau.",
              si_fichier=R(r"child_process|\bspawn\b|\bexeca\b")),
        Motif("vérification TLS désactivée",
              R(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\"'\]\s]*=\s*[\"']?0"),
              GRAVITE_HAUTE,
              "La connexion ne vérifie plus le certificat du serveur : on peut écouter ou "
              "modifier le trafic.",
              "Enlève ce réglage ; fournis le certificat racine (option ca) si c'est un serveur maison."),
        Motif("HTML écrit sans nettoyage (risque XSS)",
              R(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)(?!\s*[\"'`][^\"'`\n$+]*[\"'`]\s*;?\s*$)"
                r"|\bdangerouslySetInnerHTML\b|\.insertAdjacentHTML\s*\("),
              GRAVITE_MOYENNE,
              "Du HTML est écrit dans la page à partir d'une valeur. Si elle vient de "
              "l'extérieur et n'est pas nettoyée, on peut injecter du HTML et du JavaScript.",
              "Utilise textContent, ou nettoie le HTML (DOMPurify) avant de l'insérer.",
              sauf=R(r"DOMPurify|sanitize", I)),
        Motif("postMessage envoyé à n'importe qui",
              R(r"\.postMessage\s*\([^)\n]*,\s*[\"']\*[\"']"), GRAVITE_BASSE,
              "Le message est envoyé à n'importe quelle page (cible « * »). S'il contient une "
              "donnée sensible, une autre page peut la recevoir.",
              "Donne l'origine exacte du destinataire au lieu de « * »."),
        Motif("écoute sur toutes les interfaces",
              R(r"[\"']0\.0\.0\.0[\"']"), GRAVITE_BASSE,
              "Le service écoute sur toutes les interfaces réseau (accessible de l'extérieur).",
              "Si c'est local, écoute sur 127.0.0.1. Sinon, protège l'accès (pare-feu, auth).",
              regrouper=True),
    ])


# Tous les langages lus par motifs, dans l'ordre d'affichage du README.
LANGAGES: list[Langage] = [ASSEMBLEUR, POWERSHELL, SHELL, JAVASCRIPT]


# ───────────────────────────── le moteur commun ──────────────────────────────
_BLOCS = {
    "c": re.compile(r"/\*.*?\*/", re.DOTALL),
    "php": re.compile(r"/\*.*?\*/", re.DOTALL),
    "asm": re.compile(r"/\*.*?\*/", re.DOTALL),
    "powershell": re.compile(r"<#.*?#>", re.DOTALL),
}
_FIN_DE_LIGNE = {
    "c": re.compile(r"(?<![:\"'\\])//.*"),
    "diese": re.compile(r"(?:^|(?<=\s))#.*"),
    "php": re.compile(r"(?<![:\"'\\])//.*|(?:^|(?<=\s))#(?!\[).*"),
    "powershell": re.compile(r"(?:^|(?<=\s))#.*"),
    # asm : « # texte » (GAS), « ; texte » (NASM), « // texte ». Pas « #1 » (immédiat ARM).
    "asm": re.compile(r"(?:^|(?<=\s))#(?=\s|$).*|;.*|(?<![:\"'])//.*|^\s*#\s*[A-Za-zÀ-ÿ].*"),
}


def _sans_commentaires(contenu: str, style: str) -> list[str]:
    """Le texte sans ses commentaires, ligne par ligne (numéros de ligne gardés)."""
    bloc = _BLOCS.get(style)
    if bloc:
        contenu = bloc.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), contenu)
    fin = _FIN_DE_LIGNE.get(style)
    lignes = contenu.split("\n")
    return [fin.sub("", l) for l in lignes] if fin else lignes


def langage_de(extension: str, premiere_ligne: str = "", nom: str = "") -> Optional[Langage]:
    if nom:
        for langage in LANGAGES:
            if nom in langage.noms:
                return langage
    for langage in LANGAGES:
        if extension in langage.extensions:
            return langage
    if not extension and premiere_ligne.startswith("#!"):
        for langage in LANGAGES:
            if any(re.search(r"\b" + re.escape(s) + r"\b", premiere_ligne) for s in langage.shebangs):
                return langage
    return None


def extensions_lues() -> set:
    return set().union(*(l.extensions for l in LANGAGES))


def noms_lus() -> set:
    return set().union(*(set(l.noms) for l in LANGAGES))


def analyser(contenu: str, fichier_rel: str, langage: Langage) -> list[Trouvaille]:
    if not langage.filtre().search(contenu):
        return []                         # rien qui ressemble à un motif : fichier vite passé
    lignes = _sans_commentaires(contenu, langage.commentaires)
    brut = contenu.split("\n")
    actifs = [m for m in langage.motifs if m.si_fichier is None or m.si_fichier.search(contenu)]
    trouvailles: list[Trouvaille] = []
    groupes: dict = {}
    for i, ligne in enumerate(lignes):
        if not ligne.strip():
            continue
        for motif in actifs:
            m = motif.regex.search(ligne)
            if not m:
                continue
            if motif.sauf and motif.sauf.search(ligne):
                continue
            if motif.verifier and not motif.verifier(lignes, i, m):
                continue
            if motif.regrouper and motif.nom in groupes:
                groupes[motif.nom][1] += 1
                continue
            t = Trouvaille(
                etape="defenses", categorie=f"{langage.nom} : {motif.nom}", gravite=motif.gravite,
                fichier=fichier_rel, ligne=i + 1,
                description=motif.description + NOTE, reparation=motif.reparation,
                preuve=brut[i].strip()[:140], extra={"par_motifs": True})
            trouvailles.append(t)
            if motif.regrouper:
                groupes[motif.nom] = [t, 1]
    for t, nombre in groupes.values():
        if nombre > 1:
            t.categorie += f" (×{nombre} dans le fichier)"
            t.preuve = f"première fois ligne {t.ligne} : {t.preuve}"
    return trouvailles
