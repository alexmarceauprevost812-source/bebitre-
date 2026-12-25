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


# ────────────────────────────── JAVA / KOTLIN ────────────────────────────────
JAVA = Langage(
    nom="Java/Kotlin", extensions={".java", ".kt", ".kts"}, commentaires="c",
    motifs=[
        Motif("commande construite (Runtime.exec)",
              R(r"Runtime\.getRuntime\(\)\.exec\s*\(\s*(?:[^)\n]*\+|[A-Za-z_]\w*\s*\))"), GRAVITE_HAUTE,
              "Une commande est construite en collant du texte, ou vient d'une variable. Si "
              "une partie vient de l'extérieur, on peut y glisser d'autres commandes.",
              "Passe un tableau d'arguments (ProcessBuilder(\"prog\", arg1, arg2)) sans shell."),
        Motif("commande passée par le shell (ProcessBuilder)",
              R(r"ProcessBuilder\s*\([^)\n]*\"(?:sh|bash|cmd(?:\.exe)?)\"\s*,\s*\"(?:-c|/[cC])\"\s*,\s*(?!\"[^\"\n]*\"\s*\))"),
              GRAVITE_HAUTE,
              "Le shell reçoit une commande qui n'est pas un texte fixe : risque d'injection.",
              "Lance le programme directement, avec ses arguments séparés, sans sh -c."),
        Motif("certificats ou noms d'hôte jamais vérifiés",
              R(r"ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\(\s*\(?[\w\s,:]*\)?\s*->\s*true"
                r"|hostnameVerifier\s*\{[^}\n]*->\s*true|checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.]+\s*)?\{\s*\}"),
              GRAVITE_HAUTE,
              "L'application accepte n'importe quel certificat ou nom de serveur : on peut "
              "écouter ou modifier tout le trafic chiffré.",
              "Garde la vérification par défaut ; pour un serveur maison, épingle son certificat."),
        Motif("hachage faible (MD5 / SHA-1)",
              R(r"MessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-?1)\""), GRAVITE_MOYENNE,
              "MD5 et SHA-1 sont cassés pour la sécurité (surtout pour des mots de passe).",
              "SHA-256 pour une empreinte ; bcrypt / scrypt / Argon2 pour des mots de passe."),
        Motif("chiffrement faible (DES, RC4, AES en mode ECB)",
              R(r"Cipher\.getInstance\s*\(\s*\"(?:DES|DESede|RC4|ARCFOUR|AES/ECB)[^\"]*\"|Cipher\.getInstance\s*\(\s*\"AES\"\s*\)"),
              GRAVITE_MOYENNE,
              "Algorithme ou mode de chiffrement faible. « AES » tout court veut dire AES/ECB : "
              "deux blocs pareils donnent le même chiffré.",
              "Utilise AES/GCM/NoPadding avec un nonce unique à chaque message."),
        Motif("WebView : pont JavaScript ou accès aux fichiers",
              R(r"\.addJavascriptInterface\s*\(|[sS]etAllow(?:File|Universal)AccessFromFileURLs\s*\(\s*true"
                r"|allow(?:File|Universal)AccessFromFileURLs\s*=\s*true"),
              GRAVITE_MOYENNE,
              "La page affichée dans la WebView peut appeler du code de l'application ou lire "
              "des fichiers locaux. Dangereux si elle affiche du contenu venu d'Internet.",
              "N'expose le pont qu'à tes propres pages (HTTPS, domaine vérifié) et annote "
              "seulement les méthodes nécessaires avec @JavascriptInterface."),
        Motif("fichier lisible par toutes les applications",
              R(r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b"), GRAVITE_MOYENNE,
              "Le fichier est ouvert à toutes les applications du téléphone.",
              "Utilise MODE_PRIVATE ; partage par un FileProvider si nécessaire."),
        Motif("désérialisation d'objets (ObjectInputStream)",
              R(r"\bObjectInputStream\s*\("), GRAVITE_MOYENNE,
              "Recréer des objets à partir de données peut exécuter du code si les données "
              "viennent de l'extérieur.",
              "Utilise un format de données simple (JSON) pour ce qui vient de l'extérieur.",
              regrouper=True),
    ])

ANDROID = Langage(
    nom="Android (AndroidManifest.xml)", extensions=set(), noms=("AndroidManifest.xml",),
    commentaires="xml",
    motifs=[
        Motif("application débogable", R(r"android:debuggable\s*=\s*\"true\""), GRAVITE_MOYENNE,
              "L'application peut être déboguée par n'importe qui ayant le téléphone en main : "
              "ses données et sa mémoire sont lisibles.",
              "Enlève android:debuggable (le système de compilation le met tout seul en développement)."),
        Motif("trafic en clair autorisé", R(r"android:usesCleartextTraffic\s*=\s*\"true\""), GRAVITE_MOYENNE,
              "L'application peut parler en HTTP non chiffré : le trafic est lisible et modifiable.",
              "Passe en HTTPS et enlève usesCleartextTraffic."),
        Motif("sauvegarde des données autorisée", R(r"android:allowBackup\s*=\s*\"true\""), GRAVITE_BASSE,
              "Les données de l'application peuvent être extraites par une sauvegarde (adb backup).",
              "Mets allowBackup à false si l'application garde des secrets (jetons, clés)."),
    ])


# ─────────────────────────────────── GO ──────────────────────────────────────
GO = Langage(
    nom="Go", extensions={".go"}, commentaires="c",
    motifs=[
        Motif("vérification TLS désactivée", R(r"InsecureSkipVerify\s*:\s*true"), GRAVITE_HAUTE,
              "La connexion ne vérifie plus le certificat du serveur : on peut écouter ou "
              "modifier le trafic.",
              "Enlève InsecureSkipVerify ; fournis le certificat racine (RootCAs) si besoin."),
        Motif("commande passée par le shell",
              R(r"exec\.Command(?:Context)?\s*\([^)\n]*\"(?:sh|bash|cmd(?:\.exe)?)\"\s*,\s*\"(?:-c|/[cC])\"\s*,\s*(?!\"[^\"\n]*\"\s*\))"),
              GRAVITE_HAUTE,
              "Le shell reçoit une commande qui n'est pas un texte fixe : risque d'injection.",
              "Appelle le programme directement : exec.Command(\"prog\", arg1, arg2)."),
        Motif("SQL assemblé avec Sprintf",
              R(r"fmt\.Sprintf\s*\(\s*[\"`][^\"`\n]*\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^\"`\n]*%[svdq]", I),
              GRAVITE_HAUTE,
              "Une requête SQL est fabriquée en y collant des valeurs : risque d'injection SQL.",
              "Utilise des requêtes paramétrées : db.Query(\"… WHERE id = ?\", id)."),
        Motif("HTML marqué « sûr » à partir d'une variable",
              R(r"template\.(?:HTML|JS|URL)\s*\((?!\s*[\"`])"), GRAVITE_MOYENNE,
              "template.HTML() désactive l'échappement automatique. Avec une valeur venue de "
              "l'extérieur, on peut injecter du HTML ou du JavaScript.",
              "Laisse le gabarit échapper la valeur ; ne marque « sûr » que du texte fixe."),
        Motif("hachage faible (MD5 / SHA-1)", R(r"\b(?:md5|sha1)\.(?:New|Sum)\b"), GRAVITE_MOYENNE,
              "MD5 et SHA-1 sont cassés pour la sécurité (surtout pour des mots de passe).",
              "sha256 pour une empreinte ; bcrypt / argon2 pour des mots de passe.",
              regrouper=True),
        Motif("pointeurs non vérifiés (unsafe.Pointer)", R(r"\bunsafe\.Pointer\b"), GRAVITE_BASSE,
              "unsafe.Pointer contourne les vérifications de mémoire de Go. À relire en premier.",
              "Garde ce code petit, isolé et commenté ; vérifie les tailles à la main.",
              regrouper=True),
    ])


# ────────────────────────────────── RUST ─────────────────────────────────────
RUST = Langage(
    nom="Rust", extensions={".rs"}, commentaires="c",
    motifs=[
        Motif("vérification TLS désactivée",
              R(r"danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)"), GRAVITE_HAUTE,
              "La connexion accepte n'importe quel certificat : on peut écouter ou modifier le trafic.",
              "Enlève cet appel ; ajoute le certificat racine voulu (add_root_certificate)."),
        Motif("commande passée par le shell",
              R(r"Command::new\s*\(\s*\"(?:sh|bash|cmd(?:\.exe)?)\"\s*\)"), GRAVITE_MOYENNE,
              "La commande passe par le shell. Si un argument vient de l'extérieur, on peut y "
              "glisser d'autres commandes.",
              "Lance le programme directement : Command::new(\"prog\").arg(valeur)."),
        Motif("transmute (réinterprétation de la mémoire)",
              R(r"\btransmute\s*(?:::<[^>\n]*>)?\s*\("), GRAVITE_MOYENNE,
              "transmute relit des octets comme un autre type, sans aucune vérification.",
              "Préfère from_ne_bytes / to_ne_bytes, un cast, ou la caisse bytemuck.",
              regrouper=True),
        Motif("code unsafe (à relire en premier)",
              R(r"\bunsafe\s*(?:\{|fn\b|impl\b)"), GRAVITE_BASSE,
              "Dans un bloc unsafe, le compilateur ne garantit plus la sûreté de la mémoire : "
              "c'est là que les débordements et les pointeurs fous peuvent se cacher.",
              "Garde ces blocs petits, et écris au-dessus pourquoi c'est sûr (// SAFETY: …).",
              regrouper=True),
        Motif("accès sans vérification (…_unchecked, from_raw_parts)",
              R(r"\b(?:from_utf8_unchecked|get_unchecked(?:_mut)?|from_raw_parts(?:_mut)?|unwrap_unchecked)\s*\("),
              GRAVITE_BASSE,
              "Ces fonctions sautent la vérification des bornes ou du contenu.",
              "Utilise la version vérifiée sauf si une mesure prouve que c'est nécessaire.",
              regrouper=True),
        Motif("variable globale modifiable (static mut)", R(r"\bstatic\s+mut\s+\w"), GRAVITE_BASSE,
              "Une static mut peut être modifiée par plusieurs fils en même temps (course).",
              "Utilise un Mutex, un Atomic… ou OnceLock.",
              regrouper=True),
    ])


# ─────────────────────────────────── PHP ─────────────────────────────────────
_PHP_ENTREE = r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b"

PHP = Langage(
    nom="PHP", extensions={".php", ".phtml"}, commentaires="php", shebangs=("php",),
    motifs=[
        Motif("eval sur une variable", R(r"(?<![\w>])(?:eval|assert)\s*\([^)\n]*\$\w"), GRAVITE_HAUTE,
              "Du texte est exécuté comme du code PHP. Avec une variable venue de l'extérieur, "
              "on peut faire exécuter n'importe quoi sur le serveur.",
              "Enlève eval ; utilise une vraie logique ou un format de données (JSON)."),
        Motif("commande système avec une variable",
              R(r"(?<![\w>])(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\([^)\n]*\$\w|`[^`\n]*\$\w[^`\n]*`"),
              GRAVITE_HAUTE,
              "Une commande système contient une variable. Si elle vient de l'extérieur, c'est "
              "une injection de commande.",
              "Passe chaque valeur dans escapeshellarg(), ou évite le shell.",
              sauf=R(r"escapeshell(?:arg|cmd)\s*\(")),
        Motif("fichier inclus d'après une entrée de l'utilisateur",
              R(r"\b(?:include|require)(?:_once)?\b[^;\n]*" + _PHP_ENTREE), GRAVITE_HAUTE,
              "Le fichier à inclure dépend de ce que l'utilisateur envoie : il peut faire "
              "charger (et exécuter) un autre fichier.",
              "Choisis le fichier dans une liste fixe de noms permis."),
        Motif("unserialize sur une entrée de l'utilisateur",
              R(r"\bunserialize\s*\([^)\n]*" + _PHP_ENTREE), GRAVITE_HAUTE,
              "unserialize() peut recréer des objets et déclencher du code. Jamais sur une "
              "donnée envoyée par l'utilisateur.",
              "Utilise json_decode() pour ce qui vient de l'extérieur."),
        Motif("requête SQL avec une entrée de l'utilisateur",
              R(r"(?:\bmysqli?_query|->(?:query|exec))\s*\([^;\n]*" + _PHP_ENTREE), GRAVITE_HAUTE,
              "Une entrée de l'utilisateur est collée dans une requête SQL : injection SQL.",
              "Utilise des requêtes préparées (PDO::prepare + execute)."),
        Motif("entrée de l'utilisateur affichée sans nettoyage (XSS)",
              R(r"\b(?:echo|print)\b[^;\n]*" + _PHP_ENTREE + r"|<\?=\s*" + _PHP_ENTREE), GRAVITE_MOYENNE,
              "Une valeur envoyée par l'utilisateur est réaffichée telle quelle : on peut "
              "injecter du HTML et du JavaScript dans la page.",
              "Passe la valeur dans htmlspecialchars($v, ENT_QUOTES, 'UTF-8').",
              sauf=R(r"htmlspecialchars|htmlentities|intval|\(int\)|strip_tags|urlencode")),
        Motif("extract() sur une entrée de l'utilisateur",
              R(r"\bextract\s*\(\s*" + _PHP_ENTREE), GRAVITE_MOYENNE,
              "extract() crée des variables à partir de ce que l'utilisateur envoie : il peut "
              "écraser des variables du programme.",
              "Lis chaque champ attendu un par un."),
        Motif("mot de passe haché avec md5 / sha1",
              R(r"\b(?:md5|sha1)\s*\([^)\n]*(?:pass|pwd|mdp|mot_?de_?passe)", I), GRAVITE_MOYENNE,
              "md5 et sha1 sont beaucoup trop rapides à casser pour des mots de passe.",
              "Utilise password_hash() et password_verify()."),
    ])


# ─────────────────────────────────── RUBY ────────────────────────────────────
RUBY = Langage(
    nom="Ruby", extensions={".rb", ".rake"}, commentaires="diese", shebangs=("ruby",),
    motifs=[
        Motif("eval sur une valeur construite",
              R(r"(?<![.\w])(?:eval|instance_eval|class_eval)\b[^\n]*(?:params\[|#\{)"), GRAVITE_HAUTE,
              "Du texte construit avec une valeur est exécuté comme du code Ruby.",
              "Enlève eval ; utilise send avec une liste fixe de méthodes permises."),
        Motif("commande système avec une valeur collée",
              R(r"(?<![.\w])(?:system|exec|spawn)\s*\(?\s*\"[^\"\n]*#\{|`[^`\n]*#\{[^`\n]*`|%x[\(\[\{<][^\n]*#\{"),
              GRAVITE_HAUTE,
              "Une valeur est collée dans une commande passée au shell : risque d'injection.",
              "Passe les arguments séparément : system('prog', valeur)."),
        Motif("vérification TLS désactivée",
              R(r"VERIFY_NONE\b|verify_ssl\s*[:=]>?\s*false|ssl_verify\w*\s*[:=]>?\s*false"), GRAVITE_HAUTE,
              "La connexion ne vérifie plus le certificat du serveur.",
              "Garde VERIFY_PEER ; fournis le certificat racine si c'est un serveur maison."),
        Motif("désérialisation dangereuse (Marshal.load / YAML.load)",
              R(r"\bMarshal\.load\b|\bYAML\.load\s*\("), GRAVITE_MOYENNE,
              "Marshal.load et YAML.load peuvent recréer n'importe quel objet et déclencher du code.",
              "Utilise YAML.safe_load ou JSON.parse pour ce qui vient de l'extérieur."),
        Motif("méthode ou classe choisie par l'utilisateur",
              R(r"\.(?:send|public_send|constantize)\b[^\n]*params\[|params\[[^\]\n]*\][^\n]*\.constantize\b"),
              GRAVITE_MOYENNE,
              "Le nom de la méthode ou de la classe vient de l'utilisateur : il peut appeler "
              "autre chose que prévu.",
              "Vérifie le nom dans une liste fixe avant de l'utiliser."),
        Motif("open() sur une valeur de l'utilisateur",
              R(r"(?<![.\w])open\s*\(\s*params\["), GRAVITE_MOYENNE,
              "Kernel#open exécute une commande si le nom commence par « | ».",
              "Utilise File.open, et vérifie le chemin."),
    ])


# ──────────────────────────────────── C# ─────────────────────────────────────
CSHARP = Langage(
    nom="C#", extensions={".cs"}, commentaires="c",
    motifs=[
        Motif("désérialisation dangereuse (BinaryFormatter et semblables)",
              R(r"\b(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|SoapFormatter|ObjectStateFormatter)\b"),
              GRAVITE_HAUTE,
              "Ces sérialiseurs peuvent exécuter du code en relisant des données. Microsoft "
              "les déconseille pour toute donnée non sûre.",
              "Utilise System.Text.Json (ou un format simple) pour ce qui vient de l'extérieur.",
              regrouper=True),
        Motif("certificats jamais vérifiés",
              R(r"ServerCertificate(?:Custom)?ValidationCallback\s*\+?=[^;\n]*(?:=>\s*true|\{\s*return\s+true)"
                r"|DangerousAcceptAnyServerCertificateValidator"),
              GRAVITE_HAUTE,
              "L'application accepte n'importe quel certificat : on peut écouter ou modifier le trafic.",
              "Enlève ce contournement ; installe le certificat racine si c'est un serveur maison."),
        Motif("commande construite (Process.Start)",
              R(r"Process\.Start\s*\([^)\n]*(?:\+|\$\")"), GRAVITE_HAUTE,
              "Une commande est fabriquée en collant du texte. Si une partie vient de "
              "l'extérieur, on peut y glisser d'autres commandes.",
              "Utilise ProcessStartInfo avec ArgumentList, et UseShellExecute = false."),
        Motif("requête SQL construite (SqlCommand)",
              R(r"new\s+\w*Command\s*\(\s*(?:\$\"|\"[^\"\n]*\"\s*\+)"), GRAVITE_HAUTE,
              "Une requête SQL est fabriquée en y collant des valeurs : injection SQL.",
              "Utilise des paramètres : cmd.Parameters.AddWithValue(\"@id\", id)."),
        Motif("hachage faible (MD5 / SHA-1)",
              R(r"\b(?:MD5|SHA1)(?:CryptoServiceProvider|Managed)?\.(?:Create|HashData)\s*\(|new\s+(?:MD5|SHA1)(?:CryptoServiceProvider|Managed)\b"),
              GRAVITE_MOYENNE,
              "MD5 et SHA-1 sont cassés pour la sécurité (surtout pour des mots de passe).",
              "SHA256 pour une empreinte ; Rfc2898DeriveBytes (PBKDF2) ou Argon2 pour des mots de passe.",
              regrouper=True),
        Motif("code unsafe (à relire en premier)", R(r"\bunsafe\s*(?:\{|\w+\s)|\bstackalloc\b"), GRAVITE_BASSE,
              "Dans du code unsafe, le langage ne vérifie plus les bornes de la mémoire.",
              "Garde ces blocs petits et vérifie les tailles à la main (ou utilise Span<T>).",
              regrouper=True),
    ])


# Tous les langages lus par motifs, dans l'ordre d'affichage du README.
LANGAGES: list[Langage] = [ASSEMBLEUR, SHELL, POWERSHELL, JAVASCRIPT, JAVA, ANDROID, GO, RUST,
                           PHP, RUBY, CSHARP]


def tableau_langages() -> list[tuple[str, str, str]]:
    """La liste EXACTE de ce que l'étape 2 sait lire : (langage, fichiers, profondeur).
    C'est la source de vérité pour le README (un essai vérifie qu'ils concordent)."""
    lignes = [("Python", ".py", "en profondeur"),
              ("C / C++", ".c .h .cc .cpp .cxx .hpp .hh", "par motifs")]
    for langage in LANGAGES:
        fichiers = " ".join(sorted(langage.extensions)) or " ".join(langage.noms)
        lignes.append((langage.nom, fichiers, "par motifs"))
    return lignes



# ───────────────────────────── le moteur commun ──────────────────────────────
_BLOCS = {
    "c": re.compile(r"/\*.*?\*/", re.DOTALL),
    "php": re.compile(r"/\*.*?\*/", re.DOTALL),
    "asm": re.compile(r"/\*.*?\*/", re.DOTALL),
    "powershell": re.compile(r"<#.*?#>", re.DOTALL),
    "xml": re.compile(r"<!--.*?-->", re.DOTALL),
}
_FIN_DE_LIGNE = {
    "c": re.compile(r"(?<![:\"'\\])//.*"),
    "diese": re.compile(r"(?:^|(?<=\s))#(?!\{).*"),      # pas « #{…} » (Ruby)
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
