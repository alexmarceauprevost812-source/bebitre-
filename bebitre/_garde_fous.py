"""
Bébitre — Garde-fous du bac à sable (posés dans le sous-processus d'attaque).

L'étape 3 exécute le code du projet avec des entrées au hasard. Sans
garde-fous, une fonction comme

    def effacer(nom): os.system("rm -f " + nom)

bombardée de noms au hasard pourrait effacer de vrais fichiers. Ici on pose,
AVANT de charger le code du projet :

  1. COMMANDES NEUTRALISÉES — os.system, subprocess (Popen, run, call…),
     os.popen, os.exec*, os.spawn*, os.fork ne lancent plus rien. Un TÉMOIN
     note la commande qui AURAIT été lancée, puis fait semblant que ça a marché.
  2. PAS DE RÉSEAU — toute connexion, écoute ou résolution de nom est refusée
     et notée.
  3. PAS D'ÉCRITURE HORS DU BAC — ouvrir en écriture, effacer, renommer,
     créer un dossier en dehors du bac à sable est refusé et noté.

Le témoin sert aussi de PREUVE INOFFENSIVE : si l'entrée envoyée par
l'araignée se retrouve dans la commande qui aurait été lancée, l'injection
est démontrée — sans avoir rien exécuté.

⚠️ LIMITE HONNÊTE : ce sont des garde-fous au niveau de Python, pas une
prison. Du code natif (extension C, ctypes) ou du code écrit exprès pour les
contourner peut passer à travers. Les LECTURES de fichiers ne sont pas
bloquées. Pour du code auquel tu ne fais pas confiance, il faut un vrai
isolement (conteneur ou machine virtuelle jetable). Bébitre est fait pour
TES projets.
"""

from __future__ import annotations

import builtins
import io
import os
import shutil
import socket
import subprocess


class BloqueParBebitre(PermissionError):
    """Levée quand un garde-fou refuse une action. Ce n'est PAS un plantage
    du code attaqué : c'est Bébitre qui a dit non."""


# Ce que le travailleur est en train d'essayer (mis à jour avant chaque appel).
etat = {"fonction": "(chargement)", "args": (), "ligne": None}

_noter = None          # fonction(genre, api, detail, teinte) fournie par le travailleur
_racines: list[str] = []
ACTIFS: list[str] = []  # garde-fous réellement posés (pour le rapport)


def _texte(x) -> str:
    try:
        if isinstance(x, bytes):
            return x.decode("utf-8", "replace")
        if isinstance(x, (list, tuple)):
            return " ".join(_texte(i) for i in x)
        return str(x)
    except Exception:
        return "<?>"


def _teinte(detail: str) -> bool:
    """Vrai si une entrée envoyée par l'araignée se retrouve dans `detail`."""
    for a in etat.get("args", ()):
        if isinstance(a, bytes):
            a = a.decode("utf-8", "replace")
        if isinstance(a, str) and len(a) >= 3 and a in detail:
            return True
    return False


def _signaler(genre: str, api: str, detail: str) -> None:
    if _noter:
        try:
            _noter(genre, api, detail[:300], _teinte(detail))
        except Exception:
            pass


def _permis(chemin) -> bool:
    """Vrai si `chemin` est dans le bac à sable (ou est le périphérique nul)."""
    try:
        if isinstance(chemin, int):
            return True  # descripteur déjà ouvert
        brut = os.fspath(chemin)
        if isinstance(brut, bytes):
            brut = brut.decode("utf-8", "replace")
        if brut in (os.devnull, "/dev/null", "nul", "NUL"):
            return True
        reel = os.path.realpath(brut)
        for racine in _racines:
            try:
                if os.path.commonpath([reel, racine]) == racine:
                    return True
            except ValueError:
                continue
        return False
    except Exception:
        return False


# --------------------------------------------------------------------------
# 1. Commandes neutralisées
# --------------------------------------------------------------------------
class _FauxProcessus:
    """Remplace subprocess.Popen : ne lance rien, fait semblant que ça a marché."""

    def __init__(self, args=None, *a, **k):
        self.args = args
        self.returncode = 0
        self.pid = 0
        texte = bool(k.get("text") or k.get("universal_newlines")
                     or k.get("encoding") or k.get("errors"))
        self._vide = "" if texte else b""
        flux = io.StringIO if texte else io.BytesIO
        self.stdin = flux() if k.get("stdin") == subprocess.PIPE else None
        self.stdout = flux() if k.get("stdout") == subprocess.PIPE else None
        self.stderr = flux() if k.get("stderr") == subprocess.PIPE else None
        shell = " (shell=True)" if k.get("shell") else ""
        _signaler("commande", "subprocess" + shell, _texte(args))

    def communicate(self, input=None, timeout=None):
        return (self._vide if self.stdout is not None else None,
                self._vide if self.stderr is not None else None)

    def wait(self, timeout=None):
        return 0

    def poll(self):
        return 0

    def kill(self):
        pass

    terminate = kill
    send_signal = lambda self, sig: None  # noqa: E731

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _faux_system(commande):
    _signaler("commande", "os.system", _texte(commande))
    return 0


def _faux_popen(commande, *a, **k):
    _signaler("commande", "os.popen", _texte(commande))
    return io.StringIO("")


def _refus_commande(api):
    def refus(*a, **k):
        _signaler("commande", api, _texte(a[:2]))
        raise BloqueParBebitre(f"{api} neutralisé par Bébitre (bac à sable)")
    return refus


def _poser_commandes() -> None:
    os.system = _faux_system
    os.popen = _faux_popen
    subprocess.Popen = _FauxProcessus
    for nom in dir(os):
        if nom.startswith(("exec", "spawn", "posix_spawn")) or nom in ("fork", "forkpty", "startfile"):
            if callable(getattr(os, nom, None)):
                setattr(os, nom, _refus_commande("os." + nom))
    try:
        import pty
        pty.spawn = _refus_commande("pty.spawn")
    except Exception:
        pass
    ACTIFS.append("commandes neutralisées (un témoin note ce qui aurait été lancé)")


# --------------------------------------------------------------------------
# 2. Pas de réseau
# --------------------------------------------------------------------------
def _poser_reseau() -> None:
    vrai_socket = socket.socket

    class SocketBloque(vrai_socket):
        def _non(self, quoi, adresse=None):
            _signaler("reseau", quoi, _texte(adresse))
            raise BloqueParBebitre("réseau bloqué par Bébitre (bac à sable)")

        def connect(self, adresse):
            self._non("connect", adresse)

        def connect_ex(self, adresse):
            self._non("connect", adresse)

        def bind(self, adresse):
            self._non("bind (écoute)", adresse)

        def sendto(self, *a):
            self._non("sendto", a[-1] if a else None)

    def pas_de_dns(hote, *a, **k):
        _signaler("reseau", "résolution de nom", _texte(hote))
        raise socket.gaierror("résolution de nom bloquée par Bébitre (bac à sable)")

    socket.socket = SocketBloque
    socket.getaddrinfo = pas_de_dns
    socket.gethostbyname = pas_de_dns
    socket.gethostbyname_ex = pas_de_dns
    ACTIFS.append("réseau bloqué (connexions, écoute, résolution de noms)")


# --------------------------------------------------------------------------
# 3. Pas d'écriture hors du bac
# --------------------------------------------------------------------------
def _poser_fichiers() -> None:
    vrai_open = builtins.open
    vrai_os_open = os.open

    def open_garde(file, mode="r", *a, **k):
        if (not isinstance(file, int)) and any(c in str(mode) for c in "wax+") and not _permis(file):
            _signaler("fichier", "open (écriture)", _texte(file))
            raise BloqueParBebitre("écriture hors du bac à sable refusée par Bébitre")
        return vrai_open(file, mode, *a, **k)

    ecriture = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

    def os_open_garde(path, flags, *a, **k):
        if (flags & ecriture) and k.get("dir_fd") is None and not _permis(path):
            _signaler("fichier", "os.open (écriture)", _texte(path))
            raise BloqueParBebitre("écriture hors du bac à sable refusée par Bébitre")
        return vrai_os_open(path, flags, *a, **k)

    builtins.open = open_garde
    io.open = open_garde
    os.open = os_open_garde

    def garder(module, nom, positions=(0,)):
        vrai = getattr(module, nom, None)
        if not callable(vrai):
            return

        def garde(*a, **k):
            if k.get("dir_fd") is None and k.get("src_dir_fd") is None and k.get("dst_dir_fd") is None:
                for i in positions:
                    if i < len(a) and not _permis(a[i]):
                        _signaler("fichier", f"{module.__name__}.{nom}", _texte(a[i]))
                        raise BloqueParBebitre(
                            f"{nom} hors du bac à sable refusé par Bébitre")
            return vrai(*a, **k)

        setattr(module, nom, garde)

    for nom in ("remove", "unlink", "rmdir", "removedirs", "truncate", "chmod", "chown",
                "mkdir", "makedirs", "mkfifo", "mknod", "utime"):
        garder(os, nom)
    for nom in ("rename", "renames", "replace", "symlink", "link"):
        garder(os, nom, positions=(0, 1))
    garder(shutil, "rmtree")
    for nom in ("move", "copy", "copy2", "copyfile", "copytree"):
        garder(shutil, nom, positions=(1,))
    garder(shutil, "move", positions=(0, 1))
    ACTIFS.append("écritures et effacements hors du bac refusés (niveau Python)")


def installer(racines_permises, noter) -> list[str]:
    """Pose tous les garde-fous. À appeler AVANT de charger le code du projet.
    Retourne la liste de ceux qui sont réellement actifs."""
    global _noter
    _noter = noter
    _racines.clear()
    for r in racines_permises:
        try:
            _racines.append(os.path.realpath(r))
        except Exception:
            pass
    for poser in (_poser_commandes, _poser_reseau, _poser_fichiers):
        try:
            poser()
        except Exception as e:  # un garde-fou qui ne se pose pas : on le DIT
            ACTIFS.append(f"⚠️ garde-fou NON posé ({poser.__name__}) : {e}")
    return list(ACTIFS)
