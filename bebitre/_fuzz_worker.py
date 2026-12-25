"""
Bébitre — Travailleur de fuzzing (isolé).

Ce fichier n'est PAS lancé directement. L'étape 3 le démarre dans un
sous-processus isolé (python -I) pour chaque fichier Python à attaquer.
Comme ça, si le code cible plante, gèle ou mange toute la mémoire,
c'est le sous-processus qui tombe, pas Bébitre.

Il importe un module, trouve ses fonctions publiques, les bombarde
d'entrées méchantes, et écrit ce qui casse dans un fichier de résultats
(une ligne JSON par trouvaille), vidé après chaque écriture pour ne rien
perdre même si le processus se fait tuer.

Protocole (arguments) :
    worker.py  <fichier_resultats>  <fichier_cible>  <racine_bac>  <config_json>
"""

from __future__ import annotations

import importlib.util
import inspect
import json
import math
import os
import random
import signal
import sys
import traceback


# -- Limites de ressources (Unix) : on évite qu'un bug mange tout le PC -------
def poser_limites(memoire_mo: int = 1024, cpu_s: int = 60) -> None:
    try:
        import resource
    except ImportError:
        return
    octets = memoire_mo * 1024 * 1024
    for res, val in (
        (getattr(resource, "RLIMIT_AS", None), octets),
        (getattr(resource, "RLIMIT_CPU", None), cpu_s),
        (getattr(resource, "RLIMIT_FSIZE", None), 50 * 1024 * 1024),
    ):
        if res is None:
            continue
        try:
            doux, dur = resource.getrlimit(res)
            nouveau = val if (dur == resource.RLIM_INFINITY or val < dur) else dur
            resource.setrlimit(res, (nouveau, dur))
        except (ValueError, OSError):
            pass


# -- Détection de gel : une alarme coupe un appel trop long -------------------
class _Gel(Exception):
    pass


def _sur_alarme(signum, frame):
    raise _Gel()


# -- Fabrique d'entrées méchantes ---------------------------------------------
def pool_entrees() -> list:
    """La boîte à munitions : des valeurs choisies pour faire mal."""
    grande_chaine = "A" * 20000
    return [
        None, True, False,
        0, 1, -1, 2, -2,
        10 ** 9, 2 ** 63, -(2 ** 63), 10 ** 30,
        0.0, -0.0, 1.5, float("nan"), float("inf"), float("-inf"),
        "", " ", "\n", "\t",
        "0", "-1", "abc",
        grande_chaine,
        "💥" * 500, "é" * 1000, "\x00", "\x00\x01\x02",
        "../../../../etc/passwd", "..\\..\\windows\\system32",
        "'; DROP TABLE users;--", "<script>alert(1)</script>",
        "%s%s%s%s%n", "{0}{1}{2}", "${jndi:ldap://x}",
        "-", "--", "/", "\\",
        b"", b"\x00\x01", b"A" * 10000,
        [], {}, (), set(),
        [1, 2, 3], {"a": 1}, [None] * 1000,
        [[[[[[[[[[1]]]]]]]]]],  # imbrication profonde
        {"cle": {"cle": {"cle": "profond"}}},
    ]


def _recursion_bombe():
    """Une liste qui se contient elle-même : piège les parcours récursifs."""
    a = []
    a.append(a)
    return a


def generer_appels(fonction, nb_essais: int, rng: random.Random) -> list[tuple]:
    """Génère des listes d'arguments à essayer pour une fonction."""
    try:
        sig = inspect.signature(fonction)
    except (ValueError, TypeError):
        return [()]

    params = []
    accepte_var = False
    for p in sig.parameters.values():
        if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
            accepte_var = True
            continue
        if p.kind == p.KEYWORD_ONLY:
            continue
        params.append(p)

    n = len(params)
    pool = pool_entrees()
    pool.append(_recursion_bombe())

    appels: list[tuple] = []
    if n == 0:
        return [()] if not accepte_var else [(), (None,), ("A" * 10000,)]

    # Quelques combinaisons de base garanties.
    appels.append(tuple(None for _ in range(n)))
    appels.append(tuple("" for _ in range(n)))
    # Puis des combinaisons aléatoires (reproductibles grâce à la graine).
    for _ in range(nb_essais):
        appels.append(tuple(rng.choice(pool) for _ in range(n)))
    return appels


# -- Classement d'un résultat -------------------------------------------------
# Ces erreurs = la fonction a REFUSÉ proprement une mauvaise entrée (c'est bien).
ERREURS_CONTROLEES = (ValueError, TypeError, KeyError, NotImplementedError, AssertionError)
# Celles-ci = un vrai trou : la fonction n'a pas prévu le coup.
ERREURS_CRASH = (
    IndexError, AttributeError, ZeroDivisionError, OverflowError,
    RecursionError, MemoryError, UnicodeError, SystemError, OSError, BufferError,
)


def classer(exc: BaseException) -> tuple[str, str] | None:
    if isinstance(exc, _Gel):
        return ("gel", "L'appel ne répond plus (dépassement du temps limite).")
    if isinstance(exc, ERREURS_CRASH):
        return ("crash", f"{type(exc).__name__}: {exc}")
    if isinstance(exc, ERREURS_CONTROLEES):
        return None  # rejet propre : pas une faille
    # Toute autre exception inattendue compte comme crash.
    return ("crash", f"{type(exc).__name__}: {exc}")


def _apercu(valeur) -> str:
    try:
        r = repr(valeur)
    except Exception:
        r = "<non affichable>"
    return r if len(r) <= 80 else r[:77] + "…"


def main() -> int:
    if len(sys.argv) < 5:
        return 2
    fichier_resultats, fichier_cible, racine_bac, config_json = sys.argv[1:5]
    cfg = json.loads(config_json)
    nb_essais = int(cfg.get("nb_essais", 50))
    timeout = max(1, int(math.ceil(cfg.get("timeout", 5))))
    graine = int(cfg.get("graine", 1994))

    poser_limites()
    os.chdir(racine_bac)
    # Le projet doit pouvoir importer ses propres modules.
    sys.path.insert(0, os.path.dirname(fichier_cible))
    sys.path.insert(0, racine_bac)

    sortie = open(fichier_resultats, "a", encoding="utf-8")

    def ecrire(d: dict) -> None:
        sortie.write(json.dumps(d, ensure_ascii=False) + "\n")
        sortie.flush()
        os.fsync(sortie.fileno())

    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, _sur_alarme)

    # -- Importer le module (ça exécute déjà son code de haut niveau) ----------
    nom_mod = "cible_" + str(abs(hash(fichier_cible)))
    try:
        spec = importlib.util.spec_from_file_location(nom_mod, fichier_cible)
        module = importlib.util.module_from_spec(spec)
        if hasattr(signal, "SIGALRM"):
            signal.alarm(timeout * 3)
        spec.loader.exec_module(module)
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)
    except _Gel:
        ecrire({"fonction": "(chargement)", "type": "gel",
                "detail": "Le fichier gèle juste en se chargeant.", "entree": ""})
        return 0
    except ERREURS_CONTROLEES:
        return 0  # refus propre au chargement : pas une faille
    except BaseException as e:
        # ImportError, dépendance manquante, etc. : on ne peut pas tester.
        nom = type(e).__name__
        if nom in ("ImportError", "ModuleNotFoundError"):
            ecrire({"fonction": "(chargement)", "type": "non_testable",
                    "detail": f"{nom}: {e}", "entree": ""})
        else:
            ecrire({"fonction": "(chargement)", "type": "crash",
                    "detail": f"{nom}: {e}", "entree": ""})
        return 0

    # -- Trouver les fonctions publiques définies DANS ce fichier --------------
    fonctions = []
    for nom, obj in vars(module).items():
        if nom.startswith("_"):
            continue
        if inspect.isfunction(obj) and getattr(obj, "__module__", None) == nom_mod:
            fonctions.append((nom, obj))

    rng = random.Random(graine)

    for nom, fonction in fonctions:
        try:
            ligne = inspect.getsourcelines(fonction)[1]
        except (OSError, TypeError):
            ligne = None
        dejas: set[str] = set()
        for args in generer_appels(fonction, nb_essais, rng):
            if hasattr(signal, "SIGALRM"):
                signal.alarm(timeout)
            try:
                fonction(*args)
            except BaseException as e:  # noqa: BLE001 — c'est le but du fuzzing
                verdict = classer(e)
                if verdict is not None:
                    genre, detail = verdict
                    # On regroupe par type d'erreur (ex. tous les IndexError ensemble).
                    cle = f"{genre}:{detail.split(':')[0]}"
                    if cle not in dejas:
                        dejas.add(cle)
                        ecrire({
                            "fonction": nom, "type": genre, "detail": detail,
                            "entree": " , ".join(_apercu(a) for a in args),
                            "ligne": ligne,
                            "trace": traceback.format_exc()[-400:] if genre == "crash" else "",
                        })
            finally:
                if hasattr(signal, "SIGALRM"):
                    signal.alarm(0)

    sortie.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
