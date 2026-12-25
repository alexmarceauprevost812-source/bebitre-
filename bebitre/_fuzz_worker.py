"""
Bébitre — Travailleur de fuzzing (isolé).  🕷️

Ce fichier n'est PAS lancé directement. L'étape 3 le démarre dans un
sous-processus isolé (python -I) pour chaque fichier Python à attaquer.
Si le code cible plante, gèle ou mange toute la mémoire, c'est le
sous-processus qui tombe, pas Bébitre.

Il fait trois choses pour chaque fonction publique :
  1. DÉCOUVERTE  — bombarde la fonction d'entrées méchantes au hasard.
  2. ACHARNEMENT — dès qu'une entrée casse, l'araignée met le poids dessus :
     elle mute autour de l'entrée fautive pour trouver pire, et réduit
     l'entrée au plus petit cas qui casse encore (pour pointer la vraie ligne).
  3. RÉSISTANCE  — envoie des entrées de plus en plus grosses et mesure le
     temps : si ça explose, c'est un risque de blocage (déni de service).

Chaque trouvaille est écrite en JSON (une par ligne), vidée aussitôt pour ne
rien perdre si le processus se fait tuer.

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
import time
import traceback


def poser_limites(memoire_mo: int = 1536, cpu_s: int = 240) -> None:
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
            _, dur = resource.getrlimit(res)
            nouveau = val if (dur == resource.RLIM_INFINITY or val < dur) else dur
            resource.setrlimit(res, (nouveau, dur))
        except (ValueError, OSError):
            pass


class _Gel(Exception):
    pass


def _sur_alarme(signum, frame):
    raise _Gel()


def _alarme(secondes: int) -> None:
    if hasattr(signal, "SIGALRM"):
        signal.alarm(max(0, secondes))


# -- Munitions ----------------------------------------------------------------
def pool_entrees() -> list:
    grande = "A" * 20000
    a = []
    a.append(a)  # liste qui se contient elle-même (piège la récursion)
    return [
        None, True, False,
        0, 1, -1, 2, -2, 10 ** 9, 2 ** 63, -(2 ** 63), 10 ** 30,
        0.0, -0.0, 1.5, float("nan"), float("inf"), float("-inf"),
        "", " ", "\n", "\t", "0", "-1", "abc", grande,
        "💥" * 500, "é" * 1000, "\x00", "\x00\x01\x02",
        "../../../../etc/passwd", "..\\..\\windows\\system32",
        "'; DROP TABLE users;--", "<script>alert(1)</script>",
        "%s%s%s%s%n", "{0}{1}{2}", "${jndi:ldap://x}",
        "-", "--", "/", "\\",
        b"", b"\x00\x01", b"A" * 10000,
        [], {}, (), set(), [1, 2, 3], {"a": 1}, [None] * 1000,
        [[[[[[[[[[1]]]]]]]]]], {"c": {"c": {"c": "profond"}}}, a,
    ]


def generer_appels(n_params: int, nb_essais: int, rng: random.Random) -> list[tuple]:
    pool = pool_entrees()
    if n_params == 0:
        return [()]
    appels = [tuple(None for _ in range(n_params)), tuple("" for _ in range(n_params))]
    for _ in range(nb_essais):
        appels.append(tuple(rng.choice(pool) for _ in range(n_params)))
    return appels


def _nb_params(fonction) -> tuple[int, bool]:
    try:
        sig = inspect.signature(fonction)
    except (ValueError, TypeError):
        return (1, False)
    n = 0
    var = False
    for p in sig.parameters.values():
        if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
            var = True
            continue
        if p.kind == p.KEYWORD_ONLY:
            continue
        n += 1
    return (n, var)


# -- Classement ---------------------------------------------------------------
ERREURS_CONTROLEES = (ValueError, TypeError, KeyError, NotImplementedError, AssertionError)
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
        return None
    return ("crash", f"{type(exc).__name__}: {exc}")


def ligne_exacte(fichier_cible: str) -> int | None:
    """Trouve, dans la trace actuelle, la DERNIÈRE ligne du fichier cible.
    C'est la vraie ligne où ça a cassé, pas juste le début de la fonction."""
    tb = sys.exc_info()[2]
    cible = os.path.realpath(fichier_cible)
    trouve = None
    while tb is not None:
        nomf = tb.tb_frame.f_code.co_filename
        try:
            if os.path.realpath(nomf) == cible:
                trouve = tb.tb_lineno
        except OSError:
            pass
        tb = tb.tb_next
    return trouve


def _apercu(valeur) -> str:
    try:
        r = repr(valeur)
    except Exception:
        r = "<non affichable>"
    return r if len(r) <= 80 else r[:77] + "…"


# -- Mutation (pour l'acharnement) --------------------------------------------
def muter(valeur, rng: random.Random):
    pool = pool_entrees()
    if isinstance(valeur, str):
        choix = rng.randint(0, 4)
        if choix == 0:
            return valeur * 2
        if choix == 1:
            return valeur + rng.choice(["\x00", "💥", "../", "'", "%n"])
        if choix == 2:
            return valeur[: max(0, len(valeur) // 2)]
        if choix == 3:
            return valeur.encode("utf-8", "surrogatepass") if valeur else b"\x00"
        return rng.choice(pool)
    if isinstance(valeur, bool):
        return not valeur
    if isinstance(valeur, int):
        return rng.choice([valeur + 1, valeur - 1, valeur * 2, -valeur, valeur * 10 ** 6, 2 ** 63])
    if isinstance(valeur, float):
        return rng.choice([valeur * 2, -valeur, float("inf"), float("nan")])
    if isinstance(valeur, list):
        return valeur * 2 + [rng.choice(pool)] if valeur else [rng.choice(pool)]
    return rng.choice(pool)


def muter_args(args: tuple, rng: random.Random) -> tuple:
    if not args:
        return args
    args = list(args)
    i = rng.randrange(len(args))
    args[i] = muter(args[i], rng)
    return tuple(args)


def reduire(fonction, args: tuple, timeout: int) -> tuple:
    """Rapetisse l'entrée fautive tout en gardant un plantage (cas minimal)."""
    def casse(a):
        _alarme(timeout)
        try:
            fonction(*a)
            return False
        except BaseException as e:  # noqa: BLE001
            return classer(e) is not None
        finally:
            _alarme(0)

    change = True
    tours = 0
    while change and tours < 40:
        change = False
        tours += 1
        for i, v in enumerate(args):
            candidat = None
            if isinstance(v, str) and len(v) > 1:
                candidat = v[: len(v) // 2]
            elif isinstance(v, (list, tuple)) and len(v) > 1:
                candidat = type(v)(list(v)[: len(v) // 2])
            elif isinstance(v, int) and v not in (0, 1, -1):
                candidat = v // 2
            if candidat is None:
                continue
            essai = tuple(candidat if j == i else x for j, x in enumerate(args))
            try:
                if casse(essai):
                    args = essai
                    change = True
            except Exception:
                pass
    return args


def main() -> int:
    if len(sys.argv) < 5:
        return 2
    fichier_resultats, fichier_cible, racine_bac, config_json = sys.argv[1:5]
    cfg = json.loads(config_json)
    nb_essais = int(cfg.get("nb_essais", 50))
    timeout = max(1, int(math.ceil(cfg.get("timeout", 5))))
    graine = int(cfg.get("graine", 1994))
    escalade_max = float(cfg.get("escalade", 25))      # secondes max d'acharnement / faille
    faire_stress = bool(cfg.get("stress", True))
    budget_fichier = float(cfg.get("budget_fichier", 90))

    debut = time.time()
    poser_limites()
    os.chdir(racine_bac)
    sys.path.insert(0, os.path.dirname(fichier_cible))
    sys.path.insert(0, racine_bac)

    sortie = open(fichier_resultats, "a", encoding="utf-8")

    def ecrire(d: dict) -> None:
        sortie.write(json.dumps(d, ensure_ascii=False) + "\n")
        sortie.flush()
        os.fsync(sortie.fileno())

    def temps_restant() -> float:
        return budget_fichier - (time.time() - debut)

    if hasattr(signal, "SIGALRM"):
        signal.signal(signal.SIGALRM, _sur_alarme)

    # -- Importer le module --------------------------------------------------
    nom_mod = "cible_" + str(abs(hash(fichier_cible)))
    try:
        spec = importlib.util.spec_from_file_location(nom_mod, fichier_cible)
        module = importlib.util.module_from_spec(spec)
        _alarme(timeout * 3)
        spec.loader.exec_module(module)
        _alarme(0)
    except _Gel:
        ecrire({"fonction": "(chargement)", "type": "gel",
                "detail": "Le fichier gèle juste en se chargeant.", "entree": ""})
        return 0
    except ERREURS_CONTROLEES:
        return 0
    except BaseException as e:
        nom = type(e).__name__
        genre = "non_testable" if nom in ("ImportError", "ModuleNotFoundError") else "crash"
        ecrire({"fonction": "(chargement)", "type": genre,
                "detail": f"{nom}: {e}", "entree": "", "ligne": ligne_exacte(fichier_cible)})
        return 0

    fonctions = []
    for nom, obj in vars(module).items():
        if nom.startswith("_"):
            continue
        if inspect.isfunction(obj) and getattr(obj, "__module__", None) == nom_mod:
            fonctions.append((nom, obj))

    rng = random.Random(graine)

    # On prépare les infos de chaque fonction une seule fois.
    infos = []
    for nom, fonction in fonctions:
        try:
            ligne_def = inspect.getsourcelines(fonction)[1]
        except (OSError, TypeError):
            ligne_def = None
        n_params, _ = _nb_params(fonction)
        infos.append((nom, fonction, ligne_def, n_params))

    # Entrées qui ont cassé, par fonction (pour l'acharnement ensuite).
    seeds_par_fonction: dict[str, tuple] = {}

    # ===== PHASE 1 : DÉCOUVERTE sur TOUTES les fonctions d'abord =============
    # (une passe rapide partout avant de s'acharner, pour ne rien manquer)
    for nom, fonction, ligne_def, n_params in infos:
        if temps_restant() <= 2:
            break
        dejas: set[str] = set()
        graines_crash: list[tuple] = []
        for args in generer_appels(n_params, nb_essais, rng):
            if temps_restant() <= 2:
                break
            _alarme(timeout)
            try:
                fonction(*args)
            except BaseException as e:  # noqa: BLE001
                verdict = classer(e)
                if verdict is not None:
                    genre, detail = verdict
                    lx = ligne_exacte(fichier_cible) or ligne_def
                    cle = f"{genre}:{detail.split(':')[0]}"
                    graines_crash.append(args)
                    if cle not in dejas:
                        dejas.add(cle)
                        ecrire({
                            "fonction": nom, "type": genre, "detail": detail,
                            "entree": " , ".join(_apercu(a) for a in args),
                            "ligne": lx,
                            "trace": traceback.format_exc()[-400:] if genre == "crash" else "",
                        })
            finally:
                _alarme(0)
        if graines_crash:
            seeds_par_fonction[nom] = (fonction, ligne_def, graines_crash)

    # ===== PHASE 2 : ACHARNEMENT (budget partagé entre les failles) ==========
    if seeds_par_fonction and temps_restant() > 3:
        # On garde ~40 % du temps restant pour la résistance.
        reserve = temps_restant() * (0.6 if faire_stress else 0.95)
        par_faille = min(escalade_max, max(2.0, reserve / len(seeds_par_fonction)))
        for nom, (fonction, ligne_def, graines_crash) in seeds_par_fonction.items():
            if temps_restant() <= 3:
                break
            fin = time.time() + min(par_faille, temps_restant() - 2)
            variantes = set()
            gel_trouve = False
            try:
                minimal = reduire(fonction, graines_crash[0], timeout)
            except Exception:
                minimal = graines_crash[0]
            seeds = list(graines_crash)
            while time.time() < fin:
                args = muter_args(rng.choice(seeds), rng)
                _alarme(timeout)
                try:
                    fonction(*args)
                except BaseException as e:  # noqa: BLE001
                    verdict = classer(e)
                    if verdict is not None:
                        genre, detail = verdict
                        if genre == "gel":
                            gel_trouve = True
                        variantes.add(detail.split(":")[0])
                        seeds.append(args)
                finally:
                    _alarme(0)
            ecrire({
                "fonction": nom, "type": "acharnement",
                "detail": (f"En s'acharnant, l'araignée a trouvé {len(variantes)} "
                           f"sorte(s) d'erreur autour de cette fonction"
                           + (" (dont un GEL)" if gel_trouve else "") + "."),
                "entree_minimale": " , ".join(_apercu(a) for a in minimal),
                "ligne": ligne_def,
                "gel": gel_trouve,
            })

    # ===== PHASE 3 : RÉSISTANCE sur toutes les fonctions =====================
    if faire_stress:
        for nom, fonction, ligne_def, n_params in infos:
            if temps_restant() <= 3 or n_params < 1:
                continue
            temps_par_taille = {}
            creve = False
            for taille in (1000, 10000, 100000, 1000000):
                if temps_restant() <= 3:
                    break
                args = ("A" * taille,) + tuple(1 for _ in range(n_params - 1))
                _alarme(timeout)
                t0 = time.time()
                try:
                    fonction(*args)
                    temps_par_taille[taille] = time.time() - t0
                except _Gel:
                    creve = True
                    temps_par_taille[taille] = float(timeout)
                    break
                except MemoryError:
                    creve = True
                    temps_par_taille[taille] = -1
                    break
                except BaseException:
                    break
                finally:
                    _alarme(0)
            tailles = sorted(temps_par_taille)
            explose = any(
                temps_par_taille[tailles[i - 1]] > 0
                and temps_par_taille[tailles[i]] > max(0.01, temps_par_taille[tailles[i - 1]]) * 20
                for i in range(1, len(tailles))
            )
            if creve or explose:
                ecrire({
                    "fonction": nom, "type": "resistance",
                    "detail": ("La fonction s'écroule sous une grosse entrée "
                               + ("(mémoire/gel)" if creve else "(le temps explose quand l'entrée grossit)")
                               + " — risque de blocage si quelqu'un l'inonde."),
                    "ligne": ligne_def,
                    "mesures": {str(k): round(v, 3) for k, v in temps_par_taille.items()},
                })

    sortie.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
