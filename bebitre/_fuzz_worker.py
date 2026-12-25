"""
Bébitre — Travailleur de fuzzing (isolé, multiplateforme).  🕷️

Ce fichier n'est PAS lancé directement. L'étape 3 le démarre dans des
sous-processus isolés (python -I).

Pourquoi deux modes ? Pour détecter les GELS partout, Windows compris.
Sous Windows, signal.SIGALRM n'existe pas : impossible de couper un appel
qui fige depuis l'intérieur. La solution qui marche partout : le PARENT
attaque une fonction à la fois, dans son propre sous-processus, et le coupe
s'il dépasse le délai. Avant chaque appel, le travailleur écrit un
« battement de cœur » (quelle fonction, quelle entrée) ; si le parent doit
couper, il lit ce battement pour savoir exactement ce qui figeait.

Modes :
  --lister            : importe le fichier, écrit les limites actives et la
                        liste des fonctions publiques.
  --fonction:<nom>    : attaque UNE fonction (découverte, acharnement,
                        résistance) et écrit ses trouvailles.

Protocole (arguments) :
    worker.py  <resultats>  <cible>  <bac>  <config_json>  <battement>  <mode>
"""

from __future__ import annotations

import importlib.util
import inspect
import json
import os
import random
import signal
import sys
import time
import traceback


# Le vrai open(), gardé AVANT la pose des garde-fous : le travailleur écrit ses
# résultats et son battement de cœur hors du bac à sable, et il en a le droit.
OPEN_VRAI = open

A_ALARME = hasattr(signal, "SIGALRM") and not os.environ.get("BEBITRE_SANS_ALARME")
try:
    import resource as _resource
    A_RESOURCE = True
except ImportError:
    _resource = None
    A_RESOURCE = False


class _Gel(Exception):
    """Levée par l'alarme quand un appel dépasse le délai (Linux seulement)."""


def _sur_alarme(signum, frame):
    raise _Gel()


def _alarme(secondes: int) -> None:
    if A_ALARME:
        signal.alarm(max(0, int(secondes)))


def poser_limites(memoire_mo: int = 1536) -> None:
    if not A_RESOURCE:
        return
    octets = memoire_mo * 1024 * 1024
    for res, val in (
        (getattr(_resource, "RLIMIT_AS", None), octets),
        (getattr(_resource, "RLIMIT_FSIZE", None), 50 * 1024 * 1024),
    ):
        if res is None:
            continue
        try:
            _, dur = _resource.getrlimit(res)
            nouveau = val if (dur == _resource.RLIM_INFINITY or val < dur) else dur
            _resource.setrlimit(res, (nouveau, dur))
        except (ValueError, OSError):
            pass


# -- Munitions ----------------------------------------------------------------
def pool_entrees() -> list:
    grande = "A" * 20000
    a = []
    a.append(a)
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


def nb_params(fonction) -> int:
    try:
        sig = inspect.signature(fonction)
    except (ValueError, TypeError):
        return 1
    n = 0
    for p in sig.parameters.values():
        if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD, p.KEYWORD_ONLY):
            continue
        n += 1
    return n


def generer_appels(n: int, nb_essais: int, rng: random.Random) -> list[tuple]:
    pool = pool_entrees()
    if n == 0:
        return [()]
    # Entrées de base GARANTIES (pas laissées au hasard) : vide, zéro, un, négatif…
    appels = [
        tuple(None for _ in range(n)), tuple("" for _ in range(n)),
        tuple(0 for _ in range(n)), tuple(1 for _ in range(n)),
        tuple(-1 for _ in range(n)), tuple([] for _ in range(n)),
    ]
    if n >= 2:
        appels.append((1,) + tuple(0 for _ in range(n - 1)))   # ex. division par zéro
        appels.append(("abc",) + tuple(0 for _ in range(n - 1)))
    for _ in range(nb_essais):
        appels.append(tuple(rng.choice(pool) for _ in range(n)))
    return appels


# -- Classement ---------------------------------------------------------------
ERREURS_CONTROLEES = (ValueError, TypeError, KeyError, NotImplementedError, AssertionError)
ERREURS_CRASH = (
    IndexError, AttributeError, ZeroDivisionError, OverflowError,
    RecursionError, MemoryError, UnicodeError, SystemError, OSError, BufferError,
)


def classer(exc: BaseException):
    # Un garde-fou de Bébitre a dit non, le code a demandé à sortir, ou il
    # attendait une saisie au clavier : ce ne sont pas des plantages.
    if type(exc).__name__ == "BloqueParBebitre" or isinstance(exc, (SystemExit, EOFError)):
        return None
    if isinstance(exc, ERREURS_CRASH):
        return ("crash", f"{type(exc).__name__}: {exc}")
    if isinstance(exc, ERREURS_CONTROLEES):
        return None
    return ("crash", f"{type(exc).__name__}: {exc}")


def ligne_exacte(fichier_cible: str):
    tb = sys.exc_info()[2]
    cible = os.path.realpath(fichier_cible)
    trouve = None
    while tb is not None:
        try:
            if os.path.realpath(tb.tb_frame.f_code.co_filename) == cible:
                trouve = tb.tb_lineno
        except OSError:
            pass
        tb = tb.tb_next
    return trouve


def apercu(valeur) -> str:
    try:
        r = repr(valeur)
    except Exception:
        r = "<non affichable>"
    return r if len(r) <= 80 else r[:77] + "…"


def muter(valeur, rng):
    pool = pool_entrees()
    if isinstance(valeur, str):
        c = rng.randint(0, 4)
        if c == 0:
            return valeur * 2
        if c == 1:
            return valeur + rng.choice(["\x00", "💥", "../", "'", "%n"])
        if c == 2:
            return valeur[: max(0, len(valeur) // 2)]
        if c == 3:
            return valeur.encode("utf-8", "surrogatepass") if valeur else b"\x00"
        return rng.choice(pool)
    if isinstance(valeur, bool):
        return not valeur
    if isinstance(valeur, int):
        return rng.choice([valeur + 1, valeur - 1, valeur * 2, -valeur, valeur * 10 ** 6])
    if isinstance(valeur, float):
        return rng.choice([valeur * 2, -valeur, float("inf"), float("nan")])
    if isinstance(valeur, list):
        return valeur * 2 + [rng.choice(pool)] if valeur else [rng.choice(pool)]
    return rng.choice(pool)


def muter_args(args, rng):
    if not args:
        return args
    args = list(args)
    i = rng.randrange(len(args))
    args[i] = muter(args[i], rng)
    return tuple(args)


def reduire(fonction, args):
    """Rapetisse l'entrée fautive tout en gardant un plantage (cas minimal)."""
    def casse(a):
        try:
            fonction(*a)
            return False
        except BaseException as e:  # noqa: BLE001
            return classer(e) is not None

    change, tours = True, 0
    while change and tours < 30:
        change, tours = False, tours + 1
        for i, v in enumerate(args):
            cand = None
            if isinstance(v, str) and len(v) > 1:
                cand = v[: len(v) // 2]
            elif isinstance(v, (list, tuple)) and len(v) > 1:
                cand = type(v)(list(v)[: len(v) // 2])
            elif isinstance(v, int) and v not in (0, 1, -1):
                cand = v // 2
            if cand is None:
                continue
            essai = tuple(cand if j == i else x for j, x in enumerate(args))
            try:
                if casse(essai):
                    args, change = essai, True
            except Exception:
                pass
    return args


def importer(fichier_cible):
    nom_mod = "cible_" + str(abs(hash(fichier_cible)))
    spec = importlib.util.spec_from_file_location(nom_mod, fichier_cible)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, nom_mod


def main() -> int:
    if len(sys.argv) < 7:
        return 2
    f_res, f_cible, bac, config_json, f_battement, mode = sys.argv[1:7]
    cfg = json.loads(config_json)
    nb_essais = int(cfg.get("nb_essais", 50))
    graine = int(cfg.get("graine", 1994))
    escalade = float(cfg.get("escalade", 20))
    faire_stress = bool(cfg.get("stress", True))
    timeout = max(1, int(cfg.get("timeout", 5)))

    if A_ALARME:
        signal.signal(signal.SIGALRM, _sur_alarme)

    poser_limites()
    sys.dont_write_bytecode = True

    out = OPEN_VRAI(f_res, "a", encoding="utf-8")

    def ecrire(d):
        out.write(json.dumps(d, ensure_ascii=False) + "\n")
        out.flush()
        os.fsync(out.fileno())

    # --- Garde-fous du bac à sable, posés AVANT de charger le code du projet ---
    garde = None
    garde_fous_actifs = ["⚠️ AUCUN garde-fou posé"]
    temoins_vus = set()
    cible_reelle = os.path.realpath(f_cible)

    def noter(genre, api, detail, teinte):
        # Le témoin : ce qui AURAIT été fait si Bébitre n'avait pas dit non.
        fonction_c = garde.etat.get("fonction", "?") if garde else "?"
        cle = (fonction_c, genre, api, teinte)
        if cle in temoins_vus:
            return
        temoins_vus.add(cle)
        # La ligne exacte du code du projet qui a tenté l'action.
        ligne_t, cadre = None, sys._getframe(1)
        while cadre is not None:
            try:
                if os.path.realpath(cadre.f_code.co_filename) == cible_reelle:
                    ligne_t = cadre.f_lineno
                    break
            except OSError:
                pass
            cadre = cadre.f_back
        ecrire({"type": "temoin", "fonction": fonction_c, "genre": genre, "api": api,
                "detail": detail, "teinte": bool(teinte),
                "entree": " , ".join(apercu(a) for a in garde.etat.get("args", ())),
                "ligne": ligne_t or garde.etat.get("ligne")})

    try:
        ici = os.path.dirname(os.path.abspath(__file__))
        sys.path.insert(0, ici)
        import _garde_fous as garde
        sys.path.remove(ici)
        garde_fous_actifs = garde.installer([os.path.dirname(os.path.abspath(bac))], noter)
    except Exception as e:
        garde = None
        garde_fous_actifs = [f"⚠️ garde-fous NON posés : {type(e).__name__}: {e}"]

    os.chdir(bac)
    sys.path.insert(0, os.path.dirname(f_cible))
    sys.path.insert(0, bac)

    def battre(fonction, phase, entree, ligne, args=()):
        # Battement de cœur : ce qu'on est en train d'essayer, AVANT l'appel.
        if garde:
            garde.etat.update({"fonction": fonction, "args": args, "ligne": ligne})
        try:
            with OPEN_VRAI(f_battement, "w", encoding="utf-8") as b:
                json.dump({"fonction": fonction, "phase": phase,
                           "entree": entree, "ligne": ligne}, b, ensure_ascii=False)
                b.flush()
                os.fsync(b.fileno())
        except OSError:
            pass

    def calmer():
        try:
            with OPEN_VRAI(f_battement, "w", encoding="utf-8") as b:
                b.write("{}")
        except OSError:
            pass

    # ===== MODE LISTER =======================================================
    if mode == "--lister":
        ecrire({"type": "limites", "alarm": A_ALARME, "resource": A_RESOURCE,
                "garde_fous": garde_fous_actifs})
        try:
            module, nom_mod = importer(f_cible)
        except ERREURS_CONTROLEES:
            return 0
        except BaseException as e:
            nom = type(e).__name__
            if nom == "BloqueParBebitre":
                # Le fichier a besoin, dès son chargement, d'une action que le bac
                # à sable refuse (réseau, commande, écriture ailleurs) : on ne peut
                # pas l'attaquer, et on le dit — ce n'est pas un plantage.
                ecrire({"fonction": "(chargement)", "type": "non_testable",
                        "detail": f"le chargement demande une action bloquée par le bac à sable : {e}",
                        "entree": ""})
                return 0
            genre = "non_testable" if nom in ("ImportError", "ModuleNotFoundError") else "crash"
            ecrire({"fonction": "(chargement)", "type": genre,
                    "detail": f"{nom}: {e}", "entree": "", "ligne": ligne_exacte(f_cible)})
            return 0
        liste = []
        for nom, obj in vars(module).items():
            if nom.startswith("_"):
                continue
            if inspect.isfunction(obj) and getattr(obj, "__module__", None) == nom_mod:
                try:
                    ligne = inspect.getsourcelines(obj)[1]
                except (OSError, TypeError):
                    ligne = None
                liste.append({"nom": nom, "ligne": ligne, "n": nb_params(obj)})
        ecrire({"type": "fonctions", "liste": liste})
        return 0

    # ===== MODE FONCTION =====================================================
    nom_cible = mode.split(":", 1)[1] if ":" in mode else ""
    try:
        module, nom_mod = importer(f_cible)
    except BaseException:
        return 0
    fonction = vars(module).get(nom_cible)
    if not (fonction and inspect.isfunction(fonction)):
        return 0
    try:
        ligne_def = inspect.getsourcelines(fonction)[1]
    except (OSError, TypeError):
        ligne_def = None
    n = nb_params(fonction)
    rng = random.Random(graine)

    # --- Découverte ---
    dejas = set()
    graines_crash = []
    for args in generer_appels(n, nb_essais, rng):
        battre(nom_cible, "decouverte", " , ".join(apercu(a) for a in args), ligne_def, args)
        _alarme(timeout)
        try:
            fonction(*args)
        except _Gel:
            if "gel" not in dejas:
                dejas.add("gel")
                ecrire({"fonction": nom_cible, "type": "gel",
                        "detail": "L'appel ne répond plus (délai dépassé).",
                        "entree": " , ".join(apercu(a) for a in args), "ligne": ligne_def})
        except BaseException as e:  # noqa: BLE001
            verdict = classer(e)
            if verdict is not None:
                genre, detail = verdict
                graines_crash.append(args)
                cle = f"{genre}:{detail.split(':')[0]}"
                if cle not in dejas:
                    dejas.add(cle)
                    ecrire({"fonction": nom_cible, "type": genre, "detail": detail,
                            "entree": " , ".join(apercu(a) for a in args),
                            "ligne": ligne_exacte(f_cible) or ligne_def,
                            "trace": traceback.format_exc()[-400:] if genre == "crash" else ""})
        finally:
            _alarme(0)
    calmer()

    # --- Acharnement ---
    if graines_crash:
        fin = time.time() + escalade
        variantes = set()
        try:
            minimal = reduire(fonction, graines_crash[0])
        except Exception:
            minimal = graines_crash[0]
        seeds = list(graines_crash)
        while time.time() < fin:
            args = muter_args(rng.choice(seeds), rng)
            battre(nom_cible, "acharnement", " , ".join(apercu(a) for a in args), ligne_def, args)
            _alarme(timeout)
            try:
                fonction(*args)
            except _Gel:
                variantes.add("gel")
            except BaseException as e:  # noqa: BLE001
                verdict = classer(e)
                if verdict is not None:
                    variantes.add(verdict[1].split(":")[0])
                    seeds.append(args)
            finally:
                _alarme(0)
        calmer()
        ecrire({"fonction": nom_cible, "type": "acharnement",
                "detail": (f"En s'acharnant, l'araignée a trouvé {len(variantes)} "
                           "sorte(s) d'erreur autour de cette fonction."),
                "entree_minimale": " , ".join(apercu(a) for a in minimal),
                "ligne": ligne_def})

    # --- Résistance ---
    if faire_stress and n >= 1:
        temps = {}
        for taille in (1000, 10000, 100000, 1000000):
            args = ("A" * taille,) + tuple(1 for _ in range(n - 1))
            battre(nom_cible, "resistance", f"chaîne de {taille} caractères", ligne_def, args)
            _alarme(timeout)
            t0 = time.time()
            try:
                fonction(*args)
                temps[taille] = time.time() - t0
            except _Gel:
                temps[taille] = float(timeout)  # trop lent → on arrête là
                break
            except MemoryError:
                temps[taille] = -1
                break
            except BaseException:
                break
            finally:
                _alarme(0)
        calmer()
        tailles = sorted(temps)
        explose = any(
            temps[tailles[i - 1]] > 0 and temps[tailles[i]] > max(0.01, temps[tailles[i - 1]]) * 20
            for i in range(1, len(tailles))
        )
        creve = any(v < 0 for v in temps.values())
        if creve or explose:
            ecrire({"fonction": nom_cible, "type": "resistance",
                    "detail": ("La fonction s'écroule sous une grosse entrée "
                               + ("(mémoire)" if creve else "(le temps explose quand l'entrée grossit)")
                               + " — risque de blocage si quelqu'un l'inonde."),
                    "ligne": ligne_def,
                    "mesures": {str(k): round(v, 3) for k, v in temps.items()}})

    out.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
