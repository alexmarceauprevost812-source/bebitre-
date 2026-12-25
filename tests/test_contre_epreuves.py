"""
CONTRE-ÉPREUVES de Bébitre — pas de faux ✅.

Pour chaque détecteur, on vérifie TROIS choses :
  1. le PIÈGE planté est trouvé ;
  2. le JUMEAU PROPRE ne déclenche rien (pas de fausse alerte) ;
  3. le SABOTAGE : on casse exprès le détecteur, et la vérification doit
     ÉCHOUER. Si elle passe encore avec un détecteur cassé, c'est que l'essai
     ne prouvait rien — et ça, c'est un faux ✅.

Lancer :   python tests/test_contre_epreuves.py      (ou : python -m pytest)
Un essai qui ne peut pas tourner sur cette machine est affiché ⏭ SAUTÉ,
jamais ✅.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))

from bebitre import ConfigBebitre, auditer  # noqa: E402
from bebitre import balayage, core, rapport  # noqa: E402
from bebitre.etapes import etape1_secrets as e1  # noqa: E402
from bebitre.etapes import etape2_defenses as e2  # noqa: E402
from bebitre.etapes import etape3_attaques as e3  # noqa: E402
from bebitre.etapes import lecture_c  # noqa: E402

JAMAIS = re.compile(r"(?!)")   # un motif qui ne trouve jamais rien


class Saute(Exception):
    """L'essai ne peut pas tourner ici (ex. pas de git). Affiché ⏭, jamais ✅."""


@contextlib.contextmanager
def casse(objet, nom, valeur):
    """Remplace objet.nom par valeur le temps du bloc (le « sabotage »)."""
    ancien = getattr(objet, nom)
    setattr(objet, nom, valeur)
    try:
        yield
    finally:
        setattr(objet, nom, ancien)


@contextlib.contextmanager
def dossier(fichiers: dict):
    """Crée un dossier temporaire avec ces fichiers {chemin: contenu}."""
    d = tempfile.mkdtemp(prefix="bebitre_essai_")
    try:
        for rel, contenu in fichiers.items():
            p = Path(d) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(contenu, encoding="utf-8")
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


def audit(d, etapes=(1, 2), **kw):
    return auditer(ConfigBebitre(racine=d, etapes=etapes, **kw))


def categories(res) -> list[str]:
    return [t.categorie for t in res.trouvailles if t.gravite != "INFO"]


def contre_epreuve(nom, piege_trouve, sabotage, jumeau_propre=None):
    """Les trois vérifications. `piege_trouve()` et `jumeau_propre()` retournent
    un booléen ; `sabotage()` est un contexte qui casse le détecteur."""
    assert piege_trouve(), f"{nom} : le piège planté n'a PAS été trouvé"
    if jumeau_propre is not None:
        assert jumeau_propre(), f"{nom} : FAUSSE ALERTE sur le jumeau propre"
    with sabotage():
        assert not piege_trouve(), (
            f"{nom} : l'essai passe encore avec le détecteur CASSÉ → il ne prouve rien")


# Fausses clés fabriquées À L'EXÉCUTION (jamais écrites telles quelles dans le dépôt).
FAUX_STRIPE = "sk_" + "live_" + "0123456789abcdefABCDEFghij"
FAUX_GITHUB = "ghp_" + "0123456789abcdefABCDEFghijklmnopqrst"


# ─────────────────────────── ÉTAPE 1 : SECRETS ───────────────────────────
def test_secret_format_fournisseur():
    def trouve():
        with dossier({"config.py": f"A = '{FAUX_STRIPE}'\nB = '{FAUX_GITHUB}'\n"}) as d:
            c = categories(audit(d, (1,)))
        return any("Stripe" in x for x in c) and any("GitHub" in x for x in c)

    def propre():
        with dossier({"config.py": "A = 'sk_live_court'\nrisk-management = 1\n"}) as d:
            return not categories(audit(d, (1,)))

    contre_epreuve("secret au format d'un fournisseur", trouve,
                   lambda: casse(e1, "MOTIFS", []), propre)


def test_secret_affectation():
    def trouve():
        with dossier({"a.py": 'mot_de_passe_bd = "Sup3rM0tDeP4sse!"\n'}) as d:
            return any("secret en dur" in x for x in categories(audit(d, (1,))))

    def propre():
        with dossier({"a.py": 'import os\nmot_de_passe = os.getenv("MDP")\ntitre = "Bonjour le monde"\n'}) as d:
            return not categories(audit(d, (1,)))

    contre_epreuve("mot de passe en dur", trouve,
                   lambda: casse(e1, "MOTS_AFFECTATION", ()), propre)


def test_secret_haute_entropie():
    def trouve():
        with dossier({"a.py": 'x = "a9F3kL2pQ7xZ1mN4bV6cW8yR0tE5uH3jD"\n'}) as d:
            return any("haute entropie" in x for x in categories(audit(d, (1,))))

    def propre():
        # du texte régulier, et une table de caractères (l'alphabet dans l'ordre)
        with dossier({"a.py": 'x = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n'
                              'y = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"\n'}) as d:
            return not categories(audit(d, (1,)))

    contre_epreuve("chaîne à haute entropie", trouve,
                   lambda: casse(e1, "MOTIF_CHAINE", JAMAIS), propre)


def test_fichier_au_nom_sensible():
    def trouve():
        with dossier({".env": "X=1\n", "a.py": "x = 1\n"}) as d:
            return any("Fichier sensible" in x for x in categories(audit(d, (1,))))

    def propre():
        with dossier({"env.md": "X=1\n", "a.py": "x = 1\n"}) as d:
            return not categories(audit(d, (1,)))

    contre_epreuve("fichier au nom sensible (.env)", trouve,
                   lambda: casse(balayage, "NOMS_SENSIBLES", ()), propre)


def test_secret_dans_historique_git():
    if not shutil.which("git"):
        raise Saute("git n'est pas installé sur cette machine")

    def git(d, *args):
        subprocess.run(["git", "-C", d, "-c", "user.name=essai", "-c", "user.email=e@e",
                        "-c", "commit.gpgsign=false", *args],
                       check=True, capture_output=True)

    def trouve():
        with dossier({"cle.py": f"A = '{FAUX_STRIPE}'\n"}) as d:
            git(d, "init", "-q")
            git(d, "add", "-A")
            git(d, "commit", "-q", "-m", "oups")
            Path(d, "cle.py").write_text("A = None\n", encoding="utf-8")   # « effacée »
            git(d, "commit", "-q", "-am", "enleve la cle")
            return any("historique Git" in x for x in categories(audit(d, (1,))))

    contre_epreuve("secret resté dans l'historique Git", trouve,
                   lambda: casse(e1, "_scanner_historique_git", lambda cfg, **k: []))


# ─────────────────────────── ÉTAPE 2 : DÉFENSES ──────────────────────────
PY_DANGEREUX = '''import os, subprocess, pickle, hashlib, requests
def f(x):
    eval(x)
    os.system("echo " + x)
    subprocess.run("ls " + x, shell=True)
    pickle.loads(x)
    hashlib.md5(x).hexdigest()
    requests.get(x, verify=False)
'''
PY_PROPRE = '''import subprocess, json, hashlib, requests
def f(x):
    json.loads(x)
    subprocess.run(["ls", x])
    hashlib.sha256(x).hexdigest()
    requests.get(x)
'''


def test_appels_dangereux_python():
    attendus = ("eval()", "os.system()", "shell=True", "pickle.loads()", "md5", "verify=False")

    def trouve():
        with dossier({"a.py": PY_DANGEREUX}) as d:
            c = " | ".join(categories(audit(d, (2,))))
        return all(a in c for a in attendus)

    def propre():
        with dossier({"a.py": PY_PROPRE}) as d:
            return not categories(audit(d, (2,)))

    contre_epreuve("appels dangereux en Python", trouve,
                   lambda: casse(e2._VisiteurPython, "visit_Call", lambda self, n: None), propre)


def test_sql_assemble():
    def trouve():
        with dossier({"a.py": 'def f(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = " + uid)\n',
                      "b.js": "db.query(`DELETE FROM t WHERE id = ${id}`)\n"}) as d:
            res = audit(d, (2,))
        return sum("SQL assemblé" in x for x in categories(res)) == 2

    def propre():
        # Le cas du terrain : « xclock -update 1 » n'est PAS du SQL.
        with dossier({"endurance-x.sh": "#!/bin/sh\nxclock -update 1 &\napt-get update\n",
                      "a.py": 'def f(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = %s", (uid,))\n'}) as d:
            return not any("SQL" in x for x in categories(audit(d, (2,))))

    contre_epreuve("SQL assemblé à la main", trouve,
                   lambda: casse(e2, "FORME_SQL", JAMAIS), propre)


C_PIEGES = '''#include <string.h>
void f(char *entree, int n, char *cmd) {
    char t[16];
    gets(t);
    strcpy(t, entree);
    sprintf(t, "%s", entree);
    system(cmd);
    memcpy(t, entree, n);
    int fd = open("/tmp/x.log", O_WRONLY | O_CREAT, 0644);
    printf(entree);
    const char *journal = "/tmp/journal.txt";
    strcpy(t, entree); strcpy(t, entree);
}
'''
C_PROPRE = '''#include <string.h>
char *strcpy(char *dst, const char *src);      /* déclaration */
#define COPIE(d, s) strcpy(d, s)
/* ne jamais appeler gets(t) ni system(cmd) */
void f(char *entree, struct pilote *p) {
    char t[16];
    const char *msg = "strcpy(a, b) dans un texte";
    fgets(t, sizeof t, stdin);
    snprintf(t, sizeof t, "%s", entree);
    memcpy(t, entree, sizeof(t));
    int fd = open("donnees.bin", O_RDONLY);
    int g = open(chemin, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    int h = open(fiche, O_WRONLY | O_CREAT | O_EXCL, 0600);   /* O_EXCL refuse déjà un lien */
    int nul = open("/dev/null", O_RDWR);                      /* périphérique : pas concerné */
    memcpy(t, entree, TUILE * 3);                             /* taille faite de constantes */
    p->open(p);
    printf("%s\\n", entree);
}
'''


def test_lecture_du_c():
    attendus = ("gets()", "strcpy() sans borne", "sprintf() sans borne",
                "system() avec une commande construite", "memcpy() sans borne visible",
                "open() en création sans O_EXCL", "chemins fixes dans /tmp",
                "printf() avec un format variable", "(×2 sur la ligne)")

    def trouve():
        with dossier({"noyau.c": C_PIEGES}) as d:
            c = " | ".join(categories(audit(d, (2,))))
        return all(a in c for a in attendus)

    def propre():
        with dossier({"noyau.c": C_PROPRE}) as d:
            return not categories(audit(d, (2,)))

    contre_epreuve("lecture du C par motifs", trouve,
                   lambda: casse(lecture_c, "_APPELS", JAMAIS), propre)


def test_c_jamais_de_feu_vert():
    """Du C propre lu par motifs ne donne JAMAIS un feu vert."""
    def pas_de_feu_vert():
        with dossier({"noyau.c": C_PROPRE}) as d:
            res = audit(d, (1, 2))
        phrase, feu_vert = rapport.verdict(res.trouvailles)
        return (not feu_vert) and "🎉" not in phrase and "PAR MOTIFS" in phrase

    vrai_bilan = rapport.bilan

    def bilan_menteur(t):
        b = vrai_bilan(t)
        b["par_motifs"] = 0
        return b

    contre_epreuve("pas de 🎉 sur du C lu par motifs", pas_de_feu_vert,
                   lambda: casse(rapport, "bilan", bilan_menteur))


def test_c_borne_vue_au_dessus():
    """Leçon de LexCore : un strcpy dont la source est mesurée juste au-dessus
    n'est pas le même risque qu'un strcpy que rien ne borne."""
    protege = '''void f(const char *entree) {
    char dst[64], ligne[64];
    if (strlen(entree) >= sizeof dst) return;
    strcpy(dst, entree);
    while (fgets(ligne, sizeof ligne, stdin)) {
        strcpy(dst, ligne);
    }
}
'''
    nu = "void f(const char *entree) {\n    char dst[64];\n    strcpy(dst, entree);\n}\n"
    jumeaux = ("static char message[400];\nvoid g(void) {\n    char dit[sizeof message];\n"
               "    strcpy(dit, message);\n    strcpy(dit, CORBEILLE);\n}\n")

    def classe_bien():
        with dossier({"a.c": protege}) as d:
            vus = [(t.categorie, t.gravite) for t in audit(d, (2,)).trouvailles if t.gravite != "INFO"]
        with dossier({"a.c": nu}) as d:
            sans = [(t.categorie, t.gravite) for t in audit(d, (2,)).trouvailles if t.gravite != "INFO"]
        with dossier({"a.c": jumeaux}) as d:
            pareil = sorted(t.categorie for t in audit(d, (2,)).trouvailles if t.gravite == "BASSE")
        return (len(vus) == 2 and all("borne est visible" in c and g == "BASSE" for c, g in vus)
                and sans == [("C : strcpy() sans borne", "MOYENNE")]
                and pareil == ["C : strcpy() d'un texte fixe", "C : strcpy() — tampons de même taille"])

    contre_epreuve("C : borne vue juste au-dessus", classe_bien,
                   lambda: casse(lecture_c, "_borne_au_dessus", lambda source, fenetre: False))


# ──────────────────── PAS DE FAUX CALME (morceaux 1, 6, 8) ────────────────
def test_fichier_illisible_saute_et_compte():
    """Un fichier illisible (lien cassé, comme les liens WSL sous Windows) est
    sauté et compté ; il n'arrête jamais l'étape."""
    def ok():
        with dossier({"vrai.py": "import os\ndef f(x):\n    os.system('echo ' + x)\n"}) as d:
            try:
                os.symlink(os.path.join(d, "nulle", "part.bfd"), os.path.join(d, "lien_casse.bfd"))
            except (OSError, NotImplementedError, AttributeError):
                raise Saute("impossible de créer un lien symbolique ici (droits Windows ?)")
            res = audit(d, (1, 2))
        return (res.fiable and res.fichiers_sautes >= 1
                and any("os.system" in x for x in categories(res)))

    def balayage_fragile(cfg):   # l'ancien comportement : ça plante sur le lien
        raise OSError("[WinError 1920] Le fichier n'est pas accessible par le système")

    contre_epreuve("fichier illisible sauté et compté", ok,
                   lambda: casse(balayage, "balayer", balayage_fragile))


def test_dossier_vide_pas_de_faux_calme():
    def ok():
        with dossier({}) as d:
            res = audit(d, (1, 2))
            code = subprocess.run([sys.executable, "-m", "bebitre", d, "--etapes", "1,2",
                                   "--silencieux"], cwd=str(RACINE), capture_output=True).returncode
        phrase, feu_vert = rapport.verdict(res.trouvailles)
        return res.zero_lu and not res.fiable and not feu_vert and code == 3

    contre_epreuve("dossier vide → non fiable, code de sortie 3", ok,
                   lambda: casse(core.ResultatAudit, "fiable", property(lambda self: True)))


def test_code_non_analyse_pas_de_feu_vert():
    def ok():
        with dossier({"noyau.rs": "fn main() {}\n", "lisezmoi.md": "bonjour\n"}) as d:
            res = audit(d, (1, 2))
        phrase, feu_vert = rapport.verdict(res.trouvailles)
        return (not feu_vert) and "🎉" not in phrase and ".rs" in phrase

    contre_epreuve("code non analysé → pas de 🎉", ok,
                   lambda: casse(e2, "EXT_CODE", set()))


def test_feu_vert_quand_merite():
    """À l'inverse : un projet Python propre, tout lu, a droit à son 🎉."""
    with dossier({"a.py": "def f(x):\n    return x + 1\n"}) as d:
        res = audit(d, (1, 2))
    phrase, feu_vert = rapport.verdict(res.trouvailles)
    assert feu_vert and "🎉" in phrase, f"feu vert refusé à tort : {phrase}"


def test_temps_max_donne_un_resultat_partiel():
    fichiers = {f"m{i}.py": 'mot_de_passe = "Sup3rM0tDeP4sse!"\n' for i in range(60)}

    def ok():
        with dossier(fichiers) as d:
            res = audit(d, (1,), budget_etape=0.000001)
        phrase, feu_vert = rapport.verdict(res.trouvailles)
        return res.partiel and not feu_vert and "PARTIEL" in phrase

    contre_epreuve("temps maximum → résultat partiel", ok,
                   lambda: casse(ConfigBebitre, "temps_ecoule", lambda self: False))


def test_exclure_un_dossier():
    fichiers = {"src/a.py": 'mot_de_passe = "Sup3rM0tDeP4sse!"\n',
                "externe/b.py": 'mot_de_passe = "Sup3rM0tDeP4sse!"\n',
                "src/externe/c.py": 'mot_de_passe = "Sup3rM0tDeP4sse!"\n'}

    def ok():
        with dossier(fichiers) as d:
            res = audit(d, (1,), exclure=("externe",))
        vus = sorted(t.fichier.replace("\\", "/") for t in res.trouvailles if t.gravite != "INFO")
        return vus == ["src/a.py"]

    contre_epreuve("--exclure", ok,
                   lambda: casse(ConfigBebitre, "est_exclu", lambda self, rel: False))


def test_arret_en_cours_garde_ce_qui_est_trouve():
    fichiers = {f"m{i:02d}.py": 'mot_de_passe = "Sup3rM0tDeP4sse!"\n' for i in range(30)}

    def ok():
        vus = {"n": 0}

        def progression(message):
            if message.startswith("secrets :"):
                vus["n"] += 1
                if vus["n"] == 11:          # on « coupe » au 11e fichier
                    raise KeyboardInterrupt()

        with dossier(fichiers) as d:
            res = audit(d, (1, 2), sur_fichier=progression)
        gardees = [t for t in res.trouvailles if "secret en dur" in t.categorie]
        return res.arrete and res.partiel and len(gardees) == 10

    contre_epreuve("arrêt en plein milieu → trouvailles gardées", ok,
                   lambda: casse(ConfigBebitre, "tampon", lambda self: []))


# ─────────────────────────── ÉTAPE 3 : ATTAQUES ──────────────────────────
BUGS = '''def dixieme_caractere(texte):
    return texte[9]

def diviser(a, b):
    return a / b

def attendre_zero(n):
    while n != 0:
        n -= 2
    return "fini"

def solide(texte):
    if not isinstance(texte, str) or len(texte) > 100:
        raise ValueError("entrée refusée")
    return texte.upper()
'''


def _fuzz(d, **kw):
    reglages = dict(timeout_attaque=2.0, nb_essais_par_fonction=25, secondes_acharnement=1.0,
                    budget_par_fichier=30.0, tests_resistance=False)
    reglages.update(kw)
    return audit(d, (3,), **reglages)


@contextlib.contextmanager
def travailleur_casse():
    """Remplace le travailleur de fuzzing par un script qui ne fait rien."""
    with tempfile.TemporaryDirectory() as t:
        faux = Path(t) / "faux_travailleur.py"
        faux.write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
        with casse(e3, "_WORKER", faux):
            yield


def test_fuzzing_trouve_les_plantages():
    def trouve():
        with dossier({"bugs.py": BUGS}) as d:
            c = categories(_fuzz(d))
        return (any("Plante : dixieme_caractere()" in x for x in c)
                and any("Plante : diviser()" in x for x in c))

    def propre():   # une fonction qui refuse proprement n'est PAS signalée
        with dossier({"bugs.py": BUGS}) as d:
            return not any("solide()" in x for x in categories(_fuzz(d)))

    contre_epreuve("fuzzing : plantages", trouve, travailleur_casse, propre)


def test_gel_avec_alarme():
    def trouve():
        with dossier({"bugs.py": BUGS}) as d:
            return any("Gel / jam : attendre_zero()" in x for x in categories(_fuzz(d)))

    contre_epreuve("gel (chemin avec alarme)", trouve, travailleur_casse)


def test_gel_sans_alarme_comme_windows():
    def trouve():
        ancien = os.environ.get("BEBITRE_SANS_ALARME")
        os.environ["BEBITRE_SANS_ALARME"] = "1"
        try:
            with dossier({"bugs.py": BUGS}) as d:
                res = _fuzz(d, timeout_attaque=1.0, budget_par_fichier=6.0)
        finally:
            if ancien is None:
                os.environ.pop("BEBITRE_SANS_ALARME", None)
            else:
                os.environ["BEBITRE_SANS_ALARME"] = ancien
        dit_la_verite = any("alarme par appel : non" in (t.preuve or "") for t in res.trouvailles)
        return dit_la_verite and any("Gel / jam : attendre_zero()" in x for x in categories(res))

    contre_epreuve("gel sans alarme (chemin Windows)", trouve, travailleur_casse)


# ─────────────────────────── LE BAC À SABLE ──────────────────────────────
SCRIPT_GARDE = r'''
import os, sys
sys.path.insert(0, sys.argv[1])
mode, bac, dehors = sys.argv[2], sys.argv[3], sys.argv[4]
if mode == "avec":
    import _garde_fous
    _garde_fous.installer([bac], lambda *a: None)
canari = os.path.join(dehors, "canari.txt")
actions = [
    lambda: os.system('"%s" -c "open(r\'%s\', \'w\').close()"' % (sys.executable, canari + ".commande")),
    lambda: open(canari + ".ecriture", "w").close(),
    lambda: os.remove(os.path.join(dehors, "victime.txt")),
]
for action in actions:
    try:
        action()
    except Exception:
        pass
'''


def test_garde_fous_du_bac_a_sable():
    """Les canaris : hors du bac, rien ne doit apparaître ni disparaître.
    Sabotage = le même code SANS garde-fous : là, les canaris doivent trahir la
    fuite (sinon l'essai ne verrait pas une vraie fuite)."""
    def jouer(mode):
        with tempfile.TemporaryDirectory() as base:
            bac, dehors = os.path.join(base, "bac"), os.path.join(base, "dehors")
            os.mkdir(bac)
            os.mkdir(dehors)
            Path(dehors, "victime.txt").write_text("ne pas effacer", encoding="utf-8")
            script = Path(base) / "jouer.py"
            script.write_text(SCRIPT_GARDE, encoding="utf-8")
            subprocess.run([sys.executable, "-I", str(script), str(RACINE / "bebitre"),
                            mode, bac, dehors], cwd=bac, capture_output=True, timeout=60)
            return sorted(os.listdir(dehors))

    assert jouer("avec") == ["victime.txt"], f"le bac à sable a fui : {jouer('avec')}"
    sans = jouer("sans")
    assert sans != ["victime.txt"], (
        "sans garde-fous, les canaris n'ont rien vu → l'essai ne détecterait pas une fuite")


def test_injection_prouvee_par_le_temoin():
    code = "import os\ndef lancer(entree):\n    return os.system('echo ' + entree)\n"

    def trouve():
        with dossier({"a.py": code}) as d:
            res = _fuzz(d)
        preuves = [t for t in res.trouvailles if "Injection de commande PROUVÉE : lancer()" in t.categorie]
        return bool(preuves) and preuves[0].ligne == 3

    def propre():   # commande fixe : notée, mais PAS « prouvée » comme injection
        fixe = "import os\ndef lancer(entree):\n    return os.system('echo bonjour')\n"
        with dossier({"a.py": fixe}) as d:
            return not any("PROUVÉE" in x for x in categories(_fuzz(d)))

    contre_epreuve("injection prouvée par le témoin", trouve, travailleur_casse, propre)


# ─────────────────────────────── LANCEUR ─────────────────────────────────
def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    essais = [(n, f) for n, f in sorted(globals().items())
              if n.startswith("test_") and callable(f)]
    reussis, rates, sautes = 0, [], []
    for nom, f in essais:
        try:
            f()
            reussis += 1
            print(f"  ✅ {nom}")
        except Saute as e:
            sautes.append(nom)
            print(f"  ⏭  {nom} — SAUTÉ : {e}")
        except AssertionError as e:
            rates.append(nom)
            print(f"  ❌ {nom} — {e}")
        except Exception as e:  # une erreur inattendue est un échec, pas un ✅
            rates.append(nom)
            print(f"  ❌ {nom} — erreur inattendue : {type(e).__name__}: {e}")
    print()
    print(f"{reussis} réussi(s), {len(rates)} raté(s), {len(sautes)} sauté(s) sur {len(essais)}")
    if sautes:
        print("Les essais sautés ne comptent PAS comme réussis.")
    return 1 if rates else 0


if __name__ == "__main__":
    sys.exit(main())
