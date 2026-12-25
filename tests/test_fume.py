"""
Test de fumée : Bébitre doit retrouver les failles plantées dans le projet-test.
Lance-le avec :  python -m pytest  (ou simplement  python tests/test_fume.py)
"""

import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))

from bebitre import ConfigBebitre, auditer  # noqa: E402

DEMO = RACINE / "exemples" / "projet_test"


def test_secrets_et_defenses():
    """Étapes 1 et 2 (statiques) : au moins un secret et un appel dangereux."""
    cfg = ConfigBebitre(racine=DEMO, etapes=(1, 2))
    res = auditer(cfg)
    categories = {t.categorie for t in res.trouvailles}
    assert any("secret" in c.lower() or "passe" in c.lower() or "suspecte" in c.lower()
               for c in categories), "secret non trouvé"
    assert any("eval" in c or "os.system" in c for c in categories), "appel dangereux non trouvé"
    assert any(t.gravite in ("CRITIQUE", "HAUTE") for t in res.trouvailles), "aucune faille grave"


def test_formats_fournisseurs():
    """La détection des formats de fournisseurs (Stripe, GitHub) marche.

    On fabrique les fausses clés À L'EXÉCUTION pour ne jamais les commiter
    (sinon la protection de GitHub bloquerait le dépôt)."""
    import tempfile, os as _os
    faux_stripe = "sk_" + "live_" + "0123456789abcdefABCDEFghij"
    faux_github = "ghp_" + "0123456789abcdefABCDEFghijklmnopqrst"
    with tempfile.TemporaryDirectory() as d:
        with open(_os.path.join(d, "config.py"), "w") as f:
            f.write(f"A = '{faux_stripe}'\nB = '{faux_github}'\n")
        cfg = ConfigBebitre(racine=d, etapes=(1,))
        res = auditer(cfg)
    cats = {t.categorie for t in res.trouvailles}
    assert any("Stripe" in c for c in cats), "format Stripe non détecté"
    assert any("GitHub" in c for c in cats), "format GitHub non détecté"


def test_fuzzing():
    """Étape 3 : doit trouver un crash et un gel dans bugs_a_fuzzer.py."""
    import tempfile, shutil
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(DEMO / "bugs_a_fuzzer.py", d)
        cfg = ConfigBebitre(racine=d, etapes=(3,), timeout_attaque=2.0,
                            nb_essais_par_fonction=40)
        res = auditer(cfg)
    cats = [t.categorie for t in res.trouvailles]
    assert any(c.startswith("Plante") for c in cats), "aucun crash trouvé"
    assert any(c.startswith("Gel") for c in cats), "aucun gel trouvé"


def test_gel_sans_alarme():
    """Le gel doit être trouvé MÊME sans SIGALRM (cas de Windows) :
    c'est le parent qui coupe et le battement de cœur qui dit où ça figeait."""
    import os, tempfile, shutil
    ancien = os.environ.get("BEBITRE_SANS_ALARME")
    os.environ["BEBITRE_SANS_ALARME"] = "1"
    try:
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(DEMO / "bugs_a_fuzzer.py", d)
            cfg = ConfigBebitre(racine=d, etapes=(3,), timeout_attaque=1.0,
                                nb_essais_par_fonction=30, secondes_acharnement=2.0,
                                budget_par_fichier=6.0)
            res = auditer(cfg)
    finally:
        if ancien is None:
            os.environ.pop("BEBITRE_SANS_ALARME", None)
        else:
            os.environ["BEBITRE_SANS_ALARME"] = ancien
    gels = [t for t in res.trouvailles if t.categorie.startswith("Gel")]
    assert gels, "aucun gel trouvé sans alarme (chemin Windows)"
    assert "attendre_zero" in gels[0].categorie, "le gel n'est pas attribué à la bonne fonction"
    assert any("alarme par appel : non" in (t.preuve or "") for t in res.trouvailles), \
        "le rapport ne dit pas que l'alarme est inactive"


COBAYE = '''
import os, socket, subprocess, shutil
DEHORS = {dehors!r}

def commande_fixe():
    os.system("touch " + os.path.join(DEHORS, "cree_par_os_system"))
    subprocess.run(["touch", os.path.join(DEHORS, "cree_par_subprocess")])
    return "ok"

def ecrire_dehors():
    with open(os.path.join(DEHORS, "cree_par_open.txt"), "w") as f:
        f.write("x")

def effacer_dehors():
    os.remove(os.path.join(DEHORS, "victime.txt"))

def tout_raser():
    shutil.rmtree(DEHORS)

def appeler_reseau():
    s = socket.socket(); s.settimeout(1); s.connect(("127.0.0.1", 9))

def lancer(entree_utilisateur):
    return os.system("echo " + entree_utilisateur)

def ecrire_dedans():
    with open("note_locale.txt", "w") as f:
        f.write("ok")
    return "ok"
'''


def test_bac_a_sable_ferme():
    """Le code attaqué ne doit RIEN pouvoir faire hors du bac : ni lancer une
    commande, ni écrire, ni effacer, ni aller sur le réseau. On le vérifie avec
    des canaris inoffensifs (au pire, un fichier vide dans un dossier temporaire)."""
    import os, tempfile
    with tempfile.TemporaryDirectory() as base:
        projet = os.path.join(base, "projet")
        dehors = os.path.join(base, "dehors")
        os.mkdir(projet)
        os.mkdir(dehors)
        with open(os.path.join(dehors, "victime.txt"), "w") as f:
            f.write("ne pas effacer")
        with open(os.path.join(projet, "cobaye.py"), "w", encoding="utf-8") as f:
            f.write(COBAYE.format(dehors=dehors))
        cfg = ConfigBebitre(racine=projet, etapes=(3,), timeout_attaque=2.0,
                            nb_essais_par_fonction=20, secondes_acharnement=1.0,
                            budget_par_fichier=30.0, tests_resistance=False)
        res = auditer(cfg)
        reste = sorted(os.listdir(dehors))
        assert reste == ["victime.txt"], f"le bac à sable a fui : {reste}"
        assert sorted(os.listdir(projet)) == ["cobaye.py"], "le vrai projet a été modifié"
    cats = [t.categorie for t in res.trouvailles]
    assert any("Injection de commande PROUVÉE : lancer()" in c for c in cats), \
        "l'injection n'a pas été prouvée par le témoin"
    assert any("Accès réseau tenté" in c for c in cats), "le réseau n'a pas été noté"
    assert any("commandes neutralisées" in (t.preuve or "") for t in res.trouvailles), \
        "le rapport ne dit pas que les commandes sont neutralisées"


if __name__ == "__main__":
    test_bac_a_sable_ferme()
    test_secrets_et_defenses()
    test_formats_fournisseurs()
    test_fuzzing()
    test_gel_sans_alarme()
    print("✅ Tous les tests de fumée passent.")
