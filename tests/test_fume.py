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


if __name__ == "__main__":
    test_secrets_et_defenses()
    test_formats_fournisseurs()
    test_fuzzing()
    print("✅ Tous les tests de fumée passent.")
