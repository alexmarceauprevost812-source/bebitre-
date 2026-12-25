"""
Bébitre — ÉTAPE 1 : SECRETS

But : fouiller le code (et l'historique Git) pour trouver tout ce qui ne
devrait jamais s'y trouver : clés API, jetons, mots de passe, clés privées,
fichiers .env oubliés.

Les secrets trouvés sont TOUJOURS masqués dans le rapport.

Rappel important : si une vraie clé sort ici, l'effacer du code ne suffit
PAS — elle reste dans l'historique Git. Il faut la RÉVOQUER et en créer une
nouvelle chez le fournisseur (GitHub, Stripe, etc.).
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from ..config import (
    ConfigBebitre,
    GRAVITE_CRITIQUE,
    GRAVITE_HAUTE,
    GRAVITE_MOYENNE,
)
from ..trouvaille import Trouvaille
from ..utils import (
    chemin_relatif,
    entropie_shannon,
    lire_texte,
    masquer,
    parcourir_fichiers,
)


# ---------------------------------------------------------------------------
# Motifs de secrets connus. Chaque entrée : (nom, regex, gravité)
# ---------------------------------------------------------------------------
MOTIFS: list[tuple[str, re.Pattern, str]] = [
    ("Clé AWS (Access Key ID)", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), GRAVITE_CRITIQUE),
    ("Jeton GitHub", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}\b"), GRAVITE_CRITIQUE),
    ("Jeton GitHub (PAT fin)", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{22,}\b"), GRAVITE_CRITIQUE),
    ("Clé OpenAI", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), GRAVITE_CRITIQUE),
    ("Clé Anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), GRAVITE_CRITIQUE),
    ("Clé Stripe (live)", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{10,}\b"), GRAVITE_CRITIQUE),
    ("Clé Stripe (test)", re.compile(r"\b(?:sk|rk)_test_[0-9A-Za-z]{10,}\b"), GRAVITE_MOYENNE),
    ("Clé Google API", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), GRAVITE_HAUTE),
    ("Jeton Slack", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), GRAVITE_HAUTE),
    ("Jeton Supabase (service_role / JWT)", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), GRAVITE_HAUTE),
    ("Clé privée", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), GRAVITE_CRITIQUE),
    ("Jeton Vercel / générique long", re.compile(r"\b(?:vercel|vc)_[0-9A-Za-z]{20,}\b"), GRAVITE_HAUTE),
    ("Chaîne de connexion BD", re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^\s:@/]+:[^\s:@/]+@"), GRAVITE_HAUTE),
    ("Jeton Telegram Bot", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"), GRAVITE_HAUTE),
]

# Mot de passe / secret écrit en dur : password = "quelquechose"
MOTIF_AFFECTATION = re.compile(
    r"""(?ix)
    \b(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|
       auth[_-]?token|client[_-]?secret|private[_-]?key|db[_-]?pass|
       mot[_-]?de[_-]?passe|motdepasse|mdp|cle[_-]?api|cle[_-]?secrete|jeton)
    \w*
    \s*[:=]\s*
    (['"])(?P<valeur>[^'"]{6,})\2
    """
)

# Valeurs qu'on ignore (ce ne sont pas de vrais secrets)
FAUX_POSITIFS = {
    "password", "changeme", "example", "xxxxxx", "your_password",
    "your_api_key", "votre_cle", "placeholder", "redacted", "dummy",
    "test", "null", "none", "undefined", "process.env", "os.environ",
    "true", "false", "secret", "token", "123456", "password123",
}

# Un nom de fichier .env mérite toujours un coup d'œil.
NOMS_SENSIBLES = (".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", ".pem")


def _est_faux_positif(valeur: str) -> bool:
    v = valeur.strip().lower()
    if v in FAUX_POSITIFS:
        return True
    # Références à des variables d'environnement : c'est la BONNE façon de faire.
    if any(marqueur in valeur for marqueur in ("process.env", "os.environ", "${", "os.getenv", "import.meta.env")):
        return True
    # Trop court ou sans désordre : probablement pas un secret.
    if len(v) < 6:
        return True
    return False


def _scanner_texte(contenu: str, fichier_rel: str) -> list[Trouvaille]:
    trouvailles: list[Trouvaille] = []
    lignes = contenu.splitlines()

    for num, ligne in enumerate(lignes, start=1):
        # 1) Motifs de secrets connus
        for nom, motif, gravite in MOTIFS:
            for m in motif.finditer(ligne):
                brut = m.group(0)
                trouvailles.append(Trouvaille(
                    etape="secrets",
                    categorie=nom,
                    gravite=gravite,
                    fichier=fichier_rel,
                    ligne=num,
                    description=f"Un secret de type « {nom} » est écrit en clair dans le code.",
                    reparation=(
                        "Sors cette valeur du code : mets-la dans une variable "
                        "d'environnement (.env non suivi par Git) et lis-la avec "
                        "os.getenv(...). Puis RÉVOQUE la clé chez le fournisseur et "
                        "génères-en une nouvelle — elle reste dans l'historique Git."
                    ),
                    preuve=f"{nom} : {masquer(brut, 6, 4)}",
                ))

        # 2) Affectations password = "..." / token = "..."
        for m in MOTIF_AFFECTATION.finditer(ligne):
            valeur = m.group("valeur")
            if _est_faux_positif(valeur):
                continue
            nom_champ = m.group(1)
            trouvailles.append(Trouvaille(
                etape="secrets",
                categorie="Mot de passe / secret en dur",
                gravite=GRAVITE_HAUTE,
                fichier=fichier_rel,
                ligne=num,
                description=f"Le champ « {nom_champ} » a une valeur écrite directement dans le code.",
                reparation=(
                    "Remplace la valeur par une lecture de variable d'environnement "
                    "(os.getenv / process.env). Ne garde jamais un mot de passe en dur."
                ),
                preuve=f"{nom_champ} = {masquer(valeur, 3, 2)}",
            ))

    # 3) Chaînes à haute entropie (secrets inconnus)
    deja = {(t.ligne) for t in trouvailles}
    motif_chaine = re.compile(r"""['"]([A-Za-z0-9_\-+/=]{24,})['"]""")
    for num, ligne in enumerate(lignes, start=1):
        if num in deja:
            continue
        for m in motif_chaine.finditer(ligne):
            candidat = m.group(1)
            if _est_faux_positif(candidat):
                continue
            ent = entropie_shannon(candidat)
            if ent >= 4.3 and len(candidat) >= 28:
                trouvailles.append(Trouvaille(
                    etape="secrets",
                    categorie="Chaîne suspecte (haute entropie)",
                    gravite=GRAVITE_MOYENNE,
                    fichier=fichier_rel,
                    ligne=num,
                    description=(
                        "Une longue chaîne très aléatoire est écrite en dur. "
                        "Ça ressemble à un secret (clé ou jeton)."
                    ),
                    reparation=(
                        "Vérifie si c'est un secret. Si oui, sors-le dans une variable "
                        "d'environnement et révoque-le. Si c'est un hash public ou un ID "
                        "sans danger, tu peux l'ignorer."
                    ),
                    preuve=f"entropie={ent:.1f} : {masquer(candidat, 5, 3)}",
                ))
    return trouvailles


def _scanner_noms_sensibles(cfg: ConfigBebitre) -> list[Trouvaille]:
    """Repère les fichiers dont le NOM est sensible (.env, id_rsa, .pem)."""
    trouvailles: list[Trouvaille] = []
    # .env suivi par Git ?
    suivis_par_git = _fichiers_suivis_par_git(cfg.racine)
    for chemin in cfg.racine.rglob("*"):
        if not chemin.is_file():
            continue
        if any(part == ".git" for part in chemin.parts):
            continue
        nom = chemin.name
        if nom.endswith(NOMS_SENSIBLES) or nom in NOMS_SENSIBLES:
            rel = chemin_relatif(chemin, cfg.racine)
            suivi = rel in suivis_par_git
            trouvailles.append(Trouvaille(
                etape="secrets",
                categorie="Fichier sensible",
                gravite=GRAVITE_CRITIQUE if suivi else GRAVITE_MOYENNE,
                fichier=rel,
                description=(
                    f"Le fichier « {nom} » contient souvent des secrets."
                    + (" Il est SUIVI par Git (il va sur GitHub)." if suivi else
                       " Il n'est pas suivi par Git (bien), mais reste à surveiller.")
                ),
                reparation=(
                    "Ajoute-le à .gitignore. S'il a déjà été poussé sur Git, "
                    "retire-le de l'historique et révoque les secrets qu'il contenait."
                    if suivi else
                    "Garde-le hors de Git (vérifie qu'il est bien dans .gitignore)."
                ),
            ))
    return trouvailles


def _fichiers_suivis_par_git(racine: Path) -> set[str]:
    try:
        out = subprocess.run(
            ["git", "-C", str(racine), "ls-files"],
            capture_output=True, text=True, timeout=30,
        )
        if out.returncode == 0:
            return set(out.stdout.splitlines())
    except (OSError, subprocess.SubprocessError):
        pass
    return set()


def _scanner_historique_git(cfg: ConfigBebitre, max_lignes: int = 200_000) -> list[Trouvaille]:
    """
    Cherche des secrets dans les lignes AJOUTÉES à travers tout l'historique.
    Un secret effacé aujourd'hui est encore là dans un vieux commit.
    """
    racine = cfg.racine
    if not (racine / ".git").exists():
        return []
    try:
        proc = subprocess.run(
            ["git", "-C", str(racine), "log", "--all", "-p", "-U0",
             "--no-color", "--diff-filter=AM"],
            capture_output=True, text=True, timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []

    trouvailles: list[Trouvaille] = []
    commit = ""
    fichier = ""
    vus: set[str] = set()
    for i, ligne in enumerate(proc.stdout.splitlines()):
        if i > max_lignes:
            break
        if ligne.startswith("commit "):
            commit = ligne[7:14]
            continue
        if ligne.startswith("+++ b/"):
            fichier = ligne[6:]
            continue
        if not ligne.startswith("+"):
            continue
        contenu = ligne[1:]
        for nom, motif, gravite in MOTIFS:
            for m in motif.finditer(contenu):
                brut = m.group(0)
                cle = f"{nom}:{masquer(brut, 6, 4)}"
                if cle in vus:
                    continue
                vus.add(cle)
                trouvailles.append(Trouvaille(
                    etape="secrets",
                    categorie=f"{nom} (dans l'historique Git)",
                    gravite=gravite,
                    fichier=fichier or None,
                    description=(
                        f"Un secret « {nom} » apparaît dans un ancien commit "
                        f"({commit}). Même s'il n'est plus dans le code actuel, "
                        "il reste visible dans l'historique."
                    ),
                    reparation=(
                        "RÉVOQUE cette clé chez le fournisseur et génères-en une "
                        "nouvelle. Pour nettoyer l'historique : git filter-repo "
                        "(ou BFG Repo-Cleaner), puis force-push. La révocation est "
                        "le plus important."
                    ),
                    preuve=f"commit {commit} : {masquer(brut, 6, 4)}",
                ))
    return trouvailles


def executer(cfg: ConfigBebitre) -> list[Trouvaille]:
    """Lance l'étape 1 au complet."""
    trouvailles: list[Trouvaille] = []

    # a) Le code actuel
    for chemin in parcourir_fichiers(cfg):
        contenu = lire_texte(chemin)
        if contenu is None:
            continue
        rel = chemin_relatif(chemin, cfg.racine)
        trouvailles.extend(_scanner_texte(contenu, rel))

    # b) Les fichiers au nom sensible
    trouvailles.extend(_scanner_noms_sensibles(cfg))

    # c) L'historique Git
    trouvailles.extend(_scanner_historique_git(cfg))

    return trouvailles
