"""
Bébitre — Configuration et garde-fous de sécurité.

Ce fichier définit la PORTÉE de Bébitre : où il a le droit de travailler,
et ce qu'il n'a JAMAIS le droit de faire. C'est le contrat de l'outil.

Règle d'or : Bébitre audite TES projets à TOI. Il trouve les failles pour
les RÉPARER, pas pour fabriquer une arme réutilisable ailleurs.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


# ---------------------------------------------------------------------------
# Niveaux de gravité (du plus grave au moins grave)
# ---------------------------------------------------------------------------
GRAVITE_CRITIQUE = "CRITIQUE"   # ex. une vraie clé API en clair dans le code
GRAVITE_HAUTE = "HAUTE"         # ex. injection de commande, exec() sur une entrée
GRAVITE_MOYENNE = "MOYENNE"     # ex. hachage faible, crash sur entrée bizarre
GRAVITE_BASSE = "BASSE"         # ex. except trop large qui avale les erreurs
GRAVITE_INFO = "INFO"           # note, pas une faille

ORDRE_GRAVITE = {
    GRAVITE_CRITIQUE: 0,
    GRAVITE_HAUTE: 1,
    GRAVITE_MOYENNE: 2,
    GRAVITE_BASSE: 3,
    GRAVITE_INFO: 4,
}


# ---------------------------------------------------------------------------
# Dossiers et fichiers qu'on ne scanne jamais (bruit, pas du code à toi)
# ---------------------------------------------------------------------------
DOSSIERS_IGNORES = {
    ".git", "node_modules", "venv", ".venv", "env", "__pycache__",
    ".mypy_cache", ".pytest_cache", "dist", "build", ".next", ".expo",
    "site-packages", ".gradle", ".idea", ".vscode", "vendor",
    "Pods", ".cargo", "target", "coverage", ".turbo",
    ".bebitre",  # les rapports de Bébitre lui-même : on ne se relit pas
}

# Extensions de fichiers binaires : on ne les lit pas comme du texte
EXTENSIONS_BINAIRES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svg",
    ".mp3", ".mp4", ".wav", ".mov", ".avi", ".webm", ".flac",
    ".zip", ".gz", ".tar", ".7z", ".rar", ".jar", ".apk", ".aab",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".so", ".dll", ".dylib", ".o", ".a", ".bin", ".exe", ".class",
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".pyc", ".pyo", ".wasm", ".db", ".sqlite", ".sqlite3",
}

# On ne lit pas les fichiers plus gros que ça comme du texte (octets)
TAILLE_MAX_FICHIER = 5 * 1024 * 1024  # 5 Mo


@dataclass
class ConfigBebitre:
    """La configuration d'un audit Bébitre."""

    # Le dossier racine du projet à auditer. C'est la SEULE zone autorisée.
    racine: Path

    # Étapes à exécuter (1 = secrets, 2 = défenses, 3 = attaques, 4 = rapport).
    etapes: tuple[int, ...] = (1, 2, 3, 4)

    # L'étape 3 (vraies attaques) tourne toujours sur une COPIE, en bac à sable.
    bac_a_sable: bool = True

    # Temps max (secondes) qu'une fonction attaquée a le droit de prendre
    # avant qu'on la déclare « gelée » (jam / gel).
    timeout_attaque: float = 5.0

    # Nombre d'entrées différentes envoyées à chaque fonction pendant le fuzzing.
    nb_essais_par_fonction: int = 60

    # ACHARNEMENT : quand une faille est trouvée, l'araignée met le poids dessus.
    # Secondes max passées à s'acharner autour d'UNE faille (jusqu'à 120).
    secondes_acharnement: float = 25.0

    # RÉSISTANCE : envoyer des entrées de plus en plus grosses pour trouver
    # les points qui ralentissent, gonflent en mémoire ou figent.
    tests_resistance: bool = True

    # Temps total max (secondes) pour attaquer UN fichier.
    budget_par_fichier: float = 90.0

    # Nombre de fichiers attaqués en parallèle (2 cœurs par défaut).
    parallele: int = 2

    # Temps maximum (secondes) pour UNE étape ; None = pas de limite.
    # Quand il est atteint, on garde ce qui a déjà été trouvé (morceau 6).
    budget_etape: float | None = None

    # Dossiers supplémentaires à exclure (ex. "externe", "build") (morceau 6).
    exclure: tuple[str, ...] = ()

    # Fonction appelée avec le chemin du fichier en cours (progression).
    # Réglée au moment de l'exécution ; pas sérialisable.
    sur_fichier: object = None

    # Graine aléatoire : même graine = mêmes attaques (pour rejouer un crash).
    graine: int = 1994

    # Dossier où écrire les rapports.
    dossier_rapports: Path | None = None

    # Chemins supplémentaires explicitement autorisés (rare).
    chemins_autorises: list[Path] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.racine = Path(self.racine).resolve()
        if self.dossier_rapports is None:
            self.dossier_rapports = self.racine / ".bebitre"
        else:
            self.dossier_rapports = Path(self.dossier_rapports).resolve()
        self.chemins_autorises = [Path(c).resolve() for c in self.chemins_autorises]

    # -- Garde-fous ---------------------------------------------------------

    def chemin_autorise(self, chemin: os.PathLike | str) -> bool:
        """Vrai seulement si `chemin` est DANS la racine autorisée."""
        try:
            p = Path(chemin).resolve()
        except (OSError, RuntimeError):
            return False
        zones = [self.racine, *self.chemins_autorises]
        for zone in zones:
            try:
                p.relative_to(zone)
                return True
            except ValueError:
                continue
        return False

    def verifier_portee(self) -> None:
        """Lève une erreur si la racine est dangereuse ou n'existe pas."""
        r = self.racine
        if not r.exists():
            raise ValueError(f"Le dossier à auditer n'existe pas : {r}")
        if not r.is_dir():
            raise ValueError(f"Ce n'est pas un dossier : {r}")

        # Interdit de scanner une racine système ou le dossier maison au complet.
        interdits = [
            Path("/"), Path.home(), Path("/etc"), Path("/usr"),
            Path("/bin"), Path("/boot"), Path("/System"), Path("/Windows"),
            Path("C:/"), Path("C:/Windows"), Path("C:/Users"),
        ]
        for mauvais in interdits:
            try:
                if r == mauvais.resolve():
                    raise ValueError(
                        f"Bébitre refuse d'auditer {r} : c'est trop large "
                        "(dossier système ou maison au complet). Pointe-le sur "
                        "le dossier d'UN projet."
                    )
            except (OSError, RuntimeError):
                continue
