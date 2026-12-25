"""
Bébitre — Configuration et garde-fous de sécurité.

Ce fichier définit la PORTÉE de Bébitre : où il a le droit de travailler,
et ce qu'il n'a JAMAIS le droit de faire. C'est le contrat de l'outil.

Règle d'or : Bébitre audite TES projets à TOI. Il trouve les failles pour
les RÉPARER, pas pour fabriquer une arme réutilisable ailleurs.
"""

from __future__ import annotations

import os
import time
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

    # Temps maximum (secondes) pour UNE étape ; None ou 0 = pas de limite.
    # Quand il est atteint, l'étape s'arrête, garde ce qu'elle a trouvé, et le
    # rapport dit que le résultat est partiel.
    budget_etape: float | None = 300.0

    # Dossiers à exclure à ta demande. Un nom simple ("externe") exclut tout
    # dossier de ce nom ; un chemin ("externe/mingw") exclut ce dossier précis.
    exclure: tuple[str, ...] = ()

    # Ne pas suivre la carte du projet (.bebitre/carte.md), même si elle existe.
    sans_carte: bool = False

    # Bébitre-IA : le nom d'un modèle local (Ollama ou llama.cpp) qui relit les
    # alertes de l'étape 2 et donne un avis. None = pas d'IA, comme avant.
    ia: str | None = None
    # Adresse du serveur local. 127.0.0.1 seulement : toute autre est refusée.
    ia_adresse: str = "http://127.0.0.1:11434"
    # Secondes maximum pour UN avis.
    ia_delai: float = 60.0
    # Jetons de contexte demandés à Ollama à chaque requête (jamais sa valeur par défaut).
    ia_contexte: int = 12288
    # Deuxième passe sur chaque « fausse » : le modèle doit chercher ce qui cloche.
    # Un désaccord, et l'alerte reste en haut. Double le temps pour ces alertes-là.
    ia_contre: bool = False
    # Ne pas se servir des avis déjà gardés dans .bebitre/avis_ia.json.
    ia_sans_memoire: bool = False

    # Écrire aussi le rapport au format SARIF (GitHub, VS Code… savent le lire).
    sarif: bool = False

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
        self.exclure = tuple(
            e.strip().replace("\\", "/").strip("/")
            for e in (self.exclure or ()) if e and e.strip().strip("/\\")
        )
        self._fin_etape = None
        self._tampon = None
        self._carte = None
        self._carte_sautes = {}

    # -- Exclusions et temps ------------------------------------------------

    def est_exclu(self, rel_posix: str) -> bool:
        """Vrai si ce dossier (chemin relatif, avec des /) est exclu à ta demande."""
        rel = rel_posix.strip("/")
        morceaux = rel.split("/")
        for e in self.exclure:
            if "/" in e:
                if rel == e or rel.startswith(e + "/"):
                    return True
            elif e in morceaux:
                return True
        return False

    def debut_etape(self) -> None:
        """Démarre le chrono de l'étape."""
        self._fin_etape = (time.time() + self.budget_etape) if self.budget_etape else None

    def temps_ecoule(self) -> bool:
        return self._fin_etape is not None and time.time() > self._fin_etape

    def temps_restant(self) -> float | None:
        if self._fin_etape is None:
            return None
        return max(0.0, self._fin_etape - time.time())

    def tampon(self) -> list:
        """Liste où l'étape en cours dépose ses trouvailles au fur et à mesure.
        Si l'audit est arrêté en plein milieu, le chef d'orchestre la récupère :
        rien de ce qui a déjà été trouvé n'est perdu."""
        self._tampon = []
        return self._tampon

    def progres(self, message: str) -> None:
        """Signale le fichier en cours (si quelqu'un écoute)."""
        if self.sur_fichier:
            try:
                self.sur_fichier(message)
            except Exception:
                pass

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
