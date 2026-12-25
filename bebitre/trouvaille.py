"""
Bébitre — Une « trouvaille », c'est une faille ou un problème que l'outil a repéré.

Toutes les étapes parlent le même langage : elles retournent des Trouvaille.
Le rapport final n'a plus qu'à les trier et les expliquer.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict

from .config import ORDRE_GRAVITE, GRAVITE_INFO


@dataclass
class Trouvaille:
    """Un problème trouvé par Bébitre."""

    # D'où ça vient : "secrets", "defenses", "attaques"
    etape: str

    # Catégorie courte, ex. "Clé API en clair", "Injection de commande", "Crash"
    categorie: str

    # Gravité : voir config.GRAVITE_*
    gravite: str = GRAVITE_INFO

    # Fichier concerné (relatif à la racine du projet, quand c'est possible)
    fichier: str | None = None

    # Numéro de ligne, si connu
    ligne: int | None = None

    # Ce qui ne va pas, en français clair
    description: str = ""

    # Comment réparer, en français clair
    reparation: str = ""

    # Détail technique (extrait masqué, trace d'erreur, entrée qui a cassé, etc.)
    preuve: str = ""

    # Infos libres supplémentaires
    extra: dict = field(default_factory=dict)

    def rang(self) -> int:
        """Pour trier du plus grave au moins grave."""
        return ORDRE_GRAVITE.get(self.gravite, 99)

    def to_dict(self) -> dict:
        return asdict(self)

    def resume_ligne(self) -> str:
        """Une ligne pour l'affichage terminal."""
        loc = ""
        if self.fichier:
            loc = f" — {self.fichier}"
            if self.ligne:
                loc += f":{self.ligne}"
        return f"[{self.gravite}] {self.categorie}{loc}"


def trier(trouvailles: list[Trouvaille]) -> list[Trouvaille]:
    """Trie du plus grave au moins grave, puis par fichier."""
    return sorted(
        trouvailles,
        key=lambda t: (t.rang(), t.fichier or "", t.ligne or 0),
    )


def compter_par_gravite(trouvailles: list[Trouvaille]) -> dict[str, int]:
    """Compte combien de trouvailles de chaque gravité."""
    compte: dict[str, int] = {}
    for t in trouvailles:
        compte[t.gravite] = compte.get(t.gravite, 0) + 1
    return compte
