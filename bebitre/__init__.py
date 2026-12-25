"""
Bébitre 🕷️ — Une araignée dans ton code.

Une araignée qui rampe dans tes projets, trouve les secrets et les failles,
puis attaque pour vrai afin de trouver où ça casse ou où ça gèle — et quand
elle trouve une faille, elle met le poids dessus (acharnement) — pour que tu
puisses solidifier avant que ça parte au monde.

Pour TES projets à toi seulement. On trouve les failles pour les RÉPARER.

Usage rapide (ligne de commande) :
    python -m bebitre /chemin/vers/mon/projet

Usage dans du code Python :
    from bebitre import ConfigBebitre, auditer
    res = auditer(ConfigBebitre(racine="/chemin/projet"))
    print(res.resume)
"""

from .config import (
    ConfigBebitre,
    GRAVITE_CRITIQUE,
    GRAVITE_HAUTE,
    GRAVITE_MOYENNE,
    GRAVITE_BASSE,
    GRAVITE_INFO,
)
from .core import auditer, ResultatAudit
from .trouvaille import Trouvaille

__all__ = [
    "ConfigBebitre",
    "auditer",
    "ResultatAudit",
    "Trouvaille",
    "GRAVITE_CRITIQUE",
    "GRAVITE_HAUTE",
    "GRAVITE_MOYENNE",
    "GRAVITE_BASSE",
    "GRAVITE_INFO",
]

__version__ = "0.6.0"
