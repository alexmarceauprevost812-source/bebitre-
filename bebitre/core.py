"""
Bébitre — Le chef d'orchestre.

Il enchaîne les 4 étapes dans l'ordre et ramène toutes les trouvailles :

  1. Secrets   — trouver clés, jetons, mots de passe
  2. Défenses  — dresser la carte des protections et des trous
  3. Attaques  — bombarder le code pour trouver crashs et gels (bac à sable)
  4. Rapport   — tout trier et expliquer comment réparer
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .config import ConfigBebitre
from .trouvaille import Trouvaille, trier, compter_par_gravite
from . import recon
from .etapes import etape1_secrets, etape2_defenses, etape3_attaques


NOMS_ETAPES = {
    1: ("Secrets", etape1_secrets.executer),
    2: ("Défenses", etape2_defenses.executer),
    3: ("Attaques", etape3_attaques.executer),
}


@dataclass
class ResultatAudit:
    cfg: ConfigBebitre
    trouvailles: list[Trouvaille] = field(default_factory=list)

    @property
    def resume(self) -> dict[str, int]:
        return compter_par_gravite(self.trouvailles)

    def triees(self) -> list[Trouvaille]:
        return trier(self.trouvailles)


def auditer(
    cfg: ConfigBebitre,
    sur_etape: Callable[[int, str], None] | None = None,
) -> ResultatAudit:
    """
    Fait tourner l'audit complet.

    `sur_etape(numero, nom)` est appelé au début de chaque étape, si fourni
    (pratique pour afficher la progression).
    """
    cfg.verifier_portee()  # garde-fou : refuse une portée dangereuse
    resultat = ResultatAudit(cfg=cfg)

    # Reconnaissance : l'araignée regarde tout le projet avant de frapper.
    # Elle tourne quand l'étape 3 (attaques) est demandée, pour planifier.
    if 3 in cfg.etapes:
        if sur_etape:
            sur_etape(0, "Reconnaissance")
        try:
            resultat.trouvailles.extend(recon.analyser(cfg).trouvailles)
        except Exception:
            pass

    for numero in cfg.etapes:
        if numero not in NOMS_ETAPES:
            continue
        nom, fonction = NOMS_ETAPES[numero]
        if sur_etape:
            sur_etape(numero, nom)
        try:
            resultat.trouvailles.extend(fonction(cfg))
        except Exception as e:  # une étape qui plante ne doit pas tuer l'audit
            resultat.trouvailles.append(Trouvaille(
                etape=nom.lower(),
                categorie=f"Étape {numero} interrompue",
                gravite="INFO",
                description=f"L'étape « {nom} » a rencontré une erreur : {e}",
                reparation="Relance l'audit ; si ça persiste, signale-le.",
            ))

    return resultat
