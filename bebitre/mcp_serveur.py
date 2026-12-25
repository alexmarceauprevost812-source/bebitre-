"""
Bébitre — Serveur MCP.

C'est la pièce qui branche Bébitre DANS l'app Claude, comme ton 3-2-1-action.
Une fois branché, tu me dis « Bébitre, scanne LexCore » et je lance l'outil
moi-même via les fonctions ci-dessous.

Pour démarrer le serveur (voir MCP.md pour la config complète) :
    python -m bebitre.mcp_serveur

Il faut le paquet MCP :
    pip install "mcp[cli]"
"""

from __future__ import annotations

import sys
from pathlib import Path

from .config import ConfigBebitre
from .core import auditer
from .rapport import ecrire_rapports, construire_markdown
from .trouvaille import trier, compter_par_gravite


try:
    from mcp.server.fastmcp import FastMCP
except ImportError:  # pragma: no cover
    print(
        "Le paquet MCP n'est pas installé.\n"
        "Installe-le avec :  pip install \"mcp[cli]\"\n"
        "Ensuite relance :   python -m bebitre.mcp_serveur",
        file=sys.stderr,
    )
    raise SystemExit(1)


serveur = FastMCP("bebitre")


def _resumer(cfg: ConfigBebitre, trouvailles) -> str:
    compte = compter_par_gravite(trouvailles)
    lignes = [f"Projet : {cfg.racine}", ""]
    if not trouvailles:
        lignes.append("Aucun problème trouvé avec les tests faits.")
    else:
        for grav, n in compte.items():
            lignes.append(f"  {grav} : {n}")
        lignes.append("")
        lignes.append("Les plus graves :")
        for t in [x for x in trier(trouvailles) if x.gravite != "INFO"][:12]:
            lignes.append("  - " + t.resume_ligne())
    return "\n".join(lignes)


@serveur.tool()
def auditer_projet(chemin: str, etapes: str = "1,2,3,4") -> str:
    """
    Audit de sécurité complet d'un projet (les 4 étapes de Bébitre).

    chemin : dossier du projet à auditer (un de TES projets).
    etapes : étapes à faire, ex. "1,2,3,4" ou "1,2" pour sauter les attaques.

    Retourne un résumé et écrit le rapport complet dans <projet>/.bebitre/.
    """
    nums = tuple(int(x) for x in etapes.split(",") if x.strip())
    cfg = ConfigBebitre(racine=Path(chemin), etapes=nums)
    try:
        cfg.verifier_portee()
    except ValueError as e:
        return f"⛔ {e}"
    res = auditer(cfg)
    chemins = ecrire_rapports(cfg, res.trouvailles)
    return _resumer(cfg, res.trouvailles) + f"\n\nRapport complet : {chemins['markdown']}"


@serveur.tool()
def scanner_secrets(chemin: str) -> str:
    """Étape 1 seulement : trouver clés, jetons, mots de passe (code + Git)."""
    cfg = ConfigBebitre(racine=Path(chemin), etapes=(1,))
    cfg.verifier_portee()
    res = auditer(cfg)
    return _resumer(cfg, res.trouvailles)


@serveur.tool()
def carte_defenses(chemin: str) -> str:
    """Étape 2 seulement : carte des protections et des trous (sans exécuter le code)."""
    cfg = ConfigBebitre(racine=Path(chemin), etapes=(2,))
    cfg.verifier_portee()
    res = auditer(cfg)
    return _resumer(cfg, res.trouvailles)


@serveur.tool()
def attaquer(chemin: str, essais: int = 60, timeout: float = 5.0) -> str:
    """
    Étape 3 seulement : fuzzing. Bombarde les fonctions pour trouver crashs
    et gels. ⚠️ Exécute le code du projet, sur une COPIE (bac à sable).
    À lancer seulement sur TES projets.
    """
    cfg = ConfigBebitre(
        racine=Path(chemin), etapes=(3,),
        nb_essais_par_fonction=essais, timeout_attaque=timeout,
    )
    cfg.verifier_portee()
    res = auditer(cfg)
    return _resumer(cfg, res.trouvailles)


@serveur.tool()
def lire_dernier_rapport(chemin: str) -> str:
    """Relit le dernier rapport Markdown écrit pour un projet."""
    dernier = Path(chemin) / ".bebitre" / "dernier_rapport.md"
    if dernier.exists():
        return dernier.read_text(encoding="utf-8")
    return "Aucun rapport trouvé. Lance d'abord auditer_projet."


def main() -> None:
    serveur.run()


if __name__ == "__main__":
    main()
