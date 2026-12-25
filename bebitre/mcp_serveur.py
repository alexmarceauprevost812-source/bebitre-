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
from .rapport import ecrire_rapports, resume_terminal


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


def _cfg(chemin: str, etapes: tuple, exclure: str = "", temps_max: float = 300.0, **kw) -> ConfigBebitre:
    return ConfigBebitre(
        racine=Path(chemin), etapes=etapes,
        exclure=tuple(x for x in exclure.split(",") if x.strip()),
        budget_etape=(temps_max if temps_max and temps_max > 0 else None),
        **kw,
    )


def _lancer(cfg: ConfigBebitre, ecrire: bool = True) -> str:
    """Fait l'audit et retourne un résumé HONNÊTE (jamais de faux calme)."""
    try:
        cfg.verifier_portee()
    except ValueError as e:
        return f"⛔ {e}"
    res = auditer(cfg)
    texte = resume_terminal(cfg, res.trouvailles)
    if not res.fiable:
        texte += "\n\n⚠️ RÉSULTAT NON FIABLE (rien n'a été lu, ou une étape a planté)."
    elif res.partiel:
        texte += "\n\n⚠️ RÉSULTAT PARTIEL (temps maximum atteint ou audit arrêté)."
    if ecrire:
        chemins = ecrire_rapports(cfg, res.trouvailles)
        texte += f"\n\nRapport complet : {chemins['markdown']}"
    return texte


@serveur.tool()
def auditer_projet(chemin: str, etapes: str = "1,2,3,4", exclure: str = "",
                   temps_max: float = 300.0) -> str:
    """
    Audit de sécurité complet d'un projet (les 4 étapes de Bébitre).

    chemin    : dossier du projet à auditer (un de TES projets).
    etapes    : étapes à faire, ex. "1,2,3,4" ou "1,2" pour sauter les attaques.
    exclure   : dossiers à ne pas regarder, séparés par des virgules (ex. "externe,build").
    temps_max : secondes maximum par étape (0 = sans limite).

    Retourne un résumé et écrit le rapport complet dans <projet>/.bebitre/.
    """
    nums = tuple(int(x) for x in etapes.split(",") if x.strip())
    return _lancer(_cfg(chemin, nums, exclure, temps_max))


@serveur.tool()
def scanner_secrets(chemin: str, exclure: str = "", temps_max: float = 300.0) -> str:
    """Étape 1 seulement : trouver clés, jetons, mots de passe (code + Git)."""
    return _lancer(_cfg(chemin, (1,), exclure, temps_max), ecrire=False)


@serveur.tool()
def carte_defenses(chemin: str, exclure: str = "", temps_max: float = 300.0) -> str:
    """Étape 2 seulement : carte des protections et des trous (sans exécuter le code)."""
    return _lancer(_cfg(chemin, (2,), exclure, temps_max), ecrire=False)


@serveur.tool()
def attaquer(chemin: str, essais: int = 60, timeout: float = 5.0, exclure: str = "",
             temps_max: float = 300.0) -> str:
    """
    Étape 3 seulement : fuzzing. Bombarde les fonctions pour trouver crashs
    et gels. ⚠️ Exécute le code du projet, sur une COPIE (bac à sable).
    À lancer seulement sur TES projets.
    """
    return _lancer(_cfg(chemin, (3,), exclure, temps_max,
                        nb_essais_par_fonction=essais, timeout_attaque=timeout),
                   ecrire=False)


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
