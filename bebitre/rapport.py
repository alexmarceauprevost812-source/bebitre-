"""
Bébitre — ÉTAPE 4 : RAPPORT (red team)

But : rassembler tout ce que les étapes 1 à 3 ont trouvé, trier du plus grave
au moins grave, et écrire un rapport clair : pour chaque faille, le fichier,
la ligne, ce qui ne va pas, et comment réparer.

Le côté « red team » : on croise la carte des défenses (étape 2) avec les
plantages réels (étape 3). Là où un trou de défense ET un crash tombent sur le
même fichier, c'est le point le plus payant à solidifier en premier.
"""

from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path

from .config import (
    ConfigBebitre,
    GRAVITE_CRITIQUE,
    GRAVITE_HAUTE,
    GRAVITE_MOYENNE,
    GRAVITE_BASSE,
    GRAVITE_INFO,
)
from .trouvaille import Trouvaille, trier, compter_par_gravite


EMOJI = {
    GRAVITE_CRITIQUE: "🔴",
    GRAVITE_HAUTE: "🟠",
    GRAVITE_MOYENNE: "🟡",
    GRAVITE_BASSE: "🔵",
    GRAVITE_INFO: "⚪",
}


def _points_chauds(trouvailles: list[Trouvaille]) -> list[tuple[str, int, int]]:
    """
    Les fichiers où se concentrent le plus de problèmes graves.
    Retourne [(fichier, nb_total, score_gravite), ...] trié.
    """
    par_fichier: dict[str, list[Trouvaille]] = {}
    for t in trouvailles:
        if not t.fichier:
            continue
        par_fichier.setdefault(t.fichier, []).append(t)

    poids = {GRAVITE_CRITIQUE: 5, GRAVITE_HAUTE: 3, GRAVITE_MOYENNE: 2,
             GRAVITE_BASSE: 1, GRAVITE_INFO: 0}
    classement = []
    for fichier, items in par_fichier.items():
        score = sum(poids.get(t.gravite, 0) for t in items)
        classement.append((fichier, len(items), score))
    classement.sort(key=lambda x: (-x[2], -x[1]))
    return classement


def construire_markdown(cfg: ConfigBebitre, trouvailles: list[Trouvaille]) -> str:
    trouvailles = trier(trouvailles)
    compte = compter_par_gravite(trouvailles)
    maintenant = _dt.datetime.now().strftime("%Y-%m-%d %H:%M")

    L: list[str] = []
    L.append("# 🕷️ Rapport Bébitre")
    L.append("")
    L.append(f"**Projet audité :** `{cfg.racine}`  ")
    L.append(f"**Date :** {maintenant}  ")
    L.append(f"**Étapes exécutées :** {', '.join(str(e) for e in cfg.etapes)}")
    L.append("")

    # Bandeau de fiabilité : on refuse le faux calme.
    non_fiable = [t for t in trouvailles
                  if "AUCUN FICHIER LU" in t.categorie or "interrompue" in t.categorie]
    if non_fiable:
        L.append("> ⚠️ **RÉSULTAT NON FIABLE.** " +
                 " ".join(t.description for t in non_fiable))
        L.append("")

    # -- Résumé ------------------------------------------------------------
    L.append("## Résumé")
    L.append("")
    if not trouvailles:
        L.append("Aucun problème trouvé. 🎉 (Ça ne veut pas dire zéro faille — "
                 "ça veut dire que Bébitre n'en a pas vu avec les tests faits.)")
    else:
        L.append("| Gravité | Nombre |")
        L.append("|---|---|")
        for grav in (GRAVITE_CRITIQUE, GRAVITE_HAUTE, GRAVITE_MOYENNE, GRAVITE_BASSE, GRAVITE_INFO):
            if compte.get(grav):
                L.append(f"| {EMOJI[grav]} {grav} | {compte[grav]} |")
    L.append("")

    # -- Reconnaissance (le flow intelligent) ------------------------------
    recon = [t for t in trouvailles if t.etape == "recon"]
    if recon:
        L.append("## 🕷️ Reconnaissance — ce que l'araignée a vu")
        L.append("")
        for t in recon:
            if t.description:
                L.append(t.description)
            if t.preuve:
                L.append("")
                L.append(f"> {t.preuve}")
        L.append("")
    # On retire la recon du détail (déjà montrée ici).
    trouvailles = [t for t in trouvailles if t.etape != "recon"]

    # -- Points chauds (red team) -----------------------------------------
    chauds = _points_chauds([t for t in trouvailles if t.gravite != GRAVITE_INFO])
    if chauds:
        L.append("## 🎯 Où frapper en premier (points chauds)")
        L.append("")
        L.append("Les fichiers qui cumulent le plus de problèmes graves. "
                 "Commence ta réparation par ceux-là.")
        L.append("")
        for fichier, nb, score in chauds[:5]:
            L.append(f"- **`{fichier}`** — {nb} problème(s)")
        L.append("")

    # -- Détail par gravité ------------------------------------------------
    L.append("## Détail des trouvailles")
    L.append("")
    grav_courante = None
    for i, t in enumerate(trouvailles, start=1):
        if t.gravite != grav_courante:
            grav_courante = t.gravite
            L.append(f"### {EMOJI[t.gravite]} {t.gravite}")
            L.append("")
        titre = t.categorie
        if t.fichier:
            titre += f" — `{t.fichier}`"
            if t.ligne:
                titre += f" (ligne {t.ligne})"
        L.append(f"**{i}. {titre}**")
        L.append("")
        if t.description:
            L.append(f"- *Problème :* {t.description}")
        if t.reparation:
            L.append(f"- *Réparation :* {t.reparation}")
        if t.preuve:
            preuve = t.preuve if len(t.preuve) < 500 else t.preuve[:500] + "…"
            L.append("- *Preuve :*")
            L.append("  ```")
            for pl in preuve.splitlines():
                L.append(f"  {pl}")
            L.append("  ```")
        L.append("")

    # -- Rappels -----------------------------------------------------------
    L.append("## À retenir")
    L.append("")
    L.append("- Si une **vraie clé** est sortie : révoque-la et génères-en une "
             "nouvelle. L'effacer du code ne suffit pas (elle reste dans Git).")
    L.append("- Un scan ne trouve pas **tout** : Bébitre attrape les problèmes "
             "connus. Une relecture du code à côté attrape la logique.")
    L.append("- Répare du 🔴 vers le 🔵, en commençant par les points chauds.")
    L.append("")
    L.append("---")
    L.append("*Généré par Bébitre 🪲 — audit de sécurité de tes propres projets.*")
    return "\n".join(L)


def construire_json(cfg: ConfigBebitre, trouvailles: list[Trouvaille]) -> str:
    trouvailles = trier(trouvailles)
    data = {
        "projet": str(cfg.racine),
        "date": _dt.datetime.now().isoformat(),
        "etapes": list(cfg.etapes),
        "resume": compter_par_gravite(trouvailles),
        "trouvailles": [t.to_dict() for t in trouvailles],
    }
    return json.dumps(data, ensure_ascii=False, indent=2)


def ecrire_rapports(cfg: ConfigBebitre, trouvailles: list[Trouvaille]) -> dict[str, Path]:
    """Écrit le rapport en Markdown et en JSON. Retourne les chemins."""
    dossier = cfg.dossier_rapports
    dossier.mkdir(parents=True, exist_ok=True)
    horodatage = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")

    chemin_md = dossier / f"rapport_{horodatage}.md"
    chemin_json = dossier / f"rapport_{horodatage}.json"
    chemin_md.write_text(construire_markdown(cfg, trouvailles), encoding="utf-8")
    chemin_json.write_text(construire_json(cfg, trouvailles), encoding="utf-8")

    # Un lien « dernier » pratique.
    dernier = dossier / "dernier_rapport.md"
    dernier.write_text(construire_markdown(cfg, trouvailles), encoding="utf-8")

    return {"markdown": chemin_md, "json": chemin_json, "dernier": dernier}


def resume_terminal(cfg: ConfigBebitre, trouvailles: list[Trouvaille]) -> str:
    """Un résumé court et coloré pour le terminal."""
    trouvailles = trier(trouvailles)
    compte = compter_par_gravite(trouvailles)
    L = ["", "🪲  Bébitre — résumé", "=" * 40]
    if not trouvailles:
        L.append("Aucun problème trouvé avec les tests faits. 🎉")
        return "\n".join(L)
    for grav in (GRAVITE_CRITIQUE, GRAVITE_HAUTE, GRAVITE_MOYENNE, GRAVITE_BASSE, GRAVITE_INFO):
        if compte.get(grav):
            L.append(f"  {EMOJI[grav]} {grav:9} : {compte[grav]}")
    L.append("-" * 40)
    L.append("Top des trouvailles les plus graves :")
    for t in [x for x in trouvailles if x.gravite != GRAVITE_INFO][:8]:
        L.append("  " + t.resume_ligne())
    return "\n".join(L)
