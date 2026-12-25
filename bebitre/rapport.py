"""
Bébitre — ÉTAPE 4 : RAPPORT (red team)

But : rassembler tout ce que les étapes ont trouvé, trier du plus grave au
moins grave, et écrire un rapport clair : pour chaque faille, le fichier, la
ligne, ce qui ne va pas, et comment réparer.

Règle d'or du rapport : PAS DE FAUX CALME. Il dit toujours ce qui a été
regardé et ce qui ne l'a pas été. « Aucune faille » n'est un feu vert que si
tout le code a vraiment été lu — sinon, pas de 🎉.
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

# Étapes « de contexte » : montrées dans leur propre section, pas dans le détail.
ETAPES_CONTEXTE = {"recon", "couverture", "carte", "ia"}


def section_carte(trouvailles: list[Trouvaille]) -> list[str]:
    """Ce que la carte du projet a changé. Va EN HAUT du rapport : tout dossier
    sauté à cause d'elle doit se voir tout de suite."""
    c = next((t for t in trouvailles if t.etape == "carte"), None)
    if c is None:
        return []
    e = c.extra
    if "erreur" in e:
        return ["## 🗺️ Carte du projet", "", f"⚠️ {c.description}", ""]
    L = ["## 🗺️ Carte du projet", "",
         f"Bébitre a suivi `.bebitre/carte.md` (datée du {e.get('date') or '?'})."
         + (" Elle est encore vide : rien n'a changé." if e.get("vide") else ""), ""]
    if e.get("changes"):
        ex = ", ".join(e.get("changes_exemples", [])[:5])
        L.append(f"- ⚠️ **Carte à rafraîchir** : {e['changes']} fichier(s) ont changé depuis sa date"
                 + (f" (ex. {ex})" if ex else "") + ". Elle ne décrit peut-être plus le projet.")
    if e.get("ailleurs"):
        sautes = e.get("sautes", {})
        detail = ", ".join(f"`{d}/` ({sautes.get(d, 0)} fichier(s))" for d in e["ailleurs"])
        L.append(f"- **Dossiers NON fouillés à cause de la carte (« venus d'ailleurs ») : {detail}.** "
                 "Les étapes 2 et 3 les ont sautés. Les secrets (CRITIQUE) y ont quand même été cherchés.")
    if e.get("essais"):
        L.append(f"- Code d'essai ({', '.join('`' + d + '/`' for d in e['essais'])}) : "
                 f"{e.get('abaissees', 0)} indice(s) abaissé(s) d'un cran"
                 + (f", dont {e['muettes']} descendus sous le seuil d'alerte (pas listés ici, "
                    "gardés dans le JSON)" if e.get("muettes") else "") + ". Jamais un CRITIQUE.")
    if e.get("portes") or e.get("root"):
        zones = ", ".join("`" + d + "`" for d in e.get("portes", []) + e.get("root", []))
        L.append(f"- Portes d'entrée et code à tous les droits ({zones}) : regardés en premier, "
                 f"{e.get('relevees', 0)} indice(s) relevé(s) d'un cran.")
    for fichier, texte, etat in e.get("reparees", []):
        L.append(f"- Faille réparée `{fichier}`" + (f" ({texte})" if texte else "") + f" → {etat}")
    if e.get("reparees"):
        L.append("  (Revérifié avec les détecteurs de Bébitre : une faille qu'elle ne voyait pas, "
                 "elle ne la verra pas revenir.)")
    for refus in e.get("refuses", []):
        L.append(f"- Ligne de la carte NON suivie (chemin hors du projet) : `{refus}`")
    for note in e.get("notes", []):
        L.append(f"- Note : {note}")
    L.append("")
    return L


def _avis_court(t: Trouvaille) -> str:
    """L'avis de l'IA pour UNE alerte, en quelques mots (colonne du tableau)."""
    a = t.extra.get("ia")
    if not a:
        return "pas demandé"
    if a.get("rejete"):
        return "je ne sais pas (réponse rejetée)"
    return a["avis"]


def _detail_filtre(trouvailles: list[Trouvaille]) -> list[Trouvaille]:
    """Les trouvailles montrées dans le détail, dans l'ordre du rapport : du
    plus grave au moins grave, puis — plus bas, jamais effacées — celles que
    l'IA locale a jugées « fausses ». Une CRITIQUE ne descend jamais."""
    from .ia import ordre_du_rapport
    detail = [t for t in trouvailles
              if t.etape not in ETAPES_CONTEXTE
              and not t.extra.get("muette")
              and not (t.etape == "balayage" and t.categorie == "Bilan du balayage")
              and t.categorie != "Limites actives pendant les attaques"]
    haut, bas = ordre_du_rapport(detail)
    return haut + bas


def section_ia(trouvailles: list[Trouvaille]) -> list[str]:
    """Le deuxième regard de l'IA locale : qui a parlé, combien d'avis rejetés,
    et les deux colonnes côte à côte — « motif trouvé » et « avis IA »."""
    from .ia import PHRASE
    n = next((t for t in trouvailles if t.etape == "ia"), None)
    if n is None:
        return []
    e = n.extra
    L = ["## 🤖 Deuxième regard — IA locale", ""]
    ecole, examen = e.get("ecole") or {}, e.get("examen") or {}
    def lignes_ecole() -> list[str]:
        sortie = []
        if examen:
            from .ecole_ia import wilson
            bas, haut = wilson(examen["note"], examen["sur"])
            sortie.append(f"- **Note à l'examen : {examen['note']}/{examen['sur']}** "
                          f"(vraie réussite quelque part entre {bas} % et {haut} %)"
                          + (f" — {examen['graves']} faute(s) grave(s)" if examen.get("graves") else "")
                          + (f" — {examen['rattrapees']} « fausse » sur un vrai défaut, rattrapée(s) par la "
                             "vérification de Bébitre" if examen.get("rattrapees") else "")
                          + f" (passé le {examen.get('date')}"
                          + (", à l'instant" if examen.get("repasse") else "")
                          + f" ; école `{ecole.get('empreinte')}`, {ecole.get('lecons', 0)} leçon(s)).")
        for probleme in ecole.get("problemes", []):
            sortie.append(f"- ⚠️ École : {probleme}.")
        return sortie

    if e.get("etat") != "ok":
        return L + [f"⚠️ {n.description}", ""] + lignes_ecole() + [""]
    L.append(f"- Modèle : **{e.get('modele')}** · serveur local `{e.get('adresse')}` "
             f"({'Ollama' if e.get('serveur') == 'ollama' else 'llama.cpp'}) · rien n'est sorti du PC.")
    L.append(f"- Alertes relues : **{e.get('relues', 0)}** sur {e.get('alertes', 0)} — "
             f"{e.get('vraies', 0)} « vraie », {e.get('fausses', 0)} « fausse », "
             f"{e.get('nsp', 0)} « je ne sais pas ».")
    L.append(f"- **Avis rejetés : {e.get('rejets', 0)}** (réponse mal formée ou ligne de preuve "
             "qui n'existe pas) — comptés comme « je ne sais pas »."
             + ("" if not e.get("rejets_detail") else " Raisons : "
                + " ; ".join(f"{k} ×{v}" for k, v in e["rejets_detail"].items()) + "."))
    if e.get("non_demandes"):
        L.append(f"- ⚠️ {e['non_demandes']} alerte(s) SANS avis"
                 + (f" : {e['arret']}" if e.get("arret") else "")
                 + (f" ({e['trop_longues']} question(s) trop longue(s) pour le contexte : pas posées, "
                    "plutôt que coupées sans prévenir)" if e.get("trop_longues") else "") + ".")
    reglages = e.get("reglages") or {}
    L.append("- Réglages : température " + str(reglages.get("temperature")) + ", graine "
             + str(reglages.get("graine")) + ", " + str(reglages.get("jetons_max")) + " jetons au plus, "
             + str(reglages.get("format"))
             + (f", contexte fixé à {reglages['contexte']} jetons à chaque question" if reglages.get("contexte")
                else ", contexte décidé par le serveur (llama.cpp) : une question trop longue peut y être "
                     "coupée sans prévenir")
             + (f" ; modèle `{e['version']}`" if e.get("version") else "") + ".")
    if e.get("contre"):
        L.append(f"- Contre-vérification : chaque « fausse » a été redemandée en faisant chercher ce qui "
                 f"cloche. **{e.get('contredits', 0)}** n'ont pas tenu : elles sont restées en haut, "
                 "comptées « je ne sais pas ».")
    if e.get("reprises"):
        L.append(f"- {e['reprises']} avis repris de la mémoire (`.bebitre/avis_ia.json`) : même question, "
                 f"même modèle, même école. {e.get('demandes', 0)} question(s) vraiment posée(s) cette fois. "
                 "`--ia-sans-memoire` pour tout reposer.")
    if e.get("en_partie"):
        L.append(f"- {e['en_partie']} avis donnés sur du code montré en partie (fonction trop "
                 "longue, ou pas de fonction autour).")
    L.extend(lignes_ecole())
    L.append(f"- **{PHRASE}** L'IA n'a rien trouvé toute seule et n'a fait taire aucune alerte : "
             "celles qu'elle juge « fausses » sont plus bas dans le détail, à vérifier à l'œil. "
             "Les commentaires du code ne lui sont pas montrés.")
    L.append("")
    relues = [t for t in _detail_filtre(trouvailles) if t.etape == "defenses" and t.fichier]
    if relues:
        L += ["| Gravité | Où | Motif trouvé | Avis IA | Ligne de preuve | Ce que dit le modèle |",
              "|---|---|---|---|---|---|"]
        for t in relues[:300]:
            a = t.extra.get("ia") or {}
            preuve = str(a["ligne_preuve"]) if a.get("ligne_preuve") else "—"
            dit = a.get("raison") or (a.get("rejete") or "")
            L.append(f"| {EMOJI[t.gravite]} {t.gravite} | `{t.fichier}:{t.ligne or '?'}` | "
                     f"{t.categorie.replace('|', '/')} | **{_avis_court(t)}** | {preuve} | {dit} |")
        if len(relues) > 300:
            L.append(f"| … | | {len(relues) - 300} autre(s), dans le JSON | | | |")
        L.append("")
    return L


def bilan(trouvailles: list[Trouvaille]) -> dict:
    """Ce qui a été regardé / pas regardé, tiré des trouvailles de contexte."""
    b = {
        "lus": None, "sautes": 0, "binaires": 0,
        "analyses": {}, "non_analyses": {}, "par_motifs": 0, "par_motifs_detail": {},
        "tus": 0, "tus_detail": [],
        "non_fiable": [], "partiel": [],
    }
    for t in trouvailles:
        if t.etape == "balayage" and t.categorie == "Bilan du balayage":
            b["lus"] = t.extra.get("lus")
            b["sautes"] = t.extra.get("sautes", 0)
            b["binaires"] = t.extra.get("binaires", 0)
        elif t.etape == "couverture":
            b["analyses"] = t.extra.get("analyses", {})
            b["non_analyses"] = t.extra.get("non_analyses", {})
            b["par_motifs"] = t.extra.get("par_motifs", 0)
            b["par_motifs_detail"] = t.extra.get("par_motifs_detail", {})
            b["tus"] = t.extra.get("tus", 0)
            b["tus_detail"] = t.extra.get("tus_detail", [])
        if "AUCUN FICHIER LU" in t.categorie or "interrompue" in t.categorie:
            b["non_fiable"].append(t)
        if "temps max" in t.categorie or "arrêté avant la fin" in t.categorie:
            b["partiel"].append(t)
    b["nb_non_analyses"] = sum(b["non_analyses"].values())
    return b


def failles_reelles(trouvailles: list[Trouvaille]) -> list[Trouvaille]:
    return [t for t in trouvailles if t.gravite != GRAVITE_INFO]


def verdict(trouvailles: list[Trouvaille]) -> tuple[str, bool]:
    """Une phrase honnête + vrai seulement si c'est un vrai feu vert."""
    b = bilan(trouvailles)
    reelles = failles_reelles(trouvailles)
    if b["non_fiable"]:
        return ("RÉSULTAT NON FIABLE — une étape s'est interrompue ou rien n'a été lu. "
                "Ne te fie pas à ce rapport.", False)
    reserves = []
    if b["partiel"]:
        reserves.append("l'audit n'est pas allé au bout (temps maximum ou arrêt) — résultat PARTIEL")
    if b["nb_non_analyses"]:
        detail = ", ".join(f"{n} {e}" for e, n in
                           sorted(b["non_analyses"].items(), key=lambda x: -x[1]))
        reserves.append(f"{b['nb_non_analyses']} fichier(s) de code n'ont PAS été analysés "
                        f"({detail}) — langage que Bébitre ne sait pas lire")
    if b["sautes"]:
        reserves.append(f"{b['sautes']} fichier(s) ont été sautés (illisibles ou trop gros)")
    c = next((t for t in trouvailles if t.etape == "carte"), None)
    if c is not None and c.extra.get("ailleurs"):
        reserves.append("la carte a fait sauter " + ", ".join(d + "/" for d in c.extra["ailleurs"])
                        + " (secrets cherchés quand même)")
    if c is not None and c.extra.get("changes"):
        reserves.append("la carte du projet est à rafraîchir")
    if b["par_motifs"]:
        reserves.append(f"{b['par_motifs']} fichier(s) n'ont été lus que PAR MOTIFS — "
                        "des indices, pas des preuves ; ne rien y trouver ne veut pas dire "
                        "qu'ils sont sûrs")
    if reelles:
        base = f"{len(reelles)} problème(s) trouvé(s)."
        if reserves:
            return (base + " Attention, ce n'est pas tout le portrait : " + " ; ".join(reserves) + ".", False)
        return (base, False)
    if reserves:
        return ("Aucune faille trouvée DANS CE QUI A ÉTÉ ANALYSÉ — ce n'est PAS un feu vert : "
                + " ; ".join(reserves) + ".", False)
    return ("Aucun problème trouvé avec les tests faits. 🎉 (Un scan ne trouve pas tout.)", True)


def _points_chauds(trouvailles: list[Trouvaille]) -> list[tuple[str, int, int]]:
    par_fichier: dict[str, list[Trouvaille]] = {}
    for t in trouvailles:
        if t.fichier:
            par_fichier.setdefault(t.fichier, []).append(t)
    poids = {GRAVITE_CRITIQUE: 5, GRAVITE_HAUTE: 3, GRAVITE_MOYENNE: 2,
             GRAVITE_BASSE: 1, GRAVITE_INFO: 0}
    classement = [(f, len(items), sum(poids.get(t.gravite, 0) for t in items))
                  for f, items in par_fichier.items()]
    classement.sort(key=lambda x: (-x[2], -x[1]))
    return classement


def construire_markdown(cfg: ConfigBebitre, trouvailles: list[Trouvaille]) -> str:
    trouvailles = trier(trouvailles)
    maintenant = _dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    b = bilan(trouvailles)
    phrase, feu_vert = verdict(trouvailles)
    reelles = failles_reelles(trouvailles)

    L: list[str] = []
    L.append("# 🕷️ Rapport Bébitre")
    L.append("")
    L.append(f"**Projet audité :** `{cfg.racine}`  ")
    L.append(f"**Date :** {maintenant}  ")
    L.append(f"**Étapes exécutées :** {', '.join(str(e) for e in cfg.etapes)}")
    if cfg.exclure:
        L.append(f"  \n**Dossiers exclus à ta demande :** {', '.join(cfg.exclure)}")
    L.append("")

    # -- Verdict honnête ---------------------------------------------------
    L.append("## Verdict")
    L.append("")
    L.append(("✅ " if feu_vert else "⚠️ " if not reelles or b["non_fiable"] else "") + phrase)
    L.append("")

    # -- La carte du projet (en haut : rien de sauté ne doit passer inaperçu) --
    L.extend(section_carte(trouvailles))

    # -- Le deuxième regard de l'IA locale (modèle, avis rejetés, deux colonnes) --
    L.extend(section_ia(trouvailles))
    n = next((t for t in trouvailles if t.etape == "ia"), None)

    # -- Ce qui a été regardé ---------------------------------------------
    L.append("## Ce que l'araignée a regardé (et pas regardé)")
    L.append("")
    if b["lus"] is not None:
        L.append(f"- Fichiers texte lus : **{b['lus']}** · sautés : **{b['sautes']}** · "
                 f"binaires ignorés : {b['binaires']}")
    if b["analyses"] or b["non_analyses"]:
        ana = ", ".join(f"{n} {e}" for e, n in sorted(b["analyses"].items(), key=lambda x: -x[1])) or "aucun"
        L.append(f"- Code analysé par l'étape 2 : {ana}")
        if b["par_motifs"]:
            detail = ", ".join(f"{n} {e}" for e, n in
                               sorted(b["par_motifs_detail"].items(), key=lambda x: -x[1]))
            L.append(f"- **Dont {b['par_motifs']} fichier(s) lus PAR MOTIFS seulement** ({detail}) : "
                     "Bébitre y repère des écritures connues pour être risquées, sans comprendre "
                     "le programme. Ce sont des indices à vérifier. Une faille de logique ou "
                     "un dépassement fait à la main n'y est PAS vu.")
        if b["tus"]:
            L.append(f"- **{b['tus']} appel(s) C d'apparence risquée NON signalés** : leur borne "
                     "est visible juste au-dessus (taille comparée ou plafonnée, texte qui tient "
                     "dans le tableau…). « Visible » ne veut pas dire « prouvée » : la liste "
                     "complète, avec la raison de chaque silence, est dans le fichier JSON "
                     "(`appels_tus`).")
        if b["nb_non_analyses"]:
            non = ", ".join(f"{n} {e}" for e, n in sorted(b["non_analyses"].items(), key=lambda x: -x[1]))
            L.append(f"- **Code NON analysé (langage non pris en charge) : {non}** — "
                     "pour ces fichiers, Bébitre ne peut rien dire.")
    for t in trouvailles:
        if t.etape == "balayage" and t.categorie == "Bilan du balayage" and t.preuve:
            L.append(f"- {t.preuve}")
        if t.categorie == "Limites actives pendant les attaques":
            L.append(f"- Limites actives pendant les attaques : {t.preuve}")
    L.append("")

    # -- Résumé chiffré ----------------------------------------------------
    compte = compter_par_gravite(reelles)
    if reelles:
        L.append("## Résumé")
        L.append("")
        L.append("| Gravité | Nombre |")
        L.append("|---|---|")
        for grav in (GRAVITE_CRITIQUE, GRAVITE_HAUTE, GRAVITE_MOYENNE, GRAVITE_BASSE):
            if compte.get(grav):
                L.append(f"| {EMOJI[grav]} {grav} | {compte[grav]} |")
        L.append("")

    # -- Reconnaissance ----------------------------------------------------
    recon = [t for t in trouvailles if t.etape == "recon"]
    if recon:
        L.append("## 🕷️ Reconnaissance — le plan d'attaque")
        L.append("")
        for t in recon:
            if t.description:
                L.append(t.description)
            if t.preuve:
                L.append("")
                L.append(f"> {t.preuve}")
        L.append("")

    # -- Points chauds -----------------------------------------------------
    chauds = _points_chauds(reelles)
    if chauds:
        L.append("## 🎯 Où frapper en premier (points chauds)")
        L.append("")
        L.append("Les fichiers qui cumulent le plus de problèmes graves. "
                 "Commence ta réparation par ceux-là.")
        L.append("")
        for fichier, nb, _score in chauds[:5]:
            L.append(f"- **`{fichier}`** — {nb} problème(s)")
        L.append("")

    # -- Détail ------------------------------------------------------------
    detail = _detail_filtre(trouvailles)
    if detail:
        from .ia import ordre_du_rapport
        nb_haut = len(ordre_du_rapport(detail)[0])
        L.append("## Détail des trouvailles")
        L.append("")
        grav_courante = None
        for i, t in enumerate(detail, start=1):
            if i == nb_haut + 1:
                grav_courante = None
                L.append("### ⬇️ Jugées « fausses » par l'IA locale — gardées, à vérifier à l'œil")
                L.append("")
                L.append("Ces alertes ne sont PAS effacées. Un avis d'IA n'est pas une preuve : "
                         "regarde la ligne de preuve donnée avant d'y croire.")
                L.append("")
            if t.gravite != grav_courante:
                grav_courante = t.gravite
                L.append(f"{'####' if i > nb_haut else '###'} {EMOJI[t.gravite]} {t.gravite}")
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
            if t.extra.get("carte"):
                L.append(f"- *Carte :* {t.extra['carte']} (avant : {t.extra.get('gravite_avant', '?')})")
            a = t.extra.get("ia")
            if a and a.get("rejete"):
                L.append(f"- *Avis IA ({a.get('modele')}) :* réponse REJETÉE ({a['rejete']}) → "
                         "comptée « je ne sais pas »")
            elif a:
                L.append(f"- *Avis IA ({a.get('modele')}) :* **{a['avis']}**"
                         + (f" — ligne de preuve : {a['ligne_preuve']}" if a.get("ligne_preuve") else "")
                         + (f" — « {a['raison']} »" if a.get("raison") else "")
                         + (" — confirmée à la contre-vérification" if a.get("contre_verifie") else "")
                         + f" (vu : {a.get('vu', '?')}"
                         + (f" + le code de {', '.join(a['appelees'])}" if a.get("appelees") else "")
                         + (f" ; PAS montrées : {', '.join(a['pas_montrees'][:5])}" if a.get("pas_montrees") else "")
                         + "). Un avis, pas une preuve.")
            technique = (a or {}).get("technique") or {}
            if technique:
                L.append(f"  - *Fiche technique :* {technique.get('jetons_question', '?')} jetons lus"
                         + (f" sur {technique['contexte']}" if technique.get("contexte") else "")
                         + f", {technique.get('jetons_reponse', '?')} écrits, fin « {technique.get('fin', '?')} », "
                         + f"{technique.get('secondes', '?')} s"
                         + (" — repris de la mémoire" if technique.get("memoire") else ""))
            if t.preuve:
                preuve = t.preuve if len(t.preuve) < 500 else t.preuve[:500] + "…"
                L.append("- *Preuve :*")
                L.append("  ```")
                for pl in preuve.splitlines():
                    L.append(f"  {pl}")
                L.append("  ```")
            L.append("")

    L.append("## Ce que Bébitre ne sait pas faire")
    L.append("")
    L.append("- Suivre une donnée d'un fichier à l'autre : elle lit fonction par fonction.")
    L.append("- Comprendre le C, l'assembleur et les autres langages lus « par motifs » : elle y "
             "reconnaît des écritures risquées, rien de plus.")
    L.append("- Prouver qu'il n'y a pas de faille. « Rien trouvé » veut dire « rien trouvé par ces "
             "méthodes », jamais « projet sûr ».")
    if n is not None:
        L.append("- Remplacer ta relecture par celle de l'IA : son avis classe les alertes, il n'en "
                 "retire aucune, et un modèle se trompe avec aplomb.")
    L.append("")
    L.append("## À retenir")
    L.append("")
    L.append("- Si une **vraie clé** est sortie : révoque-la et génères-en une "
             "nouvelle. L'effacer du code ne suffit pas (elle reste dans Git).")
    L.append("- Un scan ne trouve pas **tout** : Bébitre attrape les problèmes "
             "connus. Une relecture du code à côté attrape la logique.")
    L.append("- Les lectures « par motifs » sont des **indices**, pas des preuves : "
             "à vérifier à l'œil.")
    L.append("- Répare du 🔴 vers le 🔵, en commençant par les points chauds.")
    L.append("")
    L.append("---")
    L.append("*Généré par Bébitre 🕷️ — audit de sécurité de tes propres projets.*")
    return "\n".join(L)


def construire_json(cfg: ConfigBebitre, trouvailles: list[Trouvaille]) -> str:
    trouvailles = trier(trouvailles)
    b = bilan(trouvailles)
    phrase, feu_vert = verdict(trouvailles)
    data = {
        "projet": str(cfg.racine),
        "date": _dt.datetime.now().isoformat(),
        "etapes": list(cfg.etapes),
        "verdict": phrase,
        "feu_vert": feu_vert,
        "fichiers_lus": b["lus"],
        "fichiers_sautes": b["sautes"],
        "code_non_analyse": b["non_analyses"],
        "lus_par_motifs": b["par_motifs_detail"],
        "appels_tus": b["tus_detail"],
        "carte": next((t.extra for t in trouvailles if t.etape == "carte"), None),
        "ia": next((dict(t.extra, note=t.description) for t in trouvailles if t.etape == "ia"), None),
        "resume": compter_par_gravite(failles_reelles(trouvailles)),
        "trouvailles": [t.to_dict() for t in trouvailles],
    }
    return json.dumps(data, ensure_ascii=False, indent=2)


NIVEAU_SARIF = {GRAVITE_CRITIQUE: "error", GRAVITE_HAUTE: "error",
                GRAVITE_MOYENNE: "warning", GRAVITE_BASSE: "note"}


def construire_sarif(cfg: ConfigBebitre, trouvailles: list[Trouvaille]) -> str:
    """Le rapport au format SARIF 2.1.0 (le format d'échange des outils d'analyse :
    GitHub, VS Code et d'autres savent le lire). Écrit par Bébitre elle-même.
    Comme le reste du rapport : aucun secret en clair dedans."""
    import hashlib
    import re as _re
    from . import __version__
    regles: dict = {}
    resultats = []
    for t in _detail_filtre(trier(trouvailles)):
        if t.gravite not in NIVEAU_SARIF:
            continue
        categorie = _re.sub(r" \(×\d+[^)]*\)$", "", t.categorie)
        identifiant = "bebitre/" + (_re.sub(r"[^a-z0-9]+", "-", _sans_accents(categorie).lower()).strip("-") or "alerte")
        regles.setdefault(identifiant, {
            "id": identifiant, "name": categorie,
            "shortDescription": {"text": categorie},
            "help": {"text": t.reparation or "Voir le rapport Bébitre."},
            "properties": {"etape": t.etape}})
        message = t.description + (f" Réparation : {t.reparation}" if t.reparation else "")
        resultat = {
            "ruleId": identifiant, "level": NIVEAU_SARIF[t.gravite],
            "message": {"text": message or categorie},
            "partialFingerprints": {"bebitre/v1": hashlib.sha256(
                "|".join([categorie, (t.fichier or "").replace("\\", "/"), t.preuve]).encode("utf-8", "replace")
            ).hexdigest()[:20]},
            "properties": {"gravite": t.gravite, "par_motifs": bool(t.extra.get("par_motifs"))}}
        if t.fichier:
            emplacement = {"artifactLocation": {"uri": t.fichier.replace("\\", "/"), "uriBaseId": "%SRCROOT%"}}
            if t.ligne:
                emplacement["region"] = {"startLine": int(t.ligne)}
            resultat["locations"] = [{"physicalLocation": emplacement}]
        avis = t.extra.get("ia")
        if avis:      # l'avis de l'IA locale : une étiquette, jamais une suppression
            resultat["properties"]["avis_ia"] = "rejeté" if avis.get("rejete") else avis.get("avis")
        resultats.append(resultat)
    phrase, feu_vert = verdict(trouvailles)
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Bebitre", "semanticVersion": __version__,
                                "informationUri": "https://github.com/alexmarceauprevost812-source/bebitre-",
                                "rules": list(regles.values())}},
            "results": resultats,
            "properties": {"verdict": phrase, "feu_vert": feu_vert},
        }]}, ensure_ascii=False, indent=2)


def _sans_accents(texte: str) -> str:
    import unicodedata
    return "".join(c for c in unicodedata.normalize("NFD", texte) if unicodedata.category(c) != "Mn")


def ecrire_rapports(cfg: ConfigBebitre, trouvailles: list[Trouvaille],
                    horodatage: str | None = None) -> dict[str, Path]:
    """Écrit le rapport en Markdown et en JSON. Retourne les chemins.

    Avec le même `horodatage`, on réécrit les mêmes fichiers : ça permet de
    sauvegarder le rapport après chaque étape sans en créer dix."""
    dossier = cfg.dossier_rapports
    dossier.mkdir(parents=True, exist_ok=True)
    horodatage = horodatage or _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    md = construire_markdown(cfg, trouvailles)

    chemin_md = dossier / f"rapport_{horodatage}.md"
    chemin_json = dossier / f"rapport_{horodatage}.json"
    chemin_md.write_text(md, encoding="utf-8")
    chemin_json.write_text(construire_json(cfg, trouvailles), encoding="utf-8")
    dernier = dossier / "dernier_rapport.md"
    dernier.write_text(md, encoding="utf-8")
    chemins = {"markdown": chemin_md, "json": chemin_json, "dernier": dernier}
    if getattr(cfg, "sarif", False):
        chemins["sarif"] = dossier / f"rapport_{horodatage}.sarif"
        chemins["sarif"].write_text(construire_sarif(cfg, trouvailles), encoding="utf-8")
    return chemins


def resume_terminal(cfg: ConfigBebitre, trouvailles: list[Trouvaille]) -> str:
    """Un résumé court et honnête pour le terminal."""
    trouvailles = trier(trouvailles)
    b = bilan(trouvailles)
    reelles = failles_reelles(trouvailles)
    compte = compter_par_gravite(reelles)
    phrase, _feu_vert = verdict(trouvailles)

    L = ["", "🕷️  Bébitre — résumé", "=" * 44]
    if b["lus"] is not None:
        L.append(f"  Lu : {b['lus']} fichier(s) texte · sautés : {b['sautes']} · "
                 f"code non analysé : {b['nb_non_analyses']}"
                 + (f" · lus par motifs : {b['par_motifs']}" if b["par_motifs"] else "")
                 + (f" · appels C tus (borne visible) : {b['tus']}" if b["tus"] else ""))
    for grav in (GRAVITE_CRITIQUE, GRAVITE_HAUTE, GRAVITE_MOYENNE, GRAVITE_BASSE):
        if compte.get(grav):
            L.append(f"  {EMOJI[grav]} {grav:9} : {compte[grav]}")
    n = next((t for t in trouvailles if t.etape == "ia"), None)
    if n is not None:
        L.append("  🤖 " + n.description)
    L.append("-" * 44)
    L.append(phrase)
    if reelles:
        L.append("")
        L.append("Les plus graves :")
        for t in reelles[:8]:
            L.append("  " + t.resume_ligne())
    return "\n".join(L)
