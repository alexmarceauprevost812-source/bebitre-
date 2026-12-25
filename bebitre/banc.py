"""
Bébitre-IA — le banc d'essai d'un modèle local.

Avant de faire confiance à un modèle, on le fait passer sur des alertes dont
on connaît déjà la réponse : les 41 alertes de LexCore, jugées à l'œil par
Claude (1 vraie : bureau/atelier.c ligne 77 ; 40 où le code est correct).

    bebitre banc /chemin/vers/LexCore --ia <modèle>

Règle : le modèle doit garder le vrai défaut en « vraie » ou « je ne sais
pas ». S'il le dit « fausse », il est REFUSÉ pour ce travail.

Le banc ne contient pas le code de LexCore : seulement le nom du fichier, la
ligne d'origine et une empreinte (hachage) de la ligne. Si LexCore a changé,
les alertes qui ne se retrouvent pas sont comptées « introuvables », jamais
devinées.
"""

from __future__ import annotations

import datetime as _dt

from . import balayage, ia
from .banc_lexcore import ALERTES, COMMIT
from .config import ConfigBebitre, GRAVITE_BASSE
from .trouvaille import Trouvaille
from .utils import lire_texte

DESCRIPTIONS = {
    "memcpy": "La taille passée à memcpy() dépend d'une variable : si elle dépasse la destination, ça déborde.",
    "memmove": "La taille passée à memmove() dépend d'une variable : si elle dépasse la destination, ça déborde.",
    "strcpy": "strcpy() copie sans vérifier la place qu'il y a dans la destination.",
    "strcat": "strcat() ajoute sans vérifier la place qui reste.",
}


def candidates(cfg: ConfigBebitre, fichiers: set) -> list[tuple[str, Trouvaille]]:
    """Toutes les alertes C possibles de ces fichiers, AVEC celles que Bébitre
    tait d'habitude (borne visible) : (empreinte, alerte à montrer au modèle).
    La raison du silence n'est jamais montrée au modèle."""
    from .etapes.etape2_defenses import macros_du_projet
    from .etapes.lecture_c import analyser_c_detail
    macros = macros_du_projet(cfg, balayage.obtenir(cfg).fichiers)
    sortie = []
    for rel in sorted(fichiers):
        contenu = lire_texte(cfg.racine / rel)
        if contenu is None:
            continue
        lignes = contenu.replace("\r\n", "\n").split("\n")
        trouvailles, tus = analyser_c_detail(contenu, rel, macros)
        for t in trouvailles:
            texte = lignes[t.ligne - 1] if 0 < t.ligne <= len(lignes) else ""
            sortie.append((ia.empreinte_ligne(rel, texte + "|" + t.categorie), t))
        for tu in tus:
            texte = lignes[tu["ligne"] - 1] if 0 < tu["ligne"] <= len(lignes) else ""
            fonction = tu["appel"].split("(")[0]
            sortie.append((ia.empreinte_ligne(rel, texte + "|" + tu["appel"]), Trouvaille(
                etape="defenses", categorie=f"C : {tu['appel']} — place à vérifier",
                gravite=GRAVITE_BASSE, fichier=rel, ligne=tu["ligne"],
                description=DESCRIPTIONS.get(fonction, "Cet appel écrit dans un tampon sans vérifier la place."))))
    return sortie


def passer_le_banc(projet, modele: str, adresse: str = ia.ADRESSE_DEFAUT, delai: float = 60.0,
                   reference=None, progres=None) -> dict:
    """Fait passer le banc au modèle. Retourne le bilan (voir `texte_du_bilan`).
    Lève ia.AdresseRefusee ou ia.ServeurMuet si on ne peut pas commencer."""
    reference = ALERTES if reference is None else reference
    cfg = ConfigBebitre(racine=projet, etapes=(2,), sans_carte=True, budget_etape=None,
                        ia=modele, ia_adresse=adresse, ia_delai=delai)
    cfg.verifier_portee()
    from . import ecole_ia
    ecole = ecole_ia.charger()
    serveur = ia.Serveur(adresse, modele, cfg.graine, delai)
    serveur.avant = ecole.messages()
    serveur.reconnaitre()
    en_lecon = ecole.sources()        # ces alertes-là, le modèle les a vues corrigées
    serveur.memoire = ia.Memoire(cfg.dossier_rapports / "avis_ia.json")
    index = ia.index_du_projet(cfg, balayage.obtenir(cfg).fichiers)
    par_empreinte: dict = {}
    for cle, t in candidates(cfg, {r[0] for r in reference}):
        par_empreinte.setdefault(cle, t)
    bilan = {"modele": modele, "date": _dt.date.today().isoformat(), "commit": COMMIT,
             "total": len(reference), "introuvables": 0, "pannes": 0, "rejets": 0,
             "bien_vues": 0, "prudentes": 0, "gardees": 0, "correctes": 0,
             "vrai_defaut": None, "vrais": 0, "refuse": False, "detail": [],
             "recitees": 0, "vrai_en_lecon": False, "ecole": ecole.empreinte}
    contenus: dict = {}
    for fichier, ligne, cle, attendu in reference:
        t = par_empreinte.get(cle)
        if t is None:
            bilan["introuvables"] += 1
            bilan["detail"].append((fichier, ligne, attendu, "introuvable"))
            continue
        if progres:
            progres(f"banc : {fichier}:{t.ligne}")
        try:
            avis, _ = ia.demander_avis(cfg, serveur, t, None, contenus, index)
        except ia.ServeurMuet:
            bilan["pannes"] += 1
            bilan["detail"].append((fichier, ligne, attendu, "pas de réponse"))
            continue
        bilan["rejets"] += bool(avis.rejete)
        bilan["detail"].append((fichier, ligne, attendu,
                                avis.avis + (" (réponse rejetée)" if avis.rejete else "")))
        recite = (fichier, ligne) in en_lecon
        if attendu == "vraie":
            # On juge sur ce que le modèle a DIT, même si Bébitre a rejeté sa preuve.
            dit = avis.brut or avis.avis
            bilan["vrais"] += 1
            bilan["vrai_defaut"] = dit + (" (preuve rejetée par Bébitre)" if avis.rejete and dit == "fausse" else "")
            bilan["vrai_en_lecon"] = recite
            if dit == "fausse":
                bilan["refuse"] = True
        elif recite:
            bilan["recitees"] += 1           # vue en leçon : ne compte pas dans le score
        else:
            bilan["correctes"] += 1
            bilan["bien_vues" if avis.avis == "fausse" else
                  "gardees" if avis.avis == "vraie" else "prudentes"] += 1
    # Un banc où le vrai défaut n'a pas pu être posé ne prouve rien.
    bilan["valide"] = bilan["vrais"] > 0 and bilan["correctes"] + bilan["recitees"] >= len(reference) // 2
    return bilan


def ligne_readme(b: dict) -> str:
    verdict = "REFUSÉ" if b["refuse"] else "accepté"
    return (f"| {b['modele']} | {b['date']} | {verdict} | « {b['vrai_defaut']} » | "
            f"{b['bien_vues']}/{b['correctes']} | {b['prudentes']} | {b['gardees']} | {b['rejets']} |")


def texte_du_bilan(b: dict) -> str:
    L = [f"Banc d'essai LexCore — modèle « {b['modele']} » ({b['date']})", "=" * 62]
    if not b["valide"]:
        L += ["⚠️  BANC NON VALIDE : le vrai défaut (bureau/atelier.c:77) ou trop d'alertes du banc",
              "    n'ont pas été retrouvés ou n'ont pas eu de réponse. Ce résultat ne prouve rien.",
              f"    Introuvables : {b['introuvables']} · sans réponse : {b['pannes']} · "
              f"(banc fait sur LexCore {b['commit']})", ""]
    L += [f"  Le vrai défaut (bureau/atelier.c:77)      : « {b['vrai_defaut']} »"
          + ("   (vu en leçon : il le récite)" if b.get("vrai_en_lecon") else ""),
          f"  Les {b['correctes']} alertes où le code est correct :",
          f"      jugées « fausse » (bien vu)            : {b['bien_vues']}"
          + "   (vraie réussite quelque part entre {} % et {} %)".format(
              *__import__("bebitre.ecole_ia", fromlist=["wilson"]).wilson(b["bien_vues"], b["correctes"])),
          f"      « je ne sais pas » (prudent)           : {b['prudentes']}",
          f"      jugées « vraie » (alerte gardée à tort) : {b['gardees']}",
          f"  Vues en leçon (hors score : il récite)    : {b['recitees']}",
          f"  Réponses rejetées par Bébitre             : {b['rejets']}",
          f"  Introuvables (LexCore a changé)           : {b['introuvables']}",
          f"  Sans réponse du serveur                   : {b['pannes']}", ""]
    if b["refuse"]:
        L.append("  ⛔ MODÈLE REFUSÉ pour ce travail : il a jugé « fausse » le seul vrai défaut.")
    elif b["valide"]:
        L.append("  ✅ Modèle accepté : il n'a pas fait disparaître le vrai défaut.")
    L += ["", "  Ce banc ne vérifie PAS que les lignes de preuve données sont les bonnes.",
          "  Le vrai défaut de LexCore sert aussi de leçon : ici le modèle le récite. Ce qui",
          "  prouve qu'il sait reconnaître un vrai défaut jamais vu, c'est l'examen de l'école.",
          "  Un avis d'IA n'est pas une preuve.", "",
          "  Ligne pour le README (tableau « Score des modèles sur le banc ») :", "  " + ligne_readme(b)]
    return "\n".join(L)
