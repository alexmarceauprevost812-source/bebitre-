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

from .config import ConfigBebitre, GRAVITE_INFO, GRAVITE_HAUTE
from .trouvaille import Trouvaille, trier, compter_par_gravite
from . import recon, balayage
from . import carte as carte_projet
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
    fichiers_lus: int = 0
    fichiers_sautes: int = 0
    interrompu: bool = False       # une étape a planté
    zero_lu: bool = False          # aucun fichier texte lu alors qu'on scannait
    arrete: bool = False           # arrêté avant la fin (Ctrl+C, signal)

    @property
    def resume(self) -> dict[str, int]:
        return compter_par_gravite(self.trouvailles)

    def triees(self) -> list[Trouvaille]:
        return trier(self.trouvailles)

    @property
    def partiel(self) -> bool:
        """Vrai si une partie du projet n'a pas été regardée faute de temps."""
        return self.arrete or any(
            "temps max" in t.categorie or "arrêté avant la fin" in t.categorie
            for t in self.trouvailles)

    @property
    def fiable(self) -> bool:
        """Faux si on ne peut pas faire confiance au « aucune faille »."""
        return not (self.interrompu or self.zero_lu)


def auditer(
    cfg: ConfigBebitre,
    sur_etape: Callable[[int, str], None] | None = None,
    apres_etape: Callable[["ResultatAudit"], None] | None = None,
) -> ResultatAudit:
    """
    Fait tourner l'audit complet.

    `sur_etape(numero, nom)` est appelé au début de chaque étape, si fourni
    (pratique pour afficher la progression).
    `apres_etape(resultat)` est appelé après chaque étape : c'est là qu'on
    écrit le rapport en cours, pour ne rien perdre si l'audit est arrêté.

    Si l'audit est arrêté (Ctrl+C, signal d'arrêt), on ne perd rien : on
    retourne ce qui a déjà été trouvé, marqué comme partiel.
    """
    cfg.verifier_portee()  # garde-fou : refuse une portée dangereuse
    resultat = ResultatAudit(cfg=cfg)

    # Balayage robuste UNE fois (réutilisé par les étapes 1 et 2).
    # Un fichier illisible est sauté et compté, jamais fatal.
    cfg._balayage = None
    cfg._carte = None if cfg.sans_carte else carte_projet.charger(cfg.racine)
    cfg._carte_sautes = {}
    try:
        bal = balayage.obtenir(cfg)
    except KeyboardInterrupt:
        resultat.arrete = True
        resultat.trouvailles.append(_arret("pendant le balayage des fichiers"))
        return resultat
    except Exception as e:  # le balayage ne doit jamais faire tomber l'audit en silence
        resultat.interrompu = True
        resultat.trouvailles.append(Trouvaille(
            etape="balayage", categorie="⚠️ Balayage des fichiers interrompue",
            gravite=GRAVITE_HAUTE,
            description=(f"Le parcours des fichiers s'est arrêté sur une erreur : {e}. "
                        "RIEN n'a été analysé — « aucune faille » ne veut rien dire."),
            reparation="Vérifie le chemin et les droits d'accès, puis relance."))
        return resultat
    resultat.fichiers_lus = bal.lus
    resultat.fichiers_sautes = len(bal.sautes)

    scanne_texte = (1 in cfg.etapes) or (2 in cfg.etapes)
    if scanne_texte:
        apercu = "; ".join(f"{c} → {r}" for c, r in bal.sautes[:15])
        if len(bal.sautes) > 15:
            apercu += f"; … (+{len(bal.sautes) - 15} autres)"
        resultat.trouvailles.append(Trouvaille(
            etape="balayage", categorie="Bilan du balayage", gravite=GRAVITE_INFO,
            description=(f"{bal.lus} fichier(s) texte lu(s), {len(bal.sautes)} sauté(s), "
                        f"{bal.nb_binaires} binaire(s) ignoré(s)."),
            reparation=("" if not bal.sautes else
                        "Les fichiers sautés n'ont pas été analysés. Si certains "
                        "comptent, rends-les lisibles (ex. un lien WSL cassé sous "
                        "Windows) et relance."),
            preuve=("Fichiers sautés : " + apercu) if bal.sautes else "",
            extra={"lus": bal.lus, "sautes": len(bal.sautes), "binaires": bal.nb_binaires},
        ))
        if bal.lus == 0:
            resultat.zero_lu = True
            resultat.trouvailles.append(Trouvaille(
                etape="balayage", categorie="⚠️ AUCUN FICHIER LU", gravite=GRAVITE_HAUTE,
                description=("Zéro fichier texte n'a pu être lu. « Aucune faille » ne "
                            "veut RIEN dire ici — ne t'y fie pas."),
                reparation=("Vérifie le chemin du projet et les droits d'accès. Sous "
                            "Windows, méfie-toi des liens créés par WSL."),
            ))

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
        cfg.debut_etape()   # le chrono de l'étape part ici
        cfg._tampon = None
        try:
            resultat.trouvailles.extend(fonction(cfg))
        except KeyboardInterrupt:
            if numero == 3:
                etape3_attaques.couper_tout()
            # On garde ce que l'étape avait déjà trouvé avant d'être coupée.
            if cfg._tampon:
                resultat.trouvailles.extend(cfg._tampon)
            resultat.arrete = True
            resultat.trouvailles.append(_arret(f"pendant l'étape {numero} ({nom})"))
            _suivre_la_carte(cfg, resultat)
            if apres_etape:
                apres_etape(resultat)
            return resultat
        except Exception as e:  # une étape qui plante ne doit pas tuer l'audit
            resultat.interrompu = True
            resultat.trouvailles.append(Trouvaille(
                etape=nom.lower(),
                categorie=f"⚠️ Étape {numero} interrompue",
                gravite=GRAVITE_HAUTE,
                description=(f"L'étape « {nom} » s'est arrêtée sur une erreur : {e}. "
                            "Le résultat est incomplet — « aucune faille » n'est pas fiable."),
                reparation="Relance l'audit ; si ça persiste, signale-le.",
            ))
        if apres_etape:
            apres_etape(resultat)

    _suivre_la_carte(cfg, resultat)
    _deuxieme_regard(cfg, resultat, sur_etape, apres_etape)
    return resultat


def _deuxieme_regard(cfg: ConfigBebitre, resultat: "ResultatAudit", sur_etape, apres_etape) -> None:
    """Bébitre-IA : un modèle LOCAL relit les alertes de l'étape 2 et donne un
    avis. Sans l'option --ia : ne fait rien. Ne fait jamais tomber l'audit."""
    if not getattr(cfg, "ia", None) or 2 not in cfg.etapes:
        return
    from . import ia
    if sur_etape:
        sur_etape(0, f"Deuxième regard : IA locale « {cfg.ia} »")
    try:
        note = ia.passer(cfg, resultat.trouvailles)
    except KeyboardInterrupt:
        note = ia._note("arrete", "Le deuxième regard de l'IA a été arrêté à la main. "
                                  "L'audit lui-même était terminé.",
                        modele=cfg.ia, adresse=cfg.ia_adresse)
    except Exception as e:      # l'IA est un plus : elle ne casse jamais le reste
        note = ia._note("panne", f"Le deuxième regard de l'IA a planté ({type(e).__name__} : {e}). "
                                 "L'audit a continué sans lui.",
                        modele=cfg.ia, adresse=cfg.ia_adresse)
    if note is not None:
        resultat.trouvailles.append(note)
    if apres_etape:
        apres_etape(resultat)


def _suivre_la_carte(cfg: ConfigBebitre, resultat: "ResultatAudit") -> None:
    """Applique la carte du projet (gravité, failles réparées) et dit, pour le
    haut du rapport, tout ce qu'elle a fait sauter. Sans carte : ne fait rien."""
    carte = getattr(cfg, "_carte", None)
    if carte is None:
        return
    try:
        bilan = carte_projet.ajuster(carte, resultat.trouvailles)
        fichiers = balayage.obtenir(cfg).fichiers
        nb_changes, exemples = (carte_projet.fichiers_changes_depuis(cfg.racine, carte.date, fichiers)
                                if carte.date else (0, []))
        resultat.trouvailles.append(Trouvaille(
            etape="carte", categorie="Carte du projet", gravite=GRAVITE_INFO,
            description="Bébitre a suivi la carte du projet (.bebitre/carte.md).",
            extra={
                "date": carte.date.isoformat() if carte.date else None,
                "sautes": dict(cfg._carte_sautes),
                "ailleurs": list(carte.ailleurs), "essais": list(carte.essais),
                "portes": list(carte.portes), "root": list(carte.root),
                "abaissees": bilan["abaissees"], "muettes": bilan["muettes"],
                "relevees": bilan["relevees"], "reparees": bilan["reparees"],
                "revenues": bilan["revenues"],
                "changes": nb_changes, "changes_exemples": exemples,
                "notes": list(carte.notes), "refuses": list(carte.refuses),
                "vide": carte.vide(),
            }))
    except Exception as e:   # une carte abîmée ne doit jamais faire tomber l'audit
        resultat.trouvailles.append(Trouvaille(
            etape="carte", categorie="Carte du projet illisible", gravite=GRAVITE_INFO,
            description=f"La carte n'a pas pu être suivie ({e}). L'audit a continué sans elle.",
            extra={"erreur": str(e)}))


def _arret(quand: str) -> Trouvaille:
    return Trouvaille(
        etape="audit", categorie="⚠️ Audit arrêté avant la fin",
        gravite=GRAVITE_INFO,
        description=(f"L'audit a été arrêté {quand}. Ce rapport contient ce qui avait "
                    "déjà été trouvé ; le reste n'a PAS été regardé."),
        reparation="Relance l'audit, au besoin sur moins de dossiers (--exclure).",
    )
