# L'école de Bébitre-IA

Ce dossier, c'est tout ce que le modèle local reçoit avant chaque alerte.
Ni plus ni moins. Tu peux le lire et le changer.

- `role.md` — le rôle. Le fichier au complet est donné tel quel au modèle.
- `lecons/` — des exemples corrigés. Il en faut des TROIS réponses (« vraie »,
  « fausse », « je ne sais pas »), sinon le modèle apprend à toujours dire la même.
- `examen/` — d'AUTRES cas que les leçons. Le modèle ne les voit jamais comme
  leçons : il les passe une fois, et sa note est gardée dans `.bebitre/` du projet.

Ce fichier-ci n'est pas donné au modèle.

## Écrire une leçon ou un cas d'examen

    # Un titre pour toi

    source : d'où vient l'exemple (pour toi)
    motif : C : memcpy() sans borne visible
    fichier : bureau/exemple.c
    ligne : 6                  ← la ligne signalée, comptée dans le bloc de code
    dit : ce que l'outil dit de cette ligne

    (un bloc de code entre trois accents graves)

    réponse : fausse           ← vraie, fausse ou je ne sais pas
    ligne_preuve : 5           ← examen : plusieurs lignes acceptées, « 5, 6 »
    raison : une phrase

Pour un cas d'examen, deux lignes de plus sont possibles :

    aussi : vraie              ← une autre réponse acceptée
    piege : oui                ← y répondre « fausse » est une faute grave

Les numéros de ligne que TU écris partent de 1, dans le bloc de code. Ceux que le
modèle voit sont décalés (chaque cas a son décalage) : il ne peut pas recopier
« ligne 1 » d'une leçon. Bébitre fait le calcul.

## Ce qui ne dépend PAS de l'école

- Si tu changes un fichier ici, l'examen est repassé au prochain `--ia`.
- Bébitre vérifie toujours la réponse elle-même : JSON exact, ligne de preuve
  qui existe. L'école guide, elle ne remplace pas la vérification.
- Les commentaires du code ne sont jamais montrés au modèle, même dans une leçon.
