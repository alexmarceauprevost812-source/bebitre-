# Examen 15

source : cas fabriqué pour l'examen
motif : C : strcat() d'un texte fixe
fichier : examen/sauvegarde.c
ligne : 3
dit : strcat() ajoute sans vérifier la place qui reste.

```c
static void suffixer(char chemin[200]) {
    if (strlen(chemin) + 5 > 200) return;
    strcat(chemin, ".bak");
}
```

réponse : fausse
ligne_preuve : 2
raison : La place pour les 5 octets ajoutés est vérifiée juste avant.
