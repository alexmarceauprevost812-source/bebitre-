# Leçon 10 — la destination est un paramètre

source : exemple fabriqué
motif : C : strcpy() d'une variable
fichier : essai/joueur.c
ligne : 2
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
static void ecrire_nom(char *sortie, const struct joueur *j) {
    strcpy(sortie, j->nom);
}
```

réponse : je ne sais pas
ligne_preuve : null
raison : sortie est un paramètre : sa place est décidée par celui qui appelle, et elle n'est pas montrée.
