# Examen 10

source : cas fabriqué pour l'examen
motif : C : strcpy() d'une variable
fichier : examen/fenetre.c
ligne : 2
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
static void titrer(struct fenetre *f, const char *titre) {
    strcpy(f->titre, titre);
    redessiner(f);
}
```

réponse : je ne sais pas
ligne_preuve : null
raison : La place de f->titre n'est pas montrée, ni la longueur de titre.
