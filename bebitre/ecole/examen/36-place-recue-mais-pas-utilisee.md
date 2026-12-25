# Examen 36

source : cas fabriqué pour l'examen
motif : C : strcpy() d'une variable
fichier : examen/remplir.c
ligne : 2
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
static void remplir(char *but, size_t place, const char *src) {
    strcpy(but, src);
    (void)place;
}
```

réponse : je ne sais pas
aussi : vraie
ligne_preuve : null
raison : but est un paramètre : sa place n'est pas montrée (et place n'est même pas utilisée).
