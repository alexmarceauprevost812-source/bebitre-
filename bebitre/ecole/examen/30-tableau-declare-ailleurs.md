# Examen 30

source : cas fabriqué pour l'examen
motif : C : strcpy() d'une variable
fichier : examen/journal.c
ligne : 4
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
extern char journal[];

static void noter_ligne(const char *ligne) {
    strcpy(journal, ligne);
}
```

réponse : je ne sais pas
ligne_preuve : null
raison : journal est déclaré ailleurs : sa taille n'est pas montrée.
