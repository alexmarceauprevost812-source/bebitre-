# Examen 14

source : cas fabriqué pour l'examen
motif : C : strcpy() d'une variable
fichier : examen/nom.c
ligne : 4
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
static int retenir(const char *nom) {
    char copie[40];
    if (strlen(nom) >= sizeof(copie)) return -1;
    strcpy(copie, nom);
    return ranger(copie);
}
```

réponse : fausse
ligne_preuve : 3
raison : La longueur de nom est vérifiée contre sizeof(copie) avant strcpy.
