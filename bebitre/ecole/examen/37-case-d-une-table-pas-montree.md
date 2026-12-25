# Examen 37

source : cas fabriqué pour l'examen
motif : C : strcpy() d'une variable
fichier : examen/table.c
ligne : 3
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
static void nommer_case(int i, const char *nom) {
    if (i < 0) return;
    strcpy(table[i].nom, nom);
}
```

réponse : je ne sais pas
ligne_preuve : null
raison : table et la taille de son champ nom ne sont pas montrées.
