# Examen 32

source : cas fabriqué pour l'examen
motif : C : strcpy() d'une variable
fichier : examen/obtenu.c
ligne : 3
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
static void etiqueter(const char *nom) {
    char *t = obtenir_tampon();
    strcpy(t, nom);
    poser(t);
}
```

réponse : je ne sais pas
ligne_preuve : null
raison : t vient de obtenir_tampon, dont le code n'est pas montré : sa place est inconnue.
