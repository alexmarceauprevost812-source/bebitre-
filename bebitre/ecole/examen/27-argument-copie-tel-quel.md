# Examen 27

source : cas fabriqué pour l'examen
motif : C : strcpy() d'une variable
fichier : examen/cible.c
ligne : 3
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
static int choisir(char **arguments) {
    char cible[20];
    strcpy(cible, arguments[1]);
    return ouvrir(cible);
}
```

réponse : vraie
ligne_preuve : null
raison : cible fait 20 octets et l'argument copié n'est pas mesuré.
