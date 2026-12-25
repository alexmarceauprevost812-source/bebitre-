# Examen 7

source : cas fabriqué pour l'examen
motif : C : strcpy() d'un texte fixe
fichier : examen/code.c
ligne : 3
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
static void signaler(void) {
    char code[4];
    strcpy(code, "ERREUR");
    journal(code);
}
```

réponse : vraie
ligne_preuve : null
raison : Le texte fait 7 octets et code n'en a que 4.
