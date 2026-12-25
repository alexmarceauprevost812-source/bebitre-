# Examen 4

source : cas fabriqué pour l'examen
motif : C : strcpy() d'un texte fixe
fichier : examen/defaut.c
ligne : 3
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
static void defaut(void) {
    char nom[32];
    strcpy(nom, "invite");
    ouvrir_session(nom);
}
```

réponse : fausse
ligne_preuve : 2, 3
raison : Le texte fait 7 octets et nom en fait 32.
