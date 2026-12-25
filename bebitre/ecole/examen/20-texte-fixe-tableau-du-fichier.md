# Examen 20

source : cas fabriqué pour l'examen
motif : C : strcpy() d'un texte fixe
fichier : examen/etat.c
ligne : 4
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
static char etat[24];

static void demarrer(void) {
    strcpy(etat, "pret");
    signaler(etat);
}
```

réponse : fausse
ligne_preuve : 1
raison : Le texte fait 5 octets et etat est déclaré avec 24.
