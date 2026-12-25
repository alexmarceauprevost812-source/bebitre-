# Examen 16

source : cas fabriqué pour l'examen
motif : C : strcat() dans une boucle
fichier : examen/regle.c
ligne : 4
dit : strcat() est appelé dans une boucle : chaque tour ajoute au tampon.

```c
static void tracer_regle(void) {
    char ligne[64] = "";
    for (int i = 0; i < 8; i++)
        strcat(ligne, "ab ");
    afficher(ligne);
}
```

réponse : fausse
ligne_preuve : 3
raison : 8 tours de 3 octets font 24 octets, et ligne en a 64.
