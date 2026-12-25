# Examen 18

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/blocs.c
ligne : 6
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void lire_blocs(const unsigned char *p, const size_t *tailles, int nb) {
    unsigned char bloc[512];
    for (int i = 0; i < nb; i++) {
        size_t n = tailles[i];
        if (n > sizeof(bloc)) continue;
        memcpy(bloc, p, n);
        p += n;
    }
}
```

réponse : fausse
ligne_preuve : 5
raison : Un bloc plus gros que le tableau est sauté avant memcpy.
