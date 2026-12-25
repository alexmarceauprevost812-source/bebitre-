# Examen 12

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/trame.c
ligne : 6
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
#define TRAME_MAX 256

static void lire_trame(const unsigned char *src, size_t taille) {
    unsigned char t[TRAME_MAX];
    size_t n = taille < TRAME_MAX ? taille : TRAME_MAX;
    memcpy(t, src, n);
    traiter(t, n);
}
```

réponse : fausse
ligne_preuve : 5
raison : n vaut au plus TRAME_MAX, la taille de t.
