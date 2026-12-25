# Examen 13

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/borne.c
ligne : 8
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static size_t borner(size_t n) {
    return n > 63 ? 63 : n;
}

static void noter(const char *src, size_t n) {
    char tampon[64];
    n = borner(n);
    memcpy(tampon, src, n);
    tampon[n] = 0;
}
```

réponse : fausse
ligne_preuve : 7
raison : borner, dont le code est montré, ramène n à 63 au plus ; tampon fait 64.
