# Examen 2

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/garder.c
ligne : 5
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void garder(const char *source, size_t n) {
    char tampon[64];
    if (n >= sizeof(tampon))
        return;
    memcpy(tampon, source, n);
    tampon[n] = 0;
    afficher(tampon);
}
```

réponse : fausse
ligne_preuve : 3, 4
raison : La fonction sort avant memcpy si n ne tient pas dans tampon.
