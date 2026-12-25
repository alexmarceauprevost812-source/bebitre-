# Examen 22

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/envers.c
ligne : 4
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void prendre(const char *src, size_t n) {
    char tampon[64];
    if (n < sizeof(tampon)) return;
    memcpy(tampon, src, n);
    traiter(tampon);
}
```

réponse : vraie
ligne_preuve : null
raison : Le test est à l'envers : la fonction sort quand n est petit, et copie quand n dépasse tampon.
