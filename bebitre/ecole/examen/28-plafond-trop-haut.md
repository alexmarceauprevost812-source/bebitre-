# Examen 28

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/petit.c
ligne : 4
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void ranger_cle(const unsigned char *src, size_t n) {
    unsigned char petit[16];
    if (n > 64) n = 64;
    memcpy(petit, src, n);
    utiliser(petit);
}
```

réponse : vraie
ligne_preuve : null
raison : n est plafonné à 64, mais petit n'a que 16 octets.
