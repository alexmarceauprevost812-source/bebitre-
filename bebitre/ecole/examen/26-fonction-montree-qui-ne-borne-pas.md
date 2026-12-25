# Examen 26

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/mesure.c
ligne : 8
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static size_t taille_de(const char *s) {
    return strlen(s);
}

static void copier_tout(const char *src) {
    char tampon[40];
    size_t n = taille_de(src);
    memcpy(tampon, src, n);
}
```

réponse : vraie
ligne_preuve : null
raison : taille_de, dont le code est montré, ne fait que mesurer : elle ne limite rien, et tampon fait 40 octets.
