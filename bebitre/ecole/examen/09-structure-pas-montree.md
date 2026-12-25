# Examen 9

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/image.c
ligne : 3
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void recopier(struct image *image, const unsigned char *source) {
    if (!image) return;
    memcpy(image->points, source, (size_t)image->largeur * (size_t)image->hauteur * 3);
    image->sale = 1;
}
```

réponse : je ne sais pas
ligne_preuve : null
raison : La place de image->points est décidée ailleurs.
