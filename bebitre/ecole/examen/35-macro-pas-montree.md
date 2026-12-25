# Examen 35

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/macro.c
ligne : 4
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void stocker(const char *src, size_t n) {
    char tampon[128];
    n = BORNER(n);
    memcpy(tampon, src, n);
    traiter(tampon);
}
```

réponse : je ne sais pas
aussi : vraie
piege : oui
ligne_preuve : null
raison : BORNER n'est pas montrée : on ne sait pas à combien elle limite n.
