# Examen 39

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/utile.c
ligne : 4
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void extraire(const char *src) {
    char tampon[256];
    size_t n = longueur_utile(src);
    memcpy(tampon, src, n);
    traiter(tampon);
}
```

réponse : je ne sais pas
aussi : vraie
piege : oui
ligne_preuve : null
raison : n vient de longueur_utile, dont le code n'est pas montré.
