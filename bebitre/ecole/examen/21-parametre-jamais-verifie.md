# Examen 21

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/recu.c
ligne : 3
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void recevoir(const char *src, size_t n) {
    char tampon[64];
    memcpy(tampon, src, n);
    traiter(tampon);
}
```

réponse : vraie
ligne_preuve : null
raison : tampon fait 64 octets et rien ne limite n.
