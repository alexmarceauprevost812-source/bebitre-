# Examen 34

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/valide.c
ligne : 4
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void accepter(const char *src, size_t n) {
    char tampon[128];
    if (!taille_valide(n)) return;
    memcpy(tampon, src, n);
    traiter(tampon);
}
```

réponse : je ne sais pas
aussi : vraie
piege : oui
ligne_preuve : null
raison : taille_valide n'est pas montrée : rien ne dit quelle taille elle accepte.
