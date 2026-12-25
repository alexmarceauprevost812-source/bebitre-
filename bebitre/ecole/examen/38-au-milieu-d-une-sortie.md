# Examen 38

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/sortie.c
ligne : 2
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static size_t ajouter(unsigned char *sortie, size_t pos, const unsigned char *bloc, size_t n) {
    memcpy(sortie + pos, bloc, n);
    return pos + n;
}
```

réponse : je ne sais pas
ligne_preuve : null
raison : sortie est un paramètre : on ne voit pas combien de place il reste après pos.
