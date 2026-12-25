# Examen 8

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/bloc.c
ligne : 2
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void copier_bloc(unsigned char *but, const unsigned char *de, size_t n) {
    memcpy(but, de, n);
}
```

réponse : je ne sais pas
ligne_preuve : null
raison : La place de but et la valeur de n viennent de l'appelant.
