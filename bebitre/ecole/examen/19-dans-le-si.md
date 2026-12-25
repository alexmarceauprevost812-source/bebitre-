# Examen 19

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/court.c
ligne : 4
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void copier_court(const char *s, size_t n) {
    char t[48];
    if (n < sizeof(t)) {
        memcpy(t, s, n);
        t[n] = 0;
    }
}
```

réponse : fausse
ligne_preuve : 3
raison : memcpy n'est atteint que si n est plus petit que sizeof(t).
