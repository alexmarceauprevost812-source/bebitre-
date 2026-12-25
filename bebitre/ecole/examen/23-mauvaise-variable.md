# Examen 23

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/deux.c
ligne : 4
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void fusionner(const char *a, size_t n, size_t m) {
    char t[32];
    if (m > 31) m = 31;
    memcpy(t, a, n);
    t[m] = 0;
}
```

réponse : vraie
ligne_preuve : null
raison : C'est m qui est plafonné ; n, la taille copiée, ne l'est pas.
