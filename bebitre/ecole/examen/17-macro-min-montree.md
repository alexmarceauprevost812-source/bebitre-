# Examen 17

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/min.c
ligne : 6
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
#define MIN(a, b) ((a) < (b) ? (a) : (b))

static void garder_titre(const char *s, size_t n) {
    char t[80];
    n = MIN(n, sizeof(t) - 1);
    memcpy(t, s, n);
    t[n] = 0;
}
```

réponse : fausse
ligne_preuve : 5
raison : MIN, dont le code est montré, plafonne n à sizeof(t) - 1.
