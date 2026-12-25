# Examen 3

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/remplir.c
ligne : 6
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
#define TAILLE 32

static unsigned char cases[TAILLE];

static void remplir(const unsigned char *src, size_t k) {
    if (k <= TAILLE) memcpy(cases, src, k);
}
```

réponse : fausse
ligne_preuve : 6
raison : k <= TAILLE est vérifié sur la même ligne.
