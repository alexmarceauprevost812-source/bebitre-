# Examen 1

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/nommer.c
ligne : 7
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
#define NOM_MAX 48

static void nommer(struct fiche *f, const char *nom) {
    char propre[NOM_MAX];
    size_t n = strlen(nom);
    if (n > NOM_MAX - 1) n = NOM_MAX - 1;
    memcpy(propre, nom, n);
    propre[n] = 0;
    ranger(f, propre);
}
```

réponse : fausse
ligne_preuve : 6
raison : n est plafonné à NOM_MAX - 1 juste avant.
