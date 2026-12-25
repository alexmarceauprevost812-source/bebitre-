# Examen 11

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/copie.c
ligne : 5
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void recopier(const char *src, size_t len) {
    char buf[96];
    if (!src) return;
    if (len > sizeof(buf) - 1) len = sizeof(buf) - 1;
    memcpy(buf, src, len);
    buf[len] = 0;
    montrer(buf);
}
```

réponse : fausse
ligne_preuve : 4
raison : len est plafonné à sizeof(buf) - 1 juste avant.
