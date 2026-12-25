# Leçon 1 — une borne juste au-dessus

source : LexCore, bureau/fichiers.c ligne 150
motif : C : memcpy() sans borne visible
fichier : bureau/fichiers.c
ligne : 7
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
#define LONG 1024

static const char *couper(XftFont *f, const char *t, int place) {
    static char s[LONG + 8];
    size_t n = strlen(t);
    if (n >= LONG) n = LONG - 1;
    memcpy(s, t, n);
    s[n] = 0;
    if (mesurer(f, s) <= place) return s;
    while (n > 0) {
        do n--; while (n > 0 && ((unsigned char)s[n] & 0xC0) == 0x80);
        strcpy(s + n, "…");
        if (mesurer(f, s) <= place) break;
    }
    return s;
}
```

réponse : fausse
ligne_preuve : 6
raison : n est ramené sous LONG juste avant memcpy, et s fait LONG + 8 octets.
