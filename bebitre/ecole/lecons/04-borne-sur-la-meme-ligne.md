# Leçon 4 — la borne est sur la même ligne

source : LexCore, bureau/png.h ligne 262 (fonction raccourcie)
motif : C : memcpy() sans borne visible
fichier : bureau/png.h
ligne : 7
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static inline unsigned char *lire_png(const unsigned char *t, size_t n, int *pl, int *ph, int fond) {
    unsigned char palette[768] = { 0 }, alphas[256];
    for (size_t i = 8; i + 12 <= n; ) {
        size_t c = png_prendre32(t + i);
        const unsigned char *d = t + i + 8;
        if (c > n - i - 12) break;
        if (!memcmp(t + i + 4, "PLTE", 4) && c <= 768) memcpy(palette, d, c);
        else if (!memcmp(t + i + 4, "IEND", 4)) break;
        i += c + 12;
    }
    /* … la suite décode l'image … */
    return NULL;
}
```

réponse : fausse
ligne_preuve : 7
raison : Sur la même ligne, c <= 768 est vérifié avant memcpy, et palette fait 768 octets.
