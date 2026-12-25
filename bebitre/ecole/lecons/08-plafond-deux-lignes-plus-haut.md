# Leçon 8 — le plafond est deux lignes plus haut

source : LexCore, bureau/verrou.h ligne 58
motif : C : memcpy() sans borne visible
fichier : bureau/verrou.h
ligne : 9
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
#define CODE_MAX 63
#define TOURS 5000

static inline void empreinte(const unsigned char sel[16], const char *code, unsigned char but[32]) {
    unsigned char m[16 + 32 + CODE_MAX + 1] = { 0 };
    size_t n = strlen(code);
    if (n > CODE_MAX) n = CODE_MAX;
    memcpy(m, sel, 16);
    memcpy(m + 48, code, n);
    for (int i = 0; i < TOURS; i++) { sha256(m, 48 + n, but); memcpy(m + 16, but, 32); }
}
```

réponse : fausse
ligne_preuve : 7
raison : La preuve est la ligne 7, pas la ligne signalée : n est plafonné à CODE_MAX, et m a 48 + CODE_MAX + 1 octets.
