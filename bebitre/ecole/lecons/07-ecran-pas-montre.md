# Leçon 7 — les tailles sont dans une structure pas montrée

source : LexCore, src/console.c ligne 566 (fonction raccourcie)
motif : C : memcpy() sans borne visible
fichier : src/console.c
ligne : 7
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
void console_rafraichir(void) {
    int L = LARGEUR, H = HAUTEUR, stride = (int)ecran.largeur;
    for (int y = 0; y < H; y++) {
        if (!sale[y]) continue;
        sale[y] = 0;
        for (int py = y * 16; py < y * 16 + 16; py++)
            memcpy((void *)(lfb + py * ecran.pas), tampon + py * stride, ecran.largeur * 4);
    }
}
```

réponse : je ne sais pas
ligne_preuve : null
raison : La place de lfb et de tampon dépend de ecran, qui n'est pas montré.
