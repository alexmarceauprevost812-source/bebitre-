# Leçon 3 — la taille vient d'ailleurs

source : LexCore, bureau/dock-linux.c ligne 113 (fonction raccourcie)
motif : C : memcpy() sans borne visible
fichier : bureau/dock-linux.c
ligne : 4
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void dessiner(void) {
    if (!haut_dock) return;
    int bas = haut_dock - BOUT, premiere = pos / ENTREE, x = (LARGEUR - TUILE) / 2;
    memcpy(toile.rvb, dessous.rvb, (size_t)LARGEUR * (size_t)haut_dock * 3);
    /* … la suite dessine les tuiles … */
}
```

réponse : je ne sais pas
ligne_preuve : null
raison : La place de toile.rvb est décidée ailleurs : le code montré ne dit pas si elle suffit.
