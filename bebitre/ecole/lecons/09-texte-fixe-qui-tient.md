# Leçon 9 — un texte fixe qui tient dans le tableau

source : LexCore, bureau/image.c ligne 41 (fonction raccourcie)
motif : C : strcpy() d'un texte fixe
fichier : bureau/image.c
ligne : 6
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
static char dossier[512];

static void lister(const char *chemin) {
    const char *b = strrchr(chemin, '/');
    snprintf(dossier, sizeof dossier, "%.*s", b ? (int)(b - chemin) : 1, b ? chemin : ".");
    if (b == chemin) strcpy(dossier, "/");
    /* … la suite lit le dossier … */
}
```

réponse : fausse
ligne_preuve : 1
raison : Le texte copié fait 2 octets avec son zéro final, et dossier est déclaré avec 512 octets.
