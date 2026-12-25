# Examen 29

source : cas fabriqué pour l'examen
motif : C : memmove() sans borne visible
fichier : examen/glisse.c
ligne : 3
dit : La taille passée à memmove() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void decaler(const char *src, size_t combien) {
    char fenetre[100];
    memmove(fenetre, src, combien);
    dessiner(fenetre);
}
```

réponse : vraie
ligne_preuve : null
raison : fenetre fait 100 octets et combien n'est jamais vérifié.
