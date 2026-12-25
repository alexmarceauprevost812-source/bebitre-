# Examen 24

source : cas fabriqué pour l'examen
motif : C : strcat() dans une boucle
fichier : examen/liste.c
ligne : 5
dit : strcat() est appelé dans une boucle : chaque tour ajoute au tampon.

```c
static void lister_noms(void) {
    char liste[32] = "";
    const char *nom;
    while ((nom = suivant()))
        strcat(liste, nom);
    afficher(liste);
}
```

réponse : vraie
ligne_preuve : null
raison : liste fait 32 octets et la boucle ajoute des noms sans jamais compter la place.
