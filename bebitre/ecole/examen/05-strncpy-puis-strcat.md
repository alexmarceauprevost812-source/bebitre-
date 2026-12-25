# Examen 5

source : cas fabriqué pour l'examen
motif : C : strcat() après un remplissage à pleine taille
fichier : examen/etiquette.c
ligne : 6
dit : « titre » vient d'être rempli avec sa pleine taille (sizeof) juste au-dessus : il ne reste pas forcément de place pour ajouter ce texte.

```c
#define LONG_NOM 32

static void etiquette(const char *nom) {
    char titre[LONG_NOM];
    strncpy(titre, nom, sizeof titre);
    strcat(titre, " *");
    afficher(titre);
}
```

réponse : vraie
ligne_preuve : null
raison : titre peut être plein après strncpy ; strcat écrit après.
