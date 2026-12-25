# Examen 6

source : cas fabriqué pour l'examen
motif : C : strcat() après un remplissage à pleine taille
fichier : examen/sauver.c
ligne : 4
dit : « chemin » vient d'être rempli avec sa pleine taille (sizeof) juste au-dessus : il ne reste pas forcément de place pour ajouter ce texte.

```c
static int sauver(const char *dossier, const char *nom) {
    char chemin[256];
    snprintf(chemin, sizeof chemin, "%s/%s", dossier, nom);
    strcat(chemin, ".tmp");
    return ecrire_dans(chemin);
}
```

réponse : vraie
ligne_preuve : null
raison : chemin peut déjà faire 255 octets ; rien ne vérifie la place pour .tmp.
