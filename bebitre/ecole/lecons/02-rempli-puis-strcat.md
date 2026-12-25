# Leçon 2 — rempli à pleine taille, puis strcat

source : LexCore, bureau/atelier.c ligne 77 (le seul vrai défaut trouvé)
motif : C : strcat() après un remplissage à pleine taille
fichier : bureau/atelier.c
ligne : 8
dit : « c » vient d'être rempli avec sa pleine taille (sizeof) juste au-dessus : il ne reste pas forcément de place pour ajouter ce texte.

```c
static char atelier[300];

static void chemin_de(char *but, size_t place, const char *nom) { snprintf(but, place, "%s/%s", atelier, nom); }

static FILE *commencer(const char *nom) {
    char c[400];
    chemin_de(c, sizeof c, nom);
    strcat(c, ".neuf");
    if (!vrai_dossier(atelier)) return NULL;
    unlink(c);
    return ouvrir_neuf(c);
}
```

réponse : vraie
ligne_preuve : null
raison : chemin_de remplit c jusqu'à sa pleine taille (sizeof c) ; rien ne vérifie la place pour ajouter .neuf.
