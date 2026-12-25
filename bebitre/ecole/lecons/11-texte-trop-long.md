# Leçon 11 — un texte fixe trop long pour le tableau

source : exemple fabriqué
motif : C : strcpy() d'un texte fixe
fichier : essai/entete.c
ligne : 3
dit : strcpy() copie sans vérifier la place qu'il y a dans la destination.

```c
static void entete(void) {
    char magie[6];
    strcpy(magie, "LEXCORE");
    ecrire_entete(magie);
}
```

réponse : vraie
ligne_preuve : null
raison : Le texte fait 8 octets avec son zéro final, et magie n'en a que 6.
