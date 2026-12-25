# Leçon 5 — on ajoute un texte sans le mesurer

source : exemple fabriqué (LexCore n'a qu'un seul vrai défaut)
motif : C : strcat() d'une variable
fichier : essai/saluer.c
ligne : 4
dit : strcat() ajoute sans vérifier la place qui reste.

```c
static void saluer(const char *prenom) {
    char message[16];
    strcpy(message, "Bonjour, ");
    strcat(message, prenom);
    afficher(message);
}
```

réponse : vraie
ligne_preuve : null
raison : message fait 16 octets, il en reste 6, et rien ne mesure prenom avant de l'ajouter.
