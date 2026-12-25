# Examen 40

source : cas fabriqué pour l'examen
motif : C : strcat() d'une variable
fichier : examen/message.c
ligne : 3
dit : strcat() ajoute sans vérifier la place qui reste.

```c
static void completer(struct message *m, const char *suite) {
    if (!m || !suite) return;
    strcat(m->texte, suite);
}
```

réponse : je ne sais pas
ligne_preuve : null
raison : La place de m->texte n'est pas montrée.
