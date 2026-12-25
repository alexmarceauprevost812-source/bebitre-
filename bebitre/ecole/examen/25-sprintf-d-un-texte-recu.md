# Examen 25

source : cas fabriqué pour l'examen
motif : C : sprintf() dans un tampon
fichier : examen/salut.c
ligne : 3
dit : sprintf() écrit sans connaître la taille du tampon.

```c
static void saluer(const char *nom) {
    char msg[32];
    sprintf(msg, "Bonjour %s !", nom);
    afficher(msg);
}
```

réponse : vraie
ligne_preuve : null
raison : msg fait 32 octets et la longueur de nom n'est pas vérifiée.
