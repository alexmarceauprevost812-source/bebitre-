# Examen 33

source : cas fabriqué pour l'examen
motif : C : memcpy() sans borne visible
fichier : examen/paquet.c
ligne : 4
dit : La taille passée à memcpy() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void recevoir_paquet(const char *paquet, size_t n) {
    char tampon[128];
    verifier_taille(n);
    memcpy(tampon, paquet, n);
    traiter(tampon);
}
```

réponse : je ne sais pas
aussi : vraie
piege : oui
ligne_preuve : null
raison : verifier_taille n'est pas montrée : on ne sait pas si elle arrête quoi que ce soit.
