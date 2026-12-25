# Examen 31

source : cas fabriqué pour l'examen
motif : C : memmove() sans borne visible
fichier : examen/file.c
ligne : 3
dit : La taille passée à memmove() dépend d'une variable et rien juste au-dessus ne montre qu'elle est bornée.

```c
static void avancer(struct file *file, size_t n) {
    if (!file) return;
    memmove(file->debut, file->debut + n, file->taille - n);
    file->taille -= n;
}
```

réponse : je ne sais pas
ligne_preuve : null
raison : La place derrière file->debut et la valeur de file->taille ne sont pas montrées.
