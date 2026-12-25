# Leçon 6 — une boucle bornée, un tampon assez grand

source : LexCore, bureau/veille.c ligne 179 (fonction raccourcie)
motif : C : strcat() dans une boucle
fichier : bureau/veille.c
ligne : 8
dit : strcat() est appelé dans une boucle : chaque tour ajoute au tampon.

```c
#define CODE_MAX 63

static void peindre_heure(void) {
    char texte[CODE_MAX * 4 + 1] = "";
    time_t s = time(NULL);
    struct tm h;
    localtime_r(&s, &h);
    if (*code) for (int i = 0; code[i] && i < 24; i++) strcat(texte, "● ");
    else snprintf(texte, sizeof texte, "%02d:%02d", h.tm_hour, h.tm_min);
    centrer(*code ? petite : heure, *code ? &orange : &blanc, verrouillee ? 40 : 52, texte);
}
```

réponse : fausse
ligne_preuve : 8
raison : La boucle s'arrête à 24 tours de 4 octets (96), et texte fait CODE_MAX * 4 + 1 = 253 octets.
