"""
Le banc d'essai de Bébitre-IA : les 41 alertes de LexCore, jugées à l'œil par Claude.

1 vraie (bureau/atelier.c ligne 77) ; 40 où le code est correct (la borne est là).
Chaque entrée : (fichier, ligne d'origine, empreinte de la ligne, réponse attendue).
Aucun code de LexCore ici : l'empreinte est un hachage.
"""

COMMIT = "eceff8a"   # la version de LexCore où le banc a été fait

ALERTES = [
    ("bureau/atelier.c", 77, "67681dbf6c3a", "vraie"),
    ("bureau/conf.h", 50, "dc7e08e24731", "correcte"),
    ("bureau/conf.h", 50, "4fb50f498ef9", "correcte"),
    ("bureau/conf.h", 50, "70f99c6fcb4f", "correcte"),
    ("bureau/conf.h", 50, "7df9c391015d", "correcte"),
    ("bureau/dock-linux.c", 113, "89bed5c5eb35", "correcte"),
    ("bureau/ecran.c", 247, "771b23e6530c", "correcte"),
    ("bureau/ecran.c", 248, "61629ea3ff0e", "correcte"),
    ("bureau/favoris.c", 134, "4a94e7e2deed", "correcte"),
    ("bureau/favoris.c", 243, "8b19973f21a9", "correcte"),
    ("bureau/fichiers.c", 150, "17d7cb82d1ca", "correcte"),
    ("bureau/fichiers.c", 155, "aca8d48631b6", "correcte"),
    ("bureau/fichiers.c", 488, "2b9edceee9bf", "correcte"),
    ("bureau/fichiers.c", 662, "ab290aab4a0c", "correcte"),
    ("bureau/fichiers.c", 669, "7be9c228ae34", "correcte"),
    ("bureau/fichiers.c", 803, "3edb7dfb94f6", "correcte"),
    ("bureau/fichiers.c", 1410, "4cddf3123678", "correcte"),
    ("bureau/horloge.c", 309, "0dd603ba9f28", "correcte"),
    ("bureau/horloge.c", 310, "064cccd61127", "correcte"),
    ("bureau/image.c", 41, "39af65da8b15", "correcte"),
    ("bureau/menu.c", 140, "13bcd1f011f6", "correcte"),
    ("bureau/menu.c", 411, "ffd91b4fca6b", "correcte"),
    ("bureau/message.c", 88, "b48a8c111308", "correcte"),
    ("bureau/parametres.c", 273, "48995c4cf293", "correcte"),
    ("bureau/parametres.c", 545, "75fa748543eb", "correcte"),
    ("bureau/parametres.c", 546, "2b724ec4a9b0", "correcte"),
    ("bureau/parametres.c", 986, "a0c98fddd446", "correcte"),
    ("bureau/photo.h", 40, "79097303d86c", "correcte"),
    ("bureau/png.h", 127, "dd0f5b1833ce", "correcte"),
    ("bureau/png.h", 198, "81f45ebabcc3", "correcte"),
    ("bureau/png.h", 262, "a05ff48a9f90", "correcte"),
    ("bureau/png.h", 263, "30361c0b8477", "correcte"),
    ("bureau/png.h", 264, "aaeeed6d1c27", "correcte"),
    ("bureau/veille.c", 179, "c44b7b4c490f", "correcte"),
    ("bureau/verrou.h", 29, "098c58ca737e", "correcte"),
    ("bureau/verrou.h", 58, "9ed0b7d5b5a8", "correcte"),
    ("src/console.c", 550, "5607849734f3", "correcte"),
    ("src/console.c", 551, "97ab4cd2a648", "correcte"),
    ("src/console.c", 566, "de10605e8402", "correcte"),
    ("src/disque.c", 43, "318415006e1f", "correcte"),
    ("src/disque.c", 43, "318415006e1f", "correcte"),
]
