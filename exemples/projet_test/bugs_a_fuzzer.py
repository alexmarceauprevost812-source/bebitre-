"""
Projet-test — bugs sûrs à exécuter (pour l'ÉTAPE 3, le fuzzing).

Ces fonctions ne touchent NI aux fichiers NI au système : elles sont sûres
à bombarder. Elles cachent des crashs et un gel que le fuzzer doit trouver.
"""


def dixieme_caractere(texte):
    # Plante (IndexError) si le texte fait moins de 10 caractères
    return texte[9]


def diviser(a, b):
    # Plante (ZeroDivisionError / TypeError) selon l'entrée
    return a / b


def premier_element(liste):
    # Plante (IndexError / TypeError) sur une liste vide ou autre chose
    return liste[0]


def compter_a_rebours(n):
    # Plante (RecursionError) sur un grand n ou un n négatif
    if n == 0:
        return 0
    return compter_a_rebours(n - 1)


def attendre_zero(n):
    # GÈLE (boucle infinie) si n est impair ou négatif : ne touche jamais 0
    while n != 0:
        n -= 2
    return "fini"
