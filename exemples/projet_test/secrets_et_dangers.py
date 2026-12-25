"""
Projet-test — secrets et appels dangereux (pour les ÉTAPES 1 et 2).

VOLONTAIREMENT mauvais. Ne copie jamais ça dans un vrai projet.
Les étapes 1 et 2 lisent le code SANS l'exécuter, donc ce fichier est
parfait pour montrer ce que Bébitre repère à l'œil.

Note : on n'écrit PAS ici de fausse clé au format d'un vrai fournisseur
(Stripe, GitHub…), parce que la protection de GitHub bloquerait le dépôt —
ce qui prouve justement que l'étape 1 sert à quelque chose ! La détection
des formats de fournisseurs est vérifiée dans tests/test_fume.py.
"""

import hashlib
import os
import subprocess

# --- Étape 1 doit trouver ça : des secrets en clair (tous FAUX) -------------
mot_de_passe_bd = "Sup3rM0tDeP4sse!"
cle_api_interne = "a9F3kL2pQ7xZ1mN4bV6cW8yR0tE5uH3jD"   # longue, aléatoire
jeton_session = "e7Hc0Lp2Qr9Xy4Zb6Vn8Wm1Kt3Ug5Df7Aa"


# --- Étape 2 doit pointer ces appels dangereux ------------------------------
def lancer_commande(entree_utilisateur):
    return subprocess.run("echo " + entree_utilisateur, shell=True)  # injection


def calculer(expression):
    return eval(expression)  # exécute du texte comme du code


def effacer_fichier(nom):
    os.system("rm -f " + nom)  # injection de commande


def hacher_mot_de_passe(mdp):
    return hashlib.md5(mdp.encode()).hexdigest()  # hachage faible
