# 🕷️ Bébitre

**Une araignée dans ton code.**

Bébitre est une araignée qui rampe dans tes projets : elle trouve les secrets
et les failles, puis elle **attaque pour vrai** pour trouver où ça casse ou où
ça gèle. Et quand elle trouve une faille, au lieu de passer à la suivante, elle
**met le poids dessus** (acharnement) pour voir jusqu'où ça va — pour que tu
puisses solidifier ton projet *avant* qu'il parte au monde.

C'est un outil **légitime d'audit de sécurité**. Il travaille sur **TES
projets à toi**, pour trouver les failles et les **réparer**, jamais pour
fabriquer une arme réutilisable ailleurs.

> Produit du Québec 🕷️

---

## Les 4 étapes

Bébitre fait son travail en 4 étapes, dans l'ordre :

### 1. 🔑 Secrets
Fouille le code **et l'historique Git** pour trouver tout ce qui ne devrait
pas s'y trouver : clés API, jetons (GitHub, Stripe, Supabase…), mots de passe
en dur, clés privées, fichiers `.env` oubliés. Les secrets sont **masqués**
dans le rapport.

### 2. 🛡️ Carte des défenses
Lit le projet et dresse la carte de ses protections — et surtout de ses
**trous** : `eval`, `os.system`, `shell=True`, `pickle`, hachage faible,
`verify=False`, SQL assemblé à la main, erreurs avalées… C'est la carte qu'on
donne à l'étape 3 pour savoir où frapper.

### 3. 💥 Vraies attaques (fuzzing)
Ne lit plus seulement le code : le **brasse**. Le *flow* de l'araignée :

1. **Reconnaissance** — elle regarde TOUT le projet et décide par où commencer
   (les gros fichiers juteux d'abord, puis les plus petits).
2. **Découverte** — elle envoie des milliers d'entrées méchantes (vides, trop
   longues, mauvais type, valeurs folles, imbrications profondes…) à chaque
   fonction pour trouver ce qui **plante** (crash) ou **fige** (gel / jam).
3. **Acharnement** — dès qu'une faille est trouvée, elle met le poids dessus :
   elle mute autour de l'entrée fautive pour trouver pire, et réduit l'entrée
   au **plus petit cas qui casse** (pour pointer la vraie ligne).
4. **Résistance** — elle envoie des entrées de plus en plus grosses pour
   trouver ce qui ralentit, gonfle en mémoire ou fige sous la charge.

Tout tourne :
- sur une **copie** du projet (bac à sable), jamais sur l'original ;
- dans des sous-processus **isolés** (plusieurs fichiers en parallèle) avec des
  limites de mémoire et de temps.

### 4. 📄 Rapport (red team)
Rassemble tout, **trie du plus grave au moins grave**, pointe les **points
chauds** (les fichiers à réparer en premier), et pour chaque faille : le
fichier, la ligne, ce qui ne va pas, et **comment réparer**.

---

## Comment l'utiliser

### En ligne de commande

```bash
# Audit complet d'un projet
python -m bebitre /chemin/vers/LexCore

# Juste les secrets et la carte des défenses (ne lance aucune attaque)
python -m bebitre /chemin/vers/LexCore --etapes 1,2

# Fuzzing plus poussé
python -m bebitre /chemin/vers/LexCore --essais 150

# Acharnement plus long sur chaque faille (jusqu'à 120 s)
python -m bebitre /chemin/vers/LexCore --acharnement 120

# Sans l'étape 3 (aucune exécution de code)
python -m bebitre /chemin/vers/LexCore --sans-attaque
```

Les rapports sont écrits dans `<projet>/.bebitre/` (Markdown + JSON).

### Depuis l'app Claude (comme 3-2-1-action)

Bébitre peut se brancher dans Claude comme serveur MCP. Tu dis
« Bébitre, scanne LexCore » et Claude lance l'outil lui-même.
Voir **[MCP.md](MCP.md)** pour la configuration.

### Essaie-le tout de suite

Un projet-test volontairement plein de failles est fourni :

```bash
python -m bebitre exemples/projet_test --etapes 1,2
```

---

## Les règles de l'outil (garde-fous)

Ces règles sont codées dans Bébitre, pas juste écrites ici :

- **Tes projets seulement.** Bébitre refuse d'auditer un dossier système ou ta
  maison au complet. Il reste dans la racine que tu lui donnes.
- **Trouver pour réparer.** Il repère et explique les failles ; il ne fabrique
  pas d'attaque prête à réutiliser contre d'autres.
- **Pas de faux calme.** Le rapport dit toujours ce qui a été lu et ce qui ne
  l'a pas été. « Aucune faille » n'est jamais affiché comme un feu vert si du
  code a été sauté, si l'audit a été arrêté, ou si une étape a planté.

### Le bac à sable de l'étape 3

L'étape 3 **exécute** le code du projet avec des entrées au hasard. Pour que ça
ne fasse pas de dégâts, le code attaqué tourne :

- sur une **copie** jetable du projet, jamais sur l'original ;
- avec les **commandes neutralisées** : `os.system`, `subprocess`, `os.popen`,
  `os.exec*`… ne lancent rien. Un témoin note la commande qui *aurait* été
  lancée (c'est ce qui permet de **prouver** une injection sans rien exécuter) ;
- **sans réseau** : connexions, écoute et résolution de noms refusées ;
- **sans écriture ni effacement hors du bac** : refusé et noté ;
- avec une maison et des dossiers temporaires qui pointent dans le bac ;
- dans des sous-processus coupés par le parent s'ils dépassent le délai.

### Limites honnêtes — ce n'est PAS étanche

- Les garde-fous sont posés **au niveau de Python**. Du code natif (extension
  C, `ctypes`) ou du code écrit exprès pour les contourner peut passer à travers.
- Les **lectures** de fichiers ne sont pas bloquées.
- Sous Windows, la limite de mémoire n'existe pas (le rapport le dit) ; seule
  la coupure par le temps protège.
- Le fuzzing ne couvre que les **fonctions Python** au niveau du module (pas
  encore les classes, ni le C).

Donc : lance l'étape 3 sur **tes** projets. Pour du code auquel tu ne fais pas
confiance, il faut un vrai isolement (conteneur ou machine virtuelle jetable) —
Bébitre ne le remplace pas. Les étapes 1 et 2 (`--sans-attaque`) n'exécutent
jamais rien et sont sûres partout.

---

## À savoir

- **Si une vraie clé sort :** l'effacer du code **ne suffit pas** — elle reste
  dans l'historique Git. Il faut la **révoquer** chez le fournisseur et en
  générer une nouvelle.
- **Un scan ne trouve pas tout.** Bébitre attrape les problèmes connus ; une
  relecture du code à côté attrape les erreurs de logique.

---

## État du projet

- ✅ Étape 1 — Secrets (code + historique Git)
- ✅ Étape 2 — Carte des défenses (Python en profondeur via AST, autres langages par motifs)
- ✅ Reconnaissance — plan d'attaque : les fichiers les plus juteux d'abord
- ✅ Étape 3 — Fuzzing des fonctions **Python** : découverte, **acharnement**
  (mutation + cas minimal), **résistance** (montée en charge), en parallèle,
  en bac à sable
- ✅ Étape 4 — Rapport trié + points chauds, **fichier et ligne exacts** (Markdown + JSON)
- 🔜 À venir — « preuve d'accès » inoffensive (prouver qu'une faille mène plus
  loin, avec un fichier-témoin), fuzzing du **C** et d'un vrai noyau, fuzzing
  des classes/objets, attaques réseau sur les apps qui tournent, APK Android.

Bébitre v0.2.0 — l'araignée a des crocs. 🕷️
