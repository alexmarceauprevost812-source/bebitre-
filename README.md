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

**Sa devise : solide avant d'être fort.** Bébitre préfère te dire « je n'ai pas
pu regarder ça » que te donner un faux feu vert.

---

## Les 4 étapes

### 1. 🔑 Secrets
Fouille le code **et l'historique Git** pour trouver tout ce qui ne devrait
pas s'y trouver : clés API, jetons (GitHub, Stripe, Supabase…), mots de passe
en dur, clés privées, fichiers `.env` oubliés. Les secrets sont **masqués**
dans le rapport. Lit tous les fichiers texte, peu importe le langage.

### 2. 🛡️ Carte des défenses
Lit le code et pointe les trous, sans rien exécuter :

| Langage | Comment | Ce qui est vu |
|---|---|---|
| **Python** | analyse en profondeur (AST) | `eval`, `exec`, `os.system`, `shell=True`, `pickle`, hachage faible, `verify=False`, mode debug, SQL assemblé, erreurs avalées… |
| **C / C++** | lecture **par motifs** | `gets`, `strcpy`, `strcat`, `sprintf`, `scanf("%s")`, `system`, `popen`, `alloca`, `memcpy` sans borne visible, `open` sans `O_EXCL`/`O_NOFOLLOW`, fichiers dans `/tmp`, `mktemp`, `printf(variable)` |
| **JS / TS, PHP, Ruby, Go, Java, shell** | lecture par motifs | `eval`, `innerHTML`, `child_process`, SQL assemblé, écoute sur `0.0.0.0` |
| **Tout le reste** (Rust, assembleur…) | **pas analysé** | rien — et le rapport **le dit** |

> ⚠️ **Lecture par motifs = des indices, pas des preuves.** Sur du C, Bébitre
> repère des appels connus pour être risqués, sans comprendre le programme. Il
> ne sait pas si le tampon est assez grand. Et ne rien trouver ne veut **pas**
> dire que le code est sûr : une faille de logique ou un dépassement fait à la
> main n'est pas vu. Il n'y a donc **jamais de feu vert** sur du C.

### 3. 💥 Vraies attaques (fuzzing) — Python seulement pour l'instant
Ne lit plus seulement le code : le **brasse**. Le *flow* de l'araignée :

1. **Reconnaissance** — elle regarde tout le projet et décide par où commencer
   (les fichiers les plus juteux d'abord, puis les plus petits).
2. **Découverte** — elle envoie des entrées méchantes (vides, trop longues,
   mauvais type, valeurs folles, imbrications profondes…) à chaque fonction
   pour trouver ce qui **plante** ou **fige** (gel / jam).
3. **Acharnement** — dès qu'une faille est trouvée, elle met le poids dessus :
   elle mute autour de l'entrée fautive et la réduit au **plus petit cas qui
   casse**.
4. **Résistance** — des entrées de plus en plus grosses pour trouver ce qui
   s'écroule sous la charge.
5. **Preuve inoffensive** — si l'entrée envoyée se retrouve dans une commande,
   un chemin de fichier ou une adresse réseau, la faille est **prouvée**… sans
   rien exécuter (voir le bac à sable plus bas).

### 4. 📄 Rapport
Trié du plus grave au moins grave, avec pour chaque faille **le fichier, la
ligne exacte**, ce qui ne va pas et **comment réparer**. Il commence toujours
par un **verdict honnête** et par **ce qui a été regardé et pas regardé**.

---

## Comment l'utiliser

```bash
# Audit complet
python -m bebitre /chemin/vers/LexCore

# Secrets + défenses seulement : n'exécute RIEN, sûr partout
python -m bebitre /chemin/vers/LexCore --sans-attaque

# Gros projet : ne pas descendre dans certains dossiers
python -m bebitre /chemin/vers/LexCore --exclure externe,build

# Limiter le temps (secondes PAR ÉTAPE ; défaut 300, 0 = sans limite)
python -m bebitre /chemin/vers/LexCore --temps-max 120

# Fuzzing plus poussé, acharnement plus long (jusqu'à 120 s par faille)
python -m bebitre /chemin/vers/LexCore --essais 150 --acharnement 120
```

Les rapports sont écrits dans `<projet>/.bebitre/` (Markdown + JSON). Le
fichier en cours s'affiche pendant l'audit (`--silencieux` pour le cacher).

### Si l'audit est long ou arrêté

Le rapport est réécrit **après chaque étape**. Si le temps maximum est atteint,
si tu fais Ctrl+C, ou si une commande extérieure arrête Bébitre, tu gardes un
rapport de **ce qui a déjà été trouvé**, marqué « PARTIEL ».

### Codes de sortie

| Code | Sens |
|---|---|
| `0` | audit complet |
| `2` | mauvaise commande ou dossier refusé |
| `3` | résultat **non fiable** : rien n'a été lu, ou une étape a planté |
| `4` | résultat **partiel** : temps maximum atteint ou audit arrêté |

### Depuis Claude

Dans **Claude Code**, rien à configurer : il lance la commande lui-même.
Dans l'app Claude, Bébitre se branche comme serveur MCP — voir **[MCP.md](MCP.md)**.

### Essaie-le tout de suite

```bash
python -m bebitre exemples/projet_test --timeout 2 --acharnement 3
```

---

## Les règles de l'outil

Ces règles sont codées dans Bébitre, pas juste écrites ici :

- **Tes projets seulement.** Bébitre refuse d'auditer un dossier système ou ta
  maison au complet. Il reste dans la racine que tu lui donnes.
- **Trouver pour réparer.** Il repère et explique les failles ; il ne fabrique
  pas d'attaque prête à réutiliser contre d'autres.
- **Pas de faux calme.** « Aucune faille » n'est jamais affiché comme un feu
  vert si du code n'a pas été lu, si des fichiers ont été sautés, si du C n'a
  été lu que par motifs, si l'audit a été arrêté, ou si une étape a planté.
  Un fichier illisible est **sauté et compté**, il n'arrête jamais l'audit.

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
- dans des sous-processus que le parent **coupe** s'ils dépassent le délai
  (c'est ce qui détecte les gels, sous Windows comme sous Linux).

Le rapport liste les protections **réellement actives** pendant l'audit.

### Limites honnêtes — ce n'est PAS étanche

- Les garde-fous du bac à sable sont posés **au niveau de Python**. Du code
  natif (extension C, `ctypes`) ou du code écrit exprès pour les contourner
  peut passer à travers. Les **lectures** de fichiers ne sont pas bloquées.
- Sous Windows, il n'y a ni limite de mémoire ni alarme par appel (le rapport
  le dit) ; seule la coupure par le temps protège, donc un gel coûte plus cher
  à détecter.
- Le **fuzzing** ne couvre que les **fonctions Python** au niveau du module :
  pas les classes, pas le C. Sur un projet en C comme un noyau, l'étape 3 n'a
  presque rien à attaquer.
- Le **C** n'est lu que **par motifs** (voir plus haut).
- Un fichier qui a besoin du réseau ou d'une commande **dès son chargement**
  ne peut pas être attaqué ; il est signalé « non testé ».
- Un scan ne trouve pas tout. Bébitre attrape des problèmes connus ; une
  relecture humaine attrape la logique.

Donc : lance l'étape 3 sur **tes** projets. Pour du code auquel tu ne fais pas
confiance, il faut un vrai isolement (conteneur ou machine virtuelle jetable) —
Bébitre ne le remplace pas.

---

## À savoir

- **Si une vraie clé sort :** l'effacer du code **ne suffit pas** — elle reste
  dans l'historique Git. Il faut la **révoquer** chez le fournisseur et en
  générer une nouvelle.

---

## Les essais (pas de faux ✅)

```bash
python tests/test_fume.py              # essais rapides
python tests/test_contre_epreuves.py   # contre-épreuves
```

Chaque détecteur a sa **contre-épreuve** : un piège planté qu'il doit trouver,
un jumeau propre qui ne doit rien déclencher, et un **sabotage** — on casse
exprès le détecteur et l'essai doit tomber. Un essai qui passe encore avec un
détecteur cassé ne prouve rien.

Les essais roulent automatiquement sous **Linux et Windows** à chaque envoi
(`.github/workflows/essais.yml`). Un essai qui ne peut pas tourner sur une
machine est affiché ⏭ *sauté*, jamais ✅.

---

## État du projet — v0.3.0 « solide avant d'être fort »

- ✅ Secrets (code + historique Git)
- ✅ Carte des défenses : Python (AST), C/C++ et autres langages (par motifs)
- ✅ Fuzzing Python : découverte, acharnement, résistance, gels détectés partout
- ✅ Bac à sable : commandes neutralisées, pas de réseau, pas d'écriture dehors
- ✅ Preuve inoffensive d'une injection (le témoin)
- ✅ Rapport honnête : verdict, lu / pas lu, partiel, non fiable
- ✅ Gros projets : progression, `--temps-max`, `--exclure`, rapport partiel
- ✅ Contre-épreuves pour chaque détecteur

🔜 Ensuite : fuzzing des classes Python ; comprendre le C au lieu de seulement
le lire (compiler avec les *sanitizers* et attaquer les fonctions) ; plusieurs
araignées qui se partagent un gros projet et s'échangent leurs trouvailles.
