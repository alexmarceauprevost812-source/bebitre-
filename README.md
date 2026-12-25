# 🕷️ Bébitre

**Une araignée dans ton code.**

Bébitre est une araignée qui rampe dans tes projets : elle trouve les secrets
et les failles, puis elle **attaque pour vrai** pour trouver où ça casse ou où
ça gèle. Et une fois installée dans un projet, **elle veille** : à chaque
enregistrement Git, elle regarde ce qui vient de changer.

C'est un outil **légitime d'audit de sécurité**. Il travaille sur **TES
projets à toi**, pour trouver les failles et les **réparer**, jamais pour
fabriquer une arme réutilisable ailleurs.

> Produit du Québec 🕷️

**Sa devise : solide avant d'être fort.** Bébitre préfère te dire « je n'ai pas
pu regarder ça » que te donner un faux feu vert, et elle préfère se taire que
crier pour rien.

---

## Les 4 étapes

### 1. 🔑 Secrets
Fouille le code **et l'historique Git** : clés API, jetons (GitHub, Stripe,
Supabase…), mots de passe en dur, clés privées, fichiers `.env` oubliés. Les
secrets sont **masqués** dans le rapport. Cette étape cherche dans tous les
fichiers texte du projet.

### 2. 🛡️ Carte des défenses
Lit le code et pointe les trous, **sans rien exécuter**. Voici la liste
**exacte** de ce qu'elle sait lire. Un langage qui n'est pas dans ce tableau
n'est **pas analysé**, et le rapport le dit.

| Langage | Fichiers | Lecture | Ce qui est cherché |
|---|---|---|---|
| **Python** | `.py` | en profondeur (AST) | `eval`, `exec`, `os.system`, `shell=True`, `pickle`, hachage faible, `verify=False`, mode debug, SQL assemblé, erreurs avalées, `assert` de sécurité |
| **C / C++** | `.c .h .cc .cpp .cxx .hpp .hh` | par motifs | `gets`, `strcpy`, `strcat`, `sprintf`, `scanf("%s")`, `system`, `popen`, `alloca`, `memcpy`/`memmove`, `open`, fichiers créés dans `/tmp`, `printf(variable)` |
| **Assembleur** | `.s .S .asm .nasm` | par motifs | `rep movs`/`rep stos` sans borne, saut par table sans `cmp`, section inscriptible et exécutable |
| **Shell** | `.sh .bash .zsh`, scripts `#!/bin/sh` | par motifs | `curl … \| sh`, mot de passe passé à `sudo -S`, `eval $var`, `rm -r $var` sans guillemets, `curl -k`, `chmod 777` |
| **PowerShell** | `.ps1 .psm1` | par motifs | télécharge-puis-exécute, `Invoke-Expression $var`, TLS désactivé, mot de passe en clair, variable collée dans `bash -c`, `-ExecutionPolicy Bypass`, `Remove-Item -Recurse -Force $var` |
| **JavaScript/TypeScript** | `.js .ts .jsx .tsx .mjs .cjs .vue .svelte .html` | par motifs | `eval`, `new Function`, `child_process` avec une commande construite, `shell: true`, `rejectUnauthorized: false`, `innerHTML` sans nettoyage, `postMessage('*')`, écoute sur `0.0.0.0` |
| **Java/Kotlin** | `.java .kt .kts` | par motifs | `Runtime.exec` construit, `sh -c`, certificats jamais vérifiés, MD5/SHA-1, DES/RC4/AES-ECB, pont JavaScript de WebView, `MODE_WORLD_READABLE`, `ObjectInputStream` |
| **Android (AndroidManifest.xml)** | `AndroidManifest.xml` | par motifs | `debuggable`, trafic en clair, `allowBackup` |
| **Go** | `.go` | par motifs | `InsecureSkipVerify`, `sh -c`, SQL par `Sprintf`, `template.HTML(variable)`, md5/sha1, `unsafe.Pointer` |
| **Rust** | `.rs` | par motifs | `danger_accept_invalid_certs`, `sh -c`, `transmute`, blocs `unsafe`, `…_unchecked`, `static mut` |
| **PHP** | `.php .phtml` | par motifs | `eval`, commande, `include`, `unserialize`, SQL, `echo` sur une entrée de l'utilisateur ; `extract`, md5 de mot de passe |
| **Ruby** | `.rb .rake` | par motifs | `eval` et commandes avec `#{…}`, `Marshal.load`/`YAML.load`, `VERIFY_NONE`, `constantize`/`send`/`open` sur `params` |
| **C#** | `.cs` | par motifs | `BinaryFormatter`, certificats jamais vérifiés, `Process.Start` et `SqlCommand` construits, MD5/SHA-1, `unsafe` |

Le SQL assemblé à la main est aussi cherché dans Python, JavaScript, PHP,
Ruby, Go, Java, Kotlin, C# et le shell. La commande `bebitre langages` affiche
ce tableau à partir du code : c'est lui la source.

**Pas analysés du tout** (le rapport les compte) : Swift, Objective-C, Lua,
Perl, Dart, Scala, Zig, SQL, R, Julia, Elixir, Erlang, Haskell, OCaml, Nim,
Verilog/VHDL, fichiers `.bat`/`.cmd`, et tout ce qui n'est pas dans le tableau.

> ⚠️ **« Par motifs » = des indices, pas des preuves.** Bébitre repère des
> écritures connues pour être risquées, ligne par ligne, sans comprendre le
> programme. Ne rien trouver ne veut **pas** dire que le code est sûr : une
> faille de logique n'est pas vue. Il n'y a donc **jamais de feu vert** sur un
> fichier lu par motifs.

#### Elle se tait quand la borne est visible (C)

Un outil qui crie pour rien, on arrête de le lire. Avant de sonner sur un
`memcpy`, un `strcpy` ou un `strcat`, Bébitre regarde les 15 lignes au-dessus
et **se tait** quand :

- la taille est comparée ou plafonnée : `if (n >= LONG) n = LONG - 1;`
- la borne est sur la même ligne : `… && c <= 768) memcpy(palette, d, c);`
- le tampon est alloué avec la même variable : `malloc(ligne * h)`
- le texte fixe **tient** dans le tableau déclaré (tailles calculées, `#define` compris)
- un `strcat` de texte fixe est dans une boucle bornée, vers un tampon parti vide
- la source est mesurée (`strlen`) ou remplie avec une borne (`fgets`, `snprintf`)

Chaque silence est **compté** dans le rapport et gardé avec sa raison dans le
JSON (`appels_tus`), pour qu'on puisse vérifier. « Borne visible » veut dire
que quelqu'un y a pensé, pas que la borne est la bonne.

### 3. 💥 Vraies attaques (fuzzing) — Python seulement
Ne lit plus seulement le code : le **brasse**. Reconnaissance, découverte
(entrées méchantes), **acharnement** sur ce qui casse (jusqu'au plus petit cas),
résistance (grosses entrées), et **preuve inoffensive** d'une injection grâce
au bac à sable (voir plus bas). Ne se lance **jamais toute seule**.

### 4. 📄 Rapport
Trié du plus grave au moins grave, avec **le fichier, la ligne exacte**, ce qui
ne va pas et **comment réparer**. Il commence par un **verdict honnête**, par
ce que la **carte du projet** a fait sauter, et par **ce qui a été regardé et
pas regardé**.

---

## Comment l'utiliser

```bash
python -m bebitre /chemin/vers/LexCore                    # audit complet
python -m bebitre /chemin/vers/LexCore --sans-attaque     # lecture seule, sûr partout
python -m bebitre /chemin/vers/LexCore --exclure externe  # ne pas descendre dans un dossier
python -m bebitre /chemin/vers/LexCore --temps-max 120    # secondes max PAR ÉTAPE
python -m bebitre /chemin/vers/LexCore --sans-carte       # ne pas suivre la carte du projet
```

Les rapports sont écrits dans `<projet>/.bebitre/` (Markdown + JSON), réécrits
**après chaque étape** : si l'audit est arrêté, tu gardes ce qui a été trouvé,
marqué « PARTIEL ».

| Code de sortie | Sens |
|---|---|
| `0` | audit complet |
| `2` | mauvaise commande ou dossier refusé |
| `3` | résultat **non fiable** : rien n'a été lu, ou une étape a planté |
| `4` | résultat **partiel** : temps maximum atteint ou audit arrêté |

---

## 🕸️ Elle veille (à chaque enregistrement Git)

```bash
bebitre -start        # l'installer dans le projet où tu es
bebitre -off          # l'enlever : le projet redevient comme avant
bebitre etat          # où elle en est
bebitre mode bloquer  # plus tard : un secret CRITIQUE arrête l'enregistrement
```

(`python -m bebitre -start` marche pareil. Les noms longs `installer` et
`desinstaller` aussi.)

À l'installation, elle lit le README du projet, compte les langages, cherche
la carte du projet, et fait un **état des lieux** : ce qui est déjà là est noté
une fois, pour ne reparler ensuite que du **nouveau**. Puis, à chaque
`git commit` :

- elle regarde **seulement les fichiers nouveaux ou modifiés**, tels qu'ils vont
  être enregistrés. Quelques secondes au plus ; passé 10 s, elle laisse passer ;
- **jamais d'attaque** : étapes 1 et 2 seulement, rien n'est exécuté ;
- elle **ne bloque que le grave** : un secret CRITIQUE. Le reste est noté ;
- elle ne répète pas : ce qui a été signalé est gardé dans `.bebitre/connu.json`.
  Un CRITIQUE n'y entre jamais tout seul (`bebitre accepter <empreinte>` pour
  une fausse alerte) ;
- elle laisse sa trace dans `.bebitre/journal.md`, une ligne par passage :
  date, fichiers regardés, ce qui est nouveau. **Jamais un secret dedans** ;
- **premier mode : « avertir »**. Elle dit, elle ne bloque pas — le temps de
  voir si elle dit vrai. Le blocage s'active ensuite, à la main ;
- si elle a elle-même un problème, **l'enregistrement passe quand même**.

`.bebitre/` est ajouté au `.gitignore`. Avec `bebitre -start --discret`, rien
n'est écrit dans un fichier suivi par Git (elle utilise `.git/info/exclude`) :
aucune trace, même dans l'historique.

Si un autre crochet `pre-commit` existe déjà, elle **ne l'écrase pas** : elle
le dit et s'arrête.

`bebitre -off` enlève le crochet, sa mémoire, son journal, ses rapports et sa
ligne dans `.gitignore`. La carte, écrite à la main, est gardée (sauf avec
`--tout`).

---

## 🗺️ La carte du projet (Claude la dessine, Bébitre la suit)

```bash
bebitre carte    # écrit un modèle à remplir, avec la liste des dossiers trouvés
```

`.bebitre/carte.md` dit à Bébitre ce qu'elle ne peut pas deviner :

| Section | Effet |
|---|---|
| **À nous** | regardé avant le reste |
| **Venus d'ailleurs** | étapes 2 et 3 sautées (code que tu n'as pas écrit) |
| **Portes d'entrée** | regardé en premier, gravité relevée d'un cran |
| **Tourne avec tous les droits (root)** | gravité relevée d'un cran |
| **Essais** | gravité abaissée d'un cran |
| **Failles déjà réparées** | revérifiées à chaque passage ; si ça sonne de nouveau au même endroit : HAUTE |
| **Notes** | recopiées dans le rapport |

Les garde-fous :

- tout dossier sauté à cause de la carte est écrit **en haut du rapport** ;
- la carte **ne peut jamais cacher un CRITIQUE** : les secrets sont cherchés
  partout, même dans « venus d'ailleurs », et un CRITIQUE n'est jamais abaissé ;
- la carte est une **donnée** : Bébitre la lit, elle n'exécute rien qui s'y
  trouve. Un chemin qui sort du projet est refusé, et le rapport le dit ;
- si des fichiers ont changé depuis sa date : « **carte à rafraîchir** » ;
- sans carte, Bébitre marche comme avant.

---

## Les règles de l'outil

- **Tes projets seulement.** Bébitre refuse d'auditer un dossier système ou ta
  maison au complet.
- **Trouver pour réparer.** Elle repère et explique ; elle ne fabrique pas
  d'attaque prête à réutiliser contre d'autres.
- **Pas de faux calme.** « Aucune faille » n'est jamais un feu vert si du code
  n'a pas été lu, si des fichiers ont été sautés, si un fichier n'a été lu que
  par motifs, si la carte a fait sauter un dossier, si l'audit a été arrêté ou
  si une étape a planté.

### Le bac à sable de l'étape 3

L'étape 3 **exécute** le code du projet avec des entrées au hasard. Le code
attaqué tourne sur une **copie** jetable, avec les **commandes neutralisées**
(un témoin note ce qui *aurait* été lancé : c'est ce qui **prouve** une
injection sans rien exécuter), **sans réseau**, **sans écriture hors du bac**,
dans des sous-processus que le parent **coupe** s'ils dépassent le délai.

### Limites honnêtes

- Le bac à sable **n'est pas étanche** : ses garde-fous sont au niveau de
  Python. Du code natif (extension C, `ctypes`) ou du code écrit exprès pour
  les contourner peut passer. Les lectures de fichiers ne sont pas bloquées.
- Sous Windows, ni limite de mémoire ni alarme par appel (le rapport le dit).
- Le **fuzzing** ne couvre que les fonctions Python au niveau du module : pas
  les classes, pas le C. Sur un noyau en C, l'étape 3 n'a presque rien à
  attaquer.
- Tout sauf Python est lu **par motifs** : des indices, pas des preuves.
- « Borne visible » (C) : Bébitre voit qu'une borne existe, pas qu'elle est juste.
- Les failles réparées de la carte sont revérifiées avec les mêmes détecteurs :
  une faille que Bébitre ne voyait pas, elle ne la verra pas revenir.
- La veille ne lit que les fichiers de l'enregistrement : un défaut qui naît de
  la rencontre de deux fichiers lui échappe.
- Un scan ne trouve pas tout. Une relecture humaine attrape la logique.

Pour du code auquel tu ne fais pas confiance, il faut un vrai isolement
(conteneur ou machine virtuelle jetable) : Bébitre ne le remplace pas.

---

## À savoir

**Si une vraie clé sort :** l'effacer du code **ne suffit pas**, elle reste
dans l'historique Git. Il faut la **révoquer** chez le fournisseur et en
générer une nouvelle.

Dans **Claude Code**, rien à configurer : il lance les commandes lui-même.
Dans l'app Claude, Bébitre se branche comme serveur MCP — voir [MCP.md](MCP.md).

---

## Les essais (pas de faux ✅)

```bash
python tests/test_fume.py              # essais rapides
python tests/test_contre_epreuves.py   # contre-épreuves
```

Chaque détecteur, chaque langage, la veille et la carte ont leur
**contre-épreuve** : un piège planté à trouver, un jumeau propre où se taire,
et un **sabotage** — on casse exprès le détecteur et l'essai doit tomber. Un
essai qui passe encore avec un détecteur cassé ne prouve rien.

Les essais roulent sous **Linux et Windows** à chaque envoi
(`.github/workflows/essais.yml`). Un essai qui ne peut pas tourner sur une
machine est affiché ⏭ *sauté*, jamais ✅.

---

## État du projet — v0.4.0 « moins de bruit, plus de langages, et elle veille »

- ✅ Secrets (code + historique Git)
- ✅ Défenses : Python en profondeur, 12 autres langages par motifs (tableau ci-dessus)
- ✅ C : silence quand la borne est visible, tailles calculées
- ✅ Fuzzing Python en bac à sable, gels détectés partout, injection prouvée sans rien exécuter
- ✅ Rapport honnête : verdict, lu / pas lu, partiel, non fiable
- ✅ Gros projets : progression, `--temps-max`, `--exclure`
- ✅ La veille : crochet pre-commit, mémoire, journal, mode avertir / bloquer
- ✅ La carte du projet
- ✅ Contre-épreuves pour tout

🔜 Ensuite : la veille sur GitHub à chaque envoi ; `bebitre -start --partout`
(tous tes nouveaux projets) ; comprendre le C au lieu de seulement le lire
(compiler avec les *sanitizers* et attaquer) ; fuzzing des classes Python ;
plusieurs araignées qui se partagent un gros projet.
