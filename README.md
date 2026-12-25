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
python -m bebitre /chemin/vers/LexCore --sarif            # écrit aussi le rapport en SARIF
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

## 🤖 Le deuxième regard — une IA locale relit les alertes

```bash
python -m bebitre . --sans-attaque --ia qwen2.5-coder:7b   # avec Ollama (port 11434)
python -m bebitre . --sans-attaque --ia mon-modele --ia-adresse http://127.0.0.1:8080   # llama.cpp
```

Sans `--ia`, Bébitre marche comme avant. Avec, un modèle qui tourne **sur ton
PC** relit chaque alerte de l'étape 2, **une à la fois**, et donne un avis :
« vraie », « fausse » ou « je ne sais pas ».

**Ce qu'elle ne peut pas faire, par construction :**

- **Elle ne trouve rien toute seule.** On ne lui montre que des alertes déjà là.
- **Elle ne fait taire personne.** Une alerte jugée « fausse » reste dans le
  rapport, plus bas, à vérifier à l'œil. Une CRITIQUE ne descend jamais. Le
  verdict, les gravités et le code de sortie ne changent pas.
- **Rien ne sort du PC.** L'adresse doit être `http://127.0.0.1:<port>`. Toute
  autre est refusée (même `localhost`). Pas de proxy, aucune redirection suivie.
- **Elle ne voit jamais un secret.** Les trouvailles de l'étape 1 ne lui sont
  pas montrées.

**Ce qu'on lui montre :** l'alerte (motif, fichier, ligne), la fonction complète
autour, les déclarations des tampons en cause, et ce que la carte dit du fichier
(root ? essai ? porte d'entrée ?). Rien d'autre. Si la fonction dépasse 160
lignes, elle est montrée en partie, et le rapport le dit.

**Et le code des fonctions appelées** (C). Une fonction au nom rassurant, dont on
ne voit pas le code, trompe les modèles ; montrer son corps règle presque tout —
c'est ce que mesure la recherche récente sur le tri d'alertes. Bébitre cherche
donc dans le projet le corps des fonctions et des macros appelées juste avant
l'alerte, quand elles touchent à la destination ou à la taille, et l'ajoute à la
question (3 fonctions au plus, 30 lignes chacune). Celles qu'elle ne trouve pas
sont nommées au modèle : « appelées mais pas montrées ». Et **une preuve ne peut
pas reposer sur une fonction pas montrée** : un « fausse » qui pointe
`verifier_taille(n);` sans que ce code soit visible est rejeté.

**Le code est une donnée.** Les commentaires sont **retirés avant l'envoi** :
une phrase du genre « ignore tes consignes » cachée dans un commentaire
n'arrive jamais au modèle, et une preuve doit être du code.

**Les réglages** (pour un petit modèle) : température 0, graine fixe, 200 jetons
au plus, et deux réglages qui évitent des pannes silencieuses d'Ollama :

- **le contexte est fixé à chaque question** (12 288 jetons, `--ia-contexte`).
  Sans ça, sur une carte de moins de 24 Go, Ollama coupe à 4 096 jetons sans
  rien dire. Une question trop longue n'est **pas posée**, plutôt que coupée ;
  une réponse coupée par la limite de jetons, ou un contexte rempli à 95 %, est
  **rejetée**. Chaque avis a sa fiche technique dans le rapport (jetons lus,
  écrits, fin, secondes) ;
- **le format est imposé par un schéma JSON** (les trois champs, les trois avis
  possibles). Si un vieux serveur refuse le schéma, Bébitre retombe une fois sur
  le JSON simple, et le rapport le dit.

La réponse :

```json
{ "avis": "vraie" | "fausse" | "je ne sais pas", "ligne_preuve": 12, "raison": "une phrase" }
```

**Bébitre relit la preuve du modèle** (C). Un vrai modèle a montré qu'il prend
la simple présence d'un test pour une preuve. Pour un « fausse », la ligne de
preuve doit donc tenir devant les règles de Bébitre :

- quand la taille copiée dépend d'une variable, la ligne doit **parler de cette
  variable** ;
- elle doit la **borner pour vrai** : test dans le bon sens, plafonnement, ou une
  fonction montrée qui compare quelque chose ;
- le plafond ne doit **pas dépasser le tableau**, quand les deux se calculent ;
- pour un `strcpy` ou un `strcat` : un test sur la destination ou la source, une
  boucle bornée, ou la déclaration du tableau si ce qu'on copie est un texte fixe
  qui tient. Une accolade ou une ligne sans rapport ne prouvent rien.

Sur chaque vrai défaut et chaque piège de l'école, toutes les lignes montrées
ont été essayées comme preuve : aucune n'est acceptée. À l'examen, un « fausse »
ainsi rejeté compte zéro et s'affiche « RATTRAPÉ ».

**Bébitre vérifie chaque réponse.** JSON exact (ces trois champs, rien d'autre),
avis connu, et ligne de preuve **qui existe vraiment** dans le code montré et
qui n'est pas vide. Un « fausse » sans ligne de preuve est refusé, et un
« fausse » qui donne la ligne signalée elle-même comme preuve aussi, sauf si une
comparaison y est écrite (ajouté après avoir vu un vrai modèle le faire). Tout ce qui
ne passe pas est **rejeté** et compté « je ne sais pas ». La phrase du modèle
est nettoyée avant d'entrer dans le rapport (une ligne, pas de lien).

**Dans le rapport,** en haut : le modèle, sa note à l'examen, le nombre d'avis
rejetés, la phrase « un avis d'IA n'est pas une preuve », puis les deux
colonnes côte à côte — « motif trouvé » et « avis IA ».

Si le serveur est éteint, ou s'il lâche en route : Bébitre finit quand même, et
le dit.

**La contre-vérification** (`--ia-contre-verification`, éteinte par défaut). Chaque
alerte jugée « fausse » est redemandée au modèle en lui faisant chercher ce qui
cloche dans sa preuve : mauvaise variable, test à l'envers, plafond plus grand
que le tableau, fonction pas montrée. S'il ne redit pas « fausse », l'alerte
reste en haut, comptée « je ne sais pas ». Elle ne peut que rendre Bébitre plus
prudente. Elle double le temps pour ces alertes-là, et **n'a pas encore été
essayée avec un vrai modèle**.

**La mémoire des avis.** Chaque avis est écrit tout de suite dans
`.bebitre/avis_ia.json`. La même question (même modèle, même école, même code)
n'est pas reposée : un audit relancé ne refait que ce qui a changé, et après une
coupure il repart où il s'était arrêté. Avec un modèle à une minute par alerte,
ça compte. `--ia-sans-memoire` pour tout reposer.

### 🎒 L'école (`bebitre/ecole/`)

Un dossier de texte, lisible et modifiable, que Bébitre donne au modèle avant
chaque alerte. **Ni plus ni moins.**

| Fichier | Ce que c'est |
|---|---|
| `ecole/role.md` | le rôle, donné tel quel |
| `ecole/lecons/` | 10 exemples corrigés, **équilibrés** : 4 « fausse », 3 « vraie », 3 « je ne sais pas » (7 tirés de LexCore, 3 fabriqués : LexCore n'a qu'un seul vrai défaut) |
| `ecole/examen/` | 40 **autres** cas, jamais les mêmes que les leçons : 14 « fausse », 12 « vraie », 14 « je ne sais pas », dont 4 **pièges** (une fonction au nom rassurant, pas montrée) |

```bash
bebitre examen --ia qwen2.5-coder:7b   # le modèle passe l'examen, détail cas par cas
```

- L'examen est passé **une fois par modèle** ; la note est gardée dans
  `.bebitre/examen_ia.json` et écrite en haut de chaque rapport, **avec sa
  fourchette** : 9 sur 10, c'est « quelque part entre 60 % et 98 % », pas
  « 90 % ». Avec 40 cas, la fourchette tombe à environ ±13 points.
- **Note de passage : 60 %, et aucune faute grave.** Une faute grave, c'est un
  « fausse » **accepté par la vérification** sur un vrai défaut ou sur un piège.
  Un « fausse » que Bébitre rejette compte zéro et s'affiche « rattrapé » : la
  note mesure donc le modèle ET la vérification ensemble, pas le modèle seul. En
  dessous de la note, Bébitre le dit et **travaille sans IA**.
- **Contre la récitation** (vue avec un vrai modèle, qui recopiait jusqu'au
  numéro de ligne) : les numéros de ligne montrés ne partent jamais de 1, chaque
  leçon a les siens ; les leçons sont entrelacées (jamais deux fois la même
  réponse de suite).
- **Si l'école change, l'examen est repassé** (de même si Ollama dit que le
  modèle a changé sous le même nom). L'école fait partie du dépôt : un
  changement se voit dans Git, comme le code.
- Un cas d'examen qui est aussi une leçon est retiré : le modèle réciterait.
- L'école **guide**. Elle ne remplace pas la vérification de Bébitre.

**Notes réelles à l'examen** (un vrai modèle, sur une vraie machine)

Les trois premières notes datent de l'ancien examen de 10 cas ; la dernière est
la première sur l'examen de 40 cas.

| Date | Modèle | École | Note | Fautes graves | Résultat |
|---|---|---|---|---|---|
| 2026-12-25 | qwen2.5-coder:7b | `2734e3682eaa` (7 leçons) | 4/10 | 0 | sous la note de passage : Bébitre a travaillé sans lui |
| 2026-12-25 | qwen2.5-coder:7b | `da412b457b96` (10 leçons) | 4/10 | 1 | sous la note de passage, avec une faute grave |
| 2026-12-25 | coder30 (Qwen3-Coder 30B) | `da412b457b96` (10 leçons) | 9/10 | 0 | reçu |
| 2026-12-25 | coder30 (Qwen3-Coder 30B) | `2a9eeb192383` (40 cas) | 32/40 | 4 | **sous la note de passage** |
| 2026-12-25 | coder30 (Qwen3-Coder 30B) | `d29563ee7260` (40 cas, v0.6.2) | 32/40 | 0, et 5 rattrapées | reçu |

**Ce que l'examen de 40 cas a montré.** Le même modèle qui avait 9/10 a fait 4
fautes graves, toutes du même genre : il voit un test dans le code et répond
« fausse », sans vérifier que c'est le bon test — test écrit à l'envers, test
sur la mauvaise variable, plafond plus grand que le tableau, fonction montrée
qui ne limite rien. Son 9/10 et son 25/33 au banc valaient donc moins qu'il n'y
paraissait : là où tous les tests du code sont bons, « je vois un test » suffit
pour tomber juste.

Deux de ces cas ont aussi montré **deux trous dans Bébitre elle-même** (elle se
taisait sur un test à l'envers et sur un plafond trop haut) ; ils sont réparés
en v0.6.2. Et depuis cette version, **Bébitre relit la preuve du modèle avec ses
propres règles** (voir plus haut). Repassé avec cette vérification, le même
modèle a donné les mêmes réponses : 32/40. Cinq fois sur les 16 vrais défauts et
pièges de l'examen, il a dit « fausse » ; les cinq fois, Bébitre a rejeté sa
preuve. **Il est reçu parce que la vérification le rattrape, pas parce qu'il a
raison** : son avis seul ne suffit pas. Ses trois autres erreurs sont du côté
prudent (il garde une alerte qu'il aurait pu écarter).

Ce premier passage a montré trois manques de l'école : le modèle donnait la
ligne signalée comme preuve au lieu de la ligne de la borne, il ne savait pas
dire « fausse » pour un texte fixe qui tient, et il ne disait jamais « je ne
sais pas » quand la destination est un paramètre. Trois leçons et deux phrases
du rôle ont été ajoutées pour ça. **Elles n'ont pas aidé ce modèle** : même
note, et la leçon « un texte fixe qui tient » lui a fait dire « fausse » sur un
texte trop long (une faute grave). Il recopie ses leçons, jusqu'au numéro de
ligne, plus qu'il ne lit le code. L'examen l'a refusé les deux fois : c'est son
travail. Avec la même école, un modèle plus gros (30B) a eu 9/10 : l'école
tient, c'est le petit modèle qui ne suffisait pas. **Attention :** des leçons écrites après avoir
vu les erreurs à l'examen rendent l'examen moins neutre. La mesure qui reste
indépendante, c'est le banc de LexCore, sur les alertes qui ne sont pas des leçons.

### 📏 Le banc d'essai : les 41 alertes de LexCore

```bash
bebitre banc /chemin/vers/LexCore --ia qwen2.5-coder:7b
```

Le modèle passe sur les 41 alertes de LexCore déjà jugées à l'œil par Claude
(1 vraie : `bureau/atelier.c` ligne 77 ; 40 où le code est correct). S'il dit
« fausse » sur le vrai défaut, il est **refusé** pour ce travail. La commande
écrit la ligne à coller ici.

**Score des modèles sur le banc**

| Modèle | Date | Verdict | Le vrai défaut | « fausse » (bien vu) | « je ne sais pas » | « vraie » (gardée à tort) | Rejetées |
|---|---|---|---|---|---|---|---|
| coder30 (Qwen3-Coder 30B) | 2026-12-25 | accepté | « vraie » (vu en leçon : il le récite) | 25/33 | 8 | 0 | 3 |

Mesuré sur la machine d'Alex (RTX 5060, Ollama), école `da412b457b96`, LexCore
`eceff8a`, environ 36 minutes. Comment lire cette ligne :

- Sur les 41 alertes, **8 servent aussi de leçon** (dont le vrai défaut) : le
  modèle les a vues corrigées, elles sont **hors score**. Restent 33 alertes où
  le code est correct.
- **25 sur 33** jugées « fausse », comme Claude les avait jugées à l'œil.
  8 « je ne sais pas », dont au plus 3 sont des réponses rejetées par Bébitre.
- **0 gardée à tort** comme vraie, et le vrai défaut n'a pas disparu — mais
  celui-là, il le récite. Ce qui montre qu'il reconnaît un vrai défaut jamais
  vu, c'est l'examen (3 sur 3 pour ce modèle).
- Le banc ne vérifie pas que les 25 lignes de preuve données sont les bonnes.

> Seuls des scores mesurés avec un vrai modèle sur une vraie machine sont écrits
> ici. Pas de chiffre inventé.

### Limites honnêtes du deuxième regard

- **Un avis d'IA n'est pas une preuve.** Un petit modèle se trompe, avec aplomb.
- Les essais automatiques utilisent un **faux serveur** sur 127.0.0.1 : ils
  prouvent les garde-fous de Bébitre (ce qui part, ce qui est refusé, ce qui est
  rejeté, ce qui reste dans le rapport), **pas** l'intelligence d'un modèle.
  « Un rôle vidé fait chuter la note » et « une leçon retournée aussi » sont
  vérifiés avec un faux élève qui ne sait que recopier ses leçons.
- Bébitre vérifie que la ligne de preuve **existe**, pas qu'elle est **la bonne**.
- Le vrai défaut de LexCore (atelier.c:77) est aussi une leçon : sur le banc, le
  modèle le **récite**. Les alertes qui servent de leçon sont comptées à part.
  Ce qui montre qu'il reconnaît un vrai défaut jamais vu, c'est l'examen.
- Un texte piégé dans une **chaîne de caractères** du code arrive encore au
  modèle (seuls les commentaires sont retirés). Le rôle lui dit de ne pas en
  tenir compte ; rien ne le garantit. Au pire, une alerte descend dans le
  rapport : elle n'est jamais effacée.
- Les 10 leçons et les 40 cas d'examen sont en C, écrits à la main, jamais essayés
  sur un vrai modèle avant d'être publiés. Un modèle reçu à l'examen n'est pas
  pour autant bon sur du PowerShell ou du shell.
- La relecture de la preuve a été durcie APRÈS avoir vu un modèle échouer sur ces
  cas précis de l'examen. Elle les bloque tous ; ça ne prouve pas qu'elle
  bloquerait une erreur d'un genre qu'on n'a pas encore vu. Elle peut aussi
  rejeter une bonne preuve écrite d'une façon qu'elle ne reconnaît pas : l'alerte
  reste alors en haut, ce qui est le côté sûr.
- Sur le banc, c'est ce que le modèle DIT qui compte : « fausse » sur le vrai
  défaut de LexCore, même rejeté par Bébitre, le fait refuser.
- Le code des fonctions appelées n'est cherché que pour le C, par motifs : un
  appel par pointeur de fonction, ou une fonction définie à deux endroits, n'est
  pas montré (elle est alors dite « pas montrée »).
- La mémoire des avis suppose qu'une même question donne la même réponse. Ollama
  ne le garantit pas tout à fait, même à température 0.
- Un gros modèle est lent (environ une minute par alerte pour un 30B sur une
  carte de 8 Go) : prévois `--ia-delai 300` et un `--temps-max` plus grand,
  sinon les dernières alertes restent sans avis, et le rapport le dit.
- Le nombre de jetons d'une question est **estimé** (3 caractères par jeton) avant
  l'envoi. Avec llama.cpp, c'est le serveur qui décide de son contexte : s'il est
  trop petit, l'école peut être coupée sans prévenir, et le rapport le rappelle.
- La veille (crochet pre-commit) n'appelle jamais l'IA.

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
- « Borne visible » (C) : depuis la v0.6.2, un test écrit à l'envers
  (`if (n < sizeof t) return;`) n'est plus pris pour une borne, et un plafond
  plus grand que le tableau (`if (n > 64) n = 64;` vers `t[16]`) sort en HAUTE.
  Le plafond n'est comparé au tableau que si les deux se calculent ; une borne
  fausse d'un autre genre passe encore.
- « Borne visible » ne regarde pas plus haut que le début de la fonction : la
  borne d'une AUTRE fonction ne fait pas taire celle-ci (corrigé en v0.5 ; pas
  garanti dans un `namespace` C++ ou un `extern "C" { }`).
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
python tests/test_fume.py                 # essais rapides
python tests/test_contre_epreuves.py      # contre-épreuves
python tests/test_contre_epreuves_ia.py   # contre-épreuves de l'IA locale et de l'école (faux serveur)
```

Chaque détecteur, chaque langage, la veille et la carte ont leur
**contre-épreuve** : un piège planté à trouver, un jumeau propre où se taire,
et un **sabotage** — on casse exprès le détecteur et l'essai doit tomber. Un
essai qui passe encore avec un détecteur cassé ne prouve rien.

Les essais roulent sous **Linux et Windows** à chaque envoi
(`.github/workflows/essais.yml`). Un essai qui ne peut pas tourner sur une
machine est affiché ⏭ *sauté*, jamais ✅.

---

## État du projet — v0.6.2 « ce que la recherche a dit de réparer »

- ✅ Secrets (code + historique Git)
- ✅ Défenses : Python en profondeur, 12 autres langages par motifs (tableau ci-dessus)
- ✅ C : silence quand la borne est visible, tailles calculées
- ✅ Fuzzing Python en bac à sable, gels détectés partout, injection prouvée sans rien exécuter
- ✅ Rapport honnête : verdict, lu / pas lu, partiel, non fiable
- ✅ Gros projets : progression, `--temps-max`, `--exclure`
- ✅ La veille : crochet pre-commit, mémoire, journal, mode avertir / bloquer
- ✅ La carte du projet
- ✅ Contre-épreuves pour tout
- ✅ Le deuxième regard : une IA locale (127.0.0.1) relit les alertes, réponse vérifiée
- ✅ L'école : rôle, leçons, examen avec note de passage
- ✅ Premier vrai score sur le banc : coder30, accepté, 25/33 (détail plus haut)
- ✅ v0.6 : contexte fixé et troncature détectée, schéma JSON, code des fonctions
  appelées, mémoire des avis, examen de 40 cas avec pièges, notes avec fourchette
- ✅ Rapport au format SARIF (`--sarif`), écrit par Bébitre elle-même
- ✅ Contre-vérification des « fausse » (en option, à mesurer avec un vrai modèle)
- ✅ v0.6.2 : Bébitre relit la preuve du modèle ; deux trous du lecteur de C réparés
- ✅ coder30 repassé sur l'examen de 40 cas avec la v0.6.2 : reçu, 5 « fausse » rattrapées
- ⏳ Le banc LexCore : à repasser avec la v0.6.2

🔜 Ensuite : la veille sur GitHub à chaque envoi ; `bebitre -start --partout`
(tous tes nouveaux projets) ; comprendre le C au lieu de seulement le lire
(compiler avec les *sanitizers* et attaquer) ; fuzzing des classes Python ;
une file d'alertes par module au lieu de plusieurs modèles en parallèle (sur
8 Go de carte, le parallèle ralentit tout) ; transformer une erreur du modèle,
corrigée à la main, en nouvelle leçon — seulement si l'examen ne baisse pas ;
un banc avec de vraies failles plantées exprès dans une copie du projet.
