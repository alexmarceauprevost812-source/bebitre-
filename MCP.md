# Brancher Bébitre dans Claude (serveur MCP)

Le but : que tu puisses dire « Bébitre, scanne LexCore » dans l'app Claude, et
que Claude lance l'outil lui-même — exactement comme ton 3-2-1-action.

## 1. Installer

Dans le dossier de Bébitre :

```bash
pip install -e .
pip install "mcp[cli]"
```

## 2. Vérifier que le serveur démarre

```bash
python -m bebitre.mcp_serveur
```

S'il démarre sans erreur, arrête-le (Ctrl+C) et passe à l'étape suivante.

## 3. Ajouter Bébitre à la config de Claude

Ouvre le fichier de config MCP de l'app Claude (le même genre de fichier où se
trouve déjà 3-2-1-action) et ajoute une entrée `bebitre` :

```json
{
  "mcpServers": {
    "bebitre": {
      "command": "python",
      "args": ["-m", "bebitre.mcp_serveur"],
      "cwd": "C:\\chemin\\vers\\bebitre-"
    }
  }
}
```

> Sur Windows, remplace `python` par le chemin complet de ton Python si besoin
> (ex. celui de WSL2 où tourne LexOS), et mets le bon `cwd`.

Redémarre l'app Claude. Bébitre apparaît dans tes outils.

## 4. Les outils que Claude pourra appeler

| Outil | Ce qu'il fait |
|---|---|
| `auditer_projet(chemin, etapes, exclure, temps_max)` | L'audit complet (4 étapes) |
| `scanner_secrets(chemin, exclure, temps_max)` | Étape 1 : clés, jetons, mots de passe |
| `carte_defenses(chemin, exclure, temps_max)` | Étape 2 : protections et trous (sans exécuter) |
| `attaquer(chemin, essais, timeout, exclure, temps_max)` | Étape 3 : fuzzing (bac à sable) |
| `lire_dernier_rapport(chemin)` | Relit le dernier rapport écrit |

`exclure` : dossiers à ne pas regarder, séparés par des virgules (`"externe,build"`).
`temps_max` : secondes maximum par étape (défaut 300, 0 = sans limite).

Le résumé retourné est honnête : il dit ce qui a été lu et pas lu, et signale
un résultat **partiel** ou **non fiable** au lieu d'un faux « aucune faille ».

## La veille et la carte

Elles se pilotent en ligne de commande (Claude Code les lance lui-même) :

```bash
bebitre -start     # elle veille à chaque enregistrement Git (mode « avertir »)
bebitre -off       # l'enlever
bebitre carte      # écrire un modèle de carte du projet, que Claude remplit
bebitre etat       # où elle en est
bebitre langages   # la liste exacte des langages lus
```

Le deuxième regard (une IA LOCALE, 127.0.0.1 seulement) se lance aussi en ligne
de commande : `python -m bebitre . --sans-attaque --ia <modèle>`,
`bebitre examen --ia <modèle>`, `bebitre banc <LexCore> --ia <modèle>`.
Les outils MCP ne l'appellent pas.

Si une carte existe (`.bebitre/carte.md`), les outils MCP ci-dessus la suivent
aussi, et le résumé dit ce qu'elle a fait sauter.

## Dans Claude Code

Pas besoin de MCP : Claude Code a un terminal et lance la commande lui-même.

```bash
python -m bebitre /chemin/vers/le/projet --exclure externe
```

## Rappel

L'outil `attaquer` **exécute** le code du projet, dans un bac à sable (copie
jetable, commandes neutralisées, pas de réseau). Ce bac n'est pas étanche —
voir « Limites honnêtes » dans le README. Lance-le seulement sur **tes** projets.
