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
| `auditer_projet(chemin, etapes)` | L'audit complet (4 étapes) |
| `scanner_secrets(chemin)` | Étape 1 : clés, jetons, mots de passe |
| `carte_defenses(chemin)` | Étape 2 : protections et trous (sans exécuter) |
| `attaquer(chemin, essais, timeout)` | Étape 3 : fuzzing (bac à sable) |
| `lire_dernier_rapport(chemin)` | Relit le dernier rapport écrit |

## Rappel

L'outil `attaquer` **exécute** le code du projet (sur une copie). Lance-le
seulement sur **tes** projets.
