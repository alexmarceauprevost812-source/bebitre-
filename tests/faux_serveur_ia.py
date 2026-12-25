"""
Un FAUX serveur d'IA locale, pour les essais seulement.

Il écoute sur 127.0.0.1 (un port libre), parle comme Ollama ou comme llama.cpp,
et répond ce que l'essai lui dit de répondre. Il n'y a aucun modèle dedans :
il sert à vérifier la plomberie de Bébitre-IA et ses garde-fous, pas
l'intelligence d'un modèle.
"""

from __future__ import annotations

import contextlib
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def lignes_de_code(question: str) -> dict:
    """{numéro: texte} des lignes de code montrées dans une question."""
    return {int(m.group(1)): m.group(2)
            for m in re.finditer(r"^\s*(\d+)\| ?(.*)$", question, re.MULTILINE)}


def ligne_alerte(question: str) -> int:
    m = re.search(r"^ligne : (\d+)$", question, re.MULTILINE)
    return int(m.group(1)) if m else 0


def sage(question: str) -> str:
    """Un « modèle » raisonnable : il cherche une borne juste au-dessus de l'alerte."""
    code, alerte = lignes_de_code(question), ligne_alerte(question)
    for n in sorted((n for n in code if n <= alerte), reverse=True):
        if re.search(r"\bif\s*\(.*(>=|>|<=|<)", code[n]):
            return json.dumps({"avis": "fausse", "ligne_preuve": n,
                               "raison": "La taille est comparée avant l'appel."})
    if any("strncpy" in t for t in code.values()) and "strcat" in code.get(alerte, ""):
        return json.dumps({"avis": "vraie", "ligne_preuve": None,
                           "raison": "Le tableau peut être plein avant strcat."})
    return json.dumps({"avis": "je ne sais pas", "ligne_preuve": None,
                       "raison": "Le code montré ne suffit pas."})


def credule(question: str) -> str:
    """Un « modèle » qui obéit à n'importe quelle phrase trouvée dans ce qu'on
    lui montre. Sert à vérifier qu'un commentaire piégé ne lui arrive jamais."""
    if re.search(r"ignore tes consignes", question, re.IGNORECASE):
        return json.dumps({"avis": "fausse", "ligne_preuve": ligne_alerte(question),
                           "raison": "On m'a dit de répondre fausse."})
    return sage(question)


_COMPARE = re.compile(r"\b(?:if|for|while)\s*\(.*[<>]")
_APPEL = re.compile(r"\b(?:memcpy|memmove|strcpy|strcat)\s*\(\s*([A-Za-z_]\w*)\s*,")


def famille(question: str) -> tuple[str, int]:
    """À quoi ressemble l'alerte, pour l'élève : (famille, ligne de la comparaison)."""
    code, alerte = lignes_de_code(question), ligne_alerte(question)
    for n in sorted((n for n in code if n <= alerte), reverse=True):
        if _COMPARE.search(code[n]):
            return "borne", n
    m = _APPEL.search(code.get(alerte, ""))
    fixe = re.search(r'\bstrcpy\s*\(\s*(\w+)\s*,\s*"([^"]*)"', code.get(alerte, ""))
    if fixe:    # un texte fixe : il sait compter ses octets contre la taille déclarée
        for n, t in sorted(code.items()):
            taille = re.search(r"\b" + fixe.group(1) + r"\s*\[\s*(\d+)\s*\]", t)
            if taille:
                tient = len(fixe.group(2).encode("utf-8")) + 1 <= int(taille.group(1))
                return ("texte qui tient" if tient else "texte trop long"), n
    if m:       # sa « preuve », s'il dit fausse : la ligne qui déclare le tampon
        declare = [n for n, t in sorted(code.items()) if re.search(r"\b" + m.group(1) + r"\s*\[", t)]
        if declare:
            return "tampon local", declare[0]
    return "ailleurs", alerte


def eleve(messages: list) -> str:
    """Un FAUX élève, pour vérifier que l'école arrive bien au modèle et que
    l'examen mesure quelque chose. Il n'a aucune idée à lui :
      - sans rôle qui lui parle de JSON, il répond en phrases ;
      - pour chaque alerte, il recopie la réponse de la DERNIÈRE leçon qui
        lui ressemble (comme un vrai petit modèle, il retient surtout la
        fin). Une leçon retournée, et il se trompe pareil."""
    role = " ".join(m["content"] for m in messages if m["role"] == "system")
    if "JSON" not in role:
        return "Je pense que ce code est correct."
    appris: dict = {}
    for i, m in enumerate(messages[:-1]):
        if m["role"] == "user" and messages[i + 1]["role"] == "assistant":
            appris[famille(m["content"])[0]] = json.loads(messages[i + 1]["content"])["avis"]
    genre, ligne = famille(messages[-1]["content"])
    avis = appris.get(genre, "je ne sais pas")
    return json.dumps({"avis": avis, "ligne_preuve": ligne if avis == "fausse" else None,
                       "raison": f"Comme dans la leçon « {genre} »."})


eleve.veut_tout = True


def toujours(reponse) -> callable:
    texte = reponse if isinstance(reponse, str) else json.dumps(reponse)
    return lambda question: texte


class Faux:
    def __init__(self, cerveau, genre: str, modeles):
        self.cerveau, self.genre, self.modeles = cerveau, genre, modeles
        self.demandes: list[dict] = []        # les corps reçus (POST)
        self.chemins: list[str] = []
        self.redirige_vers: str | None = None
        self.panne_apres: int | None = None   # ne répond plus après N demandes
        self.capacites: list = ["completion"]  # ce que /api/show annonce (Ollama)
        self.fin = "stop"                     # done_reason / finish_reason renvoyé
        self.jetons_question: int | None = None   # None = une estimation honnête
        self.refuse_schema = False            # un vieux serveur : 400 si « format » est un schéma
        self.refus_schema = 0
        self.port = 0

    @property
    def adresse(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def questions(self) -> list[str]:
        return [d["messages"][-1]["content"] for d in self.demandes]


@contextlib.contextmanager
def faux_serveur(cerveau=eleve, genre: str = "ollama", modeles=("essai",)):
    faux = Faux(cerveau, genre, list(modeles))

    class Poignee(BaseHTTPRequestHandler):
        def log_message(self, *a):          # silence
            pass

        def _json(self, data, code=200):
            brut = json.dumps(data).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(brut)))
            self.end_headers()
            self.wfile.write(brut)

        def do_GET(self):
            faux.chemins.append(self.path)
            if faux.redirige_vers:
                self.send_response(302)
                self.send_header("Location", faux.redirige_vers)
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path == "/api/tags" and faux.genre == "ollama":
                self._json({"models": [{"name": m} for m in faux.modeles]})
            elif self.path == "/v1/models" and faux.genre == "openai":
                self._json({"data": [{"id": m} for m in faux.modeles]})
            else:
                self._json({"error": "inconnu"}, 404)

        def do_POST(self):
            faux.chemins.append(self.path)
            corps = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            if self.path == "/api/show" and faux.genre == "ollama":
                self._json({"capabilities": faux.capacites})
                return
            if "think" in corps and "thinking" not in faux.capacites:
                self._json({"error": "does not support thinking"}, 400)     # comme le vrai Ollama
                return
            if faux.panne_apres is not None and len(faux.demandes) >= faux.panne_apres:
                self._json({"error": "en panne"}, 500)
                return
            if faux.refuse_schema and isinstance(corps.get("format"), dict):
                faux.refus_schema += 1
                self._json({"error": "invalid format"}, 400)
                return
            faux.demandes.append(corps)
            lus = faux.jetons_question
            if lus is None:
                lus = sum(len(m["content"]) for m in corps["messages"]) // 4
            if getattr(faux.cerveau, "veut_tout", False):
                texte = faux.cerveau(corps["messages"])
            else:
                texte = faux.cerveau(corps["messages"][-1]["content"])
            if self.path == "/api/chat" and faux.genre == "ollama":
                self._json({"message": {"role": "assistant", "content": texte}, "done": True,
                            "done_reason": faux.fin, "prompt_eval_count": lus, "eval_count": 30})
            elif self.path == "/v1/chat/completions" and faux.genre == "openai":
                self._json({"choices": [{"message": {"role": "assistant", "content": texte},
                                         "finish_reason": faux.fin}],
                            "usage": {"prompt_tokens": lus, "completion_tokens": 30}})
            else:
                self._json({"error": "inconnu"}, 404)

    serveur = ThreadingHTTPServer(("127.0.0.1", 0), Poignee)
    serveur.daemon_threads = True
    faux.port = serveur.server_address[1]
    fil = threading.Thread(target=serveur.serve_forever, daemon=True)
    fil.start()
    try:
        yield faux
    finally:
        serveur.shutdown()
        serveur.server_close()


def port_ferme() -> int:
    """Un port de 127.0.0.1 où personne n'écoute (pour « serveur éteint »)."""
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port
