"""
TP4 DevSecOps - "Notes API" : API REST + interface web de prise de notes (Flask).

Application de depart du TP4 (Supply Chain logicielle et Policy-as-Code).
Les routes sensibles (suppression, statistiques) sont protegees par une cle
d'API transmise dans l'en-tete HTTP "X-API-Key".
"""
import hmac
import os
import sqlite3

from flask import Flask, abort, g, jsonify, render_template, request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(BASE_DIR, "data"))
DATABASE = os.path.join(DATA_DIR, "notes.db")


def load_api_key():
    """Lit la cle d'API d'administration depuis l'environnement (jamais dans le code).

    - API_KEY      : valeur directe (developpement local, fichier .env non versionne) ;
    - API_KEY_FILE : chemin d'un fichier (secret Kubernetes monte en volume, dechiffre
                     par SOPS au deploiement). Prefere en production : la valeur
                     n'apparait pas dans l'environnement du processus.
    """
    key = os.environ.get("API_KEY")
    key_file = os.environ.get("API_KEY_FILE")
    if not key and key_file:
        try:
            with open(key_file, encoding="utf-8") as fh:
                key = fh.read().strip()
        except OSError:
            key = None
    return key or None


# Cle d'API d'administration (protege DELETE et /api/admin/stats)
API_KEY = load_api_key()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # 64 Ko max par requete


def get_db():
    if "db" not in g:
        os.makedirs(DATA_DIR, exist_ok=True)
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    db = sqlite3.connect(DATABASE)
    db.execute(
        "CREATE TABLE IF NOT EXISTS notes ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, content TEXT NOT NULL)"
    )
    db.commit()
    db.close()


def require_api_key():
    if not API_KEY:
        # Echec ferme : sans cle configuree, les routes d'administration sont fermees
        abort(503, "Cle d'API d'administration non configuree")
    provided = request.headers.get("X-API-Key", "")
    # Comparaison a temps constant (pas de fuite par canal temporel)
    if not hmac.compare_digest(provided.encode(), API_KEY.encode()):
        abort(401, "Cle d'API absente ou invalide")


@app.after_request
def set_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    return resp


@app.errorhandler(400)
@app.errorhandler(401)
@app.errorhandler(404)
@app.errorhandler(503)
def json_error(err):
    return jsonify(error=err.description), err.code


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/healthz")
def healthz():
    return jsonify(status="ok")


@app.route("/api/notes", methods=["GET"])
def list_notes():
    rows = get_db().execute("SELECT id, title, content FROM notes ORDER BY id").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/notes", methods=["POST"])
def create_note():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400, "Corps JSON attendu")
    title, content = data.get("title"), data.get("content")
    if not (isinstance(title, str) and isinstance(content, str) and title.strip()):
        abort(400, "Les champs 'title' et 'content' (texte) sont obligatoires")
    if len(title) > 200 or len(content) > 5000:
        abort(400, "Note trop longue")
    db = get_db()
    cur = db.execute("INSERT INTO notes (title, content) VALUES (?, ?)", (title, content))
    db.commit()
    return jsonify(id=cur.lastrowid, title=title, content=content), 201


@app.route("/api/notes/<int:note_id>", methods=["GET"])
def get_note(note_id):
    row = get_db().execute(
        "SELECT id, title, content FROM notes WHERE id = ?", (note_id,)
    ).fetchone()
    if row is None:
        abort(404, "Note introuvable")
    return jsonify(dict(row))


@app.route("/api/notes/<int:note_id>", methods=["DELETE"])
def delete_note(note_id):
    require_api_key()
    db = get_db()
    cur = db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db.commit()
    if cur.rowcount == 0:
        abort(404, "Note introuvable")
    return "", 204


@app.route("/api/admin/stats")
def admin_stats():
    require_api_key()
    count = get_db().execute("SELECT COUNT(*) FROM notes").fetchone()[0]
    return jsonify(notes=count)


init_db()

if __name__ == "__main__":
    # Serveur de developpement uniquement (en conteneur, c'est gunicorn qui sert l'app)
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")))
