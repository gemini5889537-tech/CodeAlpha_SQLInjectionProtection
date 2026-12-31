import base64, hashlib, hmac, json, os, re, secrets, sqlite3, time
from functools import wraps
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, g, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).parent


def load_key(name):
    """32-byte key from env var; for local runs, generated once into .keys/."""
    value = os.environ.get(name)
    if not value:
        if os.environ.get("RENDER"):
            raise RuntimeError(f"Set the {name} environment variable")
        folder = BASE / ".keys"
        folder.mkdir(exist_ok=True)
        path = folder / name
        if not path.exists():
            path.write_text(secrets.token_hex(32))
        value = path.read_text().strip()
    key = bytes.fromhex(value)
    if len(key) != 32:
        raise RuntimeError(f"{name} must be 64 hex characters")
    return key


# Layer 1: signatures of common SQL injection payloads
PATTERNS = [
    r"'\s*(or|and)\b[^=]*=",
    r"\bunion\b(\s+all)?\s+\bselect\b",
    r";\s*(drop|delete|insert|update|alter|create)\b",
    r"'\s*(--|#|/\*)",
    r"\b(sleep|benchmark|pg_sleep)\s*\(",
    r"\b(or|and)\s+\d+\s*=\s*\d+",
]


def looks_like_sqli(text):
    cleaned = re.sub(r"/\*.*?\*/", " ", text)
    return any(re.search(p, t, re.I) for p in PATTERNS for t in (text, cleaned))


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    db_path = db_path or os.environ.get("DB_PATH", str(BASE / "data.db"))
    aes = AESGCM(load_key("AES_KEY"))
    cap_key = load_key("CAPABILITY_KEY")

    with sqlite3.connect(db_path) as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS secrets(
          user_id INTEGER PRIMARY KEY REFERENCES users(id), data BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS attacks(
          id INTEGER PRIMARY KEY, at REAL, ip TEXT, endpoint TEXT, field TEXT, payload TEXT);
        """)

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(db_path)
        return g.db

    @app.teardown_appcontext
    def close(_):
        if "db" in g:
            g.db.close()

    def encrypt(user_id, text):
        nonce = os.urandom(12)
        return nonce + aes.encrypt(nonce, text.encode(), str(user_id).encode())

    def decrypt(user_id, blob):
        return aes.decrypt(blob[:12], blob[12:], str(user_id).encode()).decode()

    # Capability code: signed, expiring list of rights
    def sign(body):
        return hmac.new(cap_key, body.encode(), hashlib.sha256).hexdigest()

    def issue(user_id, rights):
        payload = {"uid": user_id, "rights": rights, "exp": int(time.time()) + 900}
        body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
        return f"{body}.{sign(body)}"

    def requires(right):
        def wrap(view):
            @wraps(view)
            def inner(*args, **kwargs):
                token = request.headers.get("Authorization", "").removeprefix("Bearer ")
                body, _, signature = token.partition(".")
                if not body or not hmac.compare_digest(sign(body).encode(), signature.encode()):
                    return jsonify(error="Invalid capability code"), 401
                payload = json.loads(base64.urlsafe_b64decode(body))
                if payload["exp"] < time.time():
                    return jsonify(error="Capability code expired"), 401
                if right not in payload["rights"]:
                    return jsonify(error="Permission denied"), 403
                g.uid = payload["uid"]
                return view(*args, **kwargs)
            return inner
        return wrap

    def read_fields(*names, scan=()):
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return None, (jsonify(error="JSON body required"), 400)
        for name in names:
            value = data.get(name)
            if not isinstance(value, str) or not 0 < len(value) <= 500:
                return None, (jsonify(error=f"Invalid {name}"), 400)
        for name in scan:
            if looks_like_sqli(data[name]):
                db().execute(
                    "INSERT INTO attacks(at, ip, endpoint, field, payload) VALUES(?,?,?,?,?)",
                    (time.time(), request.remote_addr, request.path, name, data[name]))
                db().commit()
                return None, (jsonify(error="SQL injection attempt blocked"), 403)
        return data, None

    @app.post("/api/register")
    def register():
        data, err = read_fields("username", "password", scan=("username",))
        if err:
            return err
        if not re.fullmatch(r"\w{3,30}", data["username"]) or len(data["password"]) < 8:
            return jsonify(error="Username: 3-30 letters/digits. Password: 8+ characters"), 400
        try:
            # Layer 2: parameterized queries, input is never part of the SQL text
            db().execute("INSERT INTO users(username, password_hash) VALUES(?,?)",
                         (data["username"], generate_password_hash(data["password"])))
            db().commit()
        except sqlite3.IntegrityError:
            return jsonify(error="Username already taken"), 409
        return jsonify(message="Registered"), 201

    @app.post("/api/login")
    def login():
        data, err = read_fields("username", "password", scan=("username",))
        if err:
            return err
        row = db().execute("SELECT id, password_hash FROM users WHERE username = ?",
                           (data["username"],)).fetchone()
        if not row or not check_password_hash(row[1], data["password"]):
            return jsonify(error="Wrong username or password"), 401
        return jsonify(capability=issue(row[0], ["secret:read", "secret:write"]))

    @app.post("/api/secret")
    @requires("secret:write")
    def save_secret():
        data, err = read_fields("secret", scan=("secret",))
        if err:
            return err
        db().execute("INSERT OR REPLACE INTO secrets(user_id, data) VALUES(?,?)",
                     (g.uid, encrypt(g.uid, data["secret"])))
        db().commit()
        return jsonify(message="Saved with AES-256 encryption")

    @app.get("/api/secret")
    @requires("secret:read")
    def get_secret():
        row = db().execute("SELECT data FROM secrets WHERE user_id = ?", (g.uid,)).fetchone()
        return jsonify(secret=decrypt(g.uid, row[0]) if row else None)

    @app.get("/")
    def home():
        return send_from_directory(BASE, "index.html")

    return app


if __name__ == "__main__":
    create_app().run(port=5000)
