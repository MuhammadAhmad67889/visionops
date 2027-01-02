"""VisionOps local slice: static UI + auth + event/incident API.

Zero-dependency WSGI. Accounts are local (scrypt password hashes,
HMAC-signed session cookie). Each account owns one workspace; events
are scoped to the signed-in account, never to a client-supplied header.
Video is never uploaded: detection runs in the browser, only an
optional small JPEG snapshot thumbnail is stored with an event.
"""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
import uuid
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs

ROOT = Path(__file__).parent
DB_PATH = Path(os.environ.get("VISIONOPS_DB", "/tmp/visionops.db" if os.environ.get("VERCEL") else ROOT / "visionops.db"))
MAX_BODY = 256 * 1024
MAX_SNAPSHOT = 180 * 1024
STATUSES = {"new", "acknowledged", "investigating", "resolved", "false_positive"}
# Sessions survive restarts only if VISIONOPS_SECRET is set; otherwise a
# per-process secret means everyone signs in again after a restart.
SECRET = os.environ.get("VISIONOPS_SECRET") or secrets.token_hex(32)
SESSION_TTL = 7 * 24 * 3600
_login_attempts = {}  # ip -> [timestamps], in-memory guard rail only


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS events(
            id TEXT PRIMARY KEY, workspace TEXT NOT NULL, camera TEXT NOT NULL,
            class_name TEXT NOT NULL, confidence REAL NOT NULL, track_id INTEGER,
            rule TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new',
            snapshot TEXT, created_at REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS idx_events_ws ON events(workspace, created_at DESC);
    """)
    # Older local DBs predate the snapshot column.
    cols = [r[1] for r in conn.execute("PRAGMA table_info(events)")]
    if "snapshot" not in cols:
        conn.execute("ALTER TABLE events ADD COLUMN snapshot TEXT")
    _seed_demo(conn)
    return conn


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)
    return f"scrypt${salt.hex()}${digest.hex()}"


def check_password(password, stored):
    try:
        _, salt_hex, digest_hex = stored.split("$")
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=16384, r=8, p=1)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except Exception:
        return False


def _seed_demo(conn):
    if conn.execute("SELECT 1 FROM users WHERE email=?", ("demo@visionops.local",)).fetchone():
        return
    conn.execute("INSERT INTO users VALUES (?,?,?,?)",
                 ("demo-user", "demo@visionops.local", hash_password("demo1234"), time.time()))
    conn.commit()


def make_session(user_id):
    payload = f"{user_id}.{int(time.time()) + SESSION_TTL}"
    sig = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def session_user(environ):
    cookie = SimpleCookie(environ.get("HTTP_COOKIE", ""))
    morsel = cookie.get("visionops_session")
    if not morsel:
        return None
    try:
        user_id, expiry, sig = morsel.value.rsplit(".", 2)
        payload = f"{user_id}.{expiry}"
        expected = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected) or int(expiry) < time.time():
            return None
    except Exception:
        return None
    conn = db()
    row = conn.execute("SELECT id, email FROM users WHERE id=?", (user_id,)).fetchone()
    return dict(row) if row else None


def send(start_response, status, body, ctype="application/json", extra=None):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    headers = [("Content-Type", ctype), ("Content-Length", str(len(data))),
               ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
               ("X-Frame-Options", "DENY"),
               ("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")]
    headers += extra or []
    start_response(status, headers)
    return [data]


def read_json(environ):
    length = int(environ.get("CONTENT_LENGTH") or 0)
    if length > MAX_BODY:
        raise OverflowError
    return json.loads(environ["wsgi.input"].read(length) or b"{}")


def auth_cookie(user_id):
    secure = "; Secure" if os.environ.get("VERCEL") else ""
    return ("Set-Cookie",
            f"visionops_session={make_session(user_id)}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL}{secure}")


def application(environ, start_response):
    method, path = environ["REQUEST_METHOD"], environ["PATH_INFO"]
    query = parse_qs(environ.get("QUERY_STRING", ""))
    if path == "/health":
        return send(start_response, "200 OK", {
            "status": "ok", "model": "coco-ssd (browser)", "storage": "sqlite accounts+events",
            "session_persistent": bool(os.environ.get("VISIONOPS_SECRET"))})
    if path in ("/", "/index.html"):
        return send(start_response, "200 OK", (ROOT / "static/index.html").read_bytes(), "text/html; charset=utf-8")
    if path == "/static/tracker.js":
        return send(start_response, "200 OK", (ROOT / "static/tracker.js").read_bytes(), "text/javascript")
    if path == "/static/sample.jpg":
        sample = ROOT / "static" / "sample.jpg"
        if not sample.exists():
            return send(start_response, "404 Not Found", {"error": "sample not bundled"})
        return send(start_response, "200 OK", sample.read_bytes(), "image/jpeg",
                    extra=[("Cache-Control", "public, max-age=86400")])
    if path == "/favicon.svg":
        svg = (b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
               b'<rect width="64" height="64" rx="12" fill="#0b1220"/>'
               b'<rect x="10" y="16" width="44" height="32" fill="none" stroke="#38bdf8" stroke-width="4"/>'
               b'<circle cx="32" cy="32" r="7" fill="#38bdf8"/></svg>')
        return send(start_response, "200 OK", svg, "image/svg+xml",
                    extra=[("Cache-Control", "public, max-age=86400")])
    if path == "/og-image.png":
        shot = ROOT / "docs" / "desktop.png"
        if not shot.exists():
            return send(start_response, "404 Not Found", {"error": "not found"})
        return send(start_response, "200 OK", shot.read_bytes(), "image/png",
                    extra=[("Cache-Control", "public, max-age=86400")])

    if path in ("/api/auth/register", "/api/auth/login") and method == "POST":
        ip = environ.get("REMOTE_ADDR", "?")
        now = time.time()
        attempts = [t for t in _login_attempts.get(ip, []) if now - t < 600]
        if len(attempts) >= 20:
            return send(start_response, "429 Too Many Requests", {"error": "too many attempts, wait 10 minutes"})
        attempts.append(now)
        _login_attempts[ip] = attempts
        try:
            payload = read_json(environ)
            email = str(payload["email"]).strip().lower()[:120]
            password = str(payload["password"])
            if "@" not in email or len(password) < 8:
                raise ValueError
        except OverflowError:
            return send(start_response, "413 Payload Too Large", {"error": "body too large"})
        except Exception:
            return send(start_response, "400 Bad Request",
                        {"error": "need a valid email and a password of 8+ characters"})
        conn = db()
        if path.endswith("register"):
            if conn.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                return send(start_response, "409 Conflict", {"error": "account already exists, sign in"})
            user_id = uuid.uuid4().hex
            conn.execute("INSERT INTO users VALUES (?,?,?,?)",
                         (user_id, email, hash_password(password), time.time()))
            conn.commit()
            return send(start_response, "201 Created", {"email": email}, extra=[auth_cookie(user_id)])
        row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not row or not check_password(password, row["password_hash"]):
            return send(start_response, "401 Unauthorized", {"error": "wrong email or password"})
        return send(start_response, "200 OK", {"email": email}, extra=[auth_cookie(row["id"])])

    if path == "/api/auth/logout" and method == "POST":
        return send(start_response, "200 OK", {"ok": True},
                    extra=[("Set-Cookie", "visionops_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")])
    if path == "/api/auth/me" and method == "GET":
        user = session_user(environ)
        return send(start_response, "200 OK", {"user": user})

    if path.startswith("/api/events") or path == "/api/summary":
        user = session_user(environ)
        if not user:
            return send(start_response, "401 Unauthorized", {"error": "sign in first"})
        workspace = user["id"]
        conn = db()
        if path == "/api/summary" and method == "GET":
            by_status = {r["status"]: r["n"] for r in conn.execute(
                "SELECT status, COUNT(*) n FROM events WHERE workspace=? GROUP BY status", (workspace,))}
            by_class = {r["class_name"]: r["n"] for r in conn.execute(
                "SELECT class_name, COUNT(*) n FROM events WHERE workspace=? GROUP BY class_name ORDER BY n DESC LIMIT 10",
                (workspace,))}
            total = conn.execute("SELECT COUNT(*) n FROM events WHERE workspace=?", (workspace,)).fetchone()["n"]
            return send(start_response, "200 OK", {"total": total, "by_status": by_status, "by_class": by_class})
        if path == "/api/events" and method == "GET":
            clauses, params = ["workspace=?"], [workspace]
            if query.get("status", [""])[0] in STATUSES:
                clauses.append("status=?"); params.append(query["status"][0])
            if query.get("class", [""])[0]:
                clauses.append("class_name=?"); params.append(query["class"][0][:40])
            if query.get("q", [""])[0]:
                clauses.append("(camera LIKE ? OR rule LIKE ?)")
                term = f"%{query['q'][0][:60]}%"; params += [term, term]
            try:
                limit = min(200, max(1, int(query.get("limit", ["100"])[0])))
                offset = max(0, int(query.get("offset", ["0"])[0]))
            except ValueError:
                limit, offset = 100, 0
            where = " AND ".join(clauses)
            total = conn.execute(f"SELECT COUNT(*) n FROM events WHERE {where}", params).fetchone()["n"]
            rows = conn.execute(
                f"SELECT * FROM events WHERE {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
                params + [limit, offset]).fetchall()
            return send(start_response, "200 OK", {"events": [dict(r) for r in rows], "total": total})
        if path == "/api/events" and method == "POST":
            try:
                payload = read_json(environ)
                camera = str(payload["camera"])[:80]
                class_name = str(payload["class"])[:40]
                confidence = float(payload["confidence"])
                rule = str(payload.get("rule", "zone"))[:80]
                track_id = payload.get("track_id")
                snapshot = payload.get("snapshot")
                if not (0 <= confidence <= 1) or not camera or not class_name:
                    raise ValueError
                if track_id is not None:
                    track_id = int(track_id)
                if snapshot is not None:
                    if not isinstance(snapshot, str) or not snapshot.startswith("data:image/jpeg;base64,") \
                            or len(snapshot) > MAX_SNAPSHOT:
                        raise ValueError
            except OverflowError:
                return send(start_response, "413 Payload Too Large", {"error": "body too large"})
            except Exception:
                return send(start_response, "400 Bad Request",
                            {"error": "need camera, class, confidence 0-1, optional small jpeg snapshot"})
            event = {"id": uuid.uuid4().hex, "workspace": workspace, "camera": camera,
                     "class_name": class_name, "confidence": confidence, "track_id": track_id,
                     "rule": rule, "status": "new", "snapshot": snapshot, "created_at": time.time()}
            conn.execute(
                "INSERT INTO events VALUES (:id,:workspace,:camera,:class_name,:confidence,:track_id,:rule,:status,:snapshot,:created_at)",
                event)
            conn.commit()
            return send(start_response, "201 Created", event)
        if path.startswith("/api/events/") and method == "PATCH":
            event_id = path.rsplit("/", 1)[-1]
            try:
                status = read_json(environ)["status"]
            except OverflowError:
                return send(start_response, "413 Payload Too Large", {"error": "body too large"})
            except Exception:
                status = None
            if status not in STATUSES:
                return send(start_response, "400 Bad Request", {"error": "invalid status"})
            cur = conn.execute("UPDATE events SET status=? WHERE id=? AND workspace=?",
                               (status, event_id, workspace))
            conn.commit()
            if cur.rowcount == 0:
                return send(start_response, "404 Not Found", {"error": "event not found in your workspace"})
            return send(start_response, "200 OK", {"id": event_id, "status": status})

    return send(start_response, "404 Not Found", {"error": "not found"})


if __name__ == "__main__":
    from wsgiref.simple_server import make_server
    print("VisionOps on http://127.0.0.1:8765 (demo@visionops.local / demo1234)")
    make_server("127.0.0.1", 8765, application).serve_forever()
