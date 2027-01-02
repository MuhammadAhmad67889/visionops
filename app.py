"""VisionOps: browser object detection + workspace SaaS API.

Zero-dependency WSGI. Detection runs in the browser; video is never
uploaded. Accounts (scrypt hashes, signed HttpOnly session cookie)
belong to workspaces with roles (owner/admin/operator/viewer).
Cameras, rules, webhooks, API keys, audit log, analytics, export and
clip metadata are workspace-scoped. Billing is honestly paused: the
free plan limits below are enforced, checkout takes no money.
No face recognition anywhere: track IDs are temporary, not identities.
"""
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import os
import secrets
import socket
import sqlite3
import threading
import time
import urllib.request
import uuid
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).parent
DB_PATH = Path(os.environ.get("VISIONOPS_DB", "/tmp/visionops.db" if os.environ.get("VERCEL") else ROOT / "visionops.db"))
MAX_BODY = 256 * 1024
MAX_SNAPSHOT = 180 * 1024
STATUSES = {"new", "acknowledged", "investigating", "resolved", "false_positive"}
ROLES = {"viewer": 1, "operator": 2, "admin": 3, "owner": 4}
# Free plan, enforced server-side. Paid plans are listed in the UI as
# planned; checkout is paused and takes no payment.
PLAN_LIMITS = {"cameras": 3, "rules": 5, "webhooks": 2, "members": 5, "api_keys": 3}
SECRET = os.environ.get("VISIONOPS_SECRET") or secrets.token_hex(32)
SESSION_TTL = 7 * 24 * 3600
_login_attempts = {}  # ip -> [timestamps], in-memory guard rail only


def db():
    # Autocommit: many short-lived connections per request; explicit
    # commit() calls remain harmless no-ops.
    conn = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=10000")
    try:
        conn.execute("PRAGMA journal_mode=WAL")
    except Exception:
        pass
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS workspaces(
            id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_id TEXT NOT NULL,
            plan TEXT NOT NULL DEFAULT 'free', retention_days INTEGER NOT NULL DEFAULT 30,
            created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS members(
            workspace TEXT NOT NULL, user_id TEXT NOT NULL, role TEXT NOT NULL,
            created_at REAL NOT NULL, PRIMARY KEY(workspace, user_id));
        CREATE TABLE IF NOT EXISTS cameras(
            id TEXT PRIMARY KEY, workspace TEXT NOT NULL, name TEXT NOT NULL,
            source_type TEXT NOT NULL DEFAULT 'webcam', url TEXT NOT NULL DEFAULT '',
            enabled INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS rules(
            id TEXT PRIMARY KEY, workspace TEXT NOT NULL, camera_id TEXT,
            name TEXT NOT NULL, class_name TEXT NOT NULL, zone TEXT NOT NULL,
            cooldown_s INTEGER NOT NULL DEFAULT 10, enabled INTEGER NOT NULL DEFAULT 1,
            created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS webhooks(
            id TEXT PRIMARY KEY, workspace TEXT NOT NULL, url TEXT NOT NULL,
            secret TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
            created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS webhook_deliveries(
            id TEXT PRIMARY KEY, workspace TEXT NOT NULL, webhook_id TEXT NOT NULL,
            event_id TEXT, status TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS api_keys(
            id TEXT PRIMARY KEY, workspace TEXT NOT NULL, name TEXT NOT NULL,
            key_hash TEXT NOT NULL, prefix TEXT NOT NULL, created_at REAL NOT NULL,
            last_used_at REAL, revoked INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS audit(
            id TEXT PRIMARY KEY, workspace TEXT NOT NULL, actor TEXT NOT NULL,
            action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS clips(
            id TEXT PRIMARY KEY, workspace TEXT NOT NULL, event_id TEXT,
            name TEXT NOT NULL, size_bytes INTEGER NOT NULL DEFAULT 0,
            duration_s REAL NOT NULL DEFAULT 0, created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS reset_tokens(
            token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL,
            expires_at REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS invites(
            token_hash TEXT PRIMARY KEY, workspace TEXT NOT NULL, email TEXT NOT NULL,
            role TEXT NOT NULL, expires_at REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS events(
            id TEXT PRIMARY KEY, workspace TEXT NOT NULL, camera TEXT NOT NULL,
            class_name TEXT NOT NULL, confidence REAL NOT NULL, track_id INTEGER,
            rule TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new',
            snapshot TEXT, created_at REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS idx_events_ws ON events(workspace, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_audit_ws ON audit(workspace, created_at DESC);
    """)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(events)")]
    if "snapshot" not in cols:
        conn.execute("ALTER TABLE events ADD COLUMN snapshot TEXT")
    _seed_demo(conn)
    _backfill_workspaces(conn)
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


def _ensure_workspace(conn, user_id, name="My workspace"):
    """Default workspace id = owner id, so pre-workspace events stay scoped."""
    if conn.execute("SELECT 1 FROM workspaces WHERE id=?", (user_id,)).fetchone():
        return user_id
    conn.execute("INSERT INTO workspaces(id,name,owner_id,created_at) VALUES (?,?,?,?)",
                 (user_id, name, user_id, time.time()))
    conn.execute("INSERT OR IGNORE INTO members VALUES (?,?,?,?)",
                 (user_id, user_id, "owner", time.time()))
    return user_id


def _seed_demo(conn):
    if not conn.execute("SELECT 1 FROM users WHERE email=?", ("demo@visionops.local",)).fetchone():
        conn.execute("INSERT INTO users VALUES (?,?,?,?)",
                     ("demo-user", "demo@visionops.local", hash_password("demo1234"), time.time()))
    _ensure_workspace(conn, "demo-user", "Demo workspace")
    if not conn.execute("SELECT 1 FROM cameras WHERE workspace='demo-user'").fetchone():
        conn.execute("INSERT INTO cameras VALUES (?,?,?,?,?,?,?)",
                     (uuid.uuid4().hex, "demo-user", "Front desk webcam", "webcam", "", 1, time.time()))
    if not conn.execute("SELECT 1 FROM rules WHERE workspace='demo-user'").fetchone():
        conn.execute("INSERT INTO rules VALUES (?,?,?,?,?,?,?,?,?)",
                     (uuid.uuid4().hex, "demo-user", None, "Person in zone", "person",
                      json.dumps({"x": 0.3, "y": 0.25, "w": 0.4, "h": 0.5}), 10, 1, time.time()))
    conn.commit()


def _backfill_workspaces(conn):
    for row in conn.execute("SELECT id FROM users").fetchall():
        _ensure_workspace(conn, row["id"])
    conn.commit()


def audit(conn, workspace, actor, action, detail=""):
    conn.execute("INSERT INTO audit VALUES (?,?,?,?,?,?)",
                 (uuid.uuid4().hex, workspace, actor, action, str(detail)[:300], time.time()))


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


def context(environ):
    """Resolve caller: API key (operator) or session + workspace membership."""
    conn = db()
    api_key = environ.get("HTTP_X_API_KEY", "")
    if api_key:
        digest = hashlib.sha256(api_key.encode()).hexdigest()
        row = conn.execute("SELECT * FROM api_keys WHERE key_hash=? AND revoked=0", (digest,)).fetchone()
        if not row:
            return None
        conn.execute("UPDATE api_keys SET last_used_at=? WHERE id=?", (time.time(), row["id"]))
        conn.commit()
        return {"user": None, "workspace": row["workspace"], "role": "operator",
                "actor": f"api-key:{row['name']}"}
    user = session_user(environ)
    if not user:
        return None
    wanted = environ.get("HTTP_X_WORKSPACE", "")
    if wanted:
        row = conn.execute("SELECT role FROM members WHERE workspace=? AND user_id=?",
                           (wanted, user["id"])).fetchone()
        if not row:
            return {"forbidden": True}
        return {"user": user, "workspace": wanted, "role": row["role"], "actor": user["email"]}
    row = conn.execute(
        "SELECT workspace, role FROM members WHERE user_id=? ORDER BY created_at LIMIT 1",
        (user["id"],)).fetchone()
    if not row:
        return None
    return {"user": user, "workspace": row["workspace"], "role": row["role"], "actor": user["email"]}


def send(start_response, status, body, ctype="application/json", extra=None):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    headers = [("Content-Type", ctype), ("Content-Length", str(len(data))),
               ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
               ("X-Frame-Options", "DENY"),
               ("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")]
    headers += extra or []
    start_response(status, headers)
    return [data]


def err(start_response, status, message):
    return send(start_response, status, {"error": message})


def read_json(environ):
    length = int(environ.get("CONTENT_LENGTH") or 0)
    if length > MAX_BODY:
        raise OverflowError
    return json.loads(environ["wsgi.input"].read(length) or b"{}")


def body_or_error(environ, start_response):
    try:
        return read_json(environ), None
    except OverflowError:
        return None, err(start_response, "413 Payload Too Large", "body too large")
    except Exception:
        return None, err(start_response, "400 Bad Request", "invalid JSON body")


def auth_cookie(user_id):
    secure = "; Secure" if os.environ.get("VERCEL") else ""
    return ("Set-Cookie",
            f"visionops_session={make_session(user_id)}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL}{secure}")


def local_mode():
    """Reset/invite links are only shown when no email provider exists AND
    we are not on the hosted demo; in production they would be emailed."""
    return not os.environ.get("VERCEL") or os.environ.get("VISIONOPS_EXPOSE_LINKS") == "1"


# --- webhooks -------------------------------------------------------------
def _resolve_public(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    return bool(infos)


def webhook_url_ok(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        return False
    return _resolve_public(parsed.hostname)


def sign_payload(secret, data):
    return "sha256=" + hmac.new(secret.encode(), data, hashlib.sha256).hexdigest()


def _post_json(url, data, headers):
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=3) as resp:
        return resp.status


def deliver_one(conn, hook, event_id, payload):
    data = json.dumps(payload).encode()
    status, detail = "failed", ""
    try:
        if not webhook_url_ok(hook["url"]):
            raise ValueError("webhook URL must be a public http(s) address")
        code = _post_json(hook["url"], data, {
            "X-VisionOps-Signature": sign_payload(hook["secret"], data),
            "X-VisionOps-Event": payload.get("type", "event.created")})
        status, detail = ("delivered" if 200 <= code < 300 else "failed"), f"HTTP {code}"
    except Exception as exc:  # recorded, never breaks event creation
        detail = str(exc)[:200]
    conn.execute("INSERT INTO webhook_deliveries VALUES (?,?,?,?,?,?,?)",
                 (uuid.uuid4().hex, hook["workspace"], hook["id"], event_id,
                  status, detail, time.time()))
    conn.commit()
    return status


def fire_webhooks(workspace, event):
    def run():
        conn = db()
        payload = {"type": "event.created", "event": {k: event[k] for k in
                   ("id", "camera", "class_name", "confidence", "track_id", "rule", "status", "created_at")}}
        for hook in conn.execute("SELECT * FROM webhooks WHERE workspace=? AND enabled=1",
                                 (workspace,)).fetchall():
            deliver_one(conn, hook, event["id"], payload)
    if os.environ.get("VISIONOPS_SYNC_WEBHOOKS") == "1":
        run()
    else:
        threading.Thread(target=run, daemon=True).start()


def application(environ, start_response):
    method, path = environ["REQUEST_METHOD"], environ["PATH_INFO"]
    query = parse_qs(environ.get("QUERY_STRING", ""))
    if path == "/health":
        return send(start_response, "200 OK", {
            "status": "ok", "model": "coco-ssd (browser)", "storage": "sqlite workspaces+events",
            "billing": "paused (free plan enforced)",
            "session_persistent": bool(os.environ.get("VISIONOPS_SECRET"))})
    if path in ("/", "/index.html"):
        return send(start_response, "200 OK", (ROOT / "static/index.html").read_bytes(), "text/html; charset=utf-8")
    if path == "/static/tracker.js":
        return send(start_response, "200 OK", (ROOT / "static/tracker.js").read_bytes(), "text/javascript")
    if path == "/static/sample.jpg":
        sample = ROOT / "static" / "sample.jpg"
        if not sample.exists():
            return err(start_response, "404 Not Found", "sample not bundled")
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
            return err(start_response, "404 Not Found", "not found")
        return send(start_response, "200 OK", shot.read_bytes(), "image/png",
                    extra=[("Cache-Control", "public, max-age=86400")])

    # --- auth ---
    if path in ("/api/auth/register", "/api/auth/login") and method == "POST":
        ip = environ.get("REMOTE_ADDR", "?")
        now = time.time()
        attempts = [t for t in _login_attempts.get(ip, []) if now - t < 600]
        if len(attempts) >= 20:
            return err(start_response, "429 Too Many Requests", "too many attempts, wait 10 minutes")
        attempts.append(now)
        _login_attempts[ip] = attempts
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        email = str(payload.get("email", "")).strip().lower()[:120]
        password = str(payload.get("password", ""))
        if "@" not in email or len(password) < 8:
            return err(start_response, "400 Bad Request",
                       "need a valid email and a password of 8+ characters")
        conn = db()
        if path.endswith("register"):
            if conn.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                return err(start_response, "409 Conflict", "account already exists, sign in")
            user_id = uuid.uuid4().hex
            conn.execute("INSERT INTO users VALUES (?,?,?,?)",
                         (user_id, email, hash_password(password), time.time()))
            name = str(payload.get("workspace_name") or "My workspace")[:80]
            _ensure_workspace(conn, user_id, name)
            audit(conn, user_id, email, "workspace.created", name)
            conn.commit()
            return send(start_response, "201 Created", {"email": email}, extra=[auth_cookie(user_id)])
        row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not row or not check_password(password, row["password_hash"]):
            return err(start_response, "401 Unauthorized", "wrong email or password")
        return send(start_response, "200 OK", {"email": email}, extra=[auth_cookie(row["id"])])

    if path == "/api/auth/logout" and method == "POST":
        return send(start_response, "200 OK", {"ok": True},
                    extra=[("Set-Cookie", "visionops_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")])
    if path == "/api/auth/me" and method == "GET":
        user = session_user(environ)
        if not user:
            return send(start_response, "200 OK", {"user": None, "workspaces": []})
        conn = db()
        spaces = [dict(r) for r in conn.execute(
            "SELECT w.id, w.name, w.plan, m.role FROM members m JOIN workspaces w ON w.id=m.workspace "
            "WHERE m.user_id=? ORDER BY m.created_at", (user["id"],))]
        return send(start_response, "200 OK", {"user": user, "workspaces": spaces})

    if path == "/api/auth/reset-request" and method == "POST":
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        email = str(payload.get("email", "")).strip().lower()[:120]
        conn = db()
        row = conn.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
        result = {"ok": True, "message": "If that account exists, a reset link was created. "
                  "No email provider is configured, so on the hosted demo the link cannot be delivered."}
        if row:
            token = secrets.token_urlsafe(32)
            conn.execute("INSERT INTO reset_tokens VALUES (?,?,?,0)",
                         (hashlib.sha256(token.encode()).hexdigest(), row["id"], time.time() + 3600))
            conn.commit()
            if local_mode():
                result["reset_token"] = token
                result["message"] = "No email provider configured: use this one-time token within 1 hour (local/demo only)."
        return send(start_response, "200 OK", result)

    if path == "/api/auth/reset" and method == "POST":
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        token = str(payload.get("token", ""))
        password = str(payload.get("password", ""))
        if len(password) < 8:
            return err(start_response, "400 Bad Request", "password needs 8+ characters")
        conn = db()
        digest = hashlib.sha256(token.encode()).hexdigest()
        row = conn.execute("SELECT * FROM reset_tokens WHERE token_hash=? AND used=0 AND expires_at>?",
                           (digest, time.time())).fetchone()
        if not row:
            return err(start_response, "400 Bad Request", "reset token invalid, used, or expired")
        conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                     (hash_password(password), row["user_id"]))
        conn.execute("UPDATE reset_tokens SET used=1 WHERE token_hash=?", (digest,))
        conn.commit()
        return send(start_response, "200 OK", {"ok": True})

    if path == "/api/auth/change-password" and method == "POST":
        user = session_user(environ)
        if not user:
            return err(start_response, "401 Unauthorized", "sign in first")
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        conn = db()
        row = conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
        if not check_password(str(payload.get("current", "")), row["password_hash"]):
            return err(start_response, "401 Unauthorized", "current password is wrong")
        if len(str(payload.get("password", ""))) < 8:
            return err(start_response, "400 Bad Request", "password needs 8+ characters")
        conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                     (hash_password(str(payload["password"])), user["id"]))
        conn.commit()
        return send(start_response, "200 OK", {"ok": True})

    # Everything below needs a workspace context.
    if path.startswith("/api/"):
        ctx = context(environ)
        if not ctx:
            return err(start_response, "401 Unauthorized", "sign in first")
        if ctx.get("forbidden"):
            return err(start_response, "403 Forbidden", "not a member of that workspace")
        return workspace_api(environ, start_response, ctx, method, path, query)

    return err(start_response, "404 Not Found", "not found")


def need(ctx, start_response, role):
    if ROLES[ctx["role"]] < ROLES[role]:
        return err(start_response, "403 Forbidden", f"needs {role} role or above (you are {ctx['role']})")
    return None


def over_limit(conn, table, workspace, key):
    n = conn.execute(f"SELECT COUNT(*) n FROM {table} WHERE workspace=?", (workspace,)).fetchone()["n"]
    return n >= PLAN_LIMITS[key]


def workspace_api(environ, start_response, ctx, method, path, query):
    conn = db()
    ws, actor = ctx["workspace"], ctx["actor"]

    # --- workspaces & members ---
    if path == "/api/workspaces" and method == "POST":
        if not ctx["user"]:
            return err(start_response, "403 Forbidden", "API keys cannot create workspaces")
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        name = str(payload.get("name", "")).strip()[:80]
        if not name:
            return err(start_response, "400 Bad Request", "workspace needs a name")
        ws_id = uuid.uuid4().hex
        conn.execute("INSERT INTO workspaces(id,name,owner_id,created_at) VALUES (?,?,?,?)",
                     (ws_id, name, ctx["user"]["id"], time.time()))
        conn.execute("INSERT INTO members VALUES (?,?,?,?)", (ws_id, ctx["user"]["id"], "owner", time.time()))
        audit(conn, ws_id, actor, "workspace.created", name)
        conn.commit()
        return send(start_response, "201 Created", {"id": ws_id, "name": name, "role": "owner"})

    if path == "/api/members" and method == "GET":
        rows = [dict(r) for r in conn.execute(
            "SELECT m.user_id, u.email, m.role, m.created_at FROM members m "
            "JOIN users u ON u.id=m.user_id WHERE m.workspace=? ORDER BY m.created_at", (ws,))]
        return send(start_response, "200 OK", {"members": rows, "your_role": ctx["role"]})

    if path == "/api/members" and method == "POST":
        if (failure := need(ctx, start_response, "admin")):
            return failure
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        email = str(payload.get("email", "")).strip().lower()[:120]
        role = str(payload.get("role", "viewer"))
        if "@" not in email or role not in ("viewer", "operator", "admin"):
            return err(start_response, "400 Bad Request", "need email and role viewer/operator/admin")
        if over_limit(conn, "members", ws, "members"):
            return err(start_response, "402 Payment Required",
                       f"free plan allows {PLAN_LIMITS['members']} members; billing is paused")
        user = conn.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
        if user:
            conn.execute("INSERT OR REPLACE INTO members VALUES (?,?,?,?)",
                         (ws, user["id"], role, time.time()))
            audit(conn, ws, actor, "member.added", f"{email} as {role}")
            conn.commit()
            return send(start_response, "201 Created", {"email": email, "role": role, "invited": False})
        token = secrets.token_urlsafe(32)
        conn.execute("INSERT INTO invites VALUES (?,?,?,?,?,0)",
                     (hashlib.sha256(token.encode()).hexdigest(), ws, email, role, time.time() + 7 * 86400))
        audit(conn, ws, actor, "member.invited", f"{email} as {role}")
        conn.commit()
        result = {"email": email, "role": role, "invited": True,
                  "message": "No account with that email yet. Invite created; no email provider is configured."}
        if local_mode():
            result["invite_token"] = token
        return send(start_response, "201 Created", result)

    if path == "/api/invites/accept" and method == "POST":
        if not ctx["user"]:
            return err(start_response, "403 Forbidden", "sign in to accept an invite")
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        digest = hashlib.sha256(str(payload.get("token", "")).encode()).hexdigest()
        row = conn.execute("SELECT * FROM invites WHERE token_hash=? AND used=0 AND expires_at>?",
                           (digest, time.time())).fetchone()
        if not row:
            return err(start_response, "400 Bad Request", "invite invalid, used, or expired")
        conn.execute("INSERT OR REPLACE INTO members VALUES (?,?,?,?)",
                     (row["workspace"], ctx["user"]["id"], row["role"], time.time()))
        conn.execute("UPDATE invites SET used=1 WHERE token_hash=?", (digest,))
        audit(conn, row["workspace"], actor, "member.joined", row["role"])
        conn.commit()
        return send(start_response, "200 OK", {"workspace": row["workspace"], "role": row["role"]})

    if path.startswith("/api/members/") and method in ("PATCH", "DELETE"):
        if (failure := need(ctx, start_response, "admin")):
            return failure
        target = path.rsplit("/", 1)[-1]
        member = conn.execute("SELECT role FROM members WHERE workspace=? AND user_id=?",
                              (ws, target)).fetchone()
        if not member:
            return err(start_response, "404 Not Found", "member not found")
        if member["role"] == "owner":
            return err(start_response, "400 Bad Request", "the owner cannot be changed or removed")
        if method == "DELETE":
            conn.execute("DELETE FROM members WHERE workspace=? AND user_id=?", (ws, target))
            audit(conn, ws, actor, "member.removed", target)
            conn.commit()
            return send(start_response, "200 OK", {"ok": True})
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        role = str(payload.get("role", ""))
        if role not in ("viewer", "operator", "admin"):
            return err(start_response, "400 Bad Request", "role must be viewer/operator/admin")
        conn.execute("UPDATE members SET role=? WHERE workspace=? AND user_id=?", (role, ws, target))
        audit(conn, ws, actor, "member.role", f"{target} -> {role}")
        conn.commit()
        return send(start_response, "200 OK", {"user_id": target, "role": role})

    # --- cameras & rules (same CRUD shape) ---
    for base, table, limit_key in (("/api/cameras", "cameras", "cameras"),
                                   ("/api/rules", "rules", "rules")):
        if path == base and method == "GET":
            rows = [dict(r) for r in conn.execute(
                f"SELECT * FROM {table} WHERE workspace=? ORDER BY created_at", (ws,))]
            return send(start_response, "200 OK", {table: rows})
        if path == base and method == "POST":
            if (failure := need(ctx, start_response, "operator")):
                return failure
            payload, failure = body_or_error(environ, start_response)
            if failure:
                return failure
            if over_limit(conn, table, ws, limit_key):
                return err(start_response, "402 Payment Required",
                           f"free plan allows {PLAN_LIMITS[limit_key]} {table}; billing is paused")
            item_id = uuid.uuid4().hex
            if table == "cameras":
                name = str(payload.get("name", "")).strip()[:80]
                source = str(payload.get("source_type", "webcam"))
                url = str(payload.get("url", ""))[:300]
                if not name or source not in ("webcam", "hls", "upload", "sample"):
                    return err(start_response, "400 Bad Request",
                               "camera needs a name and source_type webcam/hls/upload/sample")
                if source == "hls" and not url.startswith(("http://", "https://")):
                    return err(start_response, "400 Bad Request", "HLS camera needs an http(s) stream URL")
                conn.execute("INSERT INTO cameras VALUES (?,?,?,?,?,?,?)",
                             (item_id, ws, name, source, url, 1, time.time()))
            else:
                name = str(payload.get("name", "")).strip()[:80]
                class_name = str(payload.get("class", "")).strip()[:40]
                zone = payload.get("zone") or {"x": 0.3, "y": 0.25, "w": 0.4, "h": 0.5}
                try:
                    zone = {k: float(zone[k]) for k in ("x", "y", "w", "h")}
                    cooldown = min(3600, max(0, int(payload.get("cooldown_s", 10))))
                    if not all(0 <= v <= 1 for v in zone.values()) or zone["w"] <= 0 or zone["h"] <= 0:
                        raise ValueError
                except Exception:
                    return err(start_response, "400 Bad Request", "zone needs x/y/w/h fractions 0-1")
                if not name or not class_name:
                    return err(start_response, "400 Bad Request", "rule needs a name and a class")
                camera_id = payload.get("camera_id") or None
                if camera_id and not conn.execute(
                        "SELECT 1 FROM cameras WHERE id=? AND workspace=?", (camera_id, ws)).fetchone():
                    return err(start_response, "400 Bad Request", "camera_id not in this workspace")
                conn.execute("INSERT INTO rules VALUES (?,?,?,?,?,?,?,?,?)",
                             (item_id, ws, camera_id, name, class_name, json.dumps(zone),
                              cooldown, 1, time.time()))
            audit(conn, ws, actor, f"{table[:-1]}.created", str(payload.get("name", ""))[:80])
            conn.commit()
            row = conn.execute(f"SELECT * FROM {table} WHERE id=?", (item_id,)).fetchone()
            return send(start_response, "201 Created", dict(row))
        if path.startswith(base + "/") and method in ("PATCH", "DELETE"):
            if (failure := need(ctx, start_response, "operator")):
                return failure
            item_id = path.rsplit("/", 1)[-1]
            if not conn.execute(f"SELECT 1 FROM {table} WHERE id=? AND workspace=?",
                                (item_id, ws)).fetchone():
                return err(start_response, "404 Not Found", f"{table[:-1]} not found in your workspace")
            if method == "DELETE":
                conn.execute(f"DELETE FROM {table} WHERE id=? AND workspace=?", (item_id, ws))
                audit(conn, ws, actor, f"{table[:-1]}.deleted", item_id)
                conn.commit()
                return send(start_response, "200 OK", {"ok": True})
            payload, failure = body_or_error(environ, start_response)
            if failure:
                return failure
            allowed = ({"name", "source_type", "url", "enabled"} if table == "cameras"
                       else {"name", "class_name", "cooldown_s", "enabled"})
            updates = {k: v for k, v in payload.items() if k in allowed}
            if not updates:
                return err(start_response, "400 Bad Request", "nothing to update")
            if "enabled" in updates:
                updates["enabled"] = 1 if updates["enabled"] else 0
            assignments = ", ".join(f"{k}=?" for k in updates)
            conn.execute(f"UPDATE {table} SET {assignments} WHERE id=? AND workspace=?",
                         list(updates.values()) + [item_id, ws])
            audit(conn, ws, actor, f"{table[:-1]}.updated", item_id)
            conn.commit()
            row = conn.execute(f"SELECT * FROM {table} WHERE id=?", (item_id,)).fetchone()
            return send(start_response, "200 OK", dict(row))

    # --- webhooks ---
    if path == "/api/webhooks" and method == "GET":
        if (failure := need(ctx, start_response, "admin")):
            return failure
        rows = [dict(r) for r in conn.execute(
            "SELECT id, url, enabled, created_at FROM webhooks WHERE workspace=? ORDER BY created_at", (ws,))]
        deliveries = [dict(r) for r in conn.execute(
            "SELECT * FROM webhook_deliveries WHERE workspace=? ORDER BY created_at DESC LIMIT 20", (ws,))]
        return send(start_response, "200 OK", {"webhooks": rows, "deliveries": deliveries})
    if path == "/api/webhooks" and method == "POST":
        if (failure := need(ctx, start_response, "admin")):
            return failure
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        url = str(payload.get("url", ""))[:300]
        if not webhook_url_ok(url):
            return err(start_response, "400 Bad Request",
                       "webhook URL must be a public http(s) address (private/loopback blocked)")
        if over_limit(conn, "webhooks", ws, "webhooks"):
            return err(start_response, "402 Payment Required",
                       f"free plan allows {PLAN_LIMITS['webhooks']} webhooks; billing is paused")
        hook_id, secret = uuid.uuid4().hex, secrets.token_urlsafe(24)
        conn.execute("INSERT INTO webhooks VALUES (?,?,?,?,?,?)",
                     (hook_id, ws, url, secret, 1, time.time()))
        audit(conn, ws, actor, "webhook.created", url)
        conn.commit()
        return send(start_response, "201 Created",
                    {"id": hook_id, "url": url, "secret": secret,
                     "note": "Save the secret now; deliveries are signed X-VisionOps-Signature: sha256=HMAC(body)"})
    if path.startswith("/api/webhooks/") and method in ("POST", "DELETE", "PATCH"):
        if (failure := need(ctx, start_response, "admin")):
            return failure
        parts = path.split("/")
        hook_id = parts[3]
        hook = conn.execute("SELECT * FROM webhooks WHERE id=? AND workspace=?", (hook_id, ws)).fetchone()
        if not hook:
            return err(start_response, "404 Not Found", "webhook not found in your workspace")
        if method == "DELETE":
            conn.execute("DELETE FROM webhooks WHERE id=? AND workspace=?", (hook_id, ws))
            audit(conn, ws, actor, "webhook.deleted", hook["url"])
            conn.commit()
            return send(start_response, "200 OK", {"ok": True})
        if method == "PATCH":
            payload, failure = body_or_error(environ, start_response)
            if failure:
                return failure
            conn.execute("UPDATE webhooks SET enabled=? WHERE id=? AND workspace=?",
                         (1 if payload.get("enabled") else 0, hook_id, ws))
            conn.commit()
            return send(start_response, "200 OK", {"id": hook_id, "enabled": bool(payload.get("enabled"))})
        if len(parts) > 4 and parts[4] == "test":
            status = deliver_one(conn, hook, None,
                                 {"type": "webhook.test", "workspace": ws, "sent_at": time.time()})
            audit(conn, ws, actor, "webhook.test", f"{hook['url']} -> {status}")
            conn.commit()
            return send(start_response, "200 OK", {"status": status})
        return err(start_response, "404 Not Found", "not found")

    # --- API keys ---
    if path == "/api/api-keys" and method == "GET":
        if (failure := need(ctx, start_response, "admin")):
            return failure
        rows = [dict(r) for r in conn.execute(
            "SELECT id, name, prefix, created_at, last_used_at, revoked FROM api_keys "
            "WHERE workspace=? ORDER BY created_at", (ws,))]
        return send(start_response, "200 OK", {"api_keys": rows})
    if path == "/api/api-keys" and method == "POST":
        if (failure := need(ctx, start_response, "admin")):
            return failure
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        name = str(payload.get("name", "")).strip()[:60]
        if not name:
            return err(start_response, "400 Bad Request", "API key needs a name")
        active = conn.execute("SELECT COUNT(*) n FROM api_keys WHERE workspace=? AND revoked=0",
                              (ws,)).fetchone()["n"]
        if active >= PLAN_LIMITS["api_keys"]:
            return err(start_response, "402 Payment Required",
                       f"free plan allows {PLAN_LIMITS['api_keys']} active API keys; billing is paused")
        key = "vo_" + secrets.token_urlsafe(32)
        key_id = uuid.uuid4().hex
        conn.execute("INSERT INTO api_keys VALUES (?,?,?,?,?,?,NULL,0)",
                     (key_id, ws, name, hashlib.sha256(key.encode()).hexdigest(),
                      key[:11], time.time()))
        audit(conn, ws, actor, "api_key.created", name)
        conn.commit()
        return send(start_response, "201 Created",
                    {"id": key_id, "name": name, "key": key,
                     "note": "Shown once. Send as X-API-Key; acts as operator in this workspace."})
    if path.startswith("/api/api-keys/") and method == "DELETE":
        if (failure := need(ctx, start_response, "admin")):
            return failure
        key_id = path.rsplit("/", 1)[-1]
        cur = conn.execute("UPDATE api_keys SET revoked=1 WHERE id=? AND workspace=?", (key_id, ws))
        if cur.rowcount == 0:
            return err(start_response, "404 Not Found", "API key not found in your workspace")
        audit(conn, ws, actor, "api_key.revoked", key_id)
        conn.commit()
        return send(start_response, "200 OK", {"ok": True})

    # --- clips (metadata only; the video file stays in the browser) ---
    if path == "/api/clips" and method == "GET":
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM clips WHERE workspace=? ORDER BY created_at DESC LIMIT 100", (ws,))]
        return send(start_response, "200 OK", {"clips": rows})
    if path == "/api/clips" and method == "POST":
        if (failure := need(ctx, start_response, "operator")):
            return failure
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        name = str(payload.get("name", "clip.webm"))[:120]
        try:
            size = max(0, int(payload.get("size_bytes", 0)))
            duration = max(0.0, float(payload.get("duration_s", 0)))
        except Exception:
            return err(start_response, "400 Bad Request", "size_bytes/duration_s must be numbers")
        clip_id = uuid.uuid4().hex
        conn.execute("INSERT INTO clips VALUES (?,?,?,?,?,?,?)",
                     (clip_id, ws, payload.get("event_id"), name, size, duration, time.time()))
        audit(conn, ws, actor, "clip.recorded", name)
        conn.commit()
        return send(start_response, "201 Created", {"id": clip_id, "name": name,
                     "note": "Metadata only — the clip file itself was downloaded in the browser, never uploaded."})
    if path.startswith("/api/clips/") and method == "DELETE":
        if (failure := need(ctx, start_response, "operator")):
            return failure
        cur = conn.execute("DELETE FROM clips WHERE id=? AND workspace=?",
                           (path.rsplit("/", 1)[-1], ws))
        conn.commit()
        if cur.rowcount == 0:
            return err(start_response, "404 Not Found", "clip not found in your workspace")
        return send(start_response, "200 OK", {"ok": True})

    # --- analytics, audit, billing, settings, export ---
    if path == "/api/analytics" and method == "GET":
        try:
            days = min(90, max(1, int(query.get("days", ["7"])[0])))
        except ValueError:
            days = 7
        since = time.time() - days * 86400
        daily = {r["day"]: r["n"] for r in conn.execute(
            "SELECT date(created_at,'unixepoch') day, COUNT(*) n FROM events "
            "WHERE workspace=? AND created_at>=? GROUP BY day", (ws, since))}
        series = []
        for i in range(days - 1, -1, -1):
            day = time.strftime("%Y-%m-%d", time.gmtime(time.time() - i * 86400))
            series.append({"day": day, "events": daily.get(day, 0)})
        def grouped(column):
            return {r["k"]: r["n"] for r in conn.execute(
                f"SELECT {column} k, COUNT(*) n FROM events WHERE workspace=? AND created_at>=? "
                f"GROUP BY {column} ORDER BY n DESC LIMIT 10", (ws, since))}
        total = conn.execute("SELECT COUNT(*) n, AVG(confidence) a FROM events "
                             "WHERE workspace=? AND created_at>=?", (ws, since)).fetchone()
        resolved = conn.execute("SELECT COUNT(*) n FROM events WHERE workspace=? AND created_at>=? "
                                "AND status='resolved'", (ws, since)).fetchone()["n"]
        hourly = {int(r["h"]): r["n"] for r in conn.execute(
            "SELECT strftime('%H',created_at,'unixepoch') h, COUNT(*) n FROM events "
            "WHERE workspace=? AND created_at>=? GROUP BY h", (ws, since))}
        return send(start_response, "200 OK", {
            "days": days, "total": total["n"],
            "avg_confidence": round(total["a"], 3) if total["a"] is not None else None,
            "resolved_rate": round(resolved / total["n"], 3) if total["n"] else None,
            "daily": series, "by_class": grouped("class_name"), "by_camera": grouped("camera"),
            "by_status": grouped("status"),
            "by_hour_utc": [hourly.get(h, 0) for h in range(24)]})

    if path == "/api/audit" and method == "GET":
        if (failure := need(ctx, start_response, "admin")):
            return failure
        rows = [dict(r) for r in conn.execute(
            "SELECT actor, action, detail, created_at FROM audit WHERE workspace=? "
            "ORDER BY created_at DESC LIMIT 100", (ws,))]
        return send(start_response, "200 OK", {"audit": rows})

    if path == "/api/billing" and method == "GET":
        space = conn.execute("SELECT name, plan FROM workspaces WHERE id=?", (ws,)).fetchone()
        usage = {table: conn.execute(f"SELECT COUNT(*) n FROM {table} WHERE workspace=?",
                                     (ws,)).fetchone()["n"]
                 for table in ("cameras", "rules", "webhooks", "members")}
        usage["api_keys"] = conn.execute(
            "SELECT COUNT(*) n FROM api_keys WHERE workspace=? AND revoked=0", (ws,)).fetchone()["n"]
        usage["events"] = conn.execute("SELECT COUNT(*) n FROM events WHERE workspace=?",
                                       (ws,)).fetchone()["n"]
        return send(start_response, "200 OK", {
            "workspace": space["name"], "plan": space["plan"], "usage": usage,
            "limits": PLAN_LIMITS, "checkout": "paused",
            "note": "Free plan only. Paid plans are planned, not buyable yet; no payment is taken."})
    if path == "/api/billing/checkout" and method == "POST":
        return send(start_response, "200 OK", {
            "status": "paused",
            "message": "Checkout is paused: VisionOps has no billing provider connected and takes no payment."})

    if path == "/api/settings" and method == "GET":
        space = dict(conn.execute(
            "SELECT id, name, plan, retention_days, created_at FROM workspaces WHERE id=?", (ws,)).fetchone())
        space["your_role"] = ctx["role"]
        return send(start_response, "200 OK", space)
    if path == "/api/settings" and method == "PATCH":
        if (failure := need(ctx, start_response, "admin")):
            return failure
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        if "name" in payload:
            name = str(payload["name"]).strip()[:80]
            if not name:
                return err(start_response, "400 Bad Request", "workspace name cannot be empty")
            conn.execute("UPDATE workspaces SET name=? WHERE id=?", (name, ws))
        if "retention_days" in payload:
            try:
                days = min(365, max(1, int(payload["retention_days"])))
            except Exception:
                return err(start_response, "400 Bad Request", "retention_days must be 1-365")
            conn.execute("UPDATE workspaces SET retention_days=? WHERE id=?", (days, ws))
        audit(conn, ws, actor, "settings.updated", json.dumps(payload)[:200])
        conn.commit()
        return send(start_response, "200 OK", {"ok": True})
    if path == "/api/settings/prune" and method == "POST":
        if (failure := need(ctx, start_response, "admin")):
            return failure
        days = conn.execute("SELECT retention_days FROM workspaces WHERE id=?", (ws,)).fetchone()[0]
        cur = conn.execute("DELETE FROM events WHERE workspace=? AND created_at<?",
                           (ws, time.time() - days * 86400))
        audit(conn, ws, actor, "events.pruned", f"{cur.rowcount} older than {days}d")
        conn.commit()
        return send(start_response, "200 OK", {"deleted": cur.rowcount, "retention_days": days})

    if path in ("/api/export/events.csv", "/api/export/events.json") and method == "GET":
        rows = [dict(r) for r in conn.execute(
            "SELECT id, camera, class_name, confidence, track_id, rule, status, created_at "
            "FROM events WHERE workspace=? ORDER BY created_at DESC LIMIT 5000", (ws,))]
        audit(conn, ws, actor, "events.exported", f"{len(rows)} rows")
        conn.commit()
        if path.endswith(".json"):
            return send(start_response, "200 OK", {"events": rows},
                        extra=[("Content-Disposition", "attachment; filename=visionops-events.json")])
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["id", "time_iso", "camera", "class", "confidence", "track_id", "rule", "status"])
        for r in rows:
            writer.writerow([r["id"], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r["created_at"])),
                             r["camera"], r["class_name"], r["confidence"], r["track_id"] or "",
                             r["rule"], r["status"]])
        return send(start_response, "200 OK", buffer.getvalue().encode(), "text/csv",
                    extra=[("Content-Disposition", "attachment; filename=visionops-events.csv")])

    # --- events & summary ---
    if path == "/api/summary" and method == "GET":
        by_status = {r["status"]: r["n"] for r in conn.execute(
            "SELECT status, COUNT(*) n FROM events WHERE workspace=? GROUP BY status", (ws,))}
        by_class = {r["class_name"]: r["n"] for r in conn.execute(
            "SELECT class_name, COUNT(*) n FROM events WHERE workspace=? GROUP BY class_name ORDER BY n DESC LIMIT 10",
            (ws,))}
        total = conn.execute("SELECT COUNT(*) n FROM events WHERE workspace=?", (ws,)).fetchone()["n"]
        return send(start_response, "200 OK", {"total": total, "by_status": by_status, "by_class": by_class})
    if path == "/api/events" and method == "GET":
        clauses, params = ["workspace=?"], [ws]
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
        if (failure := need(ctx, start_response, "operator")):
            return failure
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        try:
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
        except Exception:
            return err(start_response, "400 Bad Request",
                       "need camera, class, confidence 0-1, optional small jpeg snapshot")
        event = {"id": uuid.uuid4().hex, "workspace": ws, "camera": camera,
                 "class_name": class_name, "confidence": confidence, "track_id": track_id,
                 "rule": rule, "status": "new", "snapshot": snapshot, "created_at": time.time()}
        conn.execute(
            "INSERT INTO events VALUES (:id,:workspace,:camera,:class_name,:confidence,:track_id,:rule,:status,:snapshot,:created_at)",
            event)
        audit(conn, ws, actor, "event.created", f"{class_name} on {camera}")
        conn.commit()
        fire_webhooks(ws, event)
        return send(start_response, "201 Created", event)
    if path.startswith("/api/events/") and method == "PATCH":
        if (failure := need(ctx, start_response, "operator")):
            return failure
        event_id = path.rsplit("/", 1)[-1]
        payload, failure = body_or_error(environ, start_response)
        if failure:
            return failure
        status = payload.get("status")
        if status not in STATUSES:
            return err(start_response, "400 Bad Request", "invalid status")
        cur = conn.execute("UPDATE events SET status=? WHERE id=? AND workspace=?",
                           (status, event_id, ws))
        if cur.rowcount == 0:
            return err(start_response, "404 Not Found", "event not found in your workspace")
        audit(conn, ws, actor, "event.status", f"{event_id} -> {status}")
        conn.commit()
        return send(start_response, "200 OK", {"id": event_id, "status": status})
    if path.startswith("/api/events/") and method == "DELETE":
        if (failure := need(ctx, start_response, "admin")):
            return failure
        cur = conn.execute("DELETE FROM events WHERE id=? AND workspace=?",
                           (path.rsplit("/", 1)[-1], ws))
        conn.commit()
        if cur.rowcount == 0:
            return err(start_response, "404 Not Found", "event not found in your workspace")
        return send(start_response, "200 OK", {"ok": True})

    return err(start_response, "404 Not Found", "not found")


if __name__ == "__main__":
    from wsgiref.simple_server import make_server
    print("VisionOps on http://127.0.0.1:8765 (demo@visionops.local / demo1234)")
    make_server("127.0.0.1", 8765, application).serve_forever()
