import io
import json
import os
import sys
import tempfile
import unittest

os.environ["VISIONOPS_DB"] = tempfile.mktemp(suffix=".db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "eval"))
import app
from metrics import evaluate


def call(method, path, body=None, cookie=None, query="", headers=None):
    data = json.dumps(body).encode() if body is not None else b""
    env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query,
           "CONTENT_LENGTH": str(len(data)), "wsgi.input": io.BytesIO(data),
           "REMOTE_ADDR": "127.0.0.1"}
    if cookie:
        env["HTTP_COOKIE"] = cookie
    for key, value in (headers or {}).items():
        env["HTTP_" + key.upper().replace("-", "_")] = value
    seen = {}

    def start(status, headers):
        seen["status"] = status
        seen["headers"] = dict(headers)

    out = b"".join(app.application(env, start))
    return seen, json.loads(out) if out.startswith(b"{") else out


def login(email="demo@visionops.local", password="demo1234"):
    seen, body = call("POST", "/api/auth/login", {"email": email, "password": password})
    assert seen["status"] == "200 OK", body
    return seen["headers"]["Set-Cookie"].split(";")[0]


class ApiTests(unittest.TestCase):
    def test_health(self):
        seen, body = call("GET", "/health")
        self.assertEqual(seen["status"], "200 OK")
        self.assertEqual(body["status"], "ok")

    def test_home_favicon_and_preview_image(self):
        seen, body = call("GET", "/")
        self.assertEqual(seen["status"], "200 OK")
        self.assertIn(b'property="og:image"', body)
        self.assertIn(b"demo@visionops.local", body)
        seen, body = call("GET", "/favicon.svg")
        self.assertEqual((seen["status"], seen["headers"]["Content-Type"]),
                         ("200 OK", "image/svg+xml"))
        seen, body = call("GET", "/og-image.png")
        self.assertEqual(seen["status"], "200 OK")
        self.assertTrue(body.startswith(b"\x89PNG"))

    def test_events_require_auth(self):
        seen, _ = call("GET", "/api/events")
        self.assertEqual(seen["status"], "401 Unauthorized")
        seen, _ = call("POST", "/api/events", {"camera": "x", "class": "person", "confidence": 0.9})
        self.assertEqual(seen["status"], "401 Unauthorized")

    def test_wrong_password_and_short_password_rejected(self):
        seen, _ = call("POST", "/api/auth/login",
                       {"email": "demo@visionops.local", "password": "wrong-password"})
        self.assertEqual(seen["status"], "401 Unauthorized")
        seen, _ = call("POST", "/api/auth/register", {"email": "a@b.co", "password": "short"})
        self.assertEqual(seen["status"], "400 Bad Request")

    def test_event_roundtrip_isolation_filters_summary(self):
        cookie = login()
        snap = "data:image/jpeg;base64,/9j/4AAQ"
        seen, ev = call("POST", "/api/events",
                        {"camera": "webcam", "class": "person", "confidence": 0.9,
                         "track_id": 3, "snapshot": snap}, cookie)
        self.assertEqual(seen["status"], "201 Created")
        self.assertEqual(ev["snapshot"], snap)
        _, mine = call("GET", "/api/events", cookie=cookie)
        self.assertTrue(any(e["id"] == ev["id"] for e in mine["events"]))

        # A second account sees none of it and cannot patch it.
        seen, _ = call("POST", "/api/auth/register",
                       {"email": "other@visionops.local", "password": "otherpass1"})
        other_cookie = seen["headers"]["Set-Cookie"].split(";")[0]
        _, other = call("GET", "/api/events", cookie=other_cookie)
        self.assertFalse(any(e["id"] == ev["id"] for e in other["events"]))
        seen, _ = call("PATCH", f"/api/events/{ev['id']}", {"status": "resolved"}, other_cookie)
        self.assertEqual(seen["status"], "404 Not Found")

        seen, body = call("PATCH", f"/api/events/{ev['id']}", {"status": "acknowledged"}, cookie)
        self.assertEqual((seen["status"], body["status"]), ("200 OK", "acknowledged"))
        _, filtered = call("GET", "/api/events", cookie=cookie, query="status=acknowledged&class=person")
        self.assertTrue(any(e["id"] == ev["id"] for e in filtered["events"]))
        _, filtered = call("GET", "/api/events", cookie=cookie, query="status=new&class=person")
        self.assertFalse(any(e["id"] == ev["id"] for e in filtered["events"]))
        _, summary = call("GET", "/api/summary", cookie=cookie)
        self.assertGreaterEqual(summary["total"], 1)
        self.assertGreaterEqual(summary["by_class"].get("person", 0), 1)

    def test_invalid_event_and_snapshot_rejected(self):
        cookie = login()
        for body in ({"camera": "x", "class": "person", "confidence": 2},
                     {"camera": "", "class": "person", "confidence": 0.5},
                     {"class": "person"},
                     {"camera": "x", "class": "person", "confidence": 0.5,
                      "snapshot": "data:text/html;base64,PHNjcmlwdD4="},
                     {"camera": "x", "class": "person", "confidence": 0.5,
                      "snapshot": "data:image/jpeg;base64," + "A" * 200_000}):
            seen, _ = call("POST", "/api/events", body, cookie)
            self.assertEqual(seen["status"], "400 Bad Request", body)

    def test_invalid_status_rejected(self):
        seen, _ = call("PATCH", "/api/events/nope", {"status": "banana"}, login())
        self.assertEqual(seen["status"], "400 Bad Request")

    def test_forged_cookie_rejected(self):
        seen, _ = call("GET", "/api/events", cookie="visionops_session=demo-user.9999999999.deadbeef")
        self.assertEqual(seen["status"], "401 Unauthorized")


def register(email, password="password123"):
    seen, body = call("POST", "/api/auth/register", {"email": email, "password": password})
    assert seen["status"] == "201 Created", body
    return seen["headers"]["Set-Cookie"].split(";")[0]


class SaasTests(unittest.TestCase):
    def test_workspace_roles_and_member_flow(self):
        owner = register("owner@visionops.local")
        _, me = call("GET", "/api/auth/me", cookie=owner)
        ws = me["workspaces"][0]["id"]
        self.assertEqual(me["workspaces"][0]["role"], "owner")
        viewer = register("viewer@visionops.local")
        seen, _ = call("POST", "/api/members",
                       {"email": "viewer@visionops.local", "role": "viewer"}, owner)
        self.assertEqual(seen["status"], "201 Created")
        # Viewer can read the owner's workspace but cannot create events/cameras.
        seen, _ = call("GET", "/api/events", cookie=viewer, headers={"X-Workspace": ws})
        self.assertEqual(seen["status"], "200 OK")
        seen, _ = call("POST", "/api/events",
                       {"camera": "x", "class": "person", "confidence": 0.9},
                       viewer, headers={"X-Workspace": ws})
        self.assertEqual(seen["status"], "403 Forbidden")
        seen, _ = call("POST", "/api/cameras", {"name": "Cam"}, viewer,
                       headers={"X-Workspace": ws})
        self.assertEqual(seen["status"], "403 Forbidden")
        # Non-member workspace access is forbidden.
        stranger = register("stranger@visionops.local")
        seen, _ = call("GET", "/api/events", cookie=stranger, headers={"X-Workspace": ws})
        self.assertEqual(seen["status"], "403 Forbidden")
        # Invite for unknown email, accepted after registering.
        seen, invite = call("POST", "/api/members",
                            {"email": "new@visionops.local", "role": "operator"}, owner)
        self.assertTrue(invite["invited"] and invite["invite_token"])
        newcomer = register("new@visionops.local")
        seen, body = call("POST", "/api/invites/accept",
                          {"token": invite["invite_token"]}, newcomer)
        self.assertEqual((seen["status"], body["role"]), ("200 OK", "operator"))
        seen, _ = call("POST", "/api/invites/accept",
                       {"token": invite["invite_token"]}, newcomer)
        self.assertEqual(seen["status"], "400 Bad Request")  # single use

    def test_cameras_rules_limits_and_crud(self):
        cookie = register("cams@visionops.local")
        for i in range(3):
            seen, _ = call("POST", "/api/cameras",
                           {"name": f"Cam {i}", "source_type": "webcam"}, cookie)
            self.assertEqual(seen["status"], "201 Created")
        seen, body = call("POST", "/api/cameras", {"name": "Cam 4"}, cookie)
        self.assertEqual(seen["status"], "402 Payment Required")
        self.assertIn("billing is paused", body["error"])
        seen, rule = call("POST", "/api/rules",
                          {"name": "Cat zone", "class": "cat",
                           "zone": {"x": 0.1, "y": 0.1, "w": 0.5, "h": 0.5},
                           "cooldown_s": 30}, cookie)
        self.assertEqual(seen["status"], "201 Created")
        seen, _ = call("POST", "/api/rules",
                       {"name": "Bad", "class": "cat", "zone": {"x": 2, "y": 0, "w": 1, "h": 1}}, cookie)
        self.assertEqual(seen["status"], "400 Bad Request")
        seen, body = call("PATCH", f"/api/rules/{rule['id']}", {"enabled": False}, cookie)
        self.assertEqual(body["enabled"], 0)
        seen, _ = call("DELETE", f"/api/rules/{rule['id']}", cookie=cookie)
        self.assertEqual(seen["status"], "200 OK")

    def test_api_key_auth_and_revoke(self):
        cookie = register("keys@visionops.local")
        seen, created = call("POST", "/api/api-keys", {"name": "edge-1"}, cookie)
        self.assertEqual(seen["status"], "201 Created")
        key = created["key"]
        seen, ev = call("POST", "/api/events",
                        {"camera": "edge", "class": "car", "confidence": 0.8},
                        headers={"X-API-Key": key})
        self.assertEqual(seen["status"], "201 Created")
        seen, _ = call("POST", "/api/api-keys", {"name": "nope"},
                       headers={"X-API-Key": key})
        self.assertEqual(seen["status"], "403 Forbidden")  # keys are operator, not admin
        call("DELETE", f"/api/api-keys/{created['id']}", cookie=cookie)
        seen, _ = call("GET", "/api/events", headers={"X-API-Key": key})
        self.assertEqual(seen["status"], "401 Unauthorized")

    def test_webhook_signing_delivery_and_ssrf_guard(self):
        cookie = register("hooks@visionops.local")
        seen, _ = call("POST", "/api/webhooks", {"url": "http://127.0.0.1:9999/hook"}, cookie)
        self.assertEqual(seen["status"], "400 Bad Request")
        sent = {}
        original_post, original_resolve = app._post_json, app._resolve_public
        app._resolve_public = lambda host: True
        app._post_json = lambda url, data, headers: sent.update(
            url=url, data=data, headers=headers) or 200
        os.environ["VISIONOPS_SYNC_WEBHOOKS"] = "1"
        try:
            seen, hook = call("POST", "/api/webhooks",
                              {"url": "https://hooks.example.com/visionops"}, cookie)
            self.assertEqual(seen["status"], "201 Created")
            call("POST", "/api/events",
                 {"camera": "webcam", "class": "person", "confidence": 0.9}, cookie)
        finally:
            app._post_json, app._resolve_public = original_post, original_resolve
            del os.environ["VISIONOPS_SYNC_WEBHOOKS"]
        self.assertEqual(sent["headers"]["X-VisionOps-Signature"],
                         app.sign_payload(hook["secret"], sent["data"]))
        payload = json.loads(sent["data"])
        self.assertEqual(payload["event"]["class_name"], "person")
        _, listing = call("GET", "/api/webhooks", cookie=cookie)
        self.assertEqual(listing["deliveries"][0]["status"], "delivered")
        self.assertNotIn("secret", listing["webhooks"][0])

    def test_password_reset_and_change(self):
        register("reset@visionops.local", "oldpassword1")
        _, body = call("POST", "/api/auth/reset-request", {"email": "reset@visionops.local"})
        token = body["reset_token"]  # local mode: no email provider
        seen, _ = call("POST", "/api/auth/reset", {"token": token, "password": "newpassword1"})
        self.assertEqual(seen["status"], "200 OK")
        seen, _ = call("POST", "/api/auth/reset", {"token": token, "password": "anotherpass1"})
        self.assertEqual(seen["status"], "400 Bad Request")  # single use
        cookie = login("reset@visionops.local", "newpassword1")
        seen, _ = call("POST", "/api/auth/change-password",
                       {"current": "wrong", "password": "finalpassword1"}, cookie)
        self.assertEqual(seen["status"], "401 Unauthorized")
        seen, _ = call("POST", "/api/auth/change-password",
                       {"current": "newpassword1", "password": "finalpassword1"}, cookie)
        self.assertEqual(seen["status"], "200 OK")
        # Unknown email gets the same shape, no token leak.
        _, body = call("POST", "/api/auth/reset-request", {"email": "ghost@visionops.local"})
        self.assertNotIn("reset_token", body)

    def test_analytics_export_billing_audit_settings_clips(self):
        cookie = register("ops@visionops.local")
        call("POST", "/api/events", {"camera": "gate", "class": "person", "confidence": 0.9}, cookie)
        _, analytics = call("GET", "/api/analytics", cookie=cookie, query="days=7")
        self.assertEqual(analytics["total"], 1)
        self.assertEqual(len(analytics["daily"]), 7)
        self.assertEqual(analytics["by_camera"], {"gate": 1})
        seen, csv_body = call("GET", "/api/export/events.csv", cookie=cookie)
        self.assertEqual(seen["headers"]["Content-Type"], "text/csv")
        self.assertIn(b"gate", csv_body)
        _, exported = call("GET", "/api/export/events.json", cookie=cookie)
        self.assertEqual(len(exported["events"]), 1)
        _, billing = call("GET", "/api/billing", cookie=cookie)
        self.assertEqual((billing["plan"], billing["checkout"]), ("free", "paused"))
        _, checkout = call("POST", "/api/billing/checkout", {}, cookie)
        self.assertEqual(checkout["status"], "paused")
        _, audit_body = call("GET", "/api/audit", cookie=cookie)
        actions = [a["action"] for a in audit_body["audit"]]
        self.assertIn("event.created", actions)
        self.assertIn("events.exported", actions)
        seen, clip = call("POST", "/api/clips",
                          {"name": "gate.webm", "size_bytes": 1234, "duration_s": 10}, cookie)
        self.assertEqual(seen["status"], "201 Created")
        _, clips = call("GET", "/api/clips", cookie=cookie)
        self.assertEqual(clips["clips"][0]["name"], "gate.webm")
        call("PATCH", "/api/settings", {"retention_days": 1}, cookie)
        _, pruned = call("POST", "/api/settings/prune", {}, cookie)
        self.assertEqual(pruned["deleted"], 0)  # event is fresh


class MetricsTests(unittest.TestCase):
    def test_precision_recall_and_threshold(self):
        images = [
            {"truth": ["cat", "cat"], "predicted": [
                {"class": "cat", "score": 0.96}, {"class": "cat", "score": 0.95},
                {"class": "dog", "score": 0.6}]},
            {"truth": ["bear", "bear"], "predicted": [{"class": "bear", "score": 0.99}]},
        ]
        rows = evaluate(images, 0.5)
        self.assertEqual(rows["cat"], {"tp": 2, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0})
        self.assertEqual(rows["dog"]["fp"], 1)
        self.assertEqual(rows["bear"]["recall"], 0.5)
        # Raising the threshold drops the dog false positive.
        self.assertNotIn("dog", evaluate(images, 0.7))


if __name__ == "__main__":
    unittest.main()
