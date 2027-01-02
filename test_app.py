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


def call(method, path, body=None, cookie=None, query=""):
    data = json.dumps(body).encode() if body is not None else b""
    env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query,
           "CONTENT_LENGTH": str(len(data)), "wsgi.input": io.BytesIO(data),
           "REMOTE_ADDR": "127.0.0.1"}
    if cookie:
        env["HTTP_COOKIE"] = cookie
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
