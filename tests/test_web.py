import base64
import json
import unittest
import urllib.error
import urllib.request

from beacon.daemon import App
from tests.util import TG_PATH, MockServer, make_env, point_sources_at


class WebApi(unittest.TestCase):
    def setUp(self):
        self.mock = MockServer()
        cfg, db, notifier, http = make_env(self.mock)
        point_sources_at(db, self.mock)
        cfg.host, cfg.port = "127.0.0.1", 0
        self.app = App(cfg, db=db, http=http, notifier=notifier)
        # serve the API only; scans/health are triggered explicitly in tests
        from beacon.web import make_server
        import threading
        self.app.server = make_server(self.app)
        threading.Thread(target=self.app.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.app.server.server_address[1]}"

    def tearDown(self):
        self.app.shutdown()
        self.mock.close()

    def call(self, method, path, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else (b"{}" if method != "GET" else None)
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read()
                return resp.status, json.loads(raw) if resp.headers["Content-Type"].startswith("application/json") else raw.decode()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            exc.close()
            try:
                return exc.code, json.loads(raw)
            except ValueError:
                return exc.code, raw.decode()

    def test_component_crud(self):
        status, c = self.call("POST", "/api/components", {"name": "nginx", "version": "1.20.0", "cpe": "f5:nginx",
                                                          "health_url": "https://edge.internal"})
        self.assertEqual(status, 200)
        self.assertEqual(c["cpe"], "cpe:2.3:a:f5:nginx")
        self.assertEqual(c["health_url"], "https://edge.internal/api/health")
        status, c2 = self.call("PUT", f"/api/components/{c['id']}", {"version": "1.26.2"})
        self.assertEqual((status, c2["version"], c2["name"]), (200, "1.26.2", "nginx"))
        _, listing = self.call("GET", "/api/components")
        self.assertEqual([(x["name"], x["version"]) for x in listing], [("nginx", "1.26.2")])
        self.assertEqual(self.call("POST", "/api/components", {"name": "x"})[0], 400)          # version required
        self.assertEqual(self.call("POST", "/api/components", {"name": "x", "version": "1", "health_url": "ftp://x"})[0], 400)
        self.assertEqual(self.call("DELETE", f"/api/components/{c['id']}")[0], 200)
        self.assertEqual(self.call("GET", "/api/components")[1], [])

    def test_sources_can_be_modified(self):
        _, sources = self.call("GET", "/api/sources")
        self.assertEqual(len(sources), 4)
        status, new = self.call("POST", "/api/sources", {"name": "Vendor feed", "type": "feed", "url": "https://v.example/rss"})
        self.assertEqual((status, new["type"], new["enabled"]), (200, "feed", 1))
        status, upd = self.call("PUT", f"/api/sources/{sources[0]['id']}", {"url": "https://nvd-mirror.corp/cves/2.0", "enabled": False})
        self.assertEqual((upd["url"], upd["enabled"], upd["name"]), ("https://nvd-mirror.corp/cves/2.0", 0, "NVD (NIST)"))
        self.assertEqual(self.call("POST", "/api/sources", {"name": "bad", "type": "nope", "url": "https://x"})[0], 400)
        self.assertEqual(self.call("POST", "/api/sources", {"name": "bad", "type": "feed", "url": "file:///etc/passwd"})[0], 400)
        self.assertEqual(self.call("POST", "/api/sources", {"name": "Vendor feed", "type": "feed", "url": "https://x"})[0], 409)
        self.call("DELETE", f"/api/sources/{sources[1]['id']}")
        self.assertEqual(len(self.call("GET", "/api/sources")[1]), 4)
        self.assertEqual(self.call("POST", "/api/sources/restore-defaults")[1], {"added": 1})

    def test_state_dashboard_and_settings(self):
        cid = self.app.db.add_component({"name": "nginx", "version": "1.20.0"})
        self.app.db.x("INSERT INTO findings(component_id, vuln_id, severity, score, kev, first_seen, last_seen)"
                      " VALUES(?, 'CVE-2026-1', 'CRITICAL', 9.8, 1, 'x', 'x')", (cid,))
        self.app.db.x("UPDATE components SET health_status='down', health_url='http://x/api/health' WHERE id=?", (cid,))
        status, st = self.call("GET", "/api/state")
        self.assertEqual(status, 200)
        self.assertEqual(st["posture"], "critical")
        self.assertEqual(st["summary"]["by_severity"]["CRITICAL"], 1)
        self.assertEqual((st["summary"]["kev"], st["summary"]["health_down"]), (1, 1))
        self.assertEqual(st["components"][0]["worst"], "CRITICAL")
        self.assertEqual(st["channels"], {"telegram": True, "discord": True})
        self.assertNotIn("TEST-TOKEN", json.dumps(st))                # secrets never reach the browser
        fid = st["findings"][0]["id"]
        self.call("POST", f"/api/findings/{fid}/status", {"status": "acknowledged"})
        self.assertEqual(self.call("GET", "/api/state")[1]["summary"]["open"], 0)
        status, html = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("prefers-color-scheme: dark", html)
        self.assertIn('data-theme="dark"', html)
        status, s = self.call("PUT", "/api/settings", {"scan_interval_minutes": 240, "notify_min_severity": "high"})
        self.assertEqual((s["scan_interval_minutes"], s["notify_min_severity"]), (240, "HIGH"))
        self.assertEqual(self.call("PUT", "/api/settings", {"scan_interval_minutes": 0})[0], 400)
        self.assertEqual(self.call("GET", "/api/health")[1]["status"], "ok")

    def test_test_notification_and_write_protection(self):
        status, r = self.call("POST", "/api/notify/test")
        self.assertEqual((r["telegram_status"], r["discord_status"]), ("sent", "sent"))
        self.assertIn("Beacon test notification", self.mock.calls(TG_PATH)[0]["json"]["text"])
        # cross-site form posts (not JSON) are rejected
        self.assertEqual(self.call("POST", "/api/scan", headers={"Content-Type": "text/plain"})[0], 415)

    def test_basic_auth(self):
        self.app.cfg.auth_user, self.app.cfg.auth_password = "soc", "s3cret"
        self.assertEqual(self.call("GET", "/api/state")[0], 401)
        self.assertEqual(self.call("GET", "/")[0], 401)
        self.assertEqual(self.call("GET", "/api/health")[0], 200)     # liveness stays open
        good = {"Authorization": "Basic " + base64.b64encode(b"soc:s3cret").decode()}
        bad = {"Authorization": "Basic " + base64.b64encode(b"soc:nope").decode()}
        self.assertEqual(self.call("GET", "/api/state", headers=good)[0], 200)
        self.assertEqual(self.call("GET", "/api/state", headers=bad)[0], 401)


if __name__ == "__main__":
    unittest.main()
