import unittest

from beacon.health import normalize_health_url, probe, run_health_checks
from tests.util import DC_PATH, TG_PATH, MockServer, make_env


class HealthUrl(unittest.TestCase):
    def test_default_path(self):
        self.assertEqual(normalize_health_url("https://api.internal:8443"), "https://api.internal:8443/api/health")
        self.assertEqual(normalize_health_url("api.internal/"), "http://api.internal/api/health")
        self.assertEqual(normalize_health_url("http://x/healthz?full=1"), "http://x/healthz?full=1")
        self.assertEqual(normalize_health_url(""), "")
        for bad in ("ftp://x", "file:///etc/passwd", "http://"):
            with self.assertRaises(ValueError):
                normalize_health_url(bad)


class HealthAlerts(unittest.TestCase):
    def setUp(self):
        self.mock = MockServer()
        self.cfg, self.db, self.notifier, _ = make_env(self.mock)
        self.health = (200, {"status": "ok"})
        self.mock.on("GET", "/api/health", lambda req: self.health)
        self.cid = self.db.add_component({"name": "billing-api", "version": "2.4.1",
                                          "health_url": normalize_health_url(self.mock.url)})

    def tearDown(self):
        self.mock.close()

    def check(self):
        return run_health_checks(self.db, self.notifier, self.cfg)

    def comp(self):
        return self.db.component(self.cid)

    def test_probe_classification(self):
        url = self.mock.url + "/api/health"
        self.assertEqual(probe(url)[:2], (True, "HTTP 200"))
        self.health = (503, {"status": "down"})
        ok, detail, _ = probe(url)
        self.assertFalse(ok)
        self.assertIn("HTTP 503", detail)
        self.health = (200, {"status": "DOWN", "db": "unreachable"})     # 200 but body says unhealthy
        self.assertFalse(probe(url)[0])
        self.health = (200, "plain ok", {"Content-Type": "text/plain"})
        self.assertTrue(probe(url)[0])
        ok, detail, _ = probe("http://127.0.0.1:9/api/health", timeout=1)
        self.assertFalse(ok)
        self.assertIn("connection failed", detail)

    def test_failure_posts_to_telegram_and_discord_then_recovery(self):
        self.check()
        self.assertEqual(self.comp()["health_status"], "up")
        self.assertEqual(self.mock.calls(TG_PATH), [])              # healthy: silence

        self.health = (500, {"error": "db pool exhausted"})
        self.check()
        c = self.comp()
        self.assertEqual((c["health_status"], c["health_failures"]), ("down", 1))
        tg, dc = self.mock.calls(TG_PATH), self.mock.calls(DC_PATH)
        self.assertEqual((len(tg), len(dc)), (1, 1))
        text = tg[0]["json"]["text"]
        self.assertIn("🔴", text)
        self.assertIn("Health check failed: billing-api", text)
        self.assertIn("HTTP 500", text)
        self.assertIn(self.mock.url + "/api/health", text)
        embed = dc[0]["json"]["embeds"][0]
        self.assertIn("Health check failed: billing-api", embed["title"])
        self.assertEqual(embed["color"], 0xE5484D)
        self.assertIn(["Failure", "HTTP 500 Internal Server Error"],
                      [[f["name"], f["value"]] for f in embed["fields"]])
        row = self.db.one("SELECT * FROM notifications ORDER BY id DESC LIMIT 1")
        self.assertEqual((row["kind"], row["telegram_status"], row["discord_status"]), ("health_down", "sent", "sent"))

        self.check()                                                 # still down: no alert storm
        self.assertEqual(len(self.mock.calls(TG_PATH)), 1)
        self.assertEqual(self.comp()["health_failures"], 2)

        self.health = (200, {"status": "ok"})
        self.check()
        self.assertEqual(self.comp()["health_status"], "up")
        self.assertEqual(len(self.mock.calls(TG_PATH)), 2)
        self.assertIn("Recovered: billing-api", self.mock.calls(TG_PATH)[1]["json"]["text"])
        self.assertIn("Recovered: billing-api", self.mock.calls(DC_PATH)[1]["json"]["embeds"][0]["title"])

    def test_threshold_and_reminder(self):
        self.db.set_setting("health_fail_threshold", 3)
        self.health = (502, "bad gateway")
        self.check(); self.check()
        self.assertEqual(self.mock.calls(TG_PATH), [])              # 2 failures < threshold 3
        self.assertNotEqual(self.comp()["health_status"], "down")
        self.check()
        self.assertEqual(len(self.mock.calls(TG_PATH)), 1)
        self.assertIn("Consecutive failures:</b> 3", self.mock.calls(TG_PATH)[0]["json"]["text"])
        # reminder once the reminder window has elapsed
        self.db.x("UPDATE components SET health_notified_at='2020-01-01T00:00:00Z'")
        self.check()
        self.assertIn("Still down: billing-api", self.mock.calls(TG_PATH)[1]["json"]["text"])
        self.db.set_setting("health_reminder_minutes", 0)
        self.db.x("UPDATE components SET health_notified_at='2020-01-01T00:00:00Z'")
        self.check()
        self.assertEqual(len(self.mock.calls(TG_PATH)), 2)          # reminders disabled

    def test_unreachable_host_and_disabled_monitoring(self):
        self.db.update_component(self.cid, {"health_url": "http://127.0.0.1:9/api/health"})
        self.check()
        self.assertEqual(self.comp()["health_status"], "down")
        self.assertIn("connection failed", self.mock.calls(DC_PATH)[0]["json"]["embeds"][0]["fields"][2]["value"])
        self.db.update_component(self.cid, {"health_enabled": 0})
        self.assertEqual(self.check(), [])
        self.assertEqual(self.comp()["health_status"], "unknown")


if __name__ == "__main__":
    unittest.main()
