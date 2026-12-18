import json
import unittest

from beacon.notify import discord_payload, telegram_payload, telegram_text
from tests.util import DC_PATH, TG_PATH, TOKEN, MockServer, make_env

NOTE = {"kind": "cve", "severity": "CRITICAL", "title": "2 new CVEs affecting nginx 1.20.0",
        "summary": "Newly published <vulns> & more @everyone",
        "fields": [["Component", "nginx 1.20.0"], ["Severity", "1 critical, 1 high"]],
        "items": [{"id": "CVE-2026-0002", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-0002",
                   "severity": "CRITICAL", "score": 9.8, "text": "Overflow in <b>resolver</b> *boom*", "kev": True},
                  {"id": "CVE-2026-0003", "url": "javascript:alert(1)", "severity": "UNKNOWN", "score": None,
                   "text": "mp4 module", "unverified": True}],
        "more": 3, "link": "https://beacon.example"}


class Payloads(unittest.TestCase):
    def test_telegram_payload(self):
        p = telegram_payload(NOTE, "-1001234", "77")
        self.assertEqual(p["chat_id"], "-1001234")
        self.assertEqual(p["parse_mode"], "HTML")
        self.assertEqual(p["link_preview_options"], {"is_disabled": True})
        self.assertEqual(p["message_thread_id"], 77)
        self.assertNotIn("disable_web_page_preview", p)
        t = p["text"]
        self.assertIn("<b>2 new CVEs affecting nginx 1.20.0</b>", t)
        self.assertIn("&lt;vulns&gt; &amp; more", t)                       # escaped
        self.assertIn('<a href="https://nvd.nist.gov/vuln/detail/CVE-2026-0002">CVE-2026-0002</a>', t)
        self.assertIn("CRITICAL · 9.8 · KNOWN EXPLOITED", t)
        self.assertIn("&lt;b&gt;resolver&lt;/b&gt;", t)                    # untrusted text never becomes markup
        self.assertNotIn("javascript:", t)                                 # non-http links dropped
        self.assertIn("version unverified", t)
        self.assertIn("…and 3 more", t)

    def test_telegram_length_cap(self):
        big = {**NOTE, "items": [{"id": f"CVE-2026-{i:05d}", "url": "https://x.example/" + "a" * 80,
                                  "severity": "HIGH", "score": 8.0, "text": "<&>" * 100} for i in range(60)],
               "more": 0}
        text = telegram_text(big)
        self.assertLessEqual(len(text), 4096)
        self.assertRegex(text, r"…and \d+ more")

    def test_discord_payload(self):
        p = discord_payload(NOTE)
        self.assertEqual(p["allowed_mentions"], {"parse": []})            # no @everyone pings
        self.assertEqual(len(p["embeds"]), 1)
        e = p["embeds"][0]
        self.assertIn("2 new CVEs affecting nginx 1.20.0", e["title"])
        self.assertEqual(e["color"], 0xE5484D)
        self.assertIn("[CVE\\-2026\\-0002]" if False else "CVE-2026-0002](https://nvd.nist.gov/vuln/detail/CVE-2026-0002)",
                      e["description"])
        self.assertIn("\\*boom\\*", e["description"])                      # markdown escaped
        self.assertNotIn("javascript:", e["description"])
        self.assertIn("…and 3 more", e["description"])
        self.assertEqual(e["fields"][0], {"name": "Component", "value": "nginx 1.20.0", "inline": True})
        self.assertEqual(e["url"], "https://beacon.example")
        self.assertLessEqual(len(e["title"]), 256)
        total = len(e["title"]) + len(e["description"]) + len(e["footer"]["text"]) + \
            sum(len(f["name"]) + len(f["value"]) for f in e["fields"])
        self.assertLessEqual(total, 6000)

    def test_discord_limits_with_many_items(self):
        big = {**NOTE, "items": [{"id": f"CVE-2026-{i:05d}", "url": "https://x.example/" + "a" * 80,
                                  "severity": "HIGH", "score": 8.0, "text": "x" * 500} for i in range(60)]}
        e = discord_payload(big)["embeds"][0]
        self.assertLessEqual(len(e["description"]), 4096)
        self.assertLessEqual(len(json.dumps(e)), 6000)


class Delivery(unittest.TestCase):
    def setUp(self):
        self.mock = MockServer()
        self.cfg, self.db, self.notifier, _ = make_env(self.mock)

    def tearDown(self):
        self.mock.close()

    def row(self, nid):
        return self.db.one("SELECT * FROM notifications WHERE id=?", (nid,))

    def test_both_channels_receive_the_alert(self):
        nid = self.notifier.notify(NOTE)
        tg, dc = self.mock.calls(TG_PATH), self.mock.calls(DC_PATH)
        self.assertEqual(len(tg), 1)
        self.assertEqual(len(dc), 1)
        self.assertEqual(tg[0]["method"], "POST")
        self.assertEqual(tg[0]["headers"]["content-type"], "application/json")
        self.assertEqual(tg[0]["json"]["chat_id"], "-1001234")
        self.assertIn("CVE-2026-0002", tg[0]["json"]["text"])
        self.assertEqual(dc[0]["query"], {"wait": "true"})
        self.assertIn("CVE-2026-0002", dc[0]["json"]["embeds"][0]["description"])
        row = self.row(nid)
        self.assertEqual((row["telegram_status"], row["discord_status"]), ("sent", "sent"))

    def test_rate_limit_is_retried(self):
        state = {"tg": 0, "dc": 0}

        def tg(req):
            state["tg"] += 1
            if state["tg"] == 1:
                return (429, {"ok": False, "error_code": 429, "description": "Too Many Requests",
                              "parameters": {"retry_after": 3}})
            return (200, {"ok": True, "result": {}})

        def dc(req):
            state["dc"] += 1
            if state["dc"] == 1:
                return (429, {"message": "You are being rate limited.", "retry_after": 0.4, "global": False})
            return (204, b"")
        self.mock.on("POST", TG_PATH, tg)
        self.mock.on("POST", DC_PATH, dc)
        slept = []
        self.notifier.sleep = slept.append
        row = self.row(self.notifier.notify(NOTE))
        self.assertEqual((row["telegram_status"], row["discord_status"]), ("sent", "sent"))
        self.assertEqual(state, {"tg": 2, "dc": 2})
        self.assertEqual(slept, [3.0, 0.4])

    def test_failure_is_recorded_redacted_and_retried_later(self):
        self.mock.on("POST", TG_PATH, (401, {"ok": False, "error_code": 401, "description": "Unauthorized"}))
        self.mock.on("POST", DC_PATH, (404, {"message": "Unknown Webhook", "code": 10015}))
        nid = self.notifier.notify(NOTE)
        row = self.row(nid)
        self.assertEqual((row["telegram_status"], row["discord_status"]), ("failed", "failed"))
        self.assertIn("Unauthorized", row["telegram_error"])
        self.assertIn("Unknown Webhook", row["discord_error"])
        self.assertNotIn(TOKEN, json.dumps(row))
        # telegram comes back, discord is still broken: only failed channels are retried
        self.mock.on("POST", TG_PATH, (200, {"ok": True}))
        self.assertEqual(self.notifier.retry_failed(), 1)
        row = self.row(nid)
        self.assertEqual((row["telegram_status"], row["discord_status"]), ("sent", "failed"))
        before = len(self.mock.calls(TG_PATH))
        self.notifier.retry_failed()
        self.assertEqual(len(self.mock.calls(TG_PATH)), before)      # already sent: not re-sent

    def test_connection_error_does_not_leak_token(self):
        self.cfg.telegram_api_base = "http://127.0.0.1:9"      # nothing listens here
        row = self.row(self.notifier.notify(NOTE))
        self.assertEqual(row["telegram_status"], "failed")
        self.assertNotIn(TOKEN, row["telegram_error"])
        self.assertEqual(row["discord_status"], "sent")

    def test_unconfigured_channels_are_skipped(self):
        self.cfg.telegram_token = ""
        self.cfg.discord_webhook_url = ""
        row = self.row(self.notifier.notify(NOTE))
        self.assertEqual((row["telegram_status"], row["discord_status"]), ("skipped", "skipped"))
        self.assertEqual(self.mock.requests, [])


if __name__ == "__main__":
    unittest.main()
