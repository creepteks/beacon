import unittest

from beacon.scanner import run_scan
from tests.util import (DC_PATH, NGINX_RANGE, TG_PATH, MockServer, days_ago, make_env, nvd_cve, nvd_page,
                        point_sources_at)


class ScanToNotification(unittest.TestCase):
    """End to end: stack component -> mocked web sources -> findings -> Telegram + Discord."""

    def setUp(self):
        self.mock = MockServer()
        self.cfg, self.db, self.notifier, self.http = make_env(self.mock)
        point_sources_at(self.db, self.mock)
        self.cpe_results = [nvd_cve("CVE-2021-23017", "2021-06-01T13:15:07.853", matches=[NGINX_RANGE]),
                            nvd_cve("CVE-2026-0002", days_ago(2), score=9.8, severity="CRITICAL",
                                    matches=[{**NGINX_RANGE, "versionEndExcluding": "1.25.0"}])]
        self.kev = []
        self.mock.on("GET", "/nvd", lambda req: nvd_page(self.cpe_results if "virtualMatchString" in req["query"] else []))
        self.mock.on("POST", "/osv", (200, {"vulns": []}))
        self.mock.on("GET", "/ghsa", (200, []))
        self.mock.on("GET", "/kev", lambda req: (200, {"vulnerabilities": self.kev}))
        self.cid = self.db.add_component({"name": "nginx", "version": "1.20.0", "cpe": "f5:nginx"})

    def tearDown(self):
        self.mock.close()

    def scan(self):
        return run_scan(self.db, self.cfg, self.notifier, http=self.http)

    def test_new_recent_cve_notifies_both_channels_once(self):
        result = self.scan()
        self.assertEqual(result["status"], "ok", result)
        self.assertEqual(result["new_findings"], 2)
        found = {f["vuln_id"]: f for f in self.db.findings()}
        self.assertEqual(set(found), {"CVE-2021-23017", "CVE-2026-0002"})
        self.assertEqual(found["CVE-2026-0002"]["severity"], "CRITICAL")
        self.assertEqual(found["CVE-2026-0002"]["component_version"], "1.20.0")

        tg, dc = self.mock.calls(TG_PATH), self.mock.calls(DC_PATH)
        self.assertEqual((len(tg), len(dc)), (1, 1))
        text = tg[0]["json"]["text"]
        self.assertIn("1 new CVE affecting nginx 1.20.0", text)
        self.assertIn("CVE-2026-0002", text)
        self.assertNotIn("CVE-2021-23017</a>", text)             # 2021 CVE is not "recent": dashboard only
        self.assertIn("1 older CVE(s)", text)
        embed = dc[0]["json"]["embeds"][0]
        self.assertIn("1 new CVE affecting nginx 1.20.0", embed["title"])
        self.assertIn("CVE-2026-0002", embed["description"])

        # second scan: nothing new -> no duplicate alerts
        self.assertEqual(self.scan()["new_findings"], 0)
        self.assertEqual((len(self.mock.calls(TG_PATH)), len(self.mock.calls(DC_PATH))), (1, 1))

        # a CVE published later is picked up by the next scan and alerted
        self.cpe_results.append(nvd_cve("CVE-2026-0009", days_ago(0), matches=[NGINX_RANGE]))
        self.assertEqual(self.scan()["new_findings"], 1)
        self.assertEqual(len(self.mock.calls(TG_PATH)), 2)
        self.assertIn("CVE-2026-0009", self.mock.calls(DC_PATH)[1]["json"]["embeds"][0]["description"])
        self.assertTrue(all(s["last_status"] in ("ok", "skipped") for s in self.db.sources()))

    def test_duplicate_across_sources_is_one_finding(self):
        self.db.x("UPDATE components SET ecosystem='PyPI', package='nginx' WHERE id=?", (self.cid,))
        self.mock.on("POST", "/osv", (200, {"vulns": [
            {"id": "GHSA-xxxx", "aliases": ["CVE-2026-0002"], "summary": "same bug via OSV", "published": days_ago(2) + "Z"}]}))
        self.scan()
        rows = [f for f in self.db.findings() if f["vuln_id"] == "CVE-2026-0002"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(sorted(rows[0]["sources"]), ["NVD (NIST)", "OSV.dev"])
        self.assertIn("GHSA-xxxx", rows[0]["aliases"])
        self.assertEqual(len(self.mock.calls(TG_PATH)), 1)

    def test_min_severity_filter(self):
        self.db.set_setting("notify_min_severity", "CRITICAL")
        self.cpe_results[1] = nvd_cve("CVE-2026-0002", days_ago(2), score=5.0, severity="MEDIUM", matches=[NGINX_RANGE])
        self.db.x("UPDATE components SET last_scanned='2026-01-01T00:00:00Z'")   # not a baseline scan
        self.scan()
        self.assertEqual(len(self.db.findings()), 2)             # still on the dashboard
        self.assertEqual(self.mock.calls(TG_PATH), [])           # but below the alert threshold

    def test_kev_listing_of_known_finding_alerts(self):
        self.scan()
        self.kev.append({"cveID": "CVE-2021-23017", "dateAdded": "2026-12-17", "product": "nginx"})
        self.scan()
        f = next(f for f in self.db.findings() if f["vuln_id"] == "CVE-2021-23017")
        self.assertEqual((f["kev"], f["kev_added"]), (1, "2026-12-17"))
        last = self.mock.calls(TG_PATH)[-1]["json"]["text"]
        self.assertIn("now known to be exploited", last)
        self.assertIn("CVE-2021-23017", last)
        self.assertIn("now known to be exploited", self.mock.calls(DC_PATH)[-1]["json"]["embeds"][0]["title"])
        n = len(self.mock.calls(TG_PATH))
        self.scan()
        self.assertEqual(len(self.mock.calls(TG_PATH)), n)       # flagged once

    def test_upgrade_resolves_findings(self):
        self.scan()
        self.db.update_component(self.cid, {"version": "1.26.0"})
        self.assertIsNone(self.db.component(self.cid)["last_scanned"])
        self.cpe_results.clear()                                 # NVD: nothing affects 1.26.0
        self.scan()
        self.assertEqual({f["status"] for f in self.db.findings()}, {"resolved"})
        self.assertEqual(self.mock.calls("/nvd")[-2]["query"]["versionStart"], "1.26.0")

    def test_source_failure_is_isolated_and_reported(self):
        self.mock.on("GET", "/kev", (500, "boom"))
        result = self.scan()
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["new_findings"], 2)              # other sources still worked
        kev = self.db.one("SELECT * FROM sources WHERE type='kev'")
        self.assertEqual(kev["last_status"], "error")
        self.assertIn("HTTP 500", kev["last_error"])
        # findings are NOT auto-resolved when their source is failing
        self.mock.on("GET", "/nvd", (503, "down"))
        self.scan()
        self.assertEqual({f["status"] for f in self.db.findings()}, {"open"})

    def test_disabled_source_is_not_queried_and_custom_source_is(self):
        self.db.x("UPDATE sources SET enabled=0 WHERE type='nvd'")
        self.db.x("INSERT INTO sources(name, type, url, created_at) VALUES('Vendor feed','feed',?, 'x')",
                  (self.mock.url + "/feed",))
        self.mock.on("GET", "/feed", (200, "<rss><channel><item><title>nginx: CVE-2026-4242 RCE</title>"
                                           "<link>https://v.example/1</link></item></channel></rss>"))
        self.scan()
        self.assertEqual(self.mock.calls("/nvd"), [])
        self.assertEqual([f["vuln_id"] for f in self.db.findings()], ["CVE-2026-4242"])
        self.assertIn("version unverified", self.mock.calls(TG_PATH)[0]["json"]["text"])


if __name__ == "__main__":
    unittest.main()
