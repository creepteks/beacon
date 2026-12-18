import unittest

from beacon.db import DB, DEFAULT_SOURCES
from beacon.sources import (CHECKERS, Context, Skip, SourceError, fetch_kev, ghsa_applies, nvd_match,
                            parse_feed)
from tests.util import NGINX_RANGE, MockServer, days_ago, make_env, nvd_cve, nvd_page

NGINX = {"id": 1, "name": "nginx", "version": "1.20.0", "cpe": "f5:nginx", "ecosystem": "", "package": ""}
JINJA = {"id": 2, "name": "jinja2", "version": "3.1.2", "cpe": "", "ecosystem": "PyPI", "package": ""}


class ColdStart(unittest.TestCase):
    def test_default_sources_seeded_once(self):
        import os, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sub", "beacon.db")
            db = DB(path)
            self.assertTrue(db.cold_start)
            rows = db.sources()
            self.assertEqual([(r["name"], r["type"], r["url"]) for r in rows],
                             [(s["name"], s["type"], s["url"]) for s in DEFAULT_SOURCES])
            self.assertEqual({r["type"] for r in rows}, {"nvd", "osv", "ghsa", "kev"})
            self.assertTrue(all(r["enabled"] and r["is_default"] for r in rows))
            # the SOC deletes one and edits another; a restart must not undo that
            db.x("DELETE FROM sources WHERE type='ghsa'")
            db.x("UPDATE sources SET url='https://mirror.example/nvd' WHERE type='nvd'")
            db.close()
            db2 = DB(path)
            self.assertFalse(db2.cold_start)
            self.assertEqual(len(db2.sources()), 3)
            self.assertEqual(db2.one("SELECT url FROM sources WHERE type='nvd'")["url"], "https://mirror.example/nvd")
            # explicit "restore defaults" re-adds the deleted one, keeps the edited one
            self.assertEqual(db2.seed_default_sources(), 1)
            self.assertEqual(len(db2.sources()), 4)
            self.assertEqual(db2.one("SELECT url FROM sources WHERE type='nvd'")["url"], "https://mirror.example/nvd")
            db2.close()


class SourceChecks(unittest.TestCase):
    def setUp(self):
        self.mock = MockServer()
        self.cfg, self.db, self.notifier, self.http = make_env(self.mock)
        self.ctx = Context(http=self.http, cfg=self.cfg, recent_days=30)

    def tearDown(self):
        self.mock.close()

    def src(self, type_, path):
        return {"id": 1, "name": type_, "type": type_, "url": self.mock.url + path}

    def test_nvd_cpe_query_and_keyword_fallback(self):
        def nvd(req):
            if "virtualMatchString" in req["query"]:
                return nvd_page([nvd_cve("CVE-2021-23017", "2021-06-01T13:15:07.853", matches=[NGINX_RANGE])])
            return nvd_page([
                # analysed, our version is outside the range -> ignored
                nvd_cve("CVE-2026-0001", days_ago(3), matches=[{**NGINX_RANGE, "versionEndExcluding": "1.19.0"}]),
                # analysed, in range -> confirmed
                nvd_cve("CVE-2026-0002", days_ago(2), matches=[{**NGINX_RANGE, "versionEndExcluding": "1.25.0"}],
                        score=9.8, severity="CRITICAL"),
                # not analysed yet, names nginx -> possible
                nvd_cve("CVE-2026-0003", days_ago(1), desc="Heap overflow in nginx mp4 module.", score=None,
                        status="Awaiting Analysis"),
                # mentions another product only -> ignored
                nvd_cve("CVE-2026-0004", days_ago(1), desc="Bug in nginx-ui admin panel.", score=None,
                        status="Awaiting Analysis"),
            ])
        self.mock.on("GET", "/nvd", nvd)
        self.cfg.nvd_api_key = "k-123"
        res = CHECKERS["nvd"](self.src("nvd", "/nvd"), NGINX, self.ctx)
        got = {v["vuln_id"]: v for v in res.vulns}
        self.assertEqual(set(got), {"CVE-2021-23017", "CVE-2026-0002", "CVE-2026-0003"})
        self.assertTrue(res.complete)
        self.assertEqual(got["CVE-2021-23017"]["severity"], "HIGH")
        self.assertEqual(got["CVE-2021-23017"]["score"], 7.7)
        self.assertEqual(got["CVE-2026-0002"]["confidence"], "confirmed")
        self.assertEqual(got["CVE-2026-0003"]["confidence"], "possible")
        self.assertEqual(got["CVE-2026-0003"]["severity"], "UNKNOWN")
        first, second = self.mock.calls("/nvd")
        self.assertEqual(first["query"]["virtualMatchString"], "cpe:2.3:a:f5:nginx")
        self.assertEqual(first["query"]["versionStart"], "1.20.0")
        self.assertEqual(first["query"]["versionEndType"], "including")
        self.assertEqual(first["headers"]["apikey"], "k-123")
        self.assertEqual(second["query"]["keywordSearch"], "nginx")
        self.assertIn("pubStartDate", second["query"])

    def test_nvd_pagination(self):
        def nvd(req):
            if "keywordSearch" in req["query"]:
                return nvd_page([])
            start = int(req["query"]["startIndex"])
            item = nvd_cve(f"CVE-2020-000{start}", "2020-01-01T00:00:00.000", matches=[NGINX_RANGE])
            return (200, {"resultsPerPage": 1, "startIndex": start, "totalResults": 3, "vulnerabilities": [item]})
        self.mock.on("GET", "/nvd", nvd)
        res = CHECKERS["nvd"](self.src("nvd", "/nvd"), NGINX, self.ctx)
        self.assertEqual(sorted(v["vuln_id"] for v in res.vulns), ["CVE-2020-0000", "CVE-2020-0001", "CVE-2020-0002"])

    def test_nvd_error_surfaces_message_header(self):
        self.mock.on("GET", "/nvd", (404, {}, {"message": "Date range cannot exceed 120 days."}))
        with self.assertRaises(SourceError) as cm:
            CHECKERS["nvd"](self.src("nvd", "/nvd"), NGINX, self.ctx)
        self.assertIn("Date range cannot exceed 120 days", str(cm.exception))

    def test_nvd_match_affected_object(self):
        comp = {"name": "Online Job Portal", "version": "1.0", "cpe": ""}
        aff = [{"source": "x", "affectedData": [{"vendor": "SourceCodester", "product": "Online Job Portal",
                                                 "versions": [{"version": "1.0", "status": "affected"}]}]}]
        cve = nvd_cve("CVE-2026-1", days_ago(1), desc="SQLi", status="Deferred", affected=aff)["cve"]
        self.assertEqual(nvd_match(cve, comp), "confirmed")
        self.assertEqual(nvd_match(cve, {**comp, "version": "2.0"}), "possible")

    def test_keyword_matches_must_be_about_the_product(self):
        comp = {"name": "nginx", "version": "1.20.0", "cpe": "f5:nginx"}

        def cve(desc, product=None):
            aff = [{"source": "x", "affectedData": [{"vendor": "v", "product": product}]}] if product else None
            return nvd_cve("CVE-2026-9", days_ago(1), desc=desc, score=None, status="Awaiting Analysis",
                           affected=aff)["cve"]
        # a WordPress plugin CVE that merely mentions nginx is not an nginx CVE
        self.assertIsNone(nvd_match(cve("Plugin X for WordPress allows upload when nginx is used.", "Plugin X"), comp))
        self.assertEqual(nvd_match(cve("When configured as a mail proxy, traffic can ...", "NGINX Open Source"), comp),
                         "possible")
        # no structured data: the product has to be the subject of the description
        self.assertEqual(nvd_match(cve("nginx before 1.29 has a heap overflow in the mp4 module."), comp), "possible")
        self.assertIsNone(nvd_match(cve("Acme Router firmware 1.0 has a path traversal flaw in the admin interface "
                                        "which is exposed through a bundled nginx configuration."), comp))

    def test_osv_query(self):
        self.mock.on("POST", "/osv", (200, {"vulns": [
            {"id": "GHSA-h5c8-rqwp-cp95", "aliases": ["CVE-2024-22195", "PYSEC-2024-1"], "summary": "Jinja XSS",
             "details": "xmlattr filter XSS", "published": "2024-01-11T15:20:48Z",
             "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"}],
             "database_specific": {"severity": "MODERATE"}},
            {"id": "GHSA-gone", "aliases": [], "summary": "withdrawn one", "withdrawn": "2024-02-01T00:00:00Z"},
            {"id": "PYSEC-2099-1", "summary": "no cve alias", "database_specific": {"severity": "HIGH"}},
        ]}))
        res = CHECKERS["osv"](self.src("osv", "/osv"), JINJA, self.ctx)
        self.assertEqual(self.mock.calls("/osv")[0]["json"],
                         {"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "3.1.2"})
        got = {v["vuln_id"]: v for v in res.vulns}
        self.assertEqual(set(got), {"CVE-2024-22195", "PYSEC-2099-1"})
        self.assertEqual(got["CVE-2024-22195"]["score"], 5.4)      # computed from the vector
        self.assertEqual(got["CVE-2024-22195"]["severity"], "MEDIUM")
        self.assertIn("GHSA-h5c8-rqwp-cp95", got["CVE-2024-22195"]["aliases"])
        self.assertEqual(got["PYSEC-2099-1"]["severity"], "HIGH")
        with self.assertRaises(Skip):
            CHECKERS["osv"](self.src("osv", "/osv"), NGINX, self.ctx)   # no ecosystem

    def test_osv_pagination(self):
        def osv(req):
            if not req["json"].get("page_token"):
                return (200, {"vulns": [{"id": "OSV-1"}], "next_page_token": "abc"})
            return (200, {"vulns": [{"id": "OSV-2"}]})
        self.mock.on("POST", "/osv", osv)
        res = CHECKERS["osv"](self.src("osv", "/osv"), JINJA, self.ctx)
        self.assertEqual([v["vuln_id"] for v in res.vulns], ["OSV-1", "OSV-2"])

    def test_ghsa_query_and_local_range_check(self):
        adv = {"ghsa_id": "GHSA-q2x7-8rv6-6q7h", "cve_id": "CVE-2024-56326", "summary": "Jinja sandbox breakout",
               "description": "long text", "severity": "medium", "html_url": "https://github.com/advisories/GHSA-q2x7",
               "published_at": "2024-12-23T17:56:08Z", "withdrawn_at": None,
               "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "jinja2"},
                                    "vulnerable_version_range": "<= 3.1.4", "first_patched_version": "3.1.5"}],
               "cvss_severities": {"cvss_v3": {"vector_string": "CVSS:3.1/x", "score": 7.8}}}
        fixed = {**adv, "ghsa_id": "GHSA-old", "cve_id": "CVE-2019-1",
                 "vulnerabilities": [{"package": {"name": "jinja2"}, "vulnerable_version_range": "< 2.10.1"}]}
        self.mock.on("GET", "/ghsa", (200, [adv, fixed, {**adv, "cve_id": "CVE-X", "withdrawn_at": "2025-01-01"}]))
        self.cfg.github_token = "ghp_test"
        res = CHECKERS["ghsa"](self.src("ghsa", "/ghsa"), JINJA, self.ctx)
        req = self.mock.calls("/ghsa")[0]
        self.assertEqual(req["query"], {"ecosystem": "pip", "affects": "jinja2@3.1.2", "per_page": "100"})
        self.assertEqual(req["headers"]["authorization"], "Bearer ghp_test")
        self.assertEqual([v["vuln_id"] for v in res.vulns], ["CVE-2024-56326"])
        self.assertEqual((res.vulns[0]["severity"], res.vulns[0]["score"]), ("MEDIUM", 7.8))
        self.assertTrue(ghsa_applies(adv, "Jinja2", "3.1.4"))
        self.assertFalse(ghsa_applies(adv, "jinja2", "3.1.5"))

    def test_kev_catalog(self):
        self.mock.on("GET", "/kev", (200, {"title": "CISA KEV", "count": 1, "vulnerabilities": [
            {"cveID": "CVE-2021-23017", "vendorProject": "F5", "product": "nginx", "dateAdded": "2026-12-01"}]}))
        cat = fetch_kev(self.src("kev", "/kev"), self.ctx)
        self.assertEqual(cat["CVE-2021-23017"]["dateAdded"], "2026-12-01")
        self.mock.on("GET", "/kev", (200, {"unexpected": True}))
        with self.assertRaises(SourceError):
            fetch_kev(self.src("kev", "/kev"), self.ctx)

    def test_custom_feed_source(self):
        rss = f"""<?xml version="1.0"?><rss version="2.0"><channel><title>Vendor advisories</title>
          <item><title>nginx 1.27.4 fixes CVE-2026-7777</title><link>https://vendor.example/a/1</link>
            <description>&lt;p&gt;Memory corruption in nginx HTTP/3&lt;/p&gt;</description>
            <pubDate>{__import__('email.utils').utils.format_datetime(__import__('datetime').datetime.now(__import__('datetime').timezone.utc))}</pubDate></item>
          <item><title>Old nginx issue</title><link>https://vendor.example/a/0</link>
            <pubDate>Mon, 01 Jan 2018 00:00:00 +0000</pubDate></item>
          <item><title>Unrelated: redis advisory</title><link>https://vendor.example/a/2</link></item>
          <item><title>nginx hardening notes</title><link>javascript:alert(1)</link></item>
        </channel></rss>"""
        self.mock.on("GET", "/feed", (200, rss, {"Content-Type": "application/rss+xml"}))
        res = CHECKERS["feed"](self.src("feed", "/feed"), NGINX, self.ctx)
        self.assertFalse(res.complete)
        self.assertEqual(res.vulns[0]["vuln_id"], "CVE-2026-7777")
        self.assertEqual(res.vulns[0]["url"], "https://vendor.example/a/1")
        self.assertEqual(res.vulns[0]["confidence"], "possible")
        self.assertEqual(len(res.vulns), 2)
        self.assertTrue(res.vulns[1]["vuln_id"].startswith("ADV-"))
        self.assertEqual(res.vulns[1]["url"], "")            # non-http link dropped
        with self.assertRaises(SourceError):
            parse_feed("<html>not a feed")


if __name__ == "__main__":
    unittest.main()
