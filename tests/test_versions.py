import unittest

from beacon import cvss, versions as v


class VersionCompare(unittest.TestCase):
    def test_ordering(self):
        ordered = ["0.6.18", "1.0.0-alpha", "1.0.0-beta.2", "1.0.0-rc1", "1.0.0", "1.0.1", "1.2", "1.10",
                   "1.20.0", "1.20.1", "2.0.0"]
        for a, b in zip(ordered, ordered[1:]):
            self.assertEqual(v.compare(a, b), -1, (a, b))
            self.assertEqual(v.compare(b, a), 1, (a, b))

    def test_equalities_and_prefixes(self):
        self.assertEqual(v.compare("1.2", "1.2.0"), 0)
        self.assertEqual(v.compare("v1.2.3", "1.2.3"), 0)
        self.assertEqual(v.compare("1.2.3+build7", "1.2.3"), 0)
        self.assertEqual(v.compare("2.0.0.Final", "2.0.0"), 0)

    def test_letters_epoch_and_revisions(self):
        self.assertEqual(v.compare("1.0.2k", "1.0.2"), 1)       # OpenSSL style
        self.assertEqual(v.compare("1.0.2k", "1.0.2l"), -1)
        self.assertEqual(v.compare("1:1.0", "2.0"), 1)           # epoch wins
        self.assertEqual(v.compare("1.2.3-4", "1.2.3"), 1)       # packaging revision
        self.assertEqual(v.compare("2.17.0", "2.9.1"), 1)        # numeric, not lexical

    def test_nvd_ranges(self):
        rng = dict(start_incl="0.6.18", end_excl="1.20.1")
        self.assertTrue(v.in_range("1.20.0", **rng))
        self.assertTrue(v.in_range("0.6.18", **rng))
        self.assertFalse(v.in_range("1.20.1", **rng))
        self.assertFalse(v.in_range("0.6.17", **rng))
        self.assertTrue(v.in_range("2.14.1", start_excl="2.0", end_incl="2.14.1"))
        self.assertFalse(v.in_range("2.0", start_excl="2.0", end_incl="2.14.1"))

    def test_github_ranges(self):
        self.assertTrue(v.satisfies("3.1.2", "<= 3.1.4"))
        self.assertFalse(v.satisfies("3.1.5", "<= 3.1.4"))
        self.assertTrue(v.satisfies("1.3.0", ">= 1.0, < 1.4.2"))
        self.assertFalse(v.satisfies("1.4.2", ">= 1.0, < 1.4.2"))
        self.assertTrue(v.satisfies("2.0", "= 2.0.0"))
        self.assertIsNone(v.satisfies("1.0", "garbage range here"))

    def test_osv_events(self):
        ev = [{"introduced": "0"}, {"fixed": "3.1.3"}]
        self.assertTrue(v.osv_affected("3.1.2", ev))
        self.assertFalse(v.osv_affected("3.1.3", ev))
        multi = [{"introduced": "1.0"}, {"fixed": "1.5"}, {"introduced": "2.0"}, {"last_affected": "2.3"}]
        self.assertFalse(v.osv_affected("0.9", multi))
        self.assertTrue(v.osv_affected("1.4", multi))
        self.assertFalse(v.osv_affected("1.7", multi))
        self.assertTrue(v.osv_affected("2.3", multi))
        self.assertFalse(v.osv_affected("2.4", multi))

    def test_cpe_parsing_and_match(self):
        self.assertEqual(v.parse_cpe("f5:nginx")["product"], "nginx")
        self.assertEqual(v.parse_cpe("cpe:2.3:o:linux:linux_kernel:*:*")["part"], "o")
        self.assertIsNone(v.parse_cpe("just-a-name"))
        m = {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
             "versionStartIncluding": "0.6.18", "versionEndExcluding": "1.20.1"}
        self.assertTrue(v.cpe_match_applies(m, "1.20.0", {"nginx"}, "f5"))
        self.assertFalse(v.cpe_match_applies(m, "1.20.1", {"nginx"}, "f5"))
        self.assertIsNone(v.cpe_match_applies(m, "1.20.0", {"apache"}))          # other product
        self.assertIsNone(v.cpe_match_applies(m, "1.20.0", {"nginx"}, "other"))  # other vendor
        exact = {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"}
        self.assertTrue(v.cpe_match_applies(exact, "1.18.0", {"nginx"}))
        self.assertFalse(v.cpe_match_applies(exact, "1.20.0", {"nginx"}))


class Cvss(unittest.TestCase):
    def test_base_scores(self):
        self.assertEqual(cvss.base_score_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss.base_score_v3("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:L"), 7.7)  # CVE-2021-23017
        self.assertEqual(cvss.base_score_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(cvss.base_score_v3("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertIsNone(cvss.base_score_v3("CVSS:4.0/AV:N/AC:L"))
        self.assertIsNone(cvss.base_score_v3("CVSS:3.1/garbage"))

    def test_labels(self):
        self.assertEqual(cvss.severity_for(9.8), "CRITICAL")
        self.assertEqual(cvss.severity_for(7.0), "HIGH")
        self.assertEqual(cvss.severity_for(None), "UNKNOWN")
        self.assertEqual(cvss.normalize_severity("moderate"), "MEDIUM")


if __name__ == "__main__":
    unittest.main()
