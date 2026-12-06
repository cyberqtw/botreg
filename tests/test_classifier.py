import unittest

from botreg.analyze.classifier import Classifier

from .helpers import FakeResolver, fixture_store

GOOG = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
YANDEX = "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)"
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


class ClassifierTest(unittest.TestCase):
    def setUp(self):
        self.store = fixture_store()

    def clf(self, **kw):
        kw.setdefault("use_dns", False)
        return Classifier(self.store, **kw)

    def test_ip_range_verification(self):
        c = self.clf()
        self.assertEqual(c.classify(GOOG, "66.249.64.1").status, "verified")
        self.assertEqual(c.classify(GOOG, "2001:4860:4801:10::5").status, "verified")
        v = c.classify(GOOG, "203.0.113.50")
        self.assertEqual((v.status, v.bot["name"]), ("impersonator", "Googlebot"))

    def test_plain_text_ranges_and_anchored_pattern(self):
        c = self.clf()
        pingback = "WordPress.com; https://example.wordpress.com; verifying pingback from 192.0.2.1"
        self.assertEqual(c.classify(pingback, "192.0.112.12").status, "verified")
        v = c.classify("WordPress.com; https://wordpress.com", "198.51.100.23")  # scanner copying the UA
        self.assertEqual((v.status, v.bot["name"]), ("impersonator", "WordPress.com"))
        selfhosted = c.classify("WordPress/6.7; https://blog.wordpress.com", "203.0.113.9")
        self.assertNotEqual(selfhosted.bot["name"] if selfhosted.bot else None, "WordPress.com")

    def test_ignored_addresses(self):
        self.store.add_ip_ignore("203.0.113.0/28", "own monitoring")
        self.store.add_ip_ignore("2001:db8:1::5")
        c = self.clf()
        v = c.classify(GOOG, "203.0.113.9")  # would be an impersonator, but the address is ignored
        self.assertEqual((v.status, v.bot), ("ignored", None))
        self.assertIn("203.0.113.0/28", v.detail)
        self.assertEqual(c.classify(CHROME, "2001:db8:1::5").status, "ignored")
        self.assertEqual(c.classify(CHROME, "::ffff:203.0.113.1").status, "ignored")  # IPv4-mapped
        self.assertEqual(c.classify(GOOG, "203.0.113.50").status, "impersonator")  # outside the /28
        self.assertEqual(c.classify(CHROME, "garbage").status, "browser")

    def test_ignore_list_storage(self):
        self.assertEqual(self.store.add_ip_ignore(" 198.51.100.77/24 "), "198.51.100.0/24")
        self.assertEqual([r["cidr"] for r in self.store.ip_ignores()], ["198.51.100.0/24"])
        self.assertTrue(self.store.remove_ip_ignore("198.51.100.0/24"))
        self.assertFalse(self.store.remove_ip_ignore("198.51.100.0/24"))
        with self.assertRaises(ValueError):
            self.store.add_ip_ignore("not-an-ip")

    def test_cdn_edge_is_never_impersonator(self):
        v = self.clf().classify(GOOG, "104.23.96.16")  # Cloudflare edge: log lacks the real client IP
        self.assertEqual(v.status, "unverified")
        self.assertIn("cloudflare", v.detail)

    def test_scanner_heuristic(self):
        c = self.clf()
        self.assertEqual(c.classify("cvescan/1.0", "192.0.2.1").status, "unknown-bot")
        self.assertEqual(c.classify("Mozilla/5.0 (compatible; Taktikal-Scanner/5.0)", "192.0.2.1").status, "unknown-bot")

    def test_longest_pattern_wins(self):
        # both "Googlebot\/" and "Mediapartners \(Googlebot\)" match; the longer, more specific one wins
        v = self.clf().classify("Mozilla/5.0 (compatible; Googlebot/2.1) Mediapartners (Googlebot)", "192.0.2.1")
        self.assertEqual(v.bot["name"], "Mediapartners (Googlebot)")

    def test_unverifiable_by_design(self):
        c = self.clf()
        y = c.classify("yacybot (/global; amd64 Linux; java 21; Asia/en) http://yacy.net/bot.html", "192.0.2.10")
        self.assertEqual((y.status, y.bot["operator_type"]), ("declared", "distributed"))
        curl = c.classify("curl/8.5.0", "192.0.2.11")
        self.assertEqual((curl.status, curl.bot["operator_type"]), ("declared", "tool"))

    def test_non_registry(self):
        c = self.clf()
        self.assertEqual(c.classify("FooCrawler/1.0 (+https://foo.example)", "192.0.2.1").status, "unknown-bot")
        self.assertEqual(c.classify("", "192.0.2.1").status, "unknown-bot")
        self.assertEqual(c.classify(CHROME, "192.0.2.1").status, "browser")
        cubot = "Mozilla/5.0 (Linux; Android 10; CUBOT X30) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Mobile Safari/537.36"
        self.assertEqual(c.classify(cubot, "192.0.2.1").status, "browser")
        self.assertEqual(c.classify("Dalvik/2.1.0 (Linux; U; Android 13)", "192.0.2.1").status, "other")

    def test_fcrdns(self):
        r = FakeResolver(
            ptr={"5.255.253.1": "spider-5-255-253-1.yandex.com", "192.0.2.7": "evil.example.net",
                 "192.0.2.8": "fake.yandex.com", "192.0.2.9": TimeoutError},
            fwd={"spider-5-255-253-1.yandex.com": ["5.255.253.1"], "fake.yandex.com": ["198.51.100.1"]},
        )
        c = self.clf(use_dns=True, resolver=r)
        self.assertEqual(c.classify(YANDEX, "5.255.253.1").status, "verified")
        self.assertEqual(c.classify(YANDEX, "192.0.2.7").status, "impersonator")  # wrong PTR suffix
        self.assertEqual(c.classify(YANDEX, "192.0.2.8").status, "impersonator")  # forward does not match
        self.assertEqual(c.classify(YANDEX, "192.0.2.9").status, "unverified")    # resolver timeout
        self.assertEqual(c.classify(YANDEX, "192.0.2.6").status, "impersonator")  # no PTR at all

    def test_forward_lookup_empty_is_inconclusive(self):
        # PTR is in the operator's domain but the forward lookup returns nothing (flaky DNS):
        # must not be called an impersonator, or a real crawler gets blocked
        r = FakeResolver(ptr={"5.255.253.9": "spider-9.yandex.com"}, fwd={})
        v = self.clf(use_dns=True, resolver=r).classify(YANDEX, "5.255.253.9")
        self.assertEqual(v.status, "unverified")
        self.assertIn("spider-9.yandex.com", v.detail)

    def test_no_dns_means_unverified_not_impersonator(self):
        self.assertEqual(self.clf().classify(YANDEX, "5.255.253.1").status, "unverified")

    def test_ptr_cache(self):
        r = FakeResolver(ptr={"5.255.253.1": "a.yandex.com"}, fwd={"a.yandex.com": ["5.255.253.1"]})
        self.clf(use_dns=True, resolver=r).classify(YANDEX, "5.255.253.1")
        self.clf(use_dns=True, resolver=r).classify(YANDEX, "5.255.253.1")
        self.assertEqual(r.calls, 1)

    def test_override(self):
        self.store.set_override("FooCrawler/1.0", "human")
        self.assertEqual(self.clf().classify("FooCrawler/1.0", "192.0.2.1").status, "browser")


if __name__ == "__main__":
    unittest.main()
