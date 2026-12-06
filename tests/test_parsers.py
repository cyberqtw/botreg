import gzip
import json
import tempfile
import unittest
from pathlib import Path

from botreg.logs.parsers import iter_hits, parse_cloudflare, parse_combined


class CombinedTest(unittest.TestCase):
    def test_standard(self):
        h = parse_combined('66.249.64.1 - - [30/Nov/2026:10:00:00 +0800] "GET /a?b=1 HTTP/1.1" 200 512 "-" '
                           '"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"')
        self.assertEqual((h.ip, h.method, h.path, h.status), ("66.249.64.1", "GET", "/a?b=1", 200))
        self.assertIn("Googlebot/2.1", h.ua)
        self.assertEqual(h.ts.isoformat(), "2026-11-30T10:00:00+08:00")

    def test_escapes(self):
        apache = parse_combined('192.0.2.1 - - [01/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "a \\"b\\" c"')
        self.assertEqual(apache.ua, 'a "b" c')
        nginx = parse_combined('192.0.2.1 - - [01/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "a \\x22b\\x22"')
        self.assertEqual(nginx.ua, 'a "b"')

    def test_variants(self):
        # unquoted request and quoted status (seen in some panel-generated log formats)
        h = parse_combined('2001:db8::1 - - [01/Dec/2026:00:00:00 +0000] GET /x HTTP/1.1 "404" 0 "-" "curl/8.5.0" "-"')
        self.assertEqual((h.ip, h.path, h.status, h.ua), ("2001:db8::1", "/x", 404, "curl/8.5.0"))

    def test_empty_ua_and_garbage(self):
        h = parse_combined('192.0.2.1 - - [01/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"')
        self.assertEqual(h.ua, "")
        self.assertIsNone(parse_combined("not a log line"))


class CloudflareTest(unittest.TestCase):
    def test_logpush(self):
        h = parse_cloudflare(json.dumps({"ClientIP": "192.0.2.9", "ClientRequestUserAgent": "GPTBot/1.2",
                                         "ClientRequestURI": "/feed", "EdgeResponseStatus": 403,
                                         "EdgeStartTimestamp": 1795000000000000000, "ClientRequestMethod": "GET"}))
        self.assertEqual((h.ip, h.path, h.status, h.ua), ("192.0.2.9", "/feed", 403, "GPTBot/1.2"))
        self.assertEqual(h.ts.year, 2026)
        self.assertIsNone(parse_cloudflare("{bad json"))


class FileTest(unittest.TestCase):
    def test_gzip_autodetect(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.log.gz"
            with gzip.open(p, "wt") as f:
                f.write(json.dumps({"ClientIP": "192.0.2.1", "ClientRequestUserAgent": "x"}) + "\n\nbad\n")
            hits = list(iter_hits(str(p)))
        self.assertEqual(hits[0].ip, "192.0.2.1")
        self.assertIsNone(hits[1])


if __name__ == "__main__":
    unittest.main()
