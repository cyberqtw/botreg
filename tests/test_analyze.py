import json
import tempfile
import unittest
from pathlib import Path

from botreg.analyze.run import analyze
from botreg.cli import main, mark

from .helpers import FIX, fixture_store

LOG = str(FIX / "sample-access.log")


class AnalyzeTest(unittest.TestCase):
    def setUp(self):
        self.store = fixture_store()

    def test_report(self):
        rep = analyze(self.store, [LOG], use_dns=False)
        self.assertEqual((rep.lines, rep.unparsed), (37, 1))
        self.assertEqual(rep.status_hits["verified"], 9)
        self.assertEqual(rep.status_hits["impersonator"], 4)
        imp = {k: v[0] for k, v in rep.impersonators.items()}
        self.assertEqual(imp, {("Googlebot", "203.0.113.50"): 3, ("GPTBot", "198.51.100.7"): 1})
        yacy = rep.bots["yacybot"]
        self.assertEqual((yacy.hits, len(yacy.ips), yacy.operator_type), (10, 4, "distributed"))
        self.assertEqual(rep.queue["new"], 2)
        q = {r["ua"]: r for r in self.store.queue()}
        self.assertEqual(q["FooCrawler/1.0 (+https://foo.example/bot)"]["hits"], 6)

    def test_ignored_addresses_are_left_out(self):
        self.store.add_ip_ignore("203.0.113.50")
        self.store.add_ip_ignore("192.0.2.96/29")  # FooCrawler host plus .97 (curl) and .98 (empty UA)
        rep = analyze(self.store, [LOG], use_dns=False)
        self.assertEqual(rep.lines, 37)
        self.assertEqual(rep.ignored_ip_hits, {"203.0.113.50/32": 3, "192.0.2.96/29": 8})
        self.assertEqual(rep.status_hits["ignored"], 11)
        self.assertEqual(rep.status_hits["impersonator"], 1)  # only GPTBot is left
        self.assertNotIn("FooCrawler/1.0 (+https://foo.example/bot)", {r["ua"] for r in self.store.queue()})
        rows = {(r["subject"], r["status"]): (r["hits"], r["ips"]) for r in self.store.traffic()}
        self.assertEqual(rows[("(ignored-ip)", "ignored")], (11, 4))

    def test_cdn_edge_origin_and_no_request(self):
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
        lines = [
            f'104.16.1.1 - - [30/Nov/2026:10:00:00 +0800] "GET / HTTP/1.1" 200 512 "-" "{ua}"',   # edge: warn
            f'104.23.0.103 - - [30/Nov/2026:10:00:01 +0800] "GET /.git/HEAD HTTP/1.1" 404 9 "-" "{ua}"',  # Workers
            '104.16.2.2 - - [30/Nov/2026:10:00:02 +0800] "-" 408 - "-" "-"',  # no request line
        ]
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "cdn.log"
            log.write_text("\n".join(lines) + "\n")
            rep = analyze(self.store, [str(log)], use_dns=False)
        self.assertEqual(rep.lines, 3)
        self.assertEqual(dict(rep.cdn_hits), {"cloudflare": 1})
        self.assertEqual(dict(rep.cdn_origin_hits), {"cloudflare": 1})
        self.assertEqual(rep.to_dict()["cdn_origin_hits"], {"cloudflare": 1})

    def test_ingest_once_and_history(self):
        analyze(self.store, [LOG], use_dns=False)
        again = analyze(self.store, [LOG], use_dns=False)
        self.assertIn("skipped", again.files[0][1])
        rows = {(r["subject"], r["status"]): r["hits"] for r in self.store.traffic()}
        self.assertEqual(rows[("Googlebot", "verified")], 5)
        self.assertEqual(rows[("yacybot", "declared")], 10)

    def test_truncate_ips(self):
        analyze(self.store, [LOG], use_dns=False, truncate=True)
        item = [r for r in self.store.queue() if r["ua"].startswith("FooCrawler")][0]
        self.assertEqual(json.loads(item["sample_ips"]), ["192.0.2.0/24"])

    def test_review_then_reclassify(self):
        analyze(self.store, [LOG], use_dns=False)
        item = [r for r in self.store.queue() if r["ua"].startswith("FooCrawler")][0]
        mark(self.store, item, "bot", category="seo")
        self.assertEqual(self.store.queue_item(item["id"])["status"], "bot")
        rep = analyze(self.store, [LOG], use_dns=False, force=True)
        self.assertEqual(rep.bots["FooCrawler"].category, "seo")
        self.assertNotIn("FooCrawler/1.0 (+https://foo.example/bot)", rep.unknown)


class CliTest(unittest.TestCase):
    def test_end_to_end_offline(self):
        with tempfile.TemporaryDirectory() as d:
            db = str(Path(d) / "r.sqlite")
            fixture_store(db).close()
            self.assertEqual(main(["--db", db, "analyze", LOG, "--no-dns", "--json"]), 0)
            self.assertEqual(main(["--db", db, "init", str(Path(d) / "p.toml")]), 0)
            self.assertEqual(main(["--db", db, "generate", "--policy", str(Path(d) / "p.toml"),
                                   "-o", str(Path(d) / "out")]), 0)
            names = sorted(p.name for p in (Path(d) / "out").iterdir())
            self.assertEqual(names, ["botreg-apache.conf", "botreg-cloudflare.json", "botreg-http.conf",
                                     "botreg-server.conf", "robots-botreg.txt"])


if __name__ == "__main__":
    unittest.main()
