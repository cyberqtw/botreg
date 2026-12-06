import io
import re
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from botreg.analyze.behaviour import BehaviourError, Tracker, load_behaviour, norm_path, parse_behaviour
from botreg.analyze.run import analyze
from botreg.cli import main
from botreg.policy.compilers import apache, nginx
from botreg.policy.policy import EXAMPLE_POLICY, PolicyError, parse_policy

from .helpers import FIX, fixture_store

LOG = str(FIX / "behaviour-access.log")
PATHS = {
    "/.env": "probe", "/.env.bak": "probe", "/api/.env": "probe", "//.git/config": "probe", "/.git/HEAD": "probe",
    "/%2Egit/config": "probe", "/wp-config.php.bak": "probe", "/phpmyadmin/": "probe", "/pma/index.php": "probe",
    "/test/phpinfo.php": "probe", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php": "probe",
    "/cgi-bin/": "probe", "/wp-json/wp/v2/users": "probe", "//wp-json/wp/v2/users/": "probe",
    "/wp-json/wp/v2/users/1": "probe", "/dump.sql": "probe", "/backup.tar.gz": "probe", "/www.zip": "probe",
    "/wp1/wp-admin/setup-config.php": "probe", "/alfa.php": "probe", "/WP-LOGIN.PHP": "login",
    "/wp-login.php": "login", "/xmlrpc.php?rsd": "login",
    "/": None, "/wp-json/wp/v2/users/me": None, "/.well-known/acme-challenge/x": None, "/.github/x": None,
    "/.environment": None, "/wp-content/uploads/2026/11/report.zip": None, "/pmax/": None, "/blog/old-post": None,
    "/wp-admin/admin-ajax.php": None, "/wp-login.php.css": None,
}


class ConfigTest(unittest.TestCase):
    def test_default_paths(self):
        t = Tracker(load_behaviour())
        for path, want in PATHS.items():
            self.assertEqual(t.kind(path), want, path)

    def test_norm_path(self):
        self.assertEqual(norm_path("//a///b?x=//y"), "/a/b")
        self.assertEqual(norm_path("/%2Eenv#frag"), "/.env")

    def test_evaluate(self):
        cfg = load_behaviour()
        self.assertEqual(cfg.evaluate(10, 2, 0, 2, 1), (["probe"], ["scanner"]))
        self.assertEqual(cfg.evaluate(10, 1, 0, 2, 1), ([], []))
        self.assertEqual(cfg.evaluate(30, 0, 20, 0, 1), (["login"], ["scanner"]))
        self.assertEqual(cfg.evaluate(40, 0, 0, 30, 1), (["notfound"], []))          # 404s alone: report only
        self.assertEqual(cfg.evaluate(40, 0, 0, 30, 5), (["notfound", "many-uas"], ["scanner"]))
        self.assertEqual(cfg.evaluate(40, 1, 0, 30, 1), (["notfound"], ["scanner"]))
        self.assertEqual(cfg.evaluate(1000, 0, 0, 0, 1), (["heavy"], ["heavy"]))

    def test_validation(self):
        with self.assertRaises(BehaviourError):
            parse_behaviour({"paths": {"probe": ["("]}})
        with self.assertRaises(BehaviourError):
            parse_behaviour({"thresholds": {"probe": 2}})
        with self.assertRaises(BehaviourError):
            parse_behaviour({"thresholds": {"probe_hits": -1}})
        cfg = parse_behaviour({"paths": {"probe": ["/secret$"]}, "thresholds": {"probe_hits": 1}})
        self.assertEqual(cfg.evaluate(1, 1, 0, 0, 1)[1], ["scanner"])
        self.assertIsNone(Tracker(cfg).kind("/wp-login.php"))  # no login paths configured
        for bad in ({"scanner": "ratelimit"}, {"heavy": "block"}, {"heavy_rate": "2/s"}, {"window_days": -1}):
            with self.assertRaises(PolicyError):
                parse_policy({"behaviour": bad})


class AnalyzeBehaviourTest(unittest.TestCase):
    def setUp(self):
        self.store = fixture_store()

    def test_flags_browser_ua_scanners_only(self):
        rep = analyze(self.store, [LOG], use_dns=False)
        got = {r["ip"]: (r["probe"], r["login"], r["verdicts"]) for r in rep.behaviour}
        self.assertEqual(got, {"203.0.113.80": (3, 0, ["scanner"]), "203.0.113.83": (0, 25, ["scanner"])})
        self.assertEqual([r["ip"] for r in rep.behaviour], ["203.0.113.83", "203.0.113.80"])  # most suspect first
        self.assertEqual(rep.behaviour[1]["paths"], ["/.env", "//.git/config", "/backup.sql?x=1"])
        row = self.store.db.execute("SELECT * FROM ip_behaviour WHERE ip = '203.0.113.81'").fetchone()
        self.assertEqual((row["login"], row["probe"], row["verdicts"]), (1, 0, ""))  # admin: stored, not flagged
        self.assertIsNone(self.store.db.execute("SELECT 1 FROM ip_behaviour WHERE ip = '203.0.113.82'").fetchone())

    def test_counts_accumulate_and_ignore_list_applies(self):
        self.store.add_ip_ignore("203.0.113.83")
        analyze(self.store, [LOG], use_dns=False)
        rep = analyze(self.store, [LOG], use_dns=False, force=True)
        self.assertEqual([(r["ip"], r["probe"], r["hits"]) for r in rep.behaviour], [("203.0.113.80", 6, 8)])

    def test_window(self):
        since, flagged = self.store.behaviour_window(7)
        self.assertEqual(since, "2026-11-24")
        self.assertEqual(flagged, {"192.0.2.66": {"scanner"}, "2001:db8::66": {"scanner"}, "192.0.2.67": {"heavy"},
                                   "192.0.2.68": {"scanner", "heavy"}})
        self.assertIn("192.0.2.69", self.store.behaviour_window(11)[1])
        self.store.add_ip_ignore("192.0.2.64/28")
        self.assertEqual(set(self.store.behaviour_window(7)[1]), {"2001:db8::66"})
        self.assertEqual(self.store.behaviour_window(0), (None, {}))

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            db = str(Path(d) / "r.sqlite")
            fixture_store(db).close()
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["--db", db, "behaviour", "--verdict", "heavy"]), 0)
            text = out.getvalue()
            self.assertIn("192.0.2.68", text)
            self.assertNotIn("192.0.2.66", text)
            bad = Path(d) / "b.toml"
            bad.write_text("[thresholds]\nnope = 1\n")
            self.assertEqual(main(["--db", db, "generate", "--target", "nginx", "--behaviour", str(bad),
                                   "-o", str(Path(d) / "o")]), 2)


def nginx_map(conf: str, var: str) -> list[tuple[str, str]]:
    block = conf.split(f"map $uri {var} {{", 1)[1].split("\n}", 1)[0]
    out = []
    for line in block.splitlines()[2:]:
        m = re.match(r'\s+"~\*(.*)" (\S+);$', line)
        out.append((m.group(1).replace('\\"', '"').replace("\\\\", "\\"), m.group(2)))
    return out


class CompilerBehaviourTest(unittest.TestCase):
    def setUp(self):
        self.store = fixture_store()
        self.policy = parse_policy(tomllib.loads(EXAMPLE_POLICY))

    def test_nginx(self):
        out = nginx.compile(self.store, self.policy, enforce=True)
        http, server = out["botreg-http.conf"], out["botreg-server.conf"]
        geo = http.split("geo $botreg_ipflag {", 1)[1].split("}", 1)[0]
        self.assertEqual(re.findall(r"^    (\S+) (\w+);$", geo, re.M),
                         [("192.0.2.66", "s"), ("192.0.2.67", "h"), ("192.0.2.68", "sh"), ("2001:db8::66", "s")])
        self.assertIn("if ($botreg_behav = sensitive-path) {", server)
        self.assertIn("limit_req zone=botreg_heavy burst=100 nodelay;", server)
        self.assertIn("zone=botreg_heavy:10m rate=2r/s;", http)
        # the server rule must close exactly what analyze counts as probe or login
        pats = nginx_map(http, "$botreg_sensitive")
        for path, kind in PATHS.items():
            hit = any(re.search(p, norm_path(path), re.I) for p, _ in pats)
            self.assertEqual(hit, kind is not None, path)
        relaxed = parse_policy({"behaviour": {"scanner": "allow", "heavy": "allow"}})
        out = nginx.compile(self.store, relaxed, enforce=True)
        self.assertNotIn("sensitive-path) {", out["botreg-server.conf"])
        self.assertNotIn("botreg_heavy", out["botreg-server.conf"] + out["botreg-http.conf"])

    def test_apache(self):
        conf = apache.compile(self.store, self.policy, enforce=True)["botreg-apache.conf"]
        self.assertIn("SetEnvIfExpr \"-R '192.0.2.66' || -R '2001:db8::66'\" botreg_ipflag=s", conf)
        self.assertIn("SetEnvIfExpr \"-R '192.0.2.68'\" botreg_ipflag=sh", conf)
        self.assertIn("<If \"reqenv('botreg_ipflag') =~ /s/ && %{REQUEST_URI} =~ m#(?:/\\.(env|", conf)
        block = conf.split("%{REQUEST_URI} =~ ", 1)[1].split("\n</If>", 1)[0]
        self.assertIn("Require all denied", block)
        rx = block.split('">', 1)[0]
        self.assertTrue(rx.startswith("m#") and rx.endswith("#i"))
        for path, kind in PATHS.items():
            self.assertEqual(bool(re.search(rx[2:-2], norm_path(path), re.I)), kind is not None, path)
        self.assertIn("env=botreg_log", conf)
        # botreg's own variables must never be read with SetEnvIf: it tries request headers first
        self.assertEqual(re.findall(r"^SetEnvIf(?:NoCase)? botreg_\w+", conf, re.M), [])
        observe = apache.compile(self.store, self.policy)["botreg-apache.conf"]
        self.assertNotIn("Require all denied", observe)


if __name__ == "__main__":
    unittest.main()
