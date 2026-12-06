import json
import os
import re
import tomllib
import unittest

from botreg.analyze.classifier import UNKNOWN_BOT_REGEX, Classifier
from botreg.policy.compilers import apache, cloudflare, nginx, robots
from botreg.policy.policy import EXAMPLE_POLICY, PolicyError, parse_policy
from botreg.policy.rules import build_rules, literalize

from .helpers import GOLDEN, fixture_store

UPDATE = os.environ.get("UPDATE_GOLDEN") == "1"
TS = re.compile(r"generated \d{4}-\d\d-\d\dT[\d:]+\+00:00")
SAMPLE_UAS = [
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mediapartners-Google (Googlebot)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
    "yacybot (/global; amd64 Linux; java 21; Asia/en) http://yacy.net/bot.html",
    "curl/8.5.0", "Wget/1.21", "python-requests/2.32", "Code/1.0", "Codex/0.9 (agent)",
    "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
    "FooCrawler/1.0 (+https://foo.example/bot)",
    "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131 Safari/537.36",
]


class PolicyTest(unittest.TestCase):
    def test_precedence(self):
        store = fixture_store()
        p = parse_policy(tomllib.loads(EXAMPLE_POLICY))
        self.assertEqual(p.action_for(store.bot_by_name("GPTBot")), "block")       # ai-training category
        self.assertEqual(p.action_for(store.bot_by_name("Googlebot")), "allow")    # search-engine
        self.assertEqual(p.action_for(store.bot_by_name("yacybot")), "ratelimit")  # explicit [bots] entry
        self.assertEqual(p.action_for(store.bot_by_name("bingbot")), "allow")

    def test_validation(self):
        with self.assertRaises(PolicyError):
            parse_policy({"categories": {"seo": "nuke"}})
        with self.assertRaises(PolicyError):
            parse_policy({"ratelimit": {"rate": "30/m"}})
        self.assertEqual(parse_policy({"ratelimit": {"rate": "2r/s"}}).rate_parts(), (2, "s"))

    def test_literalize(self):
        self.assertEqual(literalize("Googlebot\\/", "regex"), "Googlebot/")
        self.assertEqual(literalize("^curl", "regex"), "curl")
        self.assertIsNone(literalize("[wW]get", "regex"))


def first_nginx_claim(conf: str, ua: str) -> str:
    """Emulate nginx map: regexes are tried in order and the first match wins."""
    block = conf.split("map $http_user_agent $botreg_claim {", 1)[1].split("\n}", 1)[0]
    for line in block.splitlines()[2:]:
        m = re.match(r'\s+"(~\*?)(.*)" "([^"]*)";$', line)
        key = m.group(2).replace('\\"', '"').replace("\\\\", "\\")
        if re.search(key, ua, re.I if m.group(1) == "~*" else 0):
            return m.group(3).split(":")[0]
    return ""


def last_apache_claim(conf: str, ua: str) -> str:
    """Emulate mod_setenvif: every matching line runs, so the last one wins."""
    claim = ""
    for line in conf.splitlines():
        m = re.match(r'(SetEnvIf(?:NoCase)?) User-Agent "(.*)" botreg_claim=(\S+)', line)
        if m:
            key = m.group(2).replace('\\"', '"').replace("\\\\", "\\")
            if re.search(key, ua, re.I if m.group(1).endswith("NoCase") else 0):
                claim = m.group(3)
    return claim


class CompilerTest(unittest.TestCase):
    def setUp(self):
        self.store = fixture_store()
        self.policy = parse_policy(tomllib.loads(EXAMPLE_POLICY))

    def golden(self, name: str, content: str):
        content = TS.sub("generated <ts>", content)
        path = GOLDEN / name
        if UPDATE or not path.exists():
            path.write_text(content)
        self.assertEqual(content, path.read_text(), f"{name} changed; rerun with UPDATE_GOLDEN=1 if intended")

    def test_golden(self):
        for mod, enforce in ((nginx, False), (nginx, True), (apache, True), (cloudflare, True), (robots, False)):
            for fname, content in mod.compile(self.store, self.policy, enforce=enforce).items():
                self.golden(f"{'enforce' if enforce else 'observe'}-{fname}", content)

    def test_targets_agree_with_classifier(self):
        clf = Classifier(self.store, use_dns=False)
        ng = nginx.compile(self.store, self.policy)["botreg-http.conf"]
        ap = apache.compile(self.store, self.policy)["botreg-apache.conf"]
        for ua in SAMPLE_UAS:
            bot = clf.match_ua(ua)
            want = bot["slug"] if bot is not None else ("unknown" if re.search(UNKNOWN_BOT_REGEX, ua) else "")
            self.assertEqual(first_nginx_claim(ng, ua), want, f"nginx disagrees on {ua!r}")
            self.assertEqual(last_apache_claim(ap, ua), want, f"apache disagrees on {ua!r}")

    def test_actionable_scope_keeps_allowed_bots_that_stricter_rules_would_catch(self):
        rules = {r.name for r in build_rules(self.store, self.policy, "actionable")}
        self.assertIn("Googlebot", rules)            # verifiable: needed for impersonator detection
        self.assertIn("GPTBot", rules)               # block
        self.assertIn("Mediapartners (Googlebot)", rules)  # allow, but the unknown-bot fallback would catch it

    def test_cloudflare_limits(self):
        doc = json.loads(cloudflare.compile(self.store, self.policy, enforce=True)["botreg-cloudflare.json"])
        for phase in doc["phases"].values():
            for r in phase:
                self.assertLess(len(r["expression"]), 4096)
        self.assertEqual(len(doc["phases"]["http_ratelimit"]), 1)
        observe = json.loads(cloudflare.compile(self.store, self.policy)["botreg-cloudflare.json"])
        self.assertTrue(all(r["action"] == "log" for p in observe["phases"].values() for r in p))

    def test_robots_lists_only_blocked_ai_bots(self):
        txt = robots.compile(self.store, self.policy)["robots-botreg.txt"]
        self.assertIn("User-agent: GPTBot", txt)
        self.assertNotIn("Googlebot", txt)
        self.assertNotIn("acunetix", txt.lower())  # scanners ignore robots.txt


if __name__ == "__main__":
    unittest.main()
