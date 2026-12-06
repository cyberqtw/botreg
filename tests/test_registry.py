import unittest

from botreg.registry.store import CompiledPattern, Store
from botreg.sources.crawler_user_agents import derive_name

from .helpers import fixture_store


class DeriveNameTest(unittest.TestCase):
    def test_names(self):
        self.assertEqual(derive_name({"pattern": "Googlebot\\/", "instances": ["Googlebot/2.1 (+http://x)"]}),
                         "Googlebot")
        self.assertEqual(derive_name({"pattern": "[cC]laude[bB]ot", "instances": ["x ClaudeBot/1.0; y"]}),
                         "ClaudeBot")
        self.assertEqual(derive_name({"pattern": "AdsBot-Google([^-]|$)", "instances": ["AdsBot-Google (+x)"]}),
                         "AdsBot-Google")
        self.assertEqual(derive_name({"pattern": "^curl", "instances": []}), "curl")


class MergeTest(unittest.TestCase):
    def setUp(self):
        self.store = fixture_store()

    def test_ai_robots_merges_into_cua_bot(self):
        bot = self.store.bot_by_name("ClaudeBot")
        self.assertEqual(bot["origin"], "cua")
        self.assertEqual(bot["category"], "ai-training")  # refined by ai.robots.txt
        self.assertEqual(bot["robots_token"], "ClaudeBot")

    def test_fuzzy_respects_word_boundaries(self):
        self.assertIsNotNone(self.store.bot_by_name("Codex"))  # not swallowed by "Code"
        self.assertEqual(self.store.find_bot("Brightbot 1.0", fuzzy=True)["name"], "Brightbot 1.0")

    def test_version_suffixed_literal(self):
        pats = {p["pattern"] for p in self.store.patterns_for(self.store.bot_by_name("Code")["id"])}
        self.assertIn("Code/", pats)  # has_name_and_version -> "Code/" not bare "Code"

    def test_verifier_attached(self):
        g = self.store.bot_by_name("Googlebot")
        self.assertEqual((g["verify_method"], g["verify_ref"], g["operator"]), ("ip_ranges", "google", "Google"))
        y = self.store.bot_by_name("yacybot")
        self.assertEqual((y["operator_type"], y["verify_method"]), ("distributed", "none"))
        yb = self.store.bot_by_name("YandexBot")  # not in the cua excerpt: created by the verifier
        self.assertEqual((yb["origin"], yb["verify_method"], yb["category"]), ("verifier", "fcrdns", "search-engine"))

    def test_manual_lock(self):
        s = Store(":memory:")
        bid = s.create_bot("FooBot", "manual", category="seo")
        s.update_bot(bid, "cua", set_={"category": "scanner"})
        self.assertEqual(s.get_bot(bid)["category"], "seo")
        s.update_bot(bid, "cua", fill={"description": "filled"})
        self.assertEqual(s.get_bot(bid)["description"], "filled")


class LiteralBoundaryTest(unittest.TestCase):
    def test_boundaries(self):
        p = CompiledPattern(1, "nbot", "literal")
        self.assertIsNone(p.rx.search("Amazonbot/0.1"))
        self.assertIsNotNone(p.rx.search("Mozilla/5.0 (compatible; nbot/1.0)"))
        self.assertIsNotNone(CompiledPattern(1, "gptbot", "literal").rx.search("compatible; GPTBot/1.2"))


if __name__ == "__main__":
    unittest.main()
