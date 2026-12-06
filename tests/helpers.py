"""Offline test fixtures: a small registry built from excerpts of the real sources."""
from __future__ import annotations

import json
from pathlib import Path

from botreg.analyze.behaviour import IPDay, load_behaviour
from botreg.policy.policy import default_policy
from botreg.registry.store import Store
from botreg.sources import ai_robots_txt, crawler_user_agents, ip_ranges

FIX = Path(__file__).parent / "fixtures"
GOLDEN = Path(__file__).parent / "golden"


def fixture_store(path: str = ":memory:") -> Store:
    store = Store(path)
    crawler_user_agents.load(store, json.loads((FIX / "cua.json").read_text()))
    ai_robots_txt.load(store, json.loads((FIX / "robots.json").read_text()))
    ranges = json.loads((FIX / "ranges.json").read_text())
    for v in ip_ranges.load_verifiers(str(FIX / "verifiers.toml")):
        ip_ranges.apply_verifier(store, v)
        for url in v.get("ip_ranges", []):
            body = ranges[url] if isinstance(ranges[url], str) else json.dumps(ranges[url])
            store.replace_ranges(v["group"], url, ip_ranges.parse_ranges(body))
    for c in ip_ranges.load_cdns(str(FIX / "verifiers.toml")):
        for url in c["ranges"]:
            store.replace_ranges(ip_ranges.CDN_PREFIX + c["group"], url, ip_ranges.parse_plain(ranges[url]))
    ip_ranges.apply_cdn_origins(store, ip_ranges.load_cdns(str(FIX / "verifiers.toml")))
    store.record_source("fixtures", "tests/fixtures", "test data", "ok", 0, None)
    add_fixture_behaviour(store)
    store.commit()
    return store


def add_fixture_behaviour(store: Store) -> None:
    """Flagged addresses for the compilers and the end-to-end runs."""
    cfg = load_behaviour()
    rows = [  # day, ip, hits, probe, login, notfound
        ("2026-11-30", "192.0.2.66", 40, 12, 0, 38),      # scanner
        ("2026-11-30", "2001:db8::66", 9, 3, 0, 9),       # scanner (IPv6)
        ("2026-11-29", "192.0.2.67", 1500, 0, 0, 3),      # heavy
        ("2026-11-29", "192.0.2.68", 2400, 0, 300, 10),   # scanner and heavy (password guessing)
        ("2026-11-20", "192.0.2.69", 50, 20, 0, 50),      # scanner, but outside the 7-day window
        ("2026-11-30", "198.51.100.70", 30, 1, 0, 2),     # stored, below every threshold
    ]
    for day, ip, hits, probe, login, nf in rows:
        store.add_behaviour(day, ip, IPDay(hits, probe, login, nf, {"Mozilla/5.0 test"}, ["/.env"] if probe else []),
                            cfg)


def policy():
    return default_policy()


class FakeResolver:
    """PTR and forward records from dicts. A value of TimeoutError simulates an unreachable resolver."""

    def __init__(self, ptr: dict, fwd: dict):
        self.ptr, self.fwd = ptr, fwd
        self.calls = 0

    def reverse(self, ip):
        from botreg.verify.fcrdns import DnsInconclusive
        self.calls += 1
        v = self.ptr.get(ip)
        if v is TimeoutError:
            raise DnsInconclusive("timeout")
        return v

    def forward(self, host):
        return set(self.fwd.get(host, []))
