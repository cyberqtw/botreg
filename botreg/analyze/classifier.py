"""Classify a (User-Agent, IP) pair against the registry.

Statuses
  verified      UA claims a verifiable bot and the IP proves it (published range or FCrDNS)
  impersonator  UA claims a verifiable bot and the IP disproves it
  unverified    UA claims a verifiable bot but there is no data to decide (not synced, DNS timeout,
                or the logged address is a CDN edge because the log does not record the real client)
  declared      UA matches a registry bot that cannot be verified (distributed, tools, no method)
  unknown-bot   bot-like UA that no registry pattern matches; goes to the review queue
  browser       looks like a normal browser (or was marked human in review)
  other         neither browser-like nor bot-like (apps, odd clients)
  ignored       marked "ignore" in review, or the address is on the ignore list (`botreg ignore-ip`)
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any

from ..util import norm_ip
from ..verify.fcrdns import DnsVerifier
from ..verify.ip_range_match import RangeIndex

VERIFIABLE = ("ip_ranges", "fcrdns")
# Shared with the nginx/apache/cloudflare compilers so offline analysis and server rules agree.
# Case-sensitive on purpose: "CUBOT" (a phone brand) must not count as a bot.
UNKNOWN_BOT_REGEX = r"[bB]ot\b|[bB]ot[/_-]|[cC]rawl|[sS]pider|[sS]craper|[sS]can\b|[sS]canner|https?://"
UNKNOWN_BOT_RE = re.compile(UNKNOWN_BOT_REGEX)
BROWSER_RE = re.compile(r"^Mozilla/5\.0 .*(AppleWebKit|Gecko|Trident)")


@dataclass(frozen=True)
class Verdict:
    status: str
    bot: Any = None  # sqlite3.Row of the matched bot
    detail: str = ""


class Classifier:
    def __init__(self, store, use_dns: bool = True, resolver=None, dns_timeout: float = 3.0):
        self.store = store
        self.use_dns = use_dns
        self.ranges = RangeIndex.from_store(store)
        self.verifiers = {v["grp"]: v for v in store.verifiers()}
        self.overrides = store.ua_overrides()
        self.patterns = store.compiled_patterns()
        self.dns = DnsVerifier(store, resolver=resolver, timeout=dns_timeout)
        self._bots: dict[int, Any] = {}
        self._ua: dict[str, Any] = {}
        self._ip: dict[tuple[int, str], Verdict] = {}
        self._cdn: dict[str, str | None] = {}
        self._ignore_nets = [ipaddress.ip_network(r["cidr"]) for r in store.ip_ignores()]
        self._ignored: dict[str, str | None] = {}

    def ignored_ip(self, ip: str) -> str | None:
        """The ignore-list network containing ip, or None."""
        if not self._ignore_nets:
            return None
        if ip not in self._ignored:
            n = norm_ip(ip)
            a = ipaddress.ip_address(n) if n else None
            self._ignored[ip] = next((str(net) for net in self._ignore_nets
                                      if a is not None and a.version == net.version and a in net), None)
        return self._ignored[ip]

    def cdn(self, ip: str) -> str | None:
        if ip not in self._cdn:
            self._cdn[ip] = self.ranges.cdn(ip)
        return self._cdn[ip]

    def cdn_origin(self, ip: str) -> str | None:
        return self.ranges.cdn_origin(ip)

    def _bot(self, bot_id: int):
        if bot_id not in self._bots:
            self._bots[bot_id] = self.store.get_bot(bot_id)
        return self._bots[bot_id]

    def match_ua(self, ua: str):
        """Registry bot whose longest pattern matches the UA, or None."""
        if ua in self._ua:
            return self._ua[ua]
        best, best_len = None, -1
        if ua:
            for p in self.patterns:
                if len(p.pattern) > best_len and p.rx.search(ua):
                    best, best_len = p.bot_id, len(p.pattern)
        bot = self._bot(best) if best is not None else None
        self._ua[ua] = bot
        return bot

    def classify_ua(self, ua: str) -> Verdict:
        """UA-only verdict. Verifiable bots come back as status 'claimed' and need verify()."""
        ov = self.overrides.get(ua)
        if ov == "human":
            return Verdict("browser", None, "marked human in review")
        if ov == "ignore":
            return Verdict("ignored")
        bot = self.match_ua(ua)
        if bot is not None:
            if bot["verify_method"] in VERIFIABLE:
                return Verdict("claimed", bot)
            return Verdict("declared", bot, bot["verify_method"])
        if not ua:
            return Verdict("unknown-bot", None, "empty user-agent")
        if UNKNOWN_BOT_RE.search(ua):
            return Verdict("unknown-bot")
        if BROWSER_RE.search(ua):
            return Verdict("browser")
        return Verdict("other")

    def rdns_needed(self, bot, ip: str) -> list[str] | None:
        """rDNS suffixes verify() will need for this pair, or None if it can decide without DNS."""
        if not self.use_dns or bot is None or bot["verify_method"] not in VERIFIABLE:
            return None
        grp = bot["verify_ref"]
        v = self.verifiers.get(grp)
        rdns = json.loads(v["rdns"]) if v is not None else []
        if not rdns or (self.ranges.has(grp) and self.ranges.contains(grp, ip)) or self.cdn(ip):
            return None
        return rdns

    def verify(self, bot, ip: str) -> Verdict:
        key = (bot["id"], ip)
        if key in self._ip:
            return self._ip[key]
        grp = bot["verify_ref"]
        v = self.verifiers.get(grp)
        rdns = json.loads(v["rdns"]) if v is not None else []
        has_ranges = self.ranges.has(grp)
        if has_ranges and self.ranges.contains(grp, ip):
            res = Verdict("verified", bot, "published IP range")
        elif self.cdn(ip):
            res = Verdict("unverified", bot, f"{self.cdn(ip)} edge address: the log does not record the real client")
        elif rdns and self.use_dns:
            ok, host = self.dns.fcrdns(ip, rdns)
            if ok is True:
                res = Verdict("verified", bot, f"FCrDNS {host}")
            elif ok is False:
                why = f"PTR {host}" if host else "no PTR"
                if has_ranges:
                    why = "not in published ranges; " + why
                res = Verdict("impersonator", bot, why)
            else:
                res = Verdict("unverified", bot, f"DNS inconclusive (PTR {host})" if host else "DNS inconclusive")
        elif has_ranges:
            res = Verdict("impersonator", bot, "not in published IP ranges")
        elif rdns:
            res = Verdict("unverified", bot, "rDNS check needed (DNS disabled)")
        else:
            res = Verdict("unverified", bot, "no verification data; run `botreg sync`")
        self._ip[key] = res
        return res

    def classify(self, ua: str, ip: str) -> Verdict:
        net = self.ignored_ip(ip)
        if net:
            return Verdict("ignored", None, f"address on the ignore list ({net})")
        v = self.classify_ua(ua)
        return self.verify(v.bot, ip) if v.status == "claimed" else v
