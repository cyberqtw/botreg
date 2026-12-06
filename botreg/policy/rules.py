"""Target-neutral rule model shared by every compiler."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from ..analyze.classifier import UNKNOWN_BOT_REGEX
from ..registry.store import literal_regex
from ..util import now_iso

_META = set(".^$*+?{}[]()|\\")


@dataclass
class BotRule:
    name: str
    slug: str
    category: str
    operator_type: str
    action: str
    patterns: list  # [(pattern, kind)] longest first
    vgroup: str | None  # verifier group with IP ranges, enables impersonator detection
    robots_token: str | None
    cf_verified: bool
    verifiable: bool

    @property
    def specificity(self) -> int:
        return max(len(p) for p, _ in self.patterns)


def literalize(pattern: str, kind: str) -> str | None:
    """Plain substring equivalent of a pattern, or None if it needs real regex features."""
    if kind == "literal":
        return pattern
    p = pattern[1:] if pattern.startswith("^") else pattern
    if p.endswith("$") and not p.endswith("\\$"):
        p = p[:-1]
    out, i = [], 0
    while i < len(p):
        c = p[i]
        if c == "\\" and i + 1 < len(p) and not p[i + 1].isalnum():
            out.append(p[i + 1])
            i += 2
            continue
        if c in _META:
            return None
        out.append(c)
        i += 1
    s = "".join(out).strip()
    return s or None


def tokens_for(rule: BotRule, min_len: int = 5) -> list[str]:
    """Case-insensitive substrings identifying the bot (for targets without regex). Targets that only
    have `contains` cannot use word boundaries, so tokens shorter than min_len are dropped."""
    toks = []
    for p, k in rule.patterns:
        t = literalize(p, k)
        if t and len(t.strip()) >= min_len:
            toks.append(t.strip())
    if not toks and len(rule.name) >= min_len and re.fullmatch(r"[A-Za-z0-9._ -]+", rule.name):
        toks.append(rule.name)
    return sorted(set(t.lower() for t in toks))


def build_rules(store, policy, scope: str = "all") -> list[BotRule]:
    """Every registry bot with its final action. scope='actionable' drops allow-only bots that no
    stricter rule (or the unknown-bot fallback) could otherwise capture."""
    groups = store.groups_with_ranges()
    rules = []
    for bot in store.all_bots():
        pats = [(r["pattern"], r["kind"]) for r in store.patterns_for(bot["id"])]
        if not pats:
            continue
        vgroup = bot["verify_ref"] if bot["verify_method"] == "ip_ranges" and bot["verify_ref"] in groups else None
        rules.append(BotRule(
            name=bot["name"], slug=bot["slug"], category=bot["category"], operator_type=bot["operator_type"],
            action=policy.action_for(bot), patterns=pats, vgroup=vgroup, robots_token=bot["robots_token"],
            cf_verified=bool(bot["cf_verified"]), verifiable=bot["verify_method"] in ("ip_ranges", "fcrdns"),
        ))
    if scope == "actionable":
        rules = _actionable(store, rules, policy)
    rules.sort(key=lambda r: (-r.specificity, r.slug))
    return rules


def _actionable(store, rules: list[BotRule], policy) -> list[BotRule]:
    strict = [r for r in rules if r.action != "allow" or r.vgroup]
    catchers = [re.compile(p) if k == "regex" else re.compile(literal_regex(p), re.I)
                for r in strict for p, k in r.patterns]
    if policy.unknown_bot != "allow":
        catchers.append(re.compile(UNKNOWN_BOT_REGEX))
    keep = list(strict)
    examples = {b["name"]: json.loads(b["examples"] or "[]") for b in store.all_bots()}
    for r in rules:
        if r in strict:
            continue
        probes = [r.name] + examples.get(r.name, [])
        if any(c.search(s) for c in catchers for s in probes):
            keep.append(r)  # must stay so its allow wins over the stricter, broader match
    return keep


def header(target: str, policy, enforce: bool, store) -> list[str]:
    srcs = ", ".join(f"{s['name']} ({s['license']})" for s in store.sources()) or "none synced"
    return [
        f"botreg {target} rules, generated {now_iso()}",
        f"mode: {'enforce' if enforce else 'observe'}",
        f"data sources: {srcs}",
        "Do not edit by hand; change the policy and regenerate.",
    ]


@dataclass
class BehaviourRules:
    since: str | None
    window_days: int
    flags: dict  # ip -> "s" (scanner), "h" (heavy) or "sh"
    sensitive: list  # case-insensitive path regexes closed to scanner addresses

    def comment(self) -> str:
        if not self.flags:
            return f"IP behaviour: no flagged addresses in the last {self.window_days} days with data"
        n_s = sum("s" in f for f in self.flags.values())
        n_h = sum("h" in f for f in self.flags.values())
        return (f"IP behaviour: {n_s} scanner and {n_h} heavy addresses flagged by `botreg analyze` "
                f"from {self.since} ({self.window_days}-day window)")

    def cidrs(self, flag: str) -> list[str]:
        return [ip for ip, f in self.flags.items() if f == flag]


def behaviour_rules(store, policy, cfg) -> BehaviourRules:
    since, flagged = store.behaviour_window(policy.window_days)
    flags = {}
    for ip in sorted(flagged, key=lambda a: (":" in a, a)):
        f = ("s" if "scanner" in flagged[ip] else "") + ("h" if "heavy" in flagged[ip] else "")
        if f:
            flags[ip] = f
    return BehaviourRules(since, policy.window_days, flags, cfg.sensitive)
