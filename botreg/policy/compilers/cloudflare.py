"""Cloudflare target: WAF custom rules and a rate limiting rule, as Rulesets API JSON.

Uses `cf.client.bot` / `cf.verified_bot_category` wherever possible and plain `contains` on a
lowercased User-Agent otherwise (regex `matches` needs a Business plan or higher).
Observe mode uses the "log" action, which only Enterprise plans can deploy; on other plans paste
the expressions into Security > Analytics as filters instead of deploying them.
"""
from __future__ import annotations

import json

from ..rules import build_rules, header, tokens_for

MAX_EXPR = 3800  # Cloudflare's limit is 4096 characters per expression; keep headroom

# Our category -> Cloudflare's (legacy) verified bot category string usable in WAF rules
CF_CATEGORY = {
    "search-engine": "Search Engine Crawler",
    "seo": "Search Engine Optimization",
    "monitoring": "Monitoring & Analytics",
    "advertising": "Advertising & Marketing",
    "social-preview": "Page Preview",
    "feed-reader": "Feed Fetcher",
    "archiver": "Archiver",
    "academic": "Academic Research",
    "scanner": "Security",
    "ai-crawler": "AI Crawler",
    "ai-training": "AI Crawler",
    "ai-assistant": "AI Assistant",
    "ai-search": "AI Search",
}
CF_ACTION = {"block": "block", "challenge": "managed_challenge"}
UNKNOWN_TOKENS = ["bot", "Bot", "crawl", "Crawl", "spider", "Spider", "scraper", "Scraper"]


def s(v: str) -> str:
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def ua_any(tokens: list[str]) -> list[str]:
    return [f"lower(http.user_agent) contains {s(t)}" for t in tokens]


def chunked(terms: list[str], prefix: str = "", suffix: str = "") -> list[str]:
    """Join OR terms into as few expressions as fit the length limit."""
    out, cur = [], []
    budget = MAX_EXPR - len(prefix) - len(suffix) - 4
    for t in terms:
        if cur and len(" or ".join(cur + [t])) > budget:
            out.append(f"{prefix}({' or '.join(cur)}){suffix}")
            cur = []
        cur.append(t)
    if cur:
        out.append(f"{prefix}({' or '.join(cur)}){suffix}")
    return out


def compile(store, policy, enforce: bool = False, scope: str = "all") -> dict[str, str]:
    rules = build_rules(store, policy, "all")
    notes = list(header("cloudflare", policy, enforce, store))
    custom, ratelimit = [], []

    def act(a: str) -> str:
        return CF_ACTION[a] if enforce else "log"

    # 1. Impersonators: claims to be a Cloudflare-verified bot but Cloudflare did not verify it.
    imp = sorted({t for r in rules if r.cf_verified for t in tokens_for(r)})
    if imp and policy.impersonator in CF_ACTION:
        for i, e in enumerate(chunked(ua_any(imp), "(not cf.client.bot) and ")):
            custom.append({"description": f"botreg: impersonated verified bots ({i + 1})",
                           "expression": e, "action": act(policy.impersonator)})
    elif not imp:
        notes.append("No Cloudflare Radar data synced: impersonator rule skipped. "
                     "Run `botreg sync` with CLOUDFLARE_API_TOKEN set to enable it.")

    def category_term(action: str) -> str | None:
        """Whole CF verified-bot categories, when every one of our categories mapping to it has
        `action`; bots of those categories with a different action are carved out."""
        cats = set()
        for theirs in set(CF_CATEGORY.values()):
            mapped = [k for k, v in CF_CATEGORY.items() if v == theirs]
            if all(policy.categories.get(k, policy.declared) == action for k in mapped):
                cats.add(theirs)
        if not cats:
            return None
        term = f"(cf.client.bot and cf.verified_bot_category in {{{' '.join(s(c) for c in sorted(cats))}}})"
        exceptions = sorted({t for r in rules if r.action != action and CF_CATEGORY.get(r.category) in cats
                             for t in tokens_for(r)})
        if exceptions:
            exc = " or ".join(ua_any(exceptions))
            if len(term) + len(exc) > MAX_EXPR - 20:
                notes.append(f"{action}: too many exceptions to use a verified-bot category rule; skipped it")
                return None
            term = f"({term} and not ({exc}))"
        return term

    def explicit(r) -> bool:
        return r.name.lower() in policy.bots or r.slug in policy.bots

    # 2. Block / challenge: every bot with that final action, by UA token, plus whole verified categories.
    for action in ("block", "challenge"):
        terms = ua_any(sorted({t for r in rules if r.action == action for t in tokens_for(r)}))
        cat = category_term(action)
        if cat:
            terms.insert(0, cat)
        for i, e in enumerate(chunked(terms)):
            custom.append({"description": f"botreg: {action} ({i + 1})", "expression": e, "action": act(action)})

    # 3. Rate limiting (http_ratelimit phase), per IP. Plans allow very few rate limiting rules, so
    # this uses verified-bot categories, bots named explicitly in [bots], and the unknown-bot heuristic.
    rate, unit = policy.rate_parts()
    period, reqs = (60, rate) if unit == "m" else (10, rate * 10)
    rl_terms = ua_any(sorted({t for r in rules if r.action == "ratelimit" and explicit(r) for t in tokens_for(r)}))
    cat = category_term("ratelimit")
    if cat:
        rl_terms.insert(0, cat)
    if policy.unknown_bot == "ratelimit":
        rl_terms.append("(not cf.client.bot and ("
                        + " or ".join(f"http.user_agent contains {s(t)}" for t in UNKNOWN_TOKENS) + "))")
    for i, e in enumerate(chunked(rl_terms)):
        ratelimit.append({
            "description": f"botreg: ratelimit ({i + 1})", "expression": e,
            "action": "block" if enforce else "log",
            "ratelimit": {"characteristics": ["cf.colo.id", "ip.src"], "period": period,
                          "requests_per_period": reqs, "mitigation_timeout": 600},
        })
    if len(ratelimit) > 1:
        notes.append(f"{len(ratelimit)} rate limiting rules generated; most plans allow 1 to 5. Name fewer bots "
                     "with 'ratelimit' in [bots] or merge rules before deploying.")
    notes += [
        "Allowed bots need no rule. Custom rules are evaluated in order; keep these after your own allow/skip rules.",
        "Rate limiting: Free plans allow one rule with period 10 s and mitigation_timeout 10 s; adjust before deploying.",
    ]
    if not enforce:
        notes.append("Observe mode: action 'log' is Enterprise-only. Elsewhere, use the expressions as Security "
                     "Analytics filters to see what would match.")
    doc = {"notes": notes,
           "phases": {"http_request_firewall_custom": custom, "http_ratelimit": ratelimit}}
    return {"botreg-cloudflare.json": json.dumps(doc, indent=2, ensure_ascii=False) + "\n"}
