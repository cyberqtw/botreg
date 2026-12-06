"""robots.txt target. A request, not enforcement: kept apart from the server rules on purpose."""
from __future__ import annotations

from ..rules import build_rules, header


def compile(store, policy, enforce: bool = False, scope: str = "all") -> dict[str, str]:
    rules = build_rules(store, policy, "all")
    tokens = {r.robots_token for r in rules
              if r.action == "block" and r.robots_token and r.category in policy.robots_categories}
    tokens |= set(policy.robots_extra)
    out = [f"# {h}" for h in header("robots.txt", policy, True, store) if not h.startswith("mode")]
    out += ["# Append to your robots.txt. Bots that ignore robots.txt are handled by the server rules.", ""]
    if tokens:
        out += [f"User-agent: {t}" for t in sorted(tokens, key=str.lower)]
        out += ["Disallow: /", ""]
    else:
        out += ["# (no bot has the 'block' action and a robots token)", ""]
    return {"robots-botreg.txt": "\n".join(out)}
