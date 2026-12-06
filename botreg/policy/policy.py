"""Policy file (TOML): what to do with each bot, category and verdict."""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field

ACTIONS = ("allow", "ratelimit", "challenge", "block")
MODES = ("observe", "enforce")

EXAMPLE_POLICY = """\
# botreg policy. `botreg generate` compiles this into nginx / Apache / Cloudflare / robots.txt rules.
# Actions: allow | ratelimit | challenge | block
# Precedence: [bots] entry  >  [categories] entry  >  defaults.declared
# Targets without a native action degrade safely: nginx and Apache treat "challenge" as ratelimit,
# Apache has no core rate limiter and only logs "ratelimit".

# observe: rules only label and log (nginx limit_req runs in dry-run, Cloudflare uses "log").
# enforce: rules reject. Same as passing --enforce to `botreg generate`.
mode = "observe"

[defaults]
impersonator = "block"     # UA claims a verifiable bot, IP proves otherwise. The safest thing to block.
unknown_bot  = "ratelimit" # bot-like UA not in the registry: slow it down, review it, do not block blindly
declared     = "allow"     # registry bots with no category rule below

[categories]
search-engine  = "allow"
ai-search      = "allow"
ai-assistant   = "allow"      # user-triggered fetches (ChatGPT-User, Perplexity-User ...)
ai-agent       = "challenge"
ai-training    = "block"
ai-crawler     = "ratelimit"  # AI crawlers whose purpose is not documented
seo            = "ratelimit"
scanner        = "block"
http-library   = "ratelimit"
browser-automation = "ratelimit"

[bots]
# Per-bot overrides. Keys are registry names (case-insensitive).
# yacybot is distributed: thousands of independent peers, no IP list, no rDNS.
# It can never be verified or impersonated, so limit it per IP instead of trusting or blocking it.
yacybot = "ratelimit"

[ratelimit]
rate  = "30r/m"   # per client IP, applied to bots whose action is ratelimit
burst = 20

[behaviour]
# Addresses that `botreg analyze` flagged by what they did while sending a browser UA (see
# `botreg behaviour`). Thresholds and paths live in behaviour.toml, not here.
window_days = 7          # use flags from the last N days with data; residential addresses change hands
scanner     = "block"    # block: deny scanner addresses on the sensitive paths only, never the whole site
                         # allow: label and log only
heavy       = "ratelimit" # ratelimit: limit very busy addresses (nginx; Apache logs only). allow: log only
heavy_rate  = "2r/s"     # generous on purpose: only floods should notice
heavy_burst = 100

[robots]
# robots.txt is a request, not enforcement, and only well-behaved crawlers read it. Bots whose
# final action is "block", that have a robots token and whose category is listed here are
# disallowed automatically (scanners ignore robots.txt, so they are left to the server rules).
categories = ["ai-training", "ai-crawler", "ai-agent", "ai-search", "ai-assistant"]
extra_disallow = []

[output]
nginx_log  = "/var/log/nginx/botreg.log"
apache_log = "logs/botreg.log"
"""


class PolicyError(ValueError):
    pass


@dataclass
class Policy:
    mode: str = "observe"
    impersonator: str = "block"
    unknown_bot: str = "ratelimit"
    declared: str = "allow"
    categories: dict = field(default_factory=dict)
    bots: dict = field(default_factory=dict)
    rate: str = "30r/m"
    burst: int = 20
    robots_extra: list = field(default_factory=list)
    robots_categories: list = field(default_factory=lambda: ["ai-training", "ai-crawler", "ai-agent",
                                                             "ai-search", "ai-assistant"])
    nginx_log: str = "/var/log/nginx/botreg.log"
    apache_log: str = "logs/botreg.log"
    window_days: int = 7
    scanner: str = "block"
    heavy: str = "ratelimit"
    heavy_rate: str = "2r/s"
    heavy_burst: int = 100

    def action_for(self, bot) -> str:
        a = self.bots.get(bot["name"].lower()) or self.bots.get(bot["slug"])
        if a:
            return a
        return self.categories.get(bot["category"], self.declared)

    def rate_parts(self, rate: str | None = None) -> tuple[int, str]:
        m = re.fullmatch(r"(\d+)r/([sm])", rate or self.rate)
        return int(m.group(1)), m.group(2)


def _action(where: str, v) -> str:
    if v not in ACTIONS:
        raise PolicyError(f"{where}: invalid action {v!r}; expected one of {', '.join(ACTIONS)}")
    return v


def parse_policy(data: dict) -> Policy:
    p = Policy()
    p.mode = data.get("mode", p.mode)
    if p.mode not in MODES:
        raise PolicyError(f"mode: expected observe or enforce, got {p.mode!r}")
    d = data.get("defaults", {})
    p.impersonator = _action("defaults.impersonator", d.get("impersonator", p.impersonator))
    p.unknown_bot = _action("defaults.unknown_bot", d.get("unknown_bot", p.unknown_bot))
    p.declared = _action("defaults.declared", d.get("declared", p.declared))
    p.categories = {k: _action(f"categories.{k}", v) for k, v in data.get("categories", {}).items()}
    p.bots = {k.lower(): _action(f"bots.{k}", v) for k, v in data.get("bots", {}).items()}
    rl = data.get("ratelimit", {})
    p.rate = str(rl.get("rate", p.rate))
    if not re.fullmatch(r"[1-9]\d*r/[sm]", p.rate):
        raise PolicyError(f"ratelimit.rate: expected like '30r/m' or '2r/s', got {p.rate!r}")
    p.burst = int(rl.get("burst", p.burst))
    rb = data.get("robots", {})
    p.robots_extra = list(rb.get("extra_disallow", []))
    p.robots_categories = list(rb.get("categories", p.robots_categories))
    bh = data.get("behaviour", {})
    p.window_days = int(bh.get("window_days", p.window_days))
    if p.window_days < 0:
        raise PolicyError("behaviour.window_days: expected 0 or more")
    p.scanner = bh.get("scanner", p.scanner)
    if p.scanner not in ("block", "allow"):
        raise PolicyError(f"behaviour.scanner: expected block or allow, got {p.scanner!r}")
    p.heavy = bh.get("heavy", p.heavy)
    if p.heavy not in ("ratelimit", "allow"):
        raise PolicyError(f"behaviour.heavy: expected ratelimit or allow, got {p.heavy!r}")
    p.heavy_rate = str(bh.get("heavy_rate", p.heavy_rate))
    if not re.fullmatch(r"[1-9]\d*r/[sm]", p.heavy_rate):
        raise PolicyError(f"behaviour.heavy_rate: expected like '2r/s', got {p.heavy_rate!r}")
    p.heavy_burst = int(bh.get("heavy_burst", p.heavy_burst))
    out = data.get("output", {})
    p.nginx_log = out.get("nginx_log", p.nginx_log)
    p.apache_log = out.get("apache_log", p.apache_log)
    return p


def load_policy(path: str) -> Policy:
    with open(path, "rb") as f:
        return parse_policy(tomllib.load(f))


def default_policy() -> Policy:
    return parse_policy(tomllib.loads(EXAMPLE_POLICY))
