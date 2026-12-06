"""Apache httpd 2.4 target (server or VirtualHost context).

Needs mod_setenvif, mod_log_config and mod_authz_core. SetEnvIf lines are evaluated in order and
the last match wins, so rules are emitted from least to most specific. Apache has no core rate
limiter: "ratelimit" and "challenge" are labelled and logged only (feed botreg.log to fail2ban,
mod_qos or mod_evasive if you need limiting).
"""
from __future__ import annotations

from ...analyze.classifier import UNKNOWN_BOT_REGEX
from ...registry.store import literal_regex
from ..rules import build_rules, header

APACHE_ACTION = {"allow": "allow", "ratelimit": "ratelimit", "challenge": "ratelimit", "block": "block"}
CIDRS_PER_LINE = 40


def quote(s: str) -> str:
    out = []
    for i, c in enumerate(s):
        if c == "\\":
            nxt = s[i + 1] if i + 1 < len(s) else ""
            out.append("\\\\" if nxt in ('"', "\\", "") else "\\")
        elif c == '"':
            out.append('\\"')
        else:
            out.append(c)
    return '"' + "".join(out) + '"'


def _claim(directive: str, regex: str, slug: str, action: str, vgroup: str | None) -> str:
    vg = f"botreg_vgroup={vgroup}" if vgroup else "!botreg_vgroup"
    return f"{directive} User-Agent {quote(regex)} botreg_claim={slug} {vg} botreg_bot_action={action}"


def compile(store, policy, enforce: bool = False, scope: str = "all") -> dict[str, str]:
    rules = build_rules(store, policy, scope)
    out = [f"# {h}" for h in header("apache", policy, enforce, store)]
    out += ["# Include in the server config or inside a <VirtualHost>.",
            "# Behind a proxy or CDN, configure mod_remoteip first so -R tests the real client.", ""]

    out.append("# 1. Claims (least specific first; the last matching line wins)")
    if policy.unknown_bot != "allow":
        out.append(_claim("SetEnvIf", UNKNOWN_BOT_REGEX, "unknown", APACHE_ACTION[policy.unknown_bot], None))
    for r in reversed(rules):
        for p, k in reversed(r.patterns):
            if k == "literal":
                out.append(_claim("SetEnvIfNoCase", literal_regex(p), r.slug, APACHE_ACTION[r.action], r.vgroup))
            else:
                out.append(_claim("SetEnvIf", p, r.slug, APACHE_ACTION[r.action], r.vgroup))
    out.append("")

    used = sorted({r.vgroup for r in rules if r.vgroup})
    if used:
        out.append("# 2. Which operator's published ranges contain the client address")
        for grp in used:
            cidrs = [row["cidr"] for row in store.ip_ranges(grp)]
            for i in range(0, len(cidrs), CIDRS_PER_LINE):
                expr = " || ".join(f"-R '{c}'" for c in cidrs[i:i + CIDRS_PER_LINE])
                out.append(f'SetEnvIfExpr "{expr}" botreg_ipgroup={grp}')
        for grp in sorted(g for g in store.groups_with_ranges() if g.startswith("cdn:")):
            cidrs = [row["cidr"] for row in store.ip_ranges(grp)]
            out.append("# CDN edges: if these reach Apache, mod_remoteip is missing; never call them impersonators")
            for i in range(0, len(cidrs), CIDRS_PER_LINE):
                expr = " || ".join(f"-R '{c}'" for c in cidrs[i:i + CIDRS_PER_LINE])
                out.append(f'SetEnvIfExpr "{expr}" botreg_ipgroup=cdn')
        out.append("")
        out += [
            "# 3. Verdict for claims that can be verified by IP",
            "SetEnvIfExpr \"reqenv('botreg_vgroup') != '' && reqenv('botreg_vgroup') == reqenv('botreg_ipgroup')\""
            " botreg_verdict=verified",
            "SetEnvIfExpr \"reqenv('botreg_vgroup') != '' && reqenv('botreg_vgroup') != reqenv('botreg_ipgroup')"
            " && reqenv('botreg_ipgroup') != 'cdn'\" botreg_verdict=impersonator",
            "",
        ]

    out += [
        "# 4. Final action",
        'SetEnvIf botreg_bot_action "^(.+)$" botreg_action=$1',
        f'SetEnvIf botreg_verdict "^impersonator$" botreg_action={APACHE_ACTION[policy.impersonator]}',
        "",
        "# 5. Separate log of every claimed or unknown bot request",
        'LogFormat "%a %t \\"%r\\" %>s \\"%{User-Agent}i\\" claim=%{botreg_claim}e '
        'verdict=%{botreg_verdict}e action=%{botreg_action}e" botreg',
        f'CustomLog "{policy.apache_log}" botreg env=botreg_claim',
    ]
    if enforce:
        out += ["", "# 6. Enforcement", "<If \"reqenv('botreg_action') == 'block'\">",
                "    Require all denied", "</If>"]
    else:
        out += ["", "# observe mode: nothing is denied. Regenerate with --enforce to deny 'block'."]
    out.append("")
    return {"botreg-apache.conf": "\n".join(out)}
