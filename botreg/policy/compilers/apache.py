"""Apache httpd 2.4 target (server or VirtualHost context).

Needs mod_setenvif, mod_log_config and mod_authz_core. SetEnvIf lines are evaluated in order and
the last match wins, so rules are emitted from least to most specific. Apache has no core rate
limiter: "ratelimit" and "challenge" are labelled and logged only (feed botreg.log to fail2ban,
mod_qos or mod_evasive if you need limiting).

Steps after the User-Agent claim read botreg's own variables with SetEnvIfExpr reqenv(), never with
`SetEnvIf <name>`: for a name that is not a special keyword, SetEnvIf looks at request headers first,
so a client could send a header called botreg_bot_action and choose its own action.

IP behaviour (addresses `botreg analyze` flagged while they sent a browser UA): scanner addresses
are denied on sensitive paths only; heavy addresses are labelled and logged. The path test sits in
an <If> section because server-level SetEnvIf runs before Apache decodes the path (/%2Eenv).
"""
from __future__ import annotations

from ...analyze.classifier import UNKNOWN_BOT_REGEX
from ...registry.store import literal_regex
from ...analyze.behaviour import load_behaviour
from ..rules import behaviour_rules, build_rules, header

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


def sensitive_regex(patterns: list[str]) -> str:
    """One case-insensitive ap_expr regex. The m#...# delimiter avoids escaping the slashes."""
    for p in patterns:
        if "#" in p or '"' in p:
            raise ValueError(f"behaviour path pattern {p!r}: '#' and '\"' are not supported in Apache rules")
    return "m#" + "|".join(f"(?:{p})" for p in patterns) + "#i" if patterns else "m#(?!)#"


def _ip_lines(cidrs: list[str], assign: str) -> list[str]:
    out = []
    for i in range(0, len(cidrs), CIDRS_PER_LINE):
        expr = " || ".join(f"-R '{c}'" for c in cidrs[i:i + CIDRS_PER_LINE])
        out.append(f'SetEnvIfExpr "{expr}" {assign}')
    return out


def compile(store, policy, enforce: bool = False, scope: str = "all", behaviour=None) -> dict[str, str]:
    rules = build_rules(store, policy, scope)
    beh = behaviour_rules(store, policy, behaviour or load_behaviour())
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
            out += _ip_lines([row["cidr"] for row in store.ip_ranges(grp)], f"botreg_ipgroup={grp}")
        for grp in sorted(g for g in store.groups_with_ranges() if g.startswith("cdn:")):
            out.append("# CDN edges: if these reach Apache, mod_remoteip is missing; never call them impersonators")
            out += _ip_lines([row["cidr"] for row in store.ip_ranges(grp)], "botreg_ipgroup=cdn")
        out.append("")
        out += [
            "# 3. Verdict for claims that can be verified by IP",
            "SetEnvIfExpr \"reqenv('botreg_vgroup') != '' && reqenv('botreg_vgroup') == reqenv('botreg_ipgroup')\""
            " botreg_verdict=verified",
            "SetEnvIfExpr \"reqenv('botreg_vgroup') != '' && reqenv('botreg_vgroup') != reqenv('botreg_ipgroup')"
            " && reqenv('botreg_ipgroup') != 'cdn'\" botreg_verdict=impersonator",
            "",
        ]

    out.append("# 4. Final action")
    for a in ("allow", "ratelimit", "block"):
        out.append(f"SetEnvIfExpr \"reqenv('botreg_bot_action') == '{a}'\" botreg_action={a}")
    out.append(f"SetEnvIfExpr \"reqenv('botreg_verdict') == 'impersonator'\" "
               f"botreg_action={APACHE_ACTION[policy.impersonator]}")
    out.append("")

    out.append(f"# 5. {beh.comment()}")
    out += _ip_lines(beh.cidrs("s"), "botreg_ipflag=s")
    out += _ip_lines(beh.cidrs("h"), "botreg_ipflag=h")
    out += _ip_lines(beh.cidrs("sh"), "botreg_ipflag=sh")
    out += [
        "SetEnvIfExpr \"reqenv('botreg_ipflag') =~ /h/\" botreg_behav=heavy",
        "SetEnvIfExpr \"reqenv('botreg_ipflag') =~ /s/ && reqenv('botreg_behav') == ''\" botreg_behav=scanner",
        "# Sensitive paths of scanner addresses: tested on the decoded path, relabelled for the log",
        f"<If \"reqenv('botreg_ipflag') =~ /s/ && %{{REQUEST_URI}} =~ {sensitive_regex(beh.sensitive)}\">",
        "    SetEnvIfExpr \"true\" botreg_behav=sensitive-path",
    ]
    if enforce and policy.scanner == "block":
        out.append("    Require all denied")
    out += ["</If>", ""]

    out += [
        "# 6. Separate log of every claimed or unknown bot request and every flagged address",
        "SetEnvIfExpr \"reqenv('botreg_claim') != '' || reqenv('botreg_behav') != ''\" botreg_log=1",
        'LogFormat "%a %t \\"%r\\" %>s \\"%{User-Agent}i\\" claim=%{botreg_claim}e '
        'verdict=%{botreg_verdict}e action=%{botreg_action}e behav=%{botreg_behav}e" botreg',
        f'CustomLog "{policy.apache_log}" botreg env=botreg_log',
    ]
    if enforce:
        out += ["", "# 7. Enforcement (scanner addresses on sensitive paths: see 5)",
                "<If \"reqenv('botreg_action') == 'block'\">", "    Require all denied", "</If>"]
    else:
        out += ["", "# observe mode: nothing is denied. Regenerate with --enforce to deny 'block' and scanner "
                "addresses on sensitive paths."]
    out.append("")
    return {"botreg-apache.conf": "\n".join(out)}
