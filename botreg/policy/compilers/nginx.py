"""nginx target: an http{}-level include and a server{}-level include.

Request flow:
  $http_user_agent --map--> $botreg_claim ("slug:action:vgroup", "unknown:action:", or "")
  $botreg_claim    --map--> $botreg_vgroup, $botreg_bot_action (split out of the claim)
  $remote_addr     --geo--> $botreg_ipgroup (which operator's ranges contain the client)
  vgroup:ipgroup   --map--> $botreg_verdict (verified | impersonator | "")
  verdict:action   --map--> $botreg_action (allow | ratelimit | block)
IP behaviour (addresses `botreg analyze` flagged while they sent a browser UA):
  $remote_addr     --geo--> $botreg_ipflag ("s" scanner, "h" heavy, "sh")
  $uri             --map--> $botreg_sensitive (probe and login paths)
  flag:sensitive   --map--> $botreg_behav (sensitive-path | heavy | scanner)
Scanner addresses are denied on sensitive paths only; heavy addresses get their own rate limit.
Observe mode logs to a separate file and runs limit_req in dry-run; enforce returns 403 / 429.
"""
from __future__ import annotations

from ...analyze.classifier import UNKNOWN_BOT_REGEX
from ...registry.store import literal_regex
from ...analyze.behaviour import load_behaviour
from ..rules import behaviour_rules, build_rules, header

NGINX_ACTION = {"allow": "allow", "ratelimit": "ratelimit", "challenge": "ratelimit", "block": "block"}


def quote(s: str) -> str:
    """Quote for nginx so the regex engine receives `s` unchanged."""
    out = []
    for i, c in enumerate(s):
        if c == "\\":
            nxt = s[i + 1] if i + 1 < len(s) else ""
            out.append("\\\\" if nxt in ('"', "'", "\\", "t", "r", "n", "") else "\\")
        elif c == '"':
            out.append('\\"')
        else:
            out.append(c)
    return '"' + "".join(out) + '"'


def regex_key(pattern: str, kind: str) -> str:
    return quote(("~*" + literal_regex(pattern)) if kind == "literal" else ("~" + pattern))


def compile(store, policy, enforce: bool = False, scope: str = "all", behaviour=None) -> dict[str, str]:
    rules = build_rules(store, policy, scope)
    beh = behaviour_rules(store, policy, behaviour or load_behaviour())
    rate, unit = policy.rate_parts()
    head = "\n".join(f"# {h}" for h in header("nginx", policy, enforce, store))

    h = [head, "# Include inside http {}. Pair with botreg-server.conf inside each server {}.",
         "# Behind a proxy or CDN, configure ngx_http_realip_module first so $remote_addr is the client.", ""]

    # Claim values carry "slug:action:vgroup" so no large exact-match hash map is needed
    # (which would force map_hash_* tuning in the host nginx.conf).
    h.append("map $http_user_agent $botreg_claim {")
    h.append('    default "";')
    for r in rules:
        val = quote(f"{r.slug}:{NGINX_ACTION[r.action]}:{r.vgroup or ''}")
        for p, k in r.patterns:
            h.append(f"    {regex_key(p, k)} {val};")
    if policy.unknown_bot != "allow":
        h.append(f"    {quote('~' + UNKNOWN_BOT_REGEX)} {quote('unknown:' + NGINX_ACTION[policy.unknown_bot] + ':')};")
    h.append("}\n")

    h += [
        "map $botreg_claim $botreg_vgroup {",
        '    default "";',
        '    "~^[^:]+:[^:]+:(?<botreg_g>[^:]+)$" $botreg_g;',
        "}\n",
        "map $botreg_claim $botreg_bot_action {",
        '    default "";',
        '    "~^[^:]+:(?<botreg_a>[^:]+):" $botreg_a;',
        "}\n",
    ]

    used = sorted({r.vgroup for r in rules if r.vgroup})
    h.append("geo $botreg_ipgroup {")
    h.append('    default "";')
    for grp in used:
        for row in store.ip_ranges(grp):
            h.append(f"    {row['cidr']} {grp};")
    cdn = sorted(g for g in store.groups_with_ranges() if g.startswith("cdn:"))
    if used and cdn:
        h.append("    # CDN edges: if these reach nginx, realip is missing; never call them impersonators")
        for grp in cdn:
            for row in store.ip_ranges(grp):
                h.append(f"    {row['cidr']} cdn;")
    h.append("}\n")

    h += [
        'map "$botreg_vgroup:$botreg_ipgroup" $botreg_verdict {',
        '    default "";',
        '    "~^:" "";',
        '    "~:cdn$" "";',
        '    "~^([^:]+):\\\\1$" verified;',
        '    "~^[^:]+:" impersonator;',
        "}\n",
    ]

    h += [
        'map "$botreg_verdict:$botreg_bot_action" $botreg_action {',
        '    default "";',
        f'    "~^impersonator:" {NGINX_ACTION[policy.impersonator]};',
        '    "~:allow$" allow;',
        '    "~:ratelimit$" ratelimit;',
        '    "~:block$" block;',
        "}\n",
        "map $botreg_action $botreg_limit_key {",
        '    default "";',
        "    ratelimit $binary_remote_addr;",
        "}\n",
    ]

    h.append(f"# {beh.comment()}")
    h.append("geo $botreg_ipflag {")
    h.append('    default "";')
    for ip, f in beh.flags.items():
        h.append(f"    {ip} {f};")
    h.append("}\n")
    h.append("map $uri $botreg_sensitive {")
    h.append("    default 0;")
    for pat in beh.sensitive:
        h.append(f"    {quote('~*' + pat)} 1;")
    h.append("}\n")
    h += [
        'map "$botreg_ipflag:$botreg_sensitive" $botreg_behav {',
        '    default "";',
        '    "~^sh?:1$" sensitive-path;',
        '    "~h" heavy;',
        '    "~^s" scanner;',
        "}\n",
    ]
    if policy.heavy == "ratelimit":
        hrate, hunit = policy.rate_parts(policy.heavy_rate)
        h += ["map $botreg_behav $botreg_heavy_key {", '    default "";', "    heavy $binary_remote_addr;", "}\n",
              f"limit_req_zone $botreg_heavy_key zone=botreg_heavy:10m rate={hrate}r/{hunit};"]

    h += [
        'map "$botreg_claim$botreg_behav" $botreg_log {',
        "    default 1;",
        '    "" 0;',
        "}\n",
        f"limit_req_zone $botreg_limit_key zone=botreg:10m rate={rate}r/{unit};",
        "log_format botreg '$remote_addr [$time_local] \"$request\" $status \"$http_user_agent\" '",
        "                  'claim=$botreg_claim verdict=$botreg_verdict action=$botreg_action '",
        "                  'behav=$botreg_behav limit=$limit_req_status';",
        "",
    ]

    s = [head, "# Include inside each server {} that already declares its own access_log.",
         "# (An access_log here replaces access_log directives inherited from http {}.)", "",
         f"access_log {policy.nginx_log} botreg if=$botreg_log;",
         f"limit_req zone=botreg burst={policy.burst} nodelay;",
         "limit_req_status 429;"]
    if policy.heavy == "ratelimit":
        s.append(f"limit_req zone=botreg_heavy burst={policy.heavy_burst} nodelay;")
    if enforce:
        s += ["", "if ($botreg_action = block) {", "    return 403;", "}"]
        if policy.scanner == "block":
            s += ["# scanner addresses: sensitive paths only", "if ($botreg_behav = sensitive-path) {",
                  "    return 403;", "}"]
    else:
        s += ["limit_req_dry_run on;  # observe: count what would be limited, reject nothing"]
    s.append("")
    return {"botreg-http.conf": "\n".join(h), "botreg-server.conf": "\n".join(s)}
