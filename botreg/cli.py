"""botreg command line."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

from . import __version__
from .analyze.behaviour import BehaviourError, load_behaviour
from .analyze.classifier import Classifier
from .analyze.run import analyze
from .policy.compilers import apache, cloudflare, nginx, robots
from .policy.policy import EXAMPLE_POLICY, PolicyError, default_policy, load_policy
from .registry.store import Store
from .sources import ai_robots_txt, cf_radar, crawler_user_agents, ip_ranges

DEFAULT_DB = os.environ.get("BOTREG_DB") or str(
    Path(os.environ.get("XDG_DATA_HOME", "~/.local/share")).expanduser() / "botreg" / "registry.sqlite")
COMPILERS = {"nginx": nginx, "apache": apache, "cloudflare": cloudflare, "robots": robots}
CATEGORIES = [
    "search-engine", "ai-training", "ai-search", "ai-assistant", "ai-agent", "ai-crawler", "seo", "monitoring",
    "advertising", "social-preview", "feed-reader", "archiver", "academic", "scanner", "http-library",
    "browser-automation", "other",
]
OPERATOR_TYPES = ["company", "distributed", "tool", "unknown"]
STATUS_ORDER = ["verified", "impersonator", "unverified", "declared", "unknown-bot", "other", "browser", "ignored"]


# -- sync -------------------------------------------------------------------
def cmd_sync(args, store: Store) -> int:
    failed = 0
    steps = [
        ("crawler-user-agents", lambda: crawler_user_agents.sync(store, force=args.force)),
        ("ai.robots.txt", lambda: ai_robots_txt.sync(store, force=args.force)),
    ]
    token = os.environ.get(args.cf_token_env)
    if token:
        steps.append(("cloudflare-radar", lambda: cf_radar.sync(store, token)))
    else:
        print(f"cloudflare-radar: skipped (set {args.cf_token_env} to a Cloudflare API token to enable)")
    for name, fn in steps:
        try:
            print(f"{name}: {fn()}")
            store.commit()
        except Exception as e:
            failed += 1
            print(f"{name}: FAILED: {e}", file=sys.stderr)
    try:
        msg, errors = ip_ranges.sync(store, ip_ranges.load_verifiers(args.verifiers), fetch=not args.no_ip_ranges,
                                     cdns=ip_ranges.load_cdns(args.verifiers))
        print(f"verifiers: {msg}")
        for e in errors:
            print(f"  warning: {e}", file=sys.stderr)
        store.commit()
    except Exception as e:
        failed += 1
        print(f"verifiers: FAILED: {e}", file=sys.stderr)
    n = store.db.execute("SELECT COUNT(*) FROM bots").fetchone()[0]
    print(f"registry: {n} bots in {args.db}")
    return 1 if failed else 0


# -- analyze ----------------------------------------------------------------
def _pct(n: int, total: int) -> str:
    return f"{100 * n / total:5.1f}%" if total else "    -"


def _cut(s: str, n: int = 110) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def print_report(rep, top: int) -> None:
    for p, r in rep.files:
        print(f"{p}: {r}")
    total = sum(rep.status_hits.values())
    print(f"\n{rep.lines} requests classified\n")
    for cdn, n in rep.cdn_hits.items():
        print(f"WARNING: {n} requests ({_pct(n, total).strip()}) were logged with {cdn} edge addresses. The log records\n"
              f"  the proxy, not the client: configure mod_remoteip / realip. Those claims are left unverified.\n")
    if rep.ignored_ip_hits:
        nets = ", ".join(f"{net} ({n})" for net, n in rep.ignored_ip_hits.most_common())
        print(f"NOTE: {sum(rep.ignored_ip_hits.values())} requests from ignored addresses were left out: {nets}\n")
    for cdn, n in rep.cdn_origin_hits.items():
        print(f"NOTE: {n} requests came from {cdn}'s own outbound network (e.g. Workers). Logged correctly:\n"
              f"  the CDN customer behind them is not visible. Those claims are left unverified.\n")
    print(f"{'status':<14}{'hits':>10}{'share':>8}{'IPs':>8}")
    for st in STATUS_ORDER:
        if rep.status_hits.get(st):
            print(f"{st:<14}{rep.status_hits[st]:>10}{_pct(rep.status_hits[st], total):>8}{len(rep.status_ips[st]):>8}")

    bots = sorted(rep.bots.values(), key=lambda b: -b.hits)
    if bots:
        print(f"\nTop registry bots")
        print(f"  {'bot':<28}{'category':<16}{'operator type':<14}{'hits':>8}{'IPs':>7}  verdicts")
        for b in bots[:top]:
            verdicts = ", ".join(f"{k}={v}" for k, v in b.status.most_common())
            print(f"  {_cut(b.name, 27):<28}{b.category:<16}{b.operator_type:<14}{b.hits:>8}{len(b.ips):>7}  {verdicts}")

    if rep.impersonators:
        print("\nImpersonators (claimed identity failed verification)")
        for (bot, ip), (n, why) in sorted(rep.impersonators.items(), key=lambda kv: -kv[1][0])[:top]:
            print(f"  {bot:<24}{ip:<40}{n:>7}  {why}")

    if rep.behaviour:
        print_behaviour(rep.behaviour, top)

    unverifiable = [b for b in bots if b.operator_type in ("distributed", "tool")]
    if unverifiable:
        print("\nUnverifiable by design (distributed software or tools): manage per IP")
        for b in unverifiable[:top]:
            print(f"  {b.name:<28}{b.operator_type:<12}{b.hits:>8} hits from {len(b.ips)} IPs")

    if rep.unknown:
        q = rep.queue
        print(f"\nUnknown bot-like UAs (review queue: {q.get('new', 0)} new, {q.get('updated', 0)} updated)")
        for ua, n in rep.unknown.most_common(top):
            print(f"  {n:>7} {len(rep.ua_stats[ua].ips):>5} IPs  {_cut(ua or '(empty)')}")
    if rep.other:
        print("\nOther non-browser UAs (not queued)")
        for ua, n in rep.other.most_common(min(top, 10)):
            print(f"  {n:>7}  {_cut(ua)}")
    print("\nNext: `botreg review` to decide on unknown UAs, then `botreg generate`.")


def print_behaviour(rows: list, top: int, title: str = "Browser-UA addresses flagged by behaviour") -> None:
    n_s = sum("scanner" in r["verdicts"] for r in rows)
    n_h = sum("heavy" in r["verdicts"] for r in rows)
    print(f"\n{title} ({n_s} scanner, {n_h} heavy)")
    print(f"  {'day':<11}{'address':<40}{'hits':>7}{'probe':>6}{'login':>6}{'404':>5}{'UAs':>4}  verdict  sample paths")
    for r in rows[:top]:
        nf = f"{100 * r['notfound'] // r['hits']}%" if r["hits"] else "-"
        uas = f"{r['uas']}+" if r["uas"] > 5 else str(r["uas"])
        print(f"  {r['day']:<11}{_cut(r['ip'], 39):<40}{r['hits']:>7}{r['probe']:>6}{r['login']:>6}{nf:>5}{uas:>4}  "
              f"{'+'.join(r['verdicts']):<8} {_cut(', '.join(r['paths']), 70)}")
    if len(rows) > top:
        print(f"  ... {len(rows) - top} more (`botreg behaviour` lists them all)")


def _behaviour_config(args):
    try:
        return load_behaviour(args.behaviour)
    except (BehaviourError, OSError, ValueError) as e:
        print(f"behaviour: {e}", file=sys.stderr)
        return None


def cmd_analyze(args, store: Store) -> int:
    cfg = _behaviour_config(args)
    if cfg is None:
        return 2
    rep = analyze(store, args.logs, fmt=args.format, use_dns=not args.no_dns, force=args.force,
                  truncate=args.truncate_ips, rdns_top=args.rdns_top, dns_timeout=args.dns_timeout, behaviour=cfg)
    if args.json:
        json.dump(rep.to_dict(args.top), sys.stdout, indent=2, ensure_ascii=False)
        print()
    else:
        print_report(rep, args.top)
    return 0


# -- review -----------------------------------------------------------------
_TOKEN = re.compile(r"([A-Za-z][\w.-]*(?:bot|crawler|spider|fetcher|scraper)[\w.-]*)", re.I)


def suggest_name(ua: str) -> str:
    m = _TOKEN.search(ua)
    if m:
        return m.group(1).rstrip("/.-")
    first = ua.split(" ")[0].split("/")[0]
    return first or "unnamed-bot"


def show_item(item) -> None:
    print(f"\n#{item['id']}  hits={item['hits']}  IPs={item['ip_count']}  {item['first_seen'] or '?'} .. "
          f"{item['last_seen'] or '?'}")
    print(f"  UA:    {item['ua'] or '(empty)'}")
    print(f"  IPs:   {', '.join(json.loads(item['sample_ips']))}")
    rdns = json.loads(item["rdns"])
    if rdns:
        print("  rDNS:  " + ", ".join(f"{ip}={h or '-'}" for ip, h in rdns.items()))
    print(f"  paths: {', '.join(json.loads(item['sample_paths']))}")


def mark(store: Store, item, as_: str, name: str | None = None, category: str = "other",
         operator_type: str = "unknown", note: str | None = None) -> str:
    if as_ == "bot":
        name = name or suggest_name(item["ua"])
        bot_id, created = store.merge_bot(name, "manual", set_={"category": category, "operator_type": operator_type,
                                                                "robots_token": name if re.fullmatch(r"[\w.-]+", name) else None})
        store.add_pattern(bot_id, name, "literal", "review")
        store.decide(item["id"], "bot", bot_id, note)
        return f"#{item['id']} -> bot {name!r} ({category}, {operator_type}){' [new]' if created else ''}"
    if as_ == "human":
        store.set_override(item["ua"], "human")
    elif as_ == "ignore":
        store.set_override(item["ua"], "ignore")
    store.decide(item["id"], "human" if as_ == "human" else "ignored", None, note)
    return f"#{item['id']} -> {as_}"


def _choose(prompt: str, options: list[str], default: str) -> str:
    while True:
        v = input(f"{prompt} [{default}] ({', '.join(options)}): ").strip() or default
        if v in options:
            return v
        print("  not a valid choice")


def cmd_review(args, store: Store) -> int:
    if args.mark is not None:
        item = store.queue_item(args.mark)
        if item is None:
            print(f"no review item #{args.mark}", file=sys.stderr)
            return 1
        print(mark(store, item, args.as_, args.name, args.category, args.operator_type, args.note))
        store.commit()
        return 0
    items = store.queue("pending", args.limit)
    if not items:
        print("review queue is empty")
        return 0
    if args.list or not sys.stdin.isatty():
        for it in items:
            print(f"#{it['id']:<5}{it['hits']:>8} hits {it['ip_count']:>5} IPs  {_cut(it['ua'] or '(empty)')}")
        return 0
    print("b = bot, h = human, i = ignore, s = skip, q = quit")
    for it in items:
        show_item(it)
        c = _choose("decision", ["b", "h", "i", "s", "q"], "s")
        if c == "q":
            break
        if c == "s":
            continue
        if c == "b":
            name = input(f"  name [{suggest_name(it['ua'])}]: ").strip() or None
            cat = _choose("  category", CATEGORIES, "other")
            ot = _choose("  operator type", OPERATOR_TYPES, "unknown")
            print("  " + mark(store, it, "bot", name, cat, ot))
        else:
            print("  " + mark(store, it, {"h": "human", "i": "ignore"}[c]))
        store.commit()
    return 0


# -- generate ---------------------------------------------------------------
def cmd_generate(args, store: Store) -> int:
    try:
        policy = load_policy(args.policy) if args.policy else default_policy()
    except (PolicyError, OSError) as e:
        print(f"policy: {e}", file=sys.stderr)
        return 2
    enforce = args.enforce or policy.mode == "enforce"
    cfg = _behaviour_config(args)
    if cfg is None:
        return 2
    if not store.db.execute("SELECT 1 FROM bots LIMIT 1").fetchone():
        print("registry is empty; run `botreg sync` first", file=sys.stderr)
        return 1
    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)
    for target in args.target:
        kw = {"behaviour": cfg} if target in ("nginx", "apache") else {}
        for fname, content in COMPILERS[target].compile(store, policy, enforce=enforce, scope=args.scope, **kw).items():
            (outdir / fname).write_text(content)
            print(f"{target}: wrote {outdir / fname} ({'enforce' if enforce else 'observe'})")
    return 0


# -- small commands ---------------------------------------------------------
def cmd_init(args, store: Store) -> int:
    p = Path(args.path)
    if p.exists() and not args.force:
        print(f"{p} exists (use --force to overwrite)", file=sys.stderr)
        return 1
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(EXAMPLE_POLICY)
    print(f"wrote {p}")
    return 0


def cmd_show(args, store: Store) -> int:
    row = store.find_bot(args.name, fuzzy=True)
    if row is None:
        print(f"no bot matching {args.name!r}", file=sys.stderr)
        return 1
    for k in row.keys():
        if row[k] not in (None, ""):
            print(f"{k:<14}{row[k]}")
    for p in store.patterns_for(row["id"]):
        print(f"{'pattern':<14}{p['kind']:<8}{p['pattern']}  ({p['source']})")
    if row["verify_ref"]:
        for v in store.verifiers():
            if v["grp"] == row["verify_ref"]:
                n = len(store.ip_ranges(v["grp"]))
                print(f"{'verifier':<14}{v['grp']}: {n} prefixes, rDNS {json.loads(v['rdns']) or '-'}"
                      + (f"; {v['note']}" if v["note"] else ""))
    return 0


def cmd_check(args, store: Store) -> int:
    clf = Classifier(store, use_dns=not args.no_dns)
    v = clf.classify(args.ua, args.ip)
    out = {"status": v.status, "detail": v.detail, "bot": v.bot["name"] if v.bot is not None else None}
    if v.bot is not None:
        out.update(category=v.bot["category"], operator_type=v.bot["operator_type"],
                   verify_method=v.bot["verify_method"])
        if args.policy:
            out["action"] = load_policy(args.policy).action_for(v.bot)
    store.commit()
    print(json.dumps(out, ensure_ascii=False))
    return 0


def cmd_stats(args, store: Store) -> int:
    since = (dt.date.today() - dt.timedelta(days=args.days)).isoformat()
    rows = store.traffic(since, args.bot)
    if not rows:
        print("no traffic recorded in that window")
        return 0
    if args.bot:
        for r in rows:
            print(f"{r['day']}  {r['status']:<13}{r['hits']:>9} hits {r['ips']:>6} IPs")
        return 0
    totals = defaultdict(int)
    for r in rows:
        totals[(r["subject"], r["status"])] += r["hits"]
    for (subj, st), n in sorted(totals.items(), key=lambda kv: -kv[1])[: args.top]:
        print(f"{n:>10}  {st:<13}{subj}")
    return 0


def cmd_ignore_ip(args, store: Store) -> int:
    if args.action == "list":
        for r in store.ip_ignores():
            print(f"{r['cidr']:<44}{r['updated_at']}  {r['note'] or ''}")
        return 0
    if not args.cidr:
        print("give at least one address or CIDR", file=sys.stderr)
        return 1
    rc = 0
    for c in args.cidr:
        try:
            if args.action == "add":
                print(f"ignoring {store.add_ip_ignore(c, args.note)}")
            elif store.remove_ip_ignore(c):
                print(f"removed {c}")
            else:
                print(f"{c} is not on the ignore list", file=sys.stderr)
                rc = 1
        except ValueError as e:
            print(f"{c}: {e}", file=sys.stderr)
            rc = 1
    store.commit()
    if args.action == "add" and rc == 0:
        print("applies to logs analysed from now on; history already recorded is not changed")
    return rc


def cmd_behaviour(args, store: Store) -> int:
    from .analyze.run import behaviour_row
    since, flagged = store.behaviour_window(args.days)
    if since is None:
        print("no behaviour recorded yet; run `botreg analyze` first")
        return 0
    rows = [behaviour_row(r) for r in store.behaviour(since) if r["ip"] in flagged or args.all]
    if args.verdict:
        rows = [r for r in rows if args.verdict in r["verdicts"]]
    if args.json:
        json.dump({"since": since, "rows": rows}, sys.stdout, indent=2, ensure_ascii=False)
        print()
        return 0
    rows.sort(key=lambda r: (r["day"], r["probe"] + r["login"], r["hits"]), reverse=True)
    ips = {r["ip"] for r in rows}
    print_behaviour(rows, args.top, f"Flagged address-days since {since}, {len(ips)} addresses")
    if not args.all and len(ips) < len({r["ip"] for r in store.behaviour(since)}):
        print("  (addresses now on the ignore list are not shown; --all shows them)")
    return 0


def cmd_sources(args, store: Store) -> int:
    for s in store.sources():
        print(f"{s['name']:<22}{s['status'] or '-':<14}{s['items'] or 0:>7}  {s['fetched_at']}  {s['license']}")
    return 0


# -- entry point ------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="botreg", description=__doc__)
    ap.add_argument("--db", default=DEFAULT_DB, help=f"registry database (default {DEFAULT_DB}, env BOTREG_DB)")
    ap.add_argument("--version", action="version", version=f"botreg {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("sync", help="update bot data from all sources")
    p.add_argument("--force", action="store_true", help="ignore ETags and reload everything")
    p.add_argument("--cf-token-env", default="CLOUDFLARE_API_TOKEN", help="env var holding a Radar API token")
    p.add_argument("--verifiers", help="alternative verifiers.toml")
    p.add_argument("--no-ip-ranges", action="store_true", help="do not download operator IP ranges")
    p.set_defaults(fn=cmd_sync)

    p = sub.add_parser("analyze", help="classify access logs and queue unknown bots")
    p.add_argument("logs", nargs="+", help="log files (.gz ok, - for stdin)")
    p.add_argument("--format", choices=["auto", "combined", "cloudflare"], default="auto")
    p.add_argument("--no-dns", action="store_true", help="no reverse DNS (offline; rDNS-only bots stay unverified)")
    p.add_argument("--dns-timeout", type=float, default=3.0)
    p.add_argument("--rdns-top", type=int, default=30, help="PTR lookups for the top N unknown UAs")
    p.add_argument("--truncate-ips", action="store_true", help="store /24 or /48 instead of full IPs in the queue")
    p.add_argument("--force", action="store_true", help="re-analyse files already ingested")
    p.add_argument("--top", type=int, default=20)
    p.add_argument("--json", action="store_true")
    p.add_argument("--behaviour", metavar="FILE", help="behaviour.toml with paths and thresholds (default: built in)")
    p.set_defaults(fn=cmd_analyze)

    p = sub.add_parser("review", help="decide on unknown UAs")
    p.add_argument("--list", action="store_true")
    p.add_argument("--limit", type=int)
    p.add_argument("--mark", type=int, metavar="ID")
    p.add_argument("--as", dest="as_", choices=["bot", "human", "ignore"], default="bot")
    p.add_argument("--name")
    p.add_argument("--category", choices=CATEGORIES, default="other")
    p.add_argument("--operator-type", choices=OPERATOR_TYPES, default="unknown")
    p.add_argument("--note")
    p.set_defaults(fn=cmd_review)

    p = sub.add_parser("generate", help="compile the policy into server rules")
    p.add_argument("--target", nargs="+", choices=list(COMPILERS), default=list(COMPILERS))
    p.add_argument("--policy", help="policy.toml (default: built-in example policy)")
    p.add_argument("--enforce", action="store_true", help="emit rejecting rules (default: observe)")
    p.add_argument("--scope", choices=["all", "actionable"], default="all",
                   help="actionable: only bots a rule acts on (smaller nginx/apache configs)")
    p.add_argument("-o", "--out", default="botreg-out")
    p.add_argument("--behaviour", metavar="FILE", help="behaviour.toml (default: built in); same file as analyze")
    p.set_defaults(fn=cmd_generate)

    p = sub.add_parser("init", help="write an example policy.toml")
    p.add_argument("path", nargs="?", default="policy.toml")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("show", help="show one registry bot")
    p.add_argument("name")
    p.set_defaults(fn=cmd_show)

    p = sub.add_parser("check", help="classify a single UA and IP")
    p.add_argument("--ua", required=True)
    p.add_argument("--ip", required=True)
    p.add_argument("--policy")
    p.add_argument("--no-dns", action="store_true")
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("stats", help="traffic history from previous analyze runs")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--bot", help="one subject, per day")
    p.add_argument("--top", type=int, default=30)
    p.set_defaults(fn=cmd_stats)

    p = sub.add_parser("ignore-ip", help="leave addresses (own monitoring, staff) out of analysis")
    p.add_argument("action", choices=["add", "remove", "list"])
    p.add_argument("cidr", nargs="*", help="addresses or networks, e.g. 203.0.113.7 or 2001:db8::/48")
    p.add_argument("--note", help="why (stored with the entry)")
    p.set_defaults(fn=cmd_ignore_ip)

    p = sub.add_parser("behaviour", help="addresses flagged by behaviour (what generate will use)")
    p.add_argument("--days", type=int, default=7, help="window, counted back from the newest day with data")
    p.add_argument("--verdict", choices=["scanner", "heavy"])
    p.add_argument("--all", action="store_true", help="also addresses now on the ignore list")
    p.add_argument("--top", type=int, default=50)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_behaviour)

    p = sub.add_parser("sources", help="list data sources, freshness and licences")
    p.set_defaults(fn=cmd_sources)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    with Store(args.db) as store:
        return args.fn(args, store)


if __name__ == "__main__":
    sys.exit(main())
