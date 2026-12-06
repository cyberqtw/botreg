"""`botreg analyze`: aggregate access logs, classify, record history and fill the review queue."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from ..logs.parsers import ingest_key, iter_hits
from ..util import truncate_ip
from ..verify.fcrdns import DnsInconclusive
from .behaviour import BehaviourConfig, Tracker, load_behaviour
from .classifier import Classifier

MAX_IPS_PER_UA = 20000
IGNORED_IP_SUBJECT = "(ignored-ip)"


@dataclass
class UAStat:
    hits: int = 0
    ips: set = field(default_factory=set)
    paths: list = field(default_factory=list)
    first: str | None = None
    last: str | None = None


@dataclass
class BotSummary:
    name: str
    operator: str | None
    operator_type: str
    category: str
    verify_method: str
    hits: int = 0
    ips: set = field(default_factory=set)
    status: Counter = field(default_factory=Counter)


@dataclass
class Report:
    files: list = field(default_factory=list)
    lines: int = 0
    unparsed: int = 0
    status_hits: Counter = field(default_factory=Counter)
    status_ips: dict = field(default_factory=lambda: defaultdict(set))
    bots: dict = field(default_factory=dict)
    impersonators: dict = field(default_factory=dict)  # (bot, ip) -> [hits, detail]
    unknown: Counter = field(default_factory=Counter)
    other: Counter = field(default_factory=Counter)
    queue: Counter = field(default_factory=Counter)
    cdn_hits: Counter = field(default_factory=Counter)
    cdn_origin_hits: Counter = field(default_factory=Counter)
    ignored_ip_hits: Counter = field(default_factory=Counter)  # ignore-list network -> hits
    behaviour: list = field(default_factory=list)  # flagged address-days touched by this run
    ua_stats: dict = field(default_factory=dict)

    def to_dict(self, top: int = 20) -> dict:
        return {
            "files": [{"path": p, "result": r} for p, r in self.files],
            "lines": self.lines,
            "unparsed": self.unparsed,
            "status": {s: {"hits": n, "ips": len(self.status_ips[s])} for s, n in self.status_hits.most_common()},
            "bots": [
                {"name": b.name, "operator": b.operator, "operator_type": b.operator_type, "category": b.category,
                 "verify_method": b.verify_method, "hits": b.hits, "ips": len(b.ips), "status": dict(b.status)}
                for b in sorted(self.bots.values(), key=lambda b: -b.hits)
            ],
            "impersonators": [
                {"bot": bot, "ip": ip, "hits": v[0], "detail": v[1]}
                for (bot, ip), v in sorted(self.impersonators.items(), key=lambda kv: -kv[1][0])
            ],
            "unknown": [
                {"ua": ua, "hits": n, "ips": len(self.ua_stats[ua].ips)} for ua, n in self.unknown.most_common(top)
            ],
            "other": [{"ua": ua, "hits": n} for ua, n in self.other.most_common(top)],
            "review_queue": dict(self.queue),
            "cdn_edge_hits": dict(self.cdn_hits),
            "cdn_origin_hits": dict(self.cdn_origin_hits),
            "ignored_ip_hits": dict(self.ignored_ip_hits),
            "behaviour": self.behaviour[:top] if top else self.behaviour,
        }


def _day(hit) -> str:
    return hit.ts.date().isoformat() if hit.ts else "unknown"


def analyze(store, paths: list[str], fmt: str = "auto", use_dns: bool = True, force: bool = False,
            truncate: bool = False, rdns_top: int = 30, resolver=None, dns_timeout: float = 3.0,
            behaviour: BehaviourConfig | None = None) -> Report:
    clf = Classifier(store, use_dns=use_dns, resolver=resolver, dns_timeout=dns_timeout)
    beh = Tracker(behaviour or load_behaviour())
    rep = Report()
    cells: Counter = Counter()  # (ua, ip or "", day) -> hits; ip kept only for verifiable claims
    ignored: dict = defaultdict(lambda: [0, set()])  # day -> [hits, ips] from ignore-list addresses
    stats = rep.ua_stats

    for path in paths:
        key = ingest_key(path)
        if not force and store.is_ingested(key):
            rep.files.append((path, "skipped: already analysed (use --force)"))
            continue
        n = bad = 0
        for hit in iter_hits(path, fmt):
            if hit is None:
                bad += 1
                continue
            n += 1
            net = clf.ignored_ip(hit.ip)
            if net:  # own monitoring and the like: kept out of every statistic and the review queue
                rep.ignored_ip_hits[net] += 1
                d = ignored[_day(hit)]
                d[0] += 1
                d[1].add(hit.ip)
                continue
            st = stats.get(hit.ua)
            if st is None:
                st = stats[hit.ua] = UAStat()
            st.hits += 1
            if len(st.ips) < MAX_IPS_PER_UA:
                st.ips.add(hit.ip)
            if len(st.paths) < 5 and hit.path not in st.paths:
                st.paths.append(hit.path)
            if hit.ts:
                t = hit.ts.isoformat()
                st.first = t if st.first is None or t < st.first else st.first
                st.last = t if st.last is None or t > st.last else st.last
            cdn = clf.cdn(hit.ip) if hit.method else None  # no request line: nothing for realip to rewrite
            if cdn:
                origin = clf.cdn_origin(hit.ip)
                if origin:
                    rep.cdn_origin_hits[origin] += 1
                else:
                    rep.cdn_hits[cdn] += 1
            ua_status = clf.classify_ua(hit.ua).status
            if ua_status == "browser":
                beh.add(_day(hit), hit.ip, hit.path, hit.status, hit.ua)
            cells[(hit.ua, hit.ip if ua_status == "claimed" else "", _day(hit))] += 1
        store.mark_ingested(key, path, n)
        rep.files.append((path, f"{n} lines, {bad} unparsed"))
        rep.lines += n
        rep.unparsed += bad

    if use_dns:  # resolve every DNS question of this run in parallel before classifying
        jobs = []
        for ua, ip, _ in cells:
            if ip:
                suffixes = clf.rdns_needed(clf.match_ua(ua), ip)
                if suffixes:
                    jobs.append((ip, suffixes))
        unknown_uas = [ua for ua in stats if clf.classify_ua(ua).status == "unknown-bot"]
        unknown_uas.sort(key=lambda ua: -stats[ua].hits)
        for ua in unknown_uas[:rdns_top]:
            jobs += [(ip, None) for ip in sorted(stats[ua].ips)[:3]]
        clf.dns.prefetch(jobs)
        store.commit()

    traffic: dict = defaultdict(lambda: [0, set()])
    for (ua, ip, day), n in cells.items():
        v = clf.classify_ua(ua)
        if v.status == "claimed":
            v = clf.verify(v.bot, ip)
        ips = {ip} if ip else stats[ua].ips
        rep.status_hits[v.status] += n
        rep.status_ips[v.status] |= ips
        if v.bot is not None:
            b = v.bot
            s = rep.bots.get(b["name"])
            if s is None:
                s = rep.bots[b["name"]] = BotSummary(b["name"], b["operator"], b["operator_type"], b["category"],
                                                    b["verify_method"])
            s.hits += n
            s.ips |= ips
            s.status[v.status] += n
        if v.status == "impersonator":
            prev = rep.impersonators.get((v.bot["name"], ip), [0, v.detail])
            rep.impersonators[(v.bot["name"], ip)] = [prev[0] + n, v.detail]
        elif v.status == "unknown-bot":
            rep.unknown[ua] += n
        elif v.status == "other":
            rep.other[ua] += n
        subject = v.bot["name"] if v.bot is not None else f"({v.status})"
        t = traffic[(day, subject, v.status)]
        t[0] += n
        t[1] |= ips

    for day, (hits, ips) in ignored.items():
        rep.status_hits["ignored"] += hits
        rep.status_ips["ignored"] |= ips
        traffic[(day, IGNORED_IP_SUBJECT, "ignored")] = [hits, ips]

    for (day, subject, status), (hits, ips) in traffic.items():
        store.add_traffic(day, subject, status, hits, len(ips))

    for (day, ip), d in beh.days.items():
        res = store.add_behaviour(day, ip, d, beh.cfg)
        if res and res[1]:
            row = store.db.execute("SELECT * FROM ip_behaviour WHERE day = ? AND ip = ?", (day, ip)).fetchone()
            rep.behaviour.append(behaviour_row(row))
    rep.behaviour.sort(key=lambda r: (-("scanner" in r["verdicts"]), -(r["probe"] + r["login"]), -r["hits"]))

    for i, (ua, hits) in enumerate(rep.unknown.most_common()):
        st = stats[ua]
        res = store.queue_unknown(ua, hits, st.ips, st.paths, st.first, st.last, truncate=truncate)
        rep.queue[res] += 1
        if use_dns and i < rdns_top and res in ("new", "updated"):
            item = store.db.execute("SELECT id FROM review_queue WHERE ua = ?", (ua,)).fetchone()
            ptrs = {}
            for ip in sorted(st.ips)[:3]:
                label = truncate_ip(ip) if truncate else ip
                try:
                    ptrs[label] = clf.dns.ptr(ip)
                except DnsInconclusive:
                    ptrs[label] = None
            store.set_queue_rdns(item["id"], ptrs)
    store.commit()
    return rep


def behaviour_row(row) -> dict:
    return {"day": row["day"], "ip": row["ip"], "hits": row["hits"], "probe": row["probe"], "login": row["login"],
            "notfound": row["notfound"], "uas": row["uas"], "signals": row["signals"].split(","),
            "verdicts": row["verdicts"].split(","), "paths": json.loads(row["paths"])}
