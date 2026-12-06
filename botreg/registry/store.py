"""SQLite-backed bot registry and analysis state."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import sqlite3
from importlib import resources
from pathlib import Path

from ..util import norm_ip, now_iso, slugify, truncate_ip

# Values a lower-priority source may overwrite when it only "fills" a field.
EMPTY = (None, "", "other", "unknown", "none", "ai-crawler")
BOT_FIELDS = (
    "operator", "operator_type", "category", "description", "url", "robots_token",
    "verify_method", "verify_ref", "cf_verified", "examples",
)
SAMPLE_IPS = 10
SAMPLE_PATHS = 10


def literal_regex(literal: str) -> str:
    """Regex for a literal token, case-insensitive at the call site, bounded where it starts or
    ends with a letter or digit, so "nbot" does not match inside "Amazonbot"."""
    rx = re.escape(literal)
    if literal[:1].isalnum():
        rx = "(?<![A-Za-z0-9])" + rx
    if literal[-1:].isalnum():
        rx += "(?![A-Za-z0-9])"
    return rx


class CompiledPattern:
    __slots__ = ("bot_id", "pattern", "kind", "rx")

    def __init__(self, bot_id: int, pattern: str, kind: str):
        self.bot_id, self.pattern, self.kind = bot_id, pattern, kind
        self.rx = re.compile(literal_regex(pattern), re.I) if kind == "literal" else re.compile(pattern)


def _norm(fields: dict) -> dict:
    out = {}
    for k, v in fields.items():
        if k not in BOT_FIELDS:
            raise ValueError(f"unknown bot field: {k}")
        if v is None:
            continue
        if k == "examples" and not isinstance(v, str):
            v = json.dumps(list(v)[:3], ensure_ascii=False)
        out[k] = v
    return out


class Store:
    def __init__(self, path: str | Path):
        path = str(path)
        if path != ":memory:":
            p = Path(path).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            path = str(p)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(resources.files("botreg.registry").joinpath("schema.sql").read_text())
        self._patterns: list[CompiledPattern] | None = None

    # -- lifecycle -------------------------------------------------------
    def commit(self) -> None:
        self.db.commit()

    def close(self) -> None:
        self.db.commit()
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- bots ------------------------------------------------------------
    def get_bot(self, bot_id: int):
        return self.db.execute("SELECT * FROM bots WHERE id = ?", (bot_id,)).fetchone()

    def bot_by_name(self, name: str):
        return self.db.execute("SELECT * FROM bots WHERE name = ? COLLATE NOCASE", (name,)).fetchone()

    def all_bots(self):
        return self.db.execute("SELECT * FROM bots ORDER BY name COLLATE NOCASE").fetchall()

    def find_bot(self, name: str, fuzzy: bool = False):
        """Exact name match; with fuzzy, also a bot whose pattern matches `name` from its start up to
        a word boundary and covers most of it ("Brightbot 1.0" -> Brightbot, but not "Codex" -> Code)."""
        row = self.bot_by_name(name)
        if row is not None or not fuzzy:
            return row
        best, best_len = None, 0
        for p in self.compiled_patterns():
            if len(p.pattern) < 4:
                continue
            m = p.rx.search(name)
            if (m and m.start() == 0 and (m.end() == len(name) or not name[m.end()].isalnum())
                    and m.end() >= 0.6 * len(name) and len(p.pattern) > best_len):
                best, best_len = p.bot_id, len(p.pattern)
        return self.get_bot(best) if best is not None else None

    def _unique_slug(self, name: str) -> str:
        base = slugify(name)
        slug, i = base, 2
        while self.db.execute("SELECT 1 FROM bots WHERE slug = ?", (slug,)).fetchone():
            slug, i = f"{base}-{i}", i + 1
        return slug

    def create_bot(self, name: str, origin: str, **fields) -> int:
        fields = _norm(fields)
        cols = ["name", "slug", "origin", "locked", "updated_at", *fields]
        vals = [name, self._unique_slug(name), origin, 1 if origin == "manual" else 0, now_iso(), *fields.values()]
        cur = self.db.execute(
            f"INSERT INTO bots ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})", vals
        )
        return cur.lastrowid

    def update_bot(self, bot_id: int, origin: str, set_: dict | None = None, fill: dict | None = None) -> bool:
        """`set_` overwrites (unless the row is locked by a manual decision); `fill` only fills empty fields."""
        row = self.get_bot(bot_id)
        set_, fill = _norm(set_ or {}), _norm(fill or {})
        updates = {}
        if not row["locked"] or origin == "manual":
            updates.update({k: v for k, v in set_.items() if row[k] != v})
        for k, v in fill.items():
            if k not in updates and v not in EMPTY and row[k] in EMPTY and row[k] != v:
                updates[k] = v
        if not updates:
            return False
        updates["updated_at"] = now_iso()
        if origin == "manual":
            updates["locked"] = 1
        self.db.execute(
            f"UPDATE bots SET {', '.join(f'{k} = ?' for k in updates)} WHERE id = ?",
            [*updates.values(), bot_id],
        )
        return True

    def merge_bot(self, name: str, origin: str, set_: dict | None = None, fill: dict | None = None,
                  fuzzy: bool = False) -> tuple[int, bool]:
        """Find-or-create. Returns (bot_id, created)."""
        row = self.find_bot(name, fuzzy=fuzzy)
        if row is None:
            return self.create_bot(name, origin, **{**(fill or {}), **(set_ or {})}), True
        self.update_bot(row["id"], origin, set_, fill)
        return row["id"], False

    # -- patterns --------------------------------------------------------
    def add_pattern(self, bot_id: int, pattern: str, kind: str, source: str) -> bool:
        if kind == "regex":
            re.compile(pattern)  # raises re.error for patterns Python cannot compile
        cur = self.db.execute(
            "INSERT OR IGNORE INTO patterns (bot_id, pattern, kind, source) VALUES (?, ?, ?, ?)",
            (bot_id, pattern, kind, source),
        )
        if cur.rowcount:
            self._patterns = None
            return True
        return False

    def patterns_for(self, bot_id: int):
        return self.db.execute(
            "SELECT pattern, kind, source FROM patterns WHERE bot_id = ? ORDER BY length(pattern) DESC", (bot_id,)
        ).fetchall()

    def compiled_patterns(self) -> list[CompiledPattern]:
        if self._patterns is None:
            out = []
            for r in self.db.execute("SELECT bot_id, pattern, kind FROM patterns"):
                try:
                    out.append(CompiledPattern(r[0], r[1], r[2]))
                except re.error:
                    continue
            self._patterns = out
        return self._patterns

    # -- verifiers and IP ranges ----------------------------------------
    def upsert_verifier(self, grp: str, operator: str | None, operator_type: str | None,
                        rdns: list[str], ip_urls: list[str], note: str | None) -> None:
        self.db.execute(
            """INSERT INTO verifiers (grp, operator, operator_type, rdns, ip_urls, note) VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(grp) DO UPDATE SET operator = excluded.operator, operator_type = excluded.operator_type,
               rdns = excluded.rdns, ip_urls = excluded.ip_urls, note = excluded.note""",
            (grp, operator, operator_type, json.dumps(rdns), json.dumps(ip_urls), note),
        )

    def verifiers(self):
        return self.db.execute("SELECT * FROM verifiers ORDER BY grp").fetchall()

    def replace_ranges(self, grp: str, source_url: str, cidrs: list[str]) -> None:
        ts = now_iso()
        self.db.execute("DELETE FROM ip_ranges WHERE grp = ? AND source_url = ?", (grp, source_url))
        self.db.executemany(
            "INSERT OR IGNORE INTO ip_ranges (grp, cidr, source_url, fetched_at) VALUES (?, ?, ?, ?)",
            [(grp, c, source_url, ts) for c in cidrs],
        )

    def ip_ranges(self, grp: str | None = None):
        if grp:
            return self.db.execute("SELECT DISTINCT grp, cidr FROM ip_ranges WHERE grp = ? ORDER BY cidr", (grp,)).fetchall()
        return self.db.execute("SELECT DISTINCT grp, cidr FROM ip_ranges ORDER BY grp, cidr").fetchall()

    def groups_with_ranges(self) -> set[str]:
        return {r[0] for r in self.db.execute("SELECT DISTINCT grp FROM ip_ranges")}

    # -- sources ---------------------------------------------------------
    def source(self, name: str):
        return self.db.execute("SELECT * FROM sources WHERE name = ?", (name,)).fetchone()

    def record_source(self, name: str, url: str, license: str, status: str, items: int | None,
                      etag: str | None) -> None:
        self.db.execute(
            """INSERT INTO sources (name, url, license, fetched_at, status, items, etag) VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(name) DO UPDATE SET url = excluded.url, license = excluded.license,
               fetched_at = excluded.fetched_at, status = excluded.status,
               items = COALESCE(excluded.items, sources.items), etag = COALESCE(excluded.etag, sources.etag)""",
            (name, url, license, now_iso(), status, items, etag),
        )

    def sources(self):
        return self.db.execute("SELECT * FROM sources ORDER BY name").fetchall()

    # -- overrides -------------------------------------------------------
    def ua_overrides(self) -> dict[str, str]:
        return {r["ua"]: r["verdict"] for r in self.db.execute("SELECT ua, verdict FROM ua_overrides")}

    def set_override(self, ua: str, verdict: str) -> None:
        self.db.execute(
            "INSERT INTO ua_overrides (ua, verdict, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(ua) DO UPDATE SET verdict = excluded.verdict, updated_at = excluded.updated_at",
            (ua, verdict, now_iso()),
        )

    def ip_ignores(self):
        return self.db.execute("SELECT cidr, note, updated_at FROM ip_ignores ORDER BY cidr").fetchall()

    def add_ip_ignore(self, cidr: str, note: str | None = None) -> str:
        """Store an address or network (normalised, host bits cleared). Returns the stored CIDR."""
        net = str(ipaddress.ip_network(cidr.strip(), strict=False))
        self.db.execute(
            "INSERT INTO ip_ignores (cidr, note, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(cidr) DO UPDATE SET note = COALESCE(excluded.note, ip_ignores.note), "
            "updated_at = excluded.updated_at",
            (net, note, now_iso()),
        )
        return net

    def remove_ip_ignore(self, cidr: str) -> bool:
        net = str(ipaddress.ip_network(cidr.strip(), strict=False))
        return self.db.execute("DELETE FROM ip_ignores WHERE cidr = ?", (net,)).rowcount > 0

    # -- review queue ----------------------------------------------------
    def queue_unknown(self, ua: str, hits: int, ips: set[str], paths: list[str], first: str | None,
                      last: str | None, truncate: bool = False) -> str:
        """Add or update a pending unknown UA. Returns 'new', 'updated' or 'decided'."""
        row = self.db.execute("SELECT * FROM review_queue WHERE ua = ?", (ua,)).fetchone()
        new_ips = sorted(truncate_ip(i) for i in ips) if truncate else sorted(ips)
        if row is None:
            self.db.execute(
                """INSERT INTO review_queue (ua, first_seen, last_seen, hits, ip_count, sample_ips, sample_paths, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (ua, first, last, hits, len(ips), json.dumps(new_ips[:SAMPLE_IPS]),
                 json.dumps(paths[:SAMPLE_PATHS], ensure_ascii=False), now_iso()),
            )
            return "new"
        if row["status"] != "pending":
            return "decided"
        sample = list(dict.fromkeys(json.loads(row["sample_ips"]) + new_ips))[:SAMPLE_IPS]
        spaths = list(dict.fromkeys(json.loads(row["sample_paths"]) + paths))[:SAMPLE_PATHS]
        self.db.execute(
            """UPDATE review_queue SET first_seen = MIN(COALESCE(first_seen, ?), COALESCE(?, first_seen)),
               last_seen = MAX(COALESCE(last_seen, ?), COALESCE(?, last_seen)), hits = hits + ?,
               ip_count = MAX(ip_count, ?), sample_ips = ?, sample_paths = ?, updated_at = ? WHERE id = ?""",
            (first, first, last, last, hits, len(ips), json.dumps(sample),
             json.dumps(spaths, ensure_ascii=False), now_iso(), row["id"]),
        )
        return "updated"

    def set_queue_rdns(self, qid: int, rdns: dict[str, str | None]) -> None:
        self.db.execute("UPDATE review_queue SET rdns = ? WHERE id = ?", (json.dumps(rdns), qid))

    def queue(self, status: str | None = "pending", limit: int | None = None):
        sql = "SELECT * FROM review_queue"
        args: list = []
        if status:
            sql += " WHERE status = ?"
            args.append(status)
        sql += " ORDER BY hits DESC, id"
        if limit:
            sql += " LIMIT ?"
            args.append(limit)
        return self.db.execute(sql, args).fetchall()

    def queue_item(self, qid: int):
        return self.db.execute("SELECT * FROM review_queue WHERE id = ?", (qid,)).fetchone()

    def decide(self, qid: int, status: str, bot_id: int | None = None, note: str | None = None) -> None:
        self.db.execute(
            "UPDATE review_queue SET status = ?, bot_id = ?, note = COALESCE(?, note), updated_at = ? WHERE id = ?",
            (status, bot_id, note, now_iso(), qid),
        )

    # -- traffic history -------------------------------------------------
    def add_traffic(self, day: str, subject: str, status: str, hits: int, ips: int) -> None:
        self.db.execute(
            """INSERT INTO traffic (day, subject, status, hits, ips) VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(day, subject, status) DO UPDATE SET hits = hits + excluded.hits,
               ips = MAX(ips, excluded.ips)""",
            (day, subject, status, hits, ips),
        )

    def traffic(self, since: str | None = None, subject: str | None = None):
        sql, args = "SELECT * FROM traffic WHERE 1 = 1", []
        if since:
            sql += " AND day >= ?"
            args.append(since)
        if subject:
            sql += " AND subject = ? COLLATE NOCASE"
            args.append(subject)
        return self.db.execute(sql + " ORDER BY day, hits DESC", args).fetchall()

    # -- IP behaviour ----------------------------------------------------
    def add_behaviour(self, day: str, ip: str, d, cfg) -> tuple[list, list] | None:
        """Accumulate one address-day of counters (an IPDay) and re-evaluate it with cfg. Returns
        (signals, verdicts), or None when the counters are not worth storing."""
        row = self.db.execute("SELECT * FROM ip_behaviour WHERE day = ? AND ip = ?", (day, ip)).fetchone()
        if row is None and not cfg.keep(d.hits, d.probe, d.login, d.notfound):
            return None
        hits, probe, login, nf, uas = d.hits, d.probe, d.login, d.notfound, len(d.uas)
        paths = list(d.paths)
        if row is not None:
            hits += row["hits"]
            probe += row["probe"]
            login += row["login"]
            nf += row["notfound"]
            uas = max(uas, row["uas"])
            paths = list(dict.fromkeys(json.loads(row["paths"]) + paths))[:SAMPLE_PATHS]
        sig, verdicts = cfg.evaluate(hits, probe, login, nf, uas)
        self.db.execute(
            """INSERT OR REPLACE INTO ip_behaviour
               (day, ip, hits, probe, login, notfound, uas, paths, signals, verdicts, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (day, ip, hits, probe, login, nf, uas, json.dumps(paths, ensure_ascii=False), ",".join(sig),
             ",".join(verdicts), now_iso()),
        )
        return sig, verdicts

    def behaviour(self, since: str | None = None, flagged: bool = True):
        sql, args = "SELECT * FROM ip_behaviour WHERE 1 = 1", []
        if since:
            sql += " AND day >= ? AND day != 'unknown'"
            args.append(since)
        if flagged:
            sql += " AND verdicts != ''"
        return self.db.execute(sql + " ORDER BY day, hits DESC", args).fetchall()

    def behaviour_window(self, days: int) -> tuple[str | None, dict[str, set]]:
        """Addresses flagged in the last `days` days that have data, counted back from the newest such
        day (not from today, so a pause in log delivery does not empty the rules). Addresses now on the
        ignore list are left out. Returns (first day, {ip: {verdict, ...}})."""
        last = self.db.execute("SELECT MAX(day) FROM ip_behaviour WHERE day != 'unknown'").fetchone()[0]
        if last is None or days <= 0:
            return None, {}
        since = (dt.date.fromisoformat(last) - dt.timedelta(days=days - 1)).isoformat()
        nets = [ipaddress.ip_network(r["cidr"]) for r in self.ip_ignores()]
        out: dict[str, set] = {}
        for r in self.behaviour(since):
            n = norm_ip(r["ip"])
            if n is None:
                continue
            a = ipaddress.ip_address(n)
            if any(a.version == net.version and a in net for net in nets):
                continue
            out.setdefault(n, set()).update(r["verdicts"].split(","))
        return since, out

    # -- ingestion bookkeeping ------------------------------------------
    def is_ingested(self, key: str) -> bool:
        return self.db.execute("SELECT 1 FROM ingested WHERE key = ?", (key,)).fetchone() is not None

    def mark_ingested(self, key: str, path: str, lines: int) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO ingested (key, path, lines, ingested_at) VALUES (?, ?, ?, ?)",
            (key, path, lines, now_iso()),
        )

    # -- DNS cache -------------------------------------------------------
    def cached_ptr(self, ip: str, ttl_days: int = 7) -> str | None:
        """Returns the cached PTR ('' means 'no PTR record'), or None when absent or stale."""
        row = self.db.execute("SELECT ptr, checked_at FROM dns_cache WHERE ip = ?", (ip,)).fetchone()
        if row is None:
            return None
        age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(row["checked_at"])
        return row["ptr"] if age.days < ttl_days else None

    def cache_ptr(self, ip: str, ptr: str) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO dns_cache (ip, ptr, checked_at) VALUES (?, ?, ?)", (ip, ptr, now_iso())
        )
