"""Access log parsers: nginx/Apache combined (lenient) and Cloudflare Logpush JSON lines."""
from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import re
from dataclasses import dataclass
from typing import Iterator

_Q = r'"((?:[^"\\]|\\.)*)"'
# Accepts the standard combined format and common variants (e.g. unquoted request, quoted status).
COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'(?:' + _Q.replace("(", "(?P<req>", 1) + r'|(?P<req2>.*?))\s+'
    r'"?(?P<status>\d{3})"?\s+\S+'
    r'(?:\s+' + _Q.replace("(", "(?P<ref>", 1) + r'\s+' + _Q.replace("(", "(?P<ua>", 1) + r')?'
)
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
_CLF_TS = re.compile(r"(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?: ([+-])(\d{2})(\d{2}))?")
_ESC = re.compile(r"\\x([0-9a-fA-F]{2})|\\(.)")


@dataclass(slots=True)
class Hit:
    ip: str
    ts: dt.datetime | None
    method: str
    path: str
    status: int
    ua: str


def unescape(s: str) -> str:
    """Undo nginx \\xHH and Apache backslash escaping."""
    if "\\" not in s:
        return s
    return _ESC.sub(lambda m: chr(int(m.group(1), 16)) if m.group(1) else m.group(2), s)


def parse_clf_time(s: str) -> dt.datetime | None:
    m = _CLF_TS.match(s)
    if not m or m.group(2) not in _MONTHS:
        return None
    d, mon, y, hh, mm, ss, sign, oh, om = m.groups()
    tz = dt.timezone.utc
    if sign:
        off = dt.timedelta(hours=int(oh), minutes=int(om))
        tz = dt.timezone(off if sign == "+" else -off)
    return dt.datetime(int(y), _MONTHS[mon], int(d), int(hh), int(mm), int(ss), tzinfo=tz)


def _split_request(req: str) -> tuple[str, str]:
    parts = req.split(" ")
    if len(parts) >= 2:
        return parts[0], parts[1]
    return "", req


def parse_combined(line: str) -> Hit | None:
    m = COMBINED.match(line)
    if not m:
        return None
    req = m.group("req") if m.group("req") is not None else (m.group("req2") or "")
    method, path = _split_request(unescape(req))
    ua = unescape(m.group("ua") or "")
    return Hit(m.group("ip"), parse_clf_time(m.group("ts")), method, path, int(m.group("status")),
               "" if ua == "-" else ua)


def _cf_time(v) -> dt.datetime | None:
    if v is None:
        return None
    if isinstance(v, (int, float)):  # unix seconds, ms or ns
        while v > 1e11:
            v /= 1000
        return dt.datetime.fromtimestamp(v, dt.timezone.utc)
    try:
        return dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_cloudflare(line: str) -> Hit | None:
    try:
        o = json.loads(line)
    except json.JSONDecodeError:
        return None
    ip = o.get("ClientIP")
    if not ip:
        return None
    return Hit(
        ip,
        _cf_time(o.get("EdgeStartTimestamp")),
        o.get("ClientRequestMethod", ""),
        o.get("ClientRequestURI") or o.get("ClientRequestPath") or "",
        int(o.get("EdgeResponseStatus") or 0),
        o.get("ClientRequestUserAgent") or "",
    )


PARSERS = {"combined": parse_combined, "cloudflare": parse_cloudflare}


def open_log(path: str):
    if path == "-":
        import sys
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def detect_format(first_line: str) -> str:
    return "cloudflare" if first_line.lstrip().startswith("{") else "combined"


def iter_hits(path: str, fmt: str = "auto") -> Iterator[Hit | None]:
    """Yields a Hit per parsed line and None per unparseable non-empty line."""
    with open_log(path) as f:
        parser = None if fmt == "auto" else PARSERS[fmt]
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            if parser is None:
                parser = PARSERS[detect_format(line)]
            yield parser(line)


def ingest_key(path: str) -> str:
    """Identity of a log file for skip-if-already-analysed (path, inode, size, mtime)."""
    if path == "-":
        return f"stdin:{dt.datetime.now().isoformat()}"
    st = os.stat(path)
    return f"{os.path.abspath(path)}|{st.st_ino}|{st.st_size}|{int(st.st_mtime)}"
