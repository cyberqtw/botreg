"""Small shared helpers: HTTP fetch, time, slugs, IP normalisation."""
from __future__ import annotations

import datetime as dt
import ipaddress
import re
import urllib.error
import urllib.request
from typing import NamedTuple

from . import __version__

USER_AGENT = f"botreg/{__version__}"
MAX_BYTES = 32 * 1024 * 1024


class FetchResult(NamedTuple):
    status: int
    body: bytes | None
    etag: str | None


def http_get(url: str, headers: dict | None = None, etag: str | None = None, timeout: float = 30) -> FetchResult:
    """GET a URL. Returns status 304 with body None when the ETag still matches."""
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-https source: {url}")
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    h.update(headers or {})
    if etag:
        h["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise ValueError(f"response from {url} exceeds {MAX_BYTES} bytes")
            return FetchResult(r.status, body, r.headers.get("ETag"))
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return FetchResult(304, None, etag)
        raise


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def slugify(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "bot"


def norm_ip(ip: str) -> str | None:
    """Canonical text form of an IP; IPv4-mapped IPv6 becomes IPv4. None if invalid."""
    try:
        a = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return str(a)


def truncate_ip(ip: str) -> str:
    """IPv4 to /24, IPv6 to /48. Used when the operator opts out of storing full addresses."""
    n = norm_ip(ip)
    if n is None:
        return ip
    a = ipaddress.ip_address(n)
    prefix = 24 if a.version == 4 else 48
    return str(ipaddress.ip_network(f"{n}/{prefix}", strict=False))
