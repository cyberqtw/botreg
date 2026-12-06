"""Curated verifiers (botreg/data/verifiers.toml) and operator-published IP range lists."""
from __future__ import annotations

import ipaddress
import json
import tomllib
from importlib import resources

from ..util import http_get

NAME = "official-ip-ranges"
LICENSE = "Published by each operator for verification"


CDN_PREFIX = "cdn:"
CDN_ORIGIN_PREFIX = "cdn-origin:"
ORIGIN_SOURCE = "verifiers.toml"


def _load(path: str | None) -> dict:
    if path:
        with open(path, "rb") as f:
            return tomllib.load(f)
    return tomllib.loads(resources.files("botreg.data").joinpath("verifiers.toml").read_text())


def load_cdns(path: str | None = None) -> list[dict]:
    return [c for c in _load(path).get("cdn", []) if c.get("group") and c.get("ranges")]


def parse_plain(text: str) -> list[str]:
    """One CIDR per line (Cloudflare's ips-v4 / ips-v6 format)."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            try:
                out.append(str(ipaddress.ip_network(line, strict=False)))
            except ValueError:
                pass
    return out


def load_verifiers(path: str | None = None) -> list[dict]:
    data = _load(path)
    out = []
    for v in data.get("verifier", []):
        if not v.get("group") or not v.get("bots"):
            raise ValueError(f"verifier entry needs 'group' and 'bots': {v}")
        out.append(v)
    return out


def parse_prefixes(data: dict) -> list[str]:
    out = []
    for p in data.get("prefixes", []):
        for key in ("ipv4Prefix", "ipv6Prefix"):
            if key in p:
                try:
                    out.append(str(ipaddress.ip_network(p[key], strict=False)))
                except ValueError:
                    pass
    return out


def parse_ranges(body: bytes | str) -> list[str]:
    """Operator range list: the common JSON format, or one CIDR per line (e.g. jetpack.com/ips-v4.txt)."""
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    try:
        data = json.loads(text)
    except ValueError:
        return parse_plain(text)
    return parse_prefixes(data) if isinstance(data, dict) else []


def method_for(v: dict) -> str:
    if v.get("ip_ranges"):
        return "ip_ranges"
    if v.get("rdns"):
        return "fcrdns"
    return "none"


def apply_verifier(store, v: dict) -> None:
    """Register the group and attach it to its bots (creating bots the sources do not know)."""
    grp = v["group"]
    store.upsert_verifier(grp, v.get("operator"), v.get("operator_type"), v.get("rdns", []),
                          v.get("ip_ranges", []), v.get("note"))
    fields = {
        "operator": v.get("operator"),
        "operator_type": v.get("operator_type"),
        "verify_method": method_for(v),
        "verify_ref": grp,
    }
    for name in v["bots"]:
        row = store.find_bot(name, fuzzy=True)
        if row is None:
            bot_id = store.create_bot(name, "verifier", category=v.get("category"), robots_token=name, **fields)
            # 'patterns' maps a bot name to a regex when the bare name would match too widely.
            rx = v.get("patterns", {}).get(name)
            store.add_pattern(bot_id, rx or name, "regex" if rx else "literal", "verifiers")
        else:
            store.update_bot(row["id"], "verifier", set_=fields, fill={"category": v.get("category")})


def apply_cdn_origins(store, cdns: list[dict]) -> int:
    """Store each CDN's origin_ranges (curated, no fetch) as group 'cdn-origin:<name>'."""
    total = 0
    for c in cdns:
        cidrs = [str(ipaddress.ip_network(r, strict=False)) for r in c.get("origin_ranges", [])]
        store.replace_ranges(CDN_ORIGIN_PREFIX + c["group"], ORIGIN_SOURCE, cidrs)
        total += len(cidrs)
    return total


def sync_cdns(store, cdns: list[dict]) -> tuple[int, list[str]]:
    errors, total = [], 0
    for c in cdns:
        for url in c["ranges"]:
            try:
                res = http_get(url, headers={"Accept": "text/plain"})
                cidrs = parse_plain(res.body.decode("utf-8", "replace"))
                if not cidrs:
                    raise ValueError("no prefixes in response")
                store.replace_ranges(CDN_PREFIX + c["group"], url, cidrs)
                total += len(cidrs)
            except Exception as e:
                errors.append(f"cdn {c['group']}: {url}: {e}")
    return total, errors


def sync(store, verifiers: list[dict], fetch: bool = True, cdns: list[dict] | None = None) -> tuple[str, list[str]]:
    errors, total = [], 0
    for v in verifiers:
        apply_verifier(store, v)
        if not fetch:
            continue
        for url in v.get("ip_ranges", []):
            try:
                res = http_get(url)
                cidrs = parse_ranges(res.body)
                if not cidrs:
                    raise ValueError("no prefixes in response")
                store.replace_ranges(v["group"], url, cidrs)
                total += len(cidrs)
            except Exception as e:  # keep the previous ranges for this URL
                errors.append(f"{v['group']}: {url}: {e}")
    cdn_total = 0
    if cdns:
        apply_cdn_origins(store, cdns)
    if fetch and cdns:
        cdn_total, cdn_err = sync_cdns(store, cdns)
        errors += cdn_err
    store.record_source(NAME, "verifiers.toml", LICENSE, "ok" if not errors else "partial", total + cdn_total, None)
    return f"{len(verifiers)} verifier groups, {total} prefixes, {cdn_total} CDN edge prefixes", errors
