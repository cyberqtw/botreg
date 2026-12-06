"""monperrus/crawler-user-agents: the base UA pattern database (MIT)."""
from __future__ import annotations

import json
import re

from ..util import http_get

NAME = "crawler-user-agents"
URL = "https://raw.githubusercontent.com/monperrus/crawler-user-agents/master/crawler-user-agents.json"
LICENSE = "MIT (c) Martin Monperrus and contributors"

# When an entry has several tags, the first one in this list becomes the category.
CATEGORY_PRIORITY = [
    "ai-crawler", "search-engine", "archiver", "academic", "feed-reader", "social-preview",
    "advertising", "seo", "monitoring", "scanner", "browser-automation", "http-library",
]
TOOL_TAGS = {"http-library", "browser-automation"}
_TRAILING = re.compile(r"[\s/;:,+\[\]({]+$")


def pick_category(tags: list[str]) -> str:
    for c in CATEGORY_PRIORITY:
        if c in tags:
            return c
    return "other"


def derive_name(entry: dict) -> str:
    """Human name for a pattern: the text the regex matches in its first example UA."""
    pat = entry["pattern"]
    name = None
    try:
        rx = re.compile(pat)
    except re.error:
        rx = None
    if rx is not None:
        for inst in entry.get("instances", [])[:5]:
            m = rx.search(inst)
            if m and m.group(0).strip():
                name = m.group(0)
                break
    if name is None:
        name = re.sub(r"\\(.)", r"\1", pat).strip("^$")
    name = _TRAILING.sub("", name.strip()).strip()
    if name.endswith(")") and name.count(")") > name.count("("):
        name = name[:-1]
    return name or pat


def load(store, data: list[dict]) -> int:
    n = 0
    for e in data:
        pat = e.get("pattern")
        if not pat:
            continue
        try:
            re.compile(pat)
        except re.error:
            continue
        tags = e.get("tags") or []
        fill = {
            "description": e.get("description"),
            "url": e.get("url"),
            "category": pick_category(tags),
            "operator_type": "tool" if TOOL_TAGS & set(tags) else None,
            "examples": e.get("instances") or None,
        }
        for v in e.get("verification") or []:
            if v.get("type") == "web-bot-auth" and v.get("directory"):
                fill["verify_method"] = "web_bot_auth"
                fill["verify_ref"] = v["directory"]
        name = derive_name(e)
        if re.fullmatch(r"[A-Za-z0-9._-]+", name):
            fill["robots_token"] = name
        bot_id, _ = store.merge_bot(name, "cua", fill=fill)
        store.add_pattern(bot_id, pat, "regex", NAME)
        n += 1
    return n


def sync(store, force: bool = False) -> str:
    prev = store.source(NAME)
    res = http_get(URL, etag=None if force or prev is None else prev["etag"])
    if res.status == 304:
        store.record_source(NAME, URL, LICENSE, "not modified", None, res.etag)
        return "not modified"
    n = load(store, json.loads(res.body))
    store.record_source(NAME, URL, LICENSE, "ok", n, res.etag)
    return f"{n} patterns"
