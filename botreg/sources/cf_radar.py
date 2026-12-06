"""Cloudflare Radar bots directory.

Radar API data is licensed CC BY-NC 4.0. botreg never ships it: each user fetches it at run
time with their own API token and it stays in their local database. Commercial deployments
must check whether that licence fits their use.
"""
from __future__ import annotations

import json

from ..util import http_get

NAME = "cloudflare-radar"
URL = "https://api.cloudflare.com/client/v4/radar/bots"
LICENSE = "CC BY-NC 4.0 (Cloudflare Radar). Not redistributed by botreg."
PAGE = 500

CATEGORY_MAP = {
    "AI_CRAWLER": "ai-crawler",
    "AI_ASSISTANT": "ai-assistant",
    "AI_SEARCH": "ai-search",
    "SEARCH_ENGINE_CRAWLER": "search-engine",
    "SEARCH_ENGINE_OPTIMIZATION": "seo",
    "MONITORING_AND_ANALYTICS": "monitoring",
    "ADVERTISING_AND_MARKETING": "advertising",
    "PAGE_PREVIEW": "social-preview",
    "FEED_FETCHER": "feed-reader",
    "ARCHIVER": "archiver",
    "ACADEMIC_RESEARCH": "academic",
    "SECURITY": "scanner",
}


def category_for(bot: dict) -> str:
    for c in (bot.get("categories") or []) + [bot.get("category") or ""]:
        if c in CATEGORY_MAP:
            return CATEGORY_MAP[c]
    return "other"


def load(store, bots: list[dict]) -> int:
    n = 0
    for b in bots:
        name = b.get("name")
        if not name:
            continue
        op_type = "company" if b.get("accessLevel") == "DIRECT" else None
        row = store.find_bot(name, fuzzy=True)
        if row is None:  # display names differ ("Moz dotbot"); the UA token usually matches a known bot
            for p in b.get("userAgentPatterns") or []:
                token = (p or "").strip().rstrip("/")
                if len(token) >= 4:
                    row = store.find_bot(token, fuzzy=True)
                    if row is not None:
                        break
        fill = {"operator": b.get("operator"), "description": b.get("description"),
                "category": category_for(b), "operator_type": op_type}
        if row is None:
            bot_id = store.create_bot(name, "cf-radar", cf_verified=1, **fill)
        else:
            bot_id = row["id"]
            store.update_bot(bot_id, "cf-radar", set_={"cf_verified": 1}, fill=fill)
        for p in b.get("userAgentPatterns") or []:
            if p and len(p) >= 3:
                store.add_pattern(bot_id, p, "literal", NAME)
        n += 1
    return n


def fetch_all(token: str) -> list[dict]:
    bots, offset = [], 0
    while True:
        res = http_get(f"{URL}?format=JSON&limit={PAGE}&offset={offset}",
                       headers={"Authorization": f"Bearer {token}"})
        data = json.loads(res.body)
        if not data.get("success"):
            raise RuntimeError(f"Radar API error: {data.get('errors')}")
        page = data["result"]["bots"]
        bots.extend(page)
        if len(page) < PAGE:
            return bots
        offset += PAGE


def sync(store, token: str) -> str:
    n = load(store, fetch_all(token))
    store.record_source(NAME, URL, LICENSE, "ok", n, None)
    return f"{n} verified bots (CC BY-NC 4.0, kept local)"
