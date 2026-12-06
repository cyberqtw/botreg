"""ai-robots-txt/ai.robots.txt: AI crawler names and robots.txt tokens (MIT)."""
from __future__ import annotations

import json
import re

from ..util import http_get

NAME = "ai.robots.txt"
URL = "https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json"
LICENSE = "MIT (c) ai.robots.txt contributors"

# Checked in order against the free-text "function" field.
FUNCTION_MAP = [
    (re.compile(r"search", re.I), "ai-search"),
    (re.compile(r"assistant", re.I), "ai-assistant"),
    (re.compile(r"agent", re.I), "ai-agent"),
    (re.compile(r"train|scrap|data provider|dataset|llm|data is sold", re.I), "ai-training"),
]
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_NOT_KNOWN = re.compile(r"^(not applicable|unclear|unknown)", re.I)


def category_for(function: str) -> str:
    for rx, cat in FUNCTION_MAP:
        if rx.search(function or ""):
            return cat
    return "ai-crawler"


def clean(text: str | None) -> str | None:
    if not text:
        return None
    text = _MD_LINK.sub(r"\1", text).strip().rstrip(".")
    return None if _NOT_KNOWN.match(text) else text


def load(store, data: dict) -> int:
    n = 0
    for name, meta in data.items():
        if name.startswith("__"):  # policy tokens such as __usage_ai-training, not crawlers
            continue
        cat = category_for(meta.get("function", ""))
        row = store.find_bot(name, fuzzy=True)
        fill = {"operator": clean(meta.get("operator")), "description": clean(meta.get("description"))}
        if row is None:
            bot_id = store.create_bot(name, "ai-robots", category=cat, robots_token=name, **fill)
        else:
            bot_id = row["id"]
            # ai.robots.txt is the authority for the robots.txt token spelling
            store.update_bot(bot_id, "ai-robots", set_={"robots_token": name}, fill={**fill, "category": cat})
        # "has_name_and_version" means the UA carries "Name/1.2"; matching "Name/" avoids generic
        # words such as "Code" matching unrelated user agents.
        store.add_pattern(bot_id, name + "/" if meta.get("has_name_and_version") else name, "literal", NAME)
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
    return f"{n} AI crawlers"
