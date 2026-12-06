"""IP behaviour: what an address does, for traffic whose User-Agent looks like a normal browser.

The registry decides who a request claims to be. Scanners that send a browser UA claim nothing, so
they are found by what they ask for instead: probe paths no visitor requests, password guessing,
mostly-404 answers and very high daily volume. Counts are kept per address per day.

Verdicts
  scanner  probe paths, login guessing, or mostly 404s together with another signal.
           Server rules deny such addresses on sensitive paths only, never the whole site.
  heavy    very high daily volume. Server rules rate limit it (nginx; Apache logs only).
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from urllib.parse import unquote

THRESHOLDS = ("probe_hits", "login_hits", "notfound_min", "notfound_ratio", "many_uas", "daily_hits")
MAX_PATHS = 5
_SLASHES = re.compile(r"/{2,}")


class BehaviourError(ValueError):
    pass


@dataclass
class BehaviourConfig:
    probe: list
    login: list
    probe_hits: int = 2
    login_hits: int = 20
    notfound_min: int = 20
    notfound_ratio: float = 0.5
    many_uas: int = 5
    daily_hits: int = 1000
    probe_re: re.Pattern = field(init=False, repr=False)
    login_re: re.Pattern = field(init=False, repr=False)

    def __post_init__(self):
        for kind in ("probe", "login"):
            for p in getattr(self, kind):
                try:
                    re.compile(p)
                except re.error as e:
                    raise BehaviourError(f"paths.{kind}: bad pattern {p!r}: {e}") from None
        self.probe_re = re.compile("|".join(f"(?:{p})" for p in self.probe) or r"(?!)", re.I)
        self.login_re = re.compile("|".join(f"(?:{p})" for p in self.login) or r"(?!)", re.I)

    @property
    def sensitive(self) -> list[str]:
        """Patterns that server rules close to scanner addresses."""
        return list(self.probe) + list(self.login)

    def keep(self, hits: int, probe: int, login: int, notfound: int) -> bool:
        """Worth storing: could reach a threshold once more logs of the same day arrive."""
        return bool(probe or login or notfound >= self.notfound_min // 2 or hits >= self.daily_hits // 5)

    def evaluate(self, hits: int, probe: int, login: int, notfound: int, uas: int) -> tuple[list, list]:
        """(signals, verdicts) for one address on one day."""
        sig = []
        if probe >= self.probe_hits:
            sig.append("probe")
        if login >= self.login_hits:
            sig.append("login")
        if hits >= self.notfound_min and notfound / hits >= self.notfound_ratio:
            sig.append("notfound")
        if uas >= self.many_uas:
            sig.append("many-uas")
        if hits >= self.daily_hits:
            sig.append("heavy")
        verdicts = []
        if "probe" in sig or "login" in sig or ("notfound" in sig and (probe or login or "many-uas" in sig)):
            verdicts.append("scanner")
        if "heavy" in sig:
            verdicts.append("heavy")
        return sig, verdicts


def parse_behaviour(data: dict) -> BehaviourConfig:
    paths = data.get("paths", {})
    th = data.get("thresholds", {})
    unknown = set(th) - set(THRESHOLDS)
    if unknown:
        raise BehaviourError(f"thresholds: unknown key(s) {', '.join(sorted(unknown))}")
    kw = {}
    for k, v in th.items():
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0:
            raise BehaviourError(f"thresholds.{k}: expected a non-negative number, got {v!r}")
        kw[k] = float(v) if k == "notfound_ratio" else int(v)
    return BehaviourConfig(probe=list(paths.get("probe", [])), login=list(paths.get("login", [])), **kw)


def load_behaviour(path: str | None = None) -> BehaviourConfig:
    if path:
        with open(path, "rb") as f:
            return parse_behaviour(tomllib.load(f))
    return parse_behaviour(tomllib.loads(resources.files("botreg").joinpath("data/behaviour.toml").read_text()))


def norm_path(path: str) -> str:
    """Request target as nginx's $uri sees it: no query, merged slashes, decoded escapes."""
    p = path.split("?", 1)[0].split("#", 1)[0]
    if "%" in p:
        p = unquote(p, errors="replace")
    return _SLASHES.sub("/", p)


@dataclass
class IPDay:
    hits: int = 0
    probe: int = 0
    login: int = 0
    notfound: int = 0
    uas: set = field(default_factory=set)
    paths: list = field(default_factory=list)


class Tracker:
    """Per (day, address) counters for one analyze run."""

    def __init__(self, cfg: BehaviourConfig):
        self.cfg = cfg
        self.days: dict[tuple[str, str], IPDay] = {}
        self._kind: dict[str, str | None] = {}

    def kind(self, path: str) -> str | None:
        k = self._kind.get(path, False)
        if k is False:
            p = norm_path(path)
            k = "probe" if self.cfg.probe_re.search(p) else "login" if self.cfg.login_re.search(p) else None
            if len(self._kind) < 200000:
                self._kind[path] = k
        return k

    def add(self, day: str, ip: str, path: str, status: int, ua: str) -> None:
        d = self.days.get((day, ip))
        if d is None:
            d = self.days[(day, ip)] = IPDay()
        d.hits += 1
        if status == 404:
            d.notfound += 1
        if len(d.uas) <= self.cfg.many_uas:
            d.uas.add(ua)
        k = self.kind(path)
        if k:
            setattr(d, k, getattr(d, k) + 1)
            p = path[:200]
            if len(d.paths) < MAX_PATHS and p not in d.paths:
                d.paths.append(p)
