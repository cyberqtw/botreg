"""Forward-confirmed reverse DNS (FCrDNS) with timeouts, parallel prefetch and a persistent PTR cache."""
from __future__ import annotations

import socket
import threading
from concurrent.futures import ThreadPoolExecutor

from ..util import norm_ip

PREFETCH_WORKERS = 8  # resolvers (and the zones behind them) throttle bursts; more is not faster


class DnsInconclusive(Exception):
    """Timeout or resolver failure: neither proof nor disproof of identity."""


def _suffix_ok(host: str, suffixes: list[str]) -> bool:
    return any(host == s or host.endswith("." + s) for s in suffixes)


class SystemResolver:
    def __init__(self, timeout: float = 3.0):
        self.timeout = timeout

    def _run(self, fn, *args):
        """Run a blocking resolver call with a hard timeout. Each call gets its own daemon thread:
        a timed-out lookup keeps running in the background, and in a shared pool it would hold a
        worker and make every later lookup queue behind it and time out too."""
        box: dict = {}

        def target():
            try:
                box["ok"] = fn(*args)
            except BaseException as e:  # handed to the caller below
                box["err"] = e

        t = threading.Thread(target=target, daemon=True, name="botreg-dns")
        t.start()
        t.join(self.timeout)
        if t.is_alive():
            raise DnsInconclusive("timeout")
        if "err" in box:
            raise box["err"]
        return box["ok"]

    def reverse(self, ip: str) -> str | None:
        """PTR name, or None when the address has no PTR record."""
        try:
            return self._run(socket.gethostbyaddr, ip)[0].rstrip(".").lower()
        except socket.herror:
            return None
        except (socket.gaierror, OSError) as e:
            raise DnsInconclusive(str(e)) from e

    def forward(self, host: str) -> set[str]:
        try:
            infos = self._run(socket.getaddrinfo, host, None)
        except socket.gaierror as e:
            if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)):
                return set()
            raise DnsInconclusive(str(e)) from e
        return {a for a in (norm_ip(i[4][0]) for i in infos) if a}


class DnsVerifier:
    def __init__(self, store=None, resolver=None, timeout: float = 3.0):
        self.store = store
        self.resolver = resolver or SystemResolver(timeout)
        self._ptr: dict[str, str] = {}        # ip -> PTR ('' = none)
        self._fwd: dict[str, set[str]] = {}   # host -> addresses
        self._bad: set[str] = set()           # inconclusive this run: do not wait on them twice

    def ptr(self, ip: str) -> str | None:
        """PTR name or None. Raises DnsInconclusive."""
        if ip in self._bad:
            raise DnsInconclusive("failed earlier in this run")
        if ip in self._ptr:
            return self._ptr[ip] or None
        cached = self.store.cached_ptr(ip) if self.store is not None else None
        if cached is None:
            try:
                host = self.resolver.reverse(ip)
            except DnsInconclusive:
                self._bad.add(ip)
                raise
            cached = host or ""
            if self.store is not None:
                self.store.cache_ptr(ip, cached)
        self._ptr[ip] = cached
        return cached or None

    def _forward(self, host: str) -> set[str]:
        if host not in self._fwd:
            self._fwd[host] = self.resolver.forward(host)
        return self._fwd[host]

    def prefetch(self, jobs: list[tuple[str, list[str] | None]], workers: int = PREFETCH_WORKERS) -> None:
        """Resolve many (ip, rdns_suffixes) in parallel so later fcrdns()/ptr() calls hit memory.
        suffixes None means PTR only. Cache writes stay on the calling thread (sqlite)."""
        todo: dict[str, list[str] | None] = {}
        for ip, suffixes in jobs:
            ip = norm_ip(ip) or ip
            if ip in self._bad:
                continue
            if ip not in self._ptr and self.store is not None:
                cached = self.store.cached_ptr(ip)
                if cached is not None:
                    self._ptr[ip] = cached
            host = self._ptr.get(ip)
            if host is None or (host and suffixes and _suffix_ok(host, suffixes) and host not in self._fwd):
                todo[ip] = suffixes
        if not todo:
            return

        def one(ip: str, suffixes):
            try:
                host = self._ptr.get(ip)
                if host is None:
                    host = self.resolver.reverse(ip) or ""
                fwd = self.resolver.forward(host) if host and suffixes and _suffix_ok(host, suffixes) else None
                return ip, host, fwd, False
            except DnsInconclusive:
                return ip, None, None, True

        def run(items: dict, n: int) -> dict:
            failed = {}
            with ThreadPoolExecutor(max_workers=n, thread_name_prefix="botreg-prefetch") as ex:
                for ip, host, fwd, bad in ex.map(lambda kv: one(*kv), items.items()):
                    if bad:
                        failed[ip] = items[ip]
                        continue
                    if ip not in self._ptr:
                        self._ptr[ip] = host
                        if self.store is not None:
                            self.store.cache_ptr(ip, host)
                    if fwd is not None:
                        self._fwd[host] = fwd
            return failed

        failed = run(todo, workers)
        if failed:  # authoritative servers throttle bursts: retry slowly with a longer timeout
            old = getattr(self.resolver, "timeout", None)
            if old is not None:
                self.resolver.timeout = old * 2
            try:
                failed = run(failed, max(1, workers // 4))
            finally:
                if old is not None:
                    self.resolver.timeout = old
        self._bad.update(failed)

    def fcrdns(self, ip: str, suffixes: list[str]) -> tuple[bool | None, str | None]:
        """(True, host) verified; (False, host) disproved; (None, None) inconclusive."""
        ip = norm_ip(ip) or ip
        try:
            host = self.ptr(ip)
            if not host:
                return False, None
            if not _suffix_ok(host, suffixes):
                return False, host
            addrs = self._forward(host)
            if not addrs:  # flaky authoritative DNS looks the same as NXDOMAIN; retry once, then give up
                addrs = self._fwd[host] = self.resolver.forward(host)
            if not addrs:
                return None, host  # cannot confirm either way: never call this an impersonator
            return ip in addrs, host
        except DnsInconclusive:
            return None, None
