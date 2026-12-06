"""In-memory index of operator IP ranges, grouped by verifier."""
from __future__ import annotations

import ipaddress

from ..util import norm_ip


class RangeIndex:
    def __init__(self):
        self._nets: dict[str, tuple[list, list]] = {}

    @classmethod
    def from_store(cls, store) -> "RangeIndex":
        idx = cls()
        for row in store.ip_ranges():
            idx.add(row["grp"], row["cidr"])
        return idx

    def add(self, grp: str, cidr: str) -> None:
        n = ipaddress.ip_network(cidr, strict=False)
        v4, v6 = self._nets.setdefault(grp, ([], []))
        (v4 if n.version == 4 else v6).append(n)

    def has(self, grp: str | None) -> bool:
        return bool(grp) and grp in self._nets

    def contains(self, grp: str, ip: str) -> bool:
        n = norm_ip(ip)
        if n is None or grp not in self._nets:
            return False
        a = ipaddress.ip_address(n)
        v4, v6 = self._nets[grp]
        return any(a in net for net in (v4 if a.version == 4 else v6))

    def cdn(self, ip: str) -> str | None:
        """Name of the CDN whose edge network contains ip (groups stored as 'cdn:<name>')."""
        for grp in self._nets:
            if grp.startswith("cdn:") and self.contains(grp, ip):
                return grp[4:]
        return None

    def cdn_origin(self, ip: str) -> str | None:
        """Name of the CDN whose own request-originating network contains ip ('cdn-origin:<name>')."""
        for grp in self._nets:
            if grp.startswith("cdn-origin:") and self.contains(grp, ip):
                return grp[len("cdn-origin:"):]
        return None

    def owner(self, ip: str) -> str | None:
        for grp in self._nets:
            if self.contains(grp, ip):
                return grp
        return None
