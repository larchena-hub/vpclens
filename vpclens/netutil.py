"""Low-level network helpers: protocol normalization, port interval sets, CIDR checks."""
from __future__ import annotations

import ipaddress
from functools import lru_cache
from dataclasses import dataclass, field
from typing import Iterable

PROTO_NAMES = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "-1": "all", "all": "all"}
ALL_PROTOS = ("tcp", "udp", "icmp", "icmpv6")
PORTED = ("tcp", "udp")

# Address space that is not reachable from the public internet.
NON_PUBLIC_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4")]
NON_PUBLIC_V6 = [ipaddress.ip_network(n) for n in ("fc00::/7", "fe80::/10", "::1/128", "ff00::/8")]


def norm_proto(p) -> str:
    p = str(p).lower()
    return PROTO_NAMES.get(p, p)


@lru_cache(maxsize=65536)
def net(cidr: str):
    return ipaddress.ip_network(cidr, strict=False)


def is_v6(cidr: str) -> bool:
    return ":" in cidr


def overlaps(a: str, b: str) -> bool:
    na, nb = net(a), net(b)
    return na.version == nb.version and na.overlaps(nb)


def contains(outer: str, inner: str) -> bool:
    no, ni = net(outer), net(inner)
    return no.version == ni.version and ni.subnet_of(no)


@lru_cache(maxsize=65536)
def is_internet_source(cidr: str) -> bool:
    """True if the CIDR includes at least some publicly routable addresses."""
    n = net(cidr)
    blocks = NON_PUBLIC_V6 if n.version == 6 else NON_PUBLIC_V4
    return not any(n.subnet_of(b) for b in blocks if b.version == n.version)


def is_any(cidr: str) -> bool:
    return cidr in ("0.0.0.0/0", "::/0")


# ---------------------------------------------------------------- port sets
Interval = tuple[int, int]


def _merge(ivs: Iterable[Interval]) -> list[Interval]:
    out: list[Interval] = []
    for lo, hi in sorted(ivs):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def _sub(a: list[Interval], b: list[Interval]) -> list[Interval]:
    res = []
    for lo, hi in a:
        cur = [(lo, hi)]
        for blo, bhi in b:
            nxt = []
            for clo, chi in cur:
                if bhi < clo or blo > chi:
                    nxt.append((clo, chi))
                    continue
                if clo < blo:
                    nxt.append((clo, blo - 1))
                if chi > bhi:
                    nxt.append((bhi + 1, chi))
            cur = nxt
        res.extend(cur)
    return _merge(res)


def _inter(a: list[Interval], b: list[Interval]) -> list[Interval]:
    res = []
    for alo, ahi in a:
        for blo, bhi in b:
            lo, hi = max(alo, blo), min(ahi, bhi)
            if lo <= hi:
                res.append((lo, hi))
    return _merge(res)


FULL: list[Interval] = [(0, 65535)]


OTHER = "*"  # key meaning "every IP protocol not listed explicitly" (ESP 50, GRE 47, SCTP 132, …)


@dataclass
class PortSet:
    """Set of (protocol, port) pairs. ICMP and non-port protocols are tracked as all-or-nothing.

    Keys are protocol names ("tcp", "udp", "icmp", "icmpv6"), raw protocol numbers ("50"), or OTHER ("*"),
    which stands for every protocol without its own key. "All traffic" therefore matches ESP/GRE/etc.
    """
    p: dict[str, list[Interval]] = field(default_factory=dict)

    @classmethod
    def from_rule(cls, protocol, from_port, to_port) -> "PortSet":
        proto = norm_proto(protocol)
        if proto == "all":
            return cls.everything()
        if proto in PORTED:
            lo = 0 if from_port in (None, -1) else int(from_port)
            hi = 65535 if to_port in (None, -1) else int(to_port)
            return cls({proto: [(lo, hi)]})
        return cls({proto: FULL[:]})  # icmp/icmpv6 and other IP protocols (e.g. 50/ESP)

    @classmethod
    def everything(cls) -> "PortSet":
        return cls({**{k: FULL[:] for k in ALL_PROTOS}, OTHER: FULL[:]})

    def get(self, proto: str) -> list[Interval]:
        if proto in self.p:
            return self.p[proto]
        return self.p.get(OTHER, []) if proto != OTHER else []

    def _combine(self, o: "PortSet", fn) -> "PortSet":
        out = {k: fn(self.get(k), o.get(k)) for k in set(self.p) | set(o.p) if k != OTHER}
        out[OTHER] = fn(self.p.get(OTHER, []), o.p.get(OTHER, []))
        if not out[OTHER]:
            return PortSet({k: v for k, v in out.items() if v})
        # with a wildcard present, an explicitly emptied protocol must stay (as []) so it doesn't
        # fall back to the wildcard: "everything minus tcp" must not contain tcp
        return PortSet(out)

    def is_empty(self) -> bool:
        return not any(self.p.values())

    def union(self, o: "PortSet") -> "PortSet":
        return self._combine(o, lambda a, b: _merge(a + b))

    def intersect(self, o: "PortSet") -> "PortSet":
        return self._combine(o, _inter)

    def minus(self, o: "PortSet") -> "PortSet":
        return self._combine(o, _sub)

    def has(self, proto: str, port: int | None = None) -> bool:
        ivs = self.get(proto)
        return bool(ivs) if port is None else any(lo <= port <= hi for lo, hi in ivs)

    def protos(self) -> list[str]:
        return [k for k, v in self.p.items() if v]

    def covers_all_tcp(self) -> bool:
        return self.get("tcp") == FULL

    def describe(self) -> list[str]:
        if all(self.get(k) == FULL for k in (*ALL_PROTOS, OTHER)):
            return ["all traffic"]
        out = []
        for proto in sorted(k for k in self.p if k != OTHER):
            for lo, hi in self.p[proto]:
                if proto in PORTED:
                    if (lo, hi) == (0, 65535):
                        out.append(f"{proto}/all")
                    else:
                        out.append(f"{proto}/{lo}" if lo == hi else f"{proto}/{lo}-{hi}")
                else:
                    out.append(PROTO_LABELS.get(proto, f"protocol {proto}"))
        if self.p.get(OTHER):
            out.append("all other protocols")
        return out


PROTO_LABELS = {"icmp": "icmp", "icmpv6": "icmpv6", "50": "ESP (50)", "51": "AH (51)", "47": "GRE (47)",
                "132": "SCTP (132)", "4": "IP-in-IP (4)"}


def fmt_rule_ports(protocol, from_port, to_port) -> str:
    ps = PortSet.from_rule(protocol, from_port, to_port)
    d = ps.describe()
    return ", ".join(d) if d else "none"
