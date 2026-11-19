"""Internet -> workload reachability.

A workload interface is reachable from the internet on (proto, port) when ALL of:
  1. The interface has a public IPv4 (or is public by scheme: internet-facing LB, publicly
     accessible RDS) and its subnet's route table sends some public prefix to an attached IGW
     (needed for the return path; longest-prefix match, so more specific public routes to other
     targets carve addresses out), or it has an IPv6 address and ::/0-ish routes to an IGW.
  2. A security group inbound rule allows that port from a CIDR containing public addresses
     that overlaps the IGW-routed prefixes.
  3. The subnet NACL inbound rules allow it for at least some *public* source addresses
     (rules evaluated in order, first match wins), AND the NACL outbound rules allow the return
     traffic to ephemeral ports (stateless).
  4. The workload actually listens on that port when known (LB listeners, RDS port).

Second hop: internet-facing load balancers forward to targets; a target is exposed on its
target port if its SG admits the LB (by SG reference, by the LB subnets' CIDRs, or — for NLB
with client IP preservation — by an internet CIDR).

Every exposure records `allowed_by` (the route, NACL rules, SG rule and listener that permit it),
and every internet-sourced SG rule that is NOT effective gets a specific `blocked` reason, so the
report can explain both "why is this exposed" and "why is this only latent".

Approximations are documented in docs/DESIGN.md (NACL "exists an address" semantics, LB→target
NACLs not evaluated, NLB client-IP preservation assumed, GWLB/Network Firewall not modelled).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .model import Inventory, Iface, Nacl, NaclEntry, SGRule, Workload, listener_protos
from .netutil import PortSet, contains, fmt_rule_ports, is_internet_source, is_v6, net, overlaps

RETURN_PROBE_PORT = 32768  # representative client port used only for *evidence* text


@dataclass
class Exposure:
    resource: str
    ports: PortSet
    path: list[str]
    via: str  # public_ip | load_balancer
    entry: str
    sources: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    allowed_by: list[dict] = field(default_factory=list)
    entry_kind: str = "public_ip"  # public_ip | ipv6 | dns

    def to_dict(self):
        return {"resource": self.resource, "path": self.path, "ports": self.ports.describe(),
                "via": self.via, "entry": self.entry, "entry_kind": self.entry_kind, "sources": self.sources,
                "notes": self.notes, "allowed_by": self.allowed_by}


def nacl_atoms(nacl: Nacl | None, peer: str) -> list:
    """Partition `peer` into address blocks on which every NACL entry (both directions) is uniform.

    Each NACL entry either contains an atom or is disjoint from it, so first-match evaluation per atom
    is exact. This replaces the v0.2.0 "exists an address" approximation (which mishandled
    deny-then-allow, inbound/outbound mismatches and denies that only jointly cover the range).
    NACLs have at most 40 entries, so the partition stays small (≤ a few hundred blocks).
    """
    base = net(peer)
    if nacl is None:
        return [base]
    bounds = sorted({net(e.cidr) for e in nacl.entries
                     if e.cidr and is_v6(e.cidr) == (base.version == 6)
                     and net(e.cidr) != base and net(e.cidr).subnet_of(base)}, key=lambda n: n.prefixlen)
    atoms = [base]
    for b in bounds:
        nxt = []
        for a in atoms:
            if b.subnet_of(a) and b != a:
                nxt.extend(_exclude(a, b))
                nxt.append(b)
            else:
                nxt.append(a)
        atoms = nxt
    return atoms


def _eval_atom(nacl: Nacl | None, atom, egress: bool) -> PortSet:
    """Exact first-match evaluation of a NACL for one uniform address block."""
    if nacl is None:
        return PortSet.everything()
    remaining, allowed = PortSet.everything(), PortSet()
    for e in nacl.entries:
        if e.egress != egress or not e.cidr or is_v6(e.cidr) != (atom.version == 6) or not atom.subnet_of(net(e.cidr)):
            continue
        ps = e.ports.intersect(remaining)
        if ps.is_empty():
            continue
        if e.action == "allow":
            allowed = allowed.union(ps)
        remaining = remaining.minus(ps)
    return allowed


_PATH_CACHE: dict[tuple[int, str, bool], list] = {}


def nacl_paths(nacl: Nacl | None, peer: str, internet: bool = True) -> list[tuple[str, PortSet, PortSet]]:
    """(block, inbound-allowed, outbound-allowed) for each uniform block of `peer`
    (public blocks only when internet=True: e.g. "allow 10.0.0.0/16" can never admit an internet client).
    Cached per (NACL object, peer): thousands of ENIs share a handful of NACLs and SG sources."""
    key = (id(nacl), peer, internet)
    hit = _PATH_CACHE.get(key)
    if hit is not None and hit[0] is nacl:
        return hit[1]
    out = _nacl_paths(nacl, peer, internet)
    if len(_PATH_CACHE) > 50000:
        _PATH_CACHE.clear()
    _PATH_CACHE[key] = (nacl, out)
    return out


def _nacl_paths(nacl, peer, internet):
    out = []
    for a in nacl_atoms(nacl, peer):
        if internet and not is_internet_source(str(a)):
            continue
        out.append((str(a), _eval_atom(nacl, a, False), _eval_atom(nacl, a, True)))
    return out


def nacl_allowed(nacl: Nacl | None, peer: str, egress: bool, internet: bool = True) -> PortSet:
    """Ports a NACL allows for traffic from/to *some* (public, when internet=True) address in `peer`. Exact."""
    allowed = PortSet()
    for _, inb, outb in nacl_paths(nacl, peer, internet):
        allowed = allowed.union(outb if egress else inb)
    return allowed


def nacl_decision(nacl: Nacl | None, peer: str, egress: bool, proto: str, port: int | None) -> tuple[bool, NaclEntry | None]:
    """The entry that decides (proto, port) for the address block `peer` (first match). Used for evidence
    text, so callers pass a uniform block from nacl_atoms(). (False, None) = implicit '*' deny."""
    if nacl is None:
        return True, None
    blk = net(peer)
    for e in nacl.entries:
        if e.egress != egress or not e.cidr or is_v6(e.cidr) != (blk.version == 6) or not overlaps(e.cidr, peer):
            continue
        if port is None:
            if not e.ports.has(proto):
                continue
        elif not e.ports.has(proto, port):
            continue
        return e.action == "allow", e
    return False, None


def _return_ok(outbound: PortSet, proto: str) -> bool:
    """NACLs are stateless: replies go back to the client's source port. The attacker chooses that port
    (any 0-65535 on a machine they control), so ANY outbound-allowed port for the protocol suffices."""
    return outbound.has(proto)


def _rule_no(e: NaclEntry | None) -> str:
    return "*" if e is None or e.rule_number >= 32767 else str(e.rule_number)


def _probe(ps: PortSet) -> tuple[str, int | None]:
    """A representative (proto, port) inside a port set, for evidence/explanations."""
    for proto in ("tcp", "udp"):
        if ps.p.get(proto):
            return proto, ps.p[proto][0][0]
    for proto in ps.protos():
        return proto, None
    return "tcp", None


class Reachability:
    def __init__(self, inv: Inventory):
        self.inv = inv
        self.exposures: list[Exposure] = []
        self.blocked: dict[str, list[dict]] = {}
        self._by_resource: dict[str, list[Exposure]] = {}
        self._igw_cache: dict[tuple[str, bool], list[tuple[str, str, str]]] = {}
        self._block_cache: dict[tuple, tuple] = {}

    # ------------------------------------------------------------------ routing
    def igw_routes(self, subnet_id: str, v6: bool) -> list[tuple[str, str, str]]:
        """(prefix, igw_id, original_route_destination): public address space whose return traffic
        resolves to an attached IGW.

        Longest-prefix match: a more specific public route to another target (TGW/VGW/firewall ENI,
        or a blackhole) wins for those addresses, so they are carved out of the IGW route.
        """
        key = (subnet_id, v6)
        if key not in self._igw_cache:
            self._igw_cache[key] = self._igw_routes(subnet_id, v6)
        return self._igw_cache[key]

    def _routes(self, subnet_id: str, v6: bool):
        s = self.inv.subnets.get(subnet_id)
        if not s or not s.route_table:
            return []
        return [r for r in self.inv.route_tables[s.route_table].routes
                if "/" in r.destination and is_v6(r.destination) == v6 and r.state in ("active", "blackhole")]

    def _raw_igw_routes(self, subnet_id: str, v6: bool):
        return [r for r in self._routes(subnet_id, v6)
                if r.target_type == "igw" and r.state == "active" and r.target in self.inv.gateways
                and is_internet_source(r.destination)]

    def _igw_routes(self, subnet_id: str, v6: bool):
        routes = self._routes(subnet_id, v6)
        out = []
        for r in self._raw_igw_routes(subnet_id, v6):
            base = net(r.destination)
            pieces = [base]
            for o in routes:
                on = net(o.destination)
                if o is r or on.prefixlen <= base.prefixlen or o.target == r.target \
                        or not is_internet_source(o.destination):
                    continue
                pieces = [x for p in pieces for x in _exclude(p, on)]
            out.extend((str(p), r.target, r.destination) for p in pieces if is_internet_source(str(p)))
        return out

    def _rt_label(self, subnet_id: str) -> str:
        s = self.inv.subnets[subnet_id]
        rt = self.inv.route_tables.get(s.route_table)
        return f"{rt.name or rt.id}{' (main)' if rt.main and subnet_id not in _explicit(self.inv, rt.id) else ''}" \
            if rt else "?"

    # ------------------------------------------------------------------ per interface
    def _candidates(self, w: Workload, iface: Iface, v6: bool) -> list[tuple[str, PortSet, str | None, SGRule | None]]:
        """Internet-sourced SG rules on this interface as (source, ports, sg_id, rule)."""
        if w.type == "lb" and not iface.sg_ids:  # NLB without SGs: listeners are the only filter
            return [("::/0" if v6 else "0.0.0.0/0", PortSet.everything(), None, None)]
        out = []
        for sid in iface.sg_ids:
            g = self.inv.sgs.get(sid)
            if not g:
                continue
            for r in g.inbound:
                if r.source_type == ("cidr6" if v6 else "cidr4") and is_internet_source(r.source):
                    out.append((r.source, r.ports, sid, r))
        return out

    def _eval_blocks(self, nacl, eff_src: str, ports: PortSet, listen: PortSet | None):
        """Evaluate one SG source range through the subnet NACL, block by block. Memoised: every ENI that
        shares a NACL, a source range and a rule gets the identical answer."""
        key = (id(nacl), eff_src, _ps_key(ports), _ps_key(listen) if listen is not None else None)
        hit = self._block_cache.get(key)
        if hit is not None:
            allowed, narrowed, ev_block, notes = hit
            return PortSet({k: list(v) for k, v in allowed.p.items()}), list(narrowed), ev_block, list(notes)
        allowed, blocks, ev_block, notes = PortSet(), [], None, []
        for blk, inbound, outbound in nacl_paths(nacl, eff_src):
            a = ports.intersect(inbound)
            for proto in a.protos():  # ICMP replies are their own message types; others need a return path
                if proto not in ("icmp", "icmpv6") and not _return_ok(outbound, proto):
                    notes.append(f"NACL {nacl.id if nacl else ''} blocks {proto} return traffic for {blk}")
                    a.p.pop(proto)
            if listen is not None:
                a = a.intersect(listen)
            if not a.is_empty():
                allowed = allowed.union(a)
                blocks.append(blk)
                ev_block = ev_block or (blk, a)
        res = (allowed, _collapse(blocks), ev_block, notes)
        self._block_cache[key] = res
        return PortSet({k: list(v) for k, v in allowed.p.items()}), list(res[1]), ev_block, list(notes)

    def _iface_exposure(self, w: Workload, iface: Iface) -> list[Exposure]:
        out = []
        subnet = self.inv.subnets.get(iface.subnet_id)
        if not subnet:
            return out
        nacl = self.inv.nacls.get(subnet.nacl) if subnet.nacl else None
        if _not_running(w):
            return out  # a stopped instance keeps its EIP but answers nothing; its open rules show as latent
        for v6 in self._families(iface, subnet):
            routes = self.igw_routes(iface.subnet_id, v6)
            if not routes:
                continue
            total = PortSet()
            sources, notes, igw = [], [], routes[0][1]
            route_ev: dict | None = None
            nacl_ev: dict | None = None
            sg_ev: list[dict] = []
            for src, ports, sid, rule in self._candidates(w, iface, v6):
                cap = ports if w.listen is None else ports.intersect(w.listen)
                got = PortSet()
                for dest, gw, orig in routes:
                    if got.intersect(cap) == cap:
                        break  # this rule is already fully effective (keeps LPM-split routes cheap)
                    if not overlaps(src, dest):
                        continue
                    eff_src = src if contains(dest, src) else dest
                    allowed, narrowed, ev_block, blk_notes = self._eval_blocks(nacl, eff_src, ports, w.listen)
                    notes.extend(blk_notes)
                    if allowed.is_empty():
                        continue
                    got = got.union(allowed)
                    total = total.union(allowed)
                    # sources narrowed to the blocks the NACL actually admits (e.g. SG 0.0.0.0/0 but NACL
                    # only allows a corporate /24 → the exposure is to that /24, not the internet at large)
                    sources.extend([src] if narrowed == [eff_src] else narrowed)
                    igw = gw
                    if route_ev is None:
                        route_ev = {"kind": "route", "ref": subnet.route_table,
                                    "detail": f"{orig} → {gw} in {self._rt_label(iface.subnet_id)}"}
                    if nacl_ev is None and nacl is not None:
                        blk, a = ev_block
                        proto, port = _probe(a)
                        _, ein = nacl_decision(nacl, blk, False, proto, port)
                        _, eout = nacl_decision(nacl, blk, True, proto, RETURN_PROBE_PORT
                                                if proto in ("tcp", "udp") else None)
                        nacl_ev = {"kind": "nacl", "ref": nacl.id,
                                   "detail": f"inbound rule {_rule_no(ein)}: {_entry_text(ein)}; "
                                             f"outbound rule {_rule_no(eout)} allows return traffic"}
                    if rule is not None:
                        g = self.inv.sgs[sid]
                        txt = f"{g.name}: {fmt_rule_ports(rule.protocol, rule.from_port, rule.to_port)} from {src}"
                        if rule.via_prefix_list:
                            txt += f" (via prefix list {rule.via_prefix_list})"
                        if rule.description:
                            txt += f' "{rule.description}"'
                        ev = {"kind": "sg", "ref": sid, "detail": txt}
                        if ev not in sg_ev:
                            sg_ev.append(ev)
                    else:
                        sg_ev = [{"kind": "sg", "ref": None,
                                  "detail": "load balancer has no security groups — listeners are the only filter"}]
            if not total.is_empty():
                if iface.public_ipv4 and not v6:
                    entry, kind = iface.public_ipv4[0], "public_ip"
                elif iface.ipv6 and v6:
                    entry, kind = iface.ipv6[0], "ipv6"
                else:
                    entry, kind = (w.attrs.get("dns_name") or w.attrs.get("endpoint") or "public endpoint"), "dns"
                if w.listen is not None and w.type == "lb":
                    sg_ev.append({"kind": "listener", "ref": w.id,
                                  "detail": "listeners: " + ", ".join(w.attrs.get("listeners", [])) })
                allowed_by = [x for x in (route_ev, nacl_ev) if x] + sg_ev
                out.append(Exposure(w.id, total, ["internet", igw, iface.subnet_id, w.id], "public_ip",
                                    entry, sorted(set(sources)), sorted(set(notes)), allowed_by, kind))
        return out

    @staticmethod
    def _families(iface: Iface, subnet) -> list[bool]:
        fams = []
        if iface.public_ipv4 or iface.public_by_scheme:
            fams.append(False)
        if iface.ipv6 or (iface.ipv6_by_scheme and subnet.ipv6_cidrs):
            fams.append(True)
        return fams

    # ------------------------------------------------------------------ main
    def run(self) -> list[Exposure]:
        for w in self.inv.workloads.values():
            per = []
            for iface in w.ifaces:
                per.extend(self._iface_exposure(w, iface))
            if per:  # merge interfaces into one exposure per workload
                merged = per[0]
                for e in per[1:]:
                    merged.ports = merged.ports.union(e.ports)
                    merged.sources = sorted(set(merged.sources + e.sources))
                    merged.allowed_by += [a for a in e.allowed_by if a not in merged.allowed_by]
                self._add(merged)
        self._lb_targets()
        for w in self.inv.workloads.values():
            b = self._blocked(w)
            if b:
                self.blocked[w.id] = b
        return self.exposures

    def _add(self, e: Exposure):
        self.exposures.append(e)
        self._by_resource.setdefault(e.resource, []).append(e)

    def exposed(self, rid: str) -> list[Exposure]:
        return self._by_resource.get(rid, [])

    # ------------------------------------------------------------------ why NOT reachable
    def _blocked(self, w: Workload) -> list[dict]:
        """Internet-sourced SG rules on `w` that are not (fully) effective, with the first reason that applies."""
        direct = PortSet()
        for e in self.exposed(w.id):
            if e.via == "public_ip":
                direct = direct.union(e.ports)
        out, seen = [], set()
        for iface in w.ifaces:
            subnet = self.inv.subnets.get(iface.subnet_id)
            if not subnet:
                continue
            for v6 in (False, True):
                for src, ports, sid, rule in self._candidates(w, iface, v6):
                    if rule is None:
                        continue
                    residual = ports.minus(direct)
                    if w.listen is not None:
                        listening = residual.intersect(w.listen)
                        if listening.is_empty():
                            if not residual.is_empty() and w.type in ("rds", "lb"):
                                key = (sid, src, rule.protocol, rule.from_port, "listen")
                                if key not in seen:
                                    seen.add(key)
                                    out.append(self._b(rule, src, sid, "not a listening port "
                                                       f"({'listeners' if w.type == 'lb' else 'database port'}: "
                                                       f"{', '.join(w.listen.describe()) or 'none'})"))
                            continue
                        residual = listening
                    if residual.is_empty():
                        continue
                    key = (sid, src, rule.protocol, rule.from_port, rule.to_port)
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append(self._b(rule, src, sid, self._reason(w, iface, subnet, v6, src, residual)))
        return out

    @staticmethod
    def _b(rule: SGRule, src: str, sid: str, reason: str) -> dict:
        return {"ports": fmt_rule_ports(rule.protocol, rule.from_port, rule.to_port), "source": src,
                "sg": sid, "reason": reason}

    def _reason(self, w: Workload, iface: Iface, subnet, v6: bool, src: str, ports: PortSet) -> str:
        if _not_running(w):
            return f"instance is {w.attrs.get('state')} (it becomes reachable again when started)"
        raw = self._raw_igw_routes(iface.subnet_id, v6)
        no_route = f"subnet {subnet.name} has no route to an internet gateway"
        if not v6 and not (iface.public_ipv4 or iface.public_by_scheme):
            first = ("database is not publicly accessible (no public endpoint)" if w.type == "rds" else
                     "load balancer is internal (not internet-facing)" if w.type == "lb" else
                     "no public IPv4 address")
            return first + ("" if raw else f", and {no_route}")
        if v6 and not (iface.ipv6 or (iface.ipv6_by_scheme and subnet.ipv6_cidrs)):
            return "no IPv6 address" + ("" if raw else f", and {no_route}")
        if not raw:
            return no_route
        routes = self.igw_routes(iface.subnet_id, v6)
        hit = [(d, g, o) for d, g, o in routes if overlaps(src, d)]
        if not hit:
            more = [r for r in self._routes(iface.subnet_id, v6)
                    if r.target_type != "igw" and is_internet_source(r.destination)
                    and overlaps(r.destination, src)]
            if more:
                r = more[0]
                return f"return traffic routed via {r.target} ({r.destination}, more-specific route)"
            return f"source {src} is not routed to the internet gateway"
        nacl = self.inv.nacls.get(subnet.nacl) if subnet.nacl else None
        dest = hit[0][0]
        eff_src = src if contains(dest, src) else dest
        proto, port = _probe(ports)
        paths = sorted(nacl_paths(nacl, eff_src), key=lambda t: net(t[0]).prefixlen)
        if not paths:
            return f"source {src} contains no public addresses"
        if not any(inb.has(proto, port) if port is not None else inb.has(proto) for _, inb, _ in paths):
            blk = paths[0][0]  # the widest public block: the "typical internet client"
            _, ein = nacl_decision(nacl, blk, False, proto, port)
            return f"NACL {nacl.id} inbound rule {_rule_no(ein)} denies it"
        if proto in ("tcp", "udp") and not any(_return_ok(outb, proto) for _, inb, outb in paths
                                               if (inb.has(proto, port) if port is not None else inb.has(proto))):
            blk = next(b for b, inb, _ in paths if (inb.has(proto, port) if port is not None else inb.has(proto)))
            _, eout = nacl_decision(nacl, blk, True, proto, RETURN_PROBE_PORT)
            return f"NACL {nacl.id} outbound rule {_rule_no(eout)} blocks return traffic"
        return "not reachable (blocked further along the path)"

    # ------------------------------------------------------------------ LB hops (worklist)
    def _lb_targets(self):
        """Follow internet-facing load balancers to their targets, transitively: an NLB whose target is an
        ALB exposes that ALB, whose own listeners then expose *its* targets."""
        inv = self.inv
        queue = [w for w in inv.workloads.values() if w.type == "lb"
                 and any(e.via == "public_ip" for e in self.exposed(w.id))]
        done: set[str] = set()
        while queue:
            lb = queue.pop(0)
            if lb.id in done:
                continue
            done.add(lb.id)
            lb_exp = self.exposed(lb.id)
            base = next((e for e in lb_exp if e.via == "public_ip"), lb_exp[0])
            lb_ports = PortSet()
            for e in lb_exp:
                lb_ports = lb_ports.union(e.ports)
            lb_cidrs = [c for sid in lb.subnet_ids if sid in inv.subnets
                        for c in [inv.subnets[sid].cidr, *inv.subnets[sid].ipv6_cidrs] if c]
            is_nlb = lb.attrs.get("lb_type") == "network"
            # target_type=ip registers private IPs (ECS/Fargate tasks, EKS pods, appliances), not resource ids
            by_ip = {ip: w for w in inv.workloads.values() if w.vpc_id == lb.vpc_id
                     for i in w.ifaces for ip in i.private_ips}
            for lst in [x for x in inv.lb_listeners if x.get("LoadBalancerArn") == lb.id and x.get("Port")]:
                for lproto in listener_protos(lst.get("Protocol")):
                    if not lb_ports.has(lproto, lst["Port"]):
                        continue
                    for tg_arn in _listener_tgs(lst):
                        tg = next((t for t in inv.target_groups if t["TargetGroupArn"] == tg_arn), {})
                        for th in inv.target_health.get(tg_arn, []):
                            if (th.get("TargetHealth") or {}).get("State") == "unused":
                                continue  # registered but not in use (e.g. AZ not enabled): receives no traffic
                            tgt = th.get("Target", {})
                            tid, port = tgt.get("Id"), tgt.get("Port") or tg.get("Port")
                            w = inv.workloads.get(tid) or by_ip.get(tid)
                            if not w or port is None or w.id == lb.id:
                                continue
                            admit = self._target_admits(w, lb, lb_cidrs, is_nlb, lproto, int(port), tid)
                            if not admit:
                                continue
                            sid, rule = admit
                            ports = PortSet({lproto: [(int(port), int(port))]})
                            lst_ev = {"kind": "listener", "ref": lb.id,
                                      "detail": f"{lb.label} {lst.get('Protocol')}:{lst['Port']} → "
                                                f"{tg.get('TargetGroupName', tg_arn.split('/')[-2])} :{port}"}
                            sg_ev = {"kind": "sg", "ref": sid,
                                     "detail": f"{inv.sgs[sid].name}: "
                                               f"{fmt_rule_ports(rule.protocol, rule.from_port, rule.to_port)} from "
                                               + (inv.sgs[rule.source].name if rule.source_type == "sg"
                                                  and rule.source in inv.sgs else rule.source)}
                            existing = [e for e in self.exposed(w.id)
                                        if e.via == "load_balancer" and e.entry == lb.label]
                            if existing:
                                existing[0].ports = existing[0].ports.union(ports)
                                for ev in (lst_ev, sg_ev):
                                    if ev not in existing[0].allowed_by:
                                        existing[0].allowed_by.append(ev)
                            else:
                                path = (["internet", base.path[1], lb.id, w.id] if base.via == "public_ip"
                                        else [*base.path, w.id])
                                self._add(Exposure(
                                    w.id, ports, path, "load_balancer", lb.label,
                                    list(base.sources), [f"via {lst.get('Protocol')}:{lst['Port']} listener"],
                                    [a for a in base.allowed_by if a["kind"] in ("route", "nacl")
                                     or (a["kind"] == "sg" and _sg_ev_covers(a, lproto, lst["Port"]))
                                     or (a["kind"] == "listener" and base.via == "load_balancer")]
                                    + [lst_ev, sg_ev],
                                    "dns"))
                            if w.type == "lb" and w.id not in done:
                                queue.append(w)  # ALB behind an NLB: follow its listeners too

    def _target_admits(self, w: Workload, lb: Workload, lb_cidrs, is_nlb, proto, port, target_id=None):
        """(sg_id, rule) of the first target SG rule that admits traffic from the LB, else None.

        Instance-id targets receive traffic on the primary ENI only; IP targets on the ENI owning the IP.
        """
        ifaces = w.ifaces
        if w.type == "instance" and target_id == w.id:
            ifaces = [i for i in w.ifaces if i.primary] or w.ifaces
        elif target_id and target_id != w.id:
            ifaces = [i for i in w.ifaces if target_id in i.private_ips] or w.ifaces
        sids = list(dict.fromkeys(sid for i in ifaces for sid in i.sg_ids))
        for sid in sids:
            g = self.inv.sgs.get(sid)
            if not g:
                continue
            for r in g.inbound:
                if not r.ports.has(proto, port):
                    continue
                if r.source_type == "sg" and r.source in lb.sg_ids:
                    return sid, r
                if r.source_type in ("cidr4", "cidr6"):
                    if any(overlaps(r.source, c) for c in lb_cidrs):
                        return sid, r
                    if is_nlb and is_internet_source(r.source):
                        return sid, r
        return None


def _not_running(w: Workload) -> bool:
    return w.type == "instance" and w.attrs.get("state") in ("stopped", "stopping", "shutting-down")


def _sg_ev_covers(ev: dict, proto: str, port: int) -> bool:
    """Does an 'sg' allowed_by entry (text like 'prod-alb-sg: tcp/443 from 0.0.0.0/0') cover proto/port?"""
    if ev.get("ref") is None:
        return True
    spec = ev["detail"].split(": ", 1)[-1].split(" from ")[0]
    for part in spec.split(", "):
        if part in ("all traffic", f"{proto}/all"):
            return True
        if "/" in part:
            p, rng = part.split("/", 1)
            if p == proto and rng.replace("-", "").isdigit():
                lo, _, hi = rng.partition("-")
                if int(lo) <= port <= int(hi or lo):
                    return True
    return False


def _entry_text(e: NaclEntry | None) -> str:
    if e is None:
        return "no rule matched"
    return f"{e.action} {fmt_rule_ports(e.protocol, e.from_port, e.to_port)} from {e.cidr}"


def _explicit(inv: Inventory, rt_id: str) -> set[str]:
    raw = inv.raw.get("ec2", {}).get("route_tables", [])
    for rt in raw:
        if rt.get("RouteTableId") == rt_id:
            return {a["SubnetId"] for a in rt.get("Associations", []) if a.get("SubnetId")}
    return set()


def _ps_key(ps: PortSet) -> tuple:
    return tuple(sorted((k, tuple(v)) for k, v in ps.p.items()))


def _collapse(blocks: list[str]) -> list[str]:
    import ipaddress
    v4 = [net(b) for b in blocks if not is_v6(b)]
    v6 = [net(b) for b in blocks if is_v6(b)]
    return [str(n) for n in list(ipaddress.collapse_addresses(v4)) + list(ipaddress.collapse_addresses(v6))]


def _exclude(p, hole) -> list:
    """Address space of network `p` minus network `hole`."""
    if not p.overlaps(hole):
        return [p]
    if p.subnet_of(hole):
        return []
    return list(p.address_exclude(hole))


def _listener_tgs(lst: dict) -> list[str]:
    """Target groups a listener forwards to: default actions plus ALB listener rules (collected as "Rules")."""
    out = []
    actions = list(lst.get("DefaultActions", []))
    for r in lst.get("Rules", []) or []:
        actions.extend(r.get("Actions", []))
    for a in actions:
        if a.get("TargetGroupArn"):
            out.append(a["TargetGroupArn"])
        for t in (a.get("ForwardConfig") or {}).get("TargetGroups", []):
            if t.get("Weight", 1) != 0:  # weight 0 = receives no traffic
                out.append(t["TargetGroupArn"])
    return list(dict.fromkeys(out))
