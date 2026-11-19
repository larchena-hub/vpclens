"""Assemble the report payload (graph + findings) described in docs/CONTRACT.md."""
from __future__ import annotations

import datetime as _dt

from . import __version__
from .model import Inventory, build_inventory, subnet_is_public
from .reachability import Reachability, _listener_tgs
from .rules import SEVERITY_ORDER, run_rules

PENALTY = {"critical": 15, "high": 8, "medium": 3, "low": 1, "info": 0}
SG_REF_EDGE_CAP = 300


def posture_score(findings) -> int:
    """100 = no findings. Diminishing curve so large estates don't all flatline at 0."""
    penalty = sum(PENALTY[f.severity] for f in findings)
    return round(100 / (1 + penalty / 60))


CONTRACT_VERSION = 3

# If any of these fail, the inventory is unusable and "no findings" would be a lie.
CORE_CALLS = {("ec2", "describe_vpcs"), ("ec2", "describe_subnets"), ("ec2", "describe_security_groups"),
              ("ec2", "describe_network_interfaces"), ("ec2", "describe_route_tables"),
              ("ec2", "describe_instances")}

GRADE_RUBRIC = [
    {"grade": "A", "rule": "No findings above low severity"},
    {"grade": "B", "rule": "Medium findings only, at most 3"},
    {"grade": "C", "rule": "More than 3 medium findings"},
    {"grade": "D", "rule": "Any high finding (no critical)"},
    {"grade": "F", "rule": "Any critical finding"},
]


def scan_status(errors: list[dict]) -> tuple[str, str]:
    """complete | partial | failed, plus a one-line reason."""
    if not errors:
        return "complete", ""
    failed_core = sorted({f"{e['service']}.{e['call']}" for e in errors if (e["service"], e["call"]) in CORE_CALLS})
    sample = errors[0]["error"].split(":")[0]
    if failed_core:
        return "failed", (f"{len(errors)} API call(s) failed, including core inventory calls "
                          f"({', '.join(failed_core[:3])}{'…' if len(failed_core) > 3 else ''}): {sample}. "
                          "Results are incomplete and must not be read as a clean account.")
    calls = sorted({f"{e['service']}.{e['call']}" for e in errors})
    return "partial", (f"{len(calls)} API call(s) failed ({', '.join(calls[:4])}{'…' if len(calls) > 4 else ''}: "
                       f"{sample}); resources they cover may be missing.")


def grade_for(by_sev: dict[str, int]) -> tuple[str, str]:
    """Worst-open-issue grading: explainable, and fixing every critical always moves the grade."""
    c, h, m = by_sev.get("critical", 0), by_sev.get("high", 0), by_sev.get("medium", 0)
    if c:
        nxt = "D" if h else ("C" if m > 3 else "B" if m else "A")
        return "F", f"{c} critical finding(s) are open. Fixing every critical finding raises the grade to {nxt}."
    if h:
        nxt = "C" if m > 3 else "B" if m else "A"
        return "D", f"No critical findings, but {h} high finding(s) are open. Fixing them raises the grade to {nxt}."
    if m > 3:
        return "C", f"{m} medium findings are open. Getting to 3 or fewer raises the grade to B."
    if m:
        return "B", f"{m} medium finding(s) are open. Fixing them raises the grade to A."
    return "A", "No findings above low severity."


def analyze(snap: dict, baseline: dict | None = None, suppressions: list[dict] | None = None,
            suppression_source: str | None = None) -> dict:
    """Analyse a snapshot.

    baseline: an earlier snapshot → summary.delta (new / escalated / resolved).
    suppressions: entries from vpclens.suppress.load() → report["suppressed"], excluded from grade and gates.
    """
    from . import suppress
    inv = build_inventory(snap)
    reach = Reachability(inv)
    reach.run()
    findings = run_rules(inv, reach)
    active, suppressed, expired, stale = suppress.apply(findings, suppressions or [], suppression_source)
    for i, f in enumerate(active, 1):
        f.id = f"F-{i:03d}"
    for i, (f, _) in enumerate(suppressed, 1):
        f.id = f"S-{i:03d}"
    report = build_report(inv, reach, active)
    for f in report["findings"]:
        if f["fingerprint"] in expired:
            f["suppression_expired"] = expired[f["fingerprint"]]
    report["suppressed"] = [{**f.to_dict(), "suppression": info} for f, info in suppressed]
    report["summary"]["suppressed"] = len(suppressed)
    if stale:
        report["meta"]["stale_suppressions"] = stale
    if baseline is not None:
        attach_delta(report, analyze(baseline, suppressions=suppressions, suppression_source=suppression_source))
    return report


def _exp_index(report: dict) -> dict[str, dict]:
    """resource -> {"ports": set, "sources": set} across all of its exposures."""
    idx: dict[str, dict] = {}
    for e in report["exposures"]:
        d = idx.setdefault(e["resource"], {"ports": set(), "sources": set()})
        d["ports"].update(e["ports"])
        d["sources"].update(e["sources"])
    return idx


def _widened(old: set[str], new: set[str]) -> bool:
    """True if `new` covers addresses that `old` did not (e.g. a /32 became 0.0.0.0/0)."""
    from .netutil import net
    olds = [net(o) for o in old]
    for n in new:
        nn = net(n)
        if not any(nn.version == o.version and nn.subnet_of(o) for o in olds):
            return True
    return False


def _changes(f: dict, old: dict, cur_exp: dict, old_exp: dict) -> list[str]:
    out = []
    if SEVERITY_ORDER.index(f["severity"]) < SEVERITY_ORDER.index(old["severity"]):
        out.append(f"severity {old['severity']} → {f['severity']}")
    rid = f.get("primary_resource")
    if f["rule_id"].startswith("EXPOSED-") and rid in cur_exp and rid in old_exp:
        added = sorted(cur_exp[rid]["ports"] - old_exp[rid]["ports"])
        if added:
            out.append("ports added: " + ", ".join(added))
        if _widened(old_exp[rid]["sources"], cur_exp[rid]["sources"]):
            out.append(f"source widened: {', '.join(sorted(old_exp[rid]['sources']))} → "
                       f"{', '.join(sorted(cur_exp[rid]['sources']))}")
    if not out and f["title"] != old["title"] and f["category"] in ("exposure", "data", "segmentation"):
        out.append(f"changed: was \"{old['title']}\"")
    return out


def attach_delta(report: dict, base: dict) -> dict:
    """Compare against an earlier report: new, resolved and *escalated* findings, exposure changes.

    Escalated = same finding (fingerprint) that got worse: higher severity, more ports, or a wider
    source. These count for --fail-on-new, because "SSH from a /32 became SSH from 0.0.0.0/0" is
    exactly the change a CI gate must catch.
    """
    s, b = report["summary"], base["summary"]
    for f in report["findings"]:
        f["is_new"], f["is_escalated"], f["changes"] = False, False, []
    empty = {"baseline_collected_at": base["meta"].get("collected_at"),
             "score_before": b.get("score"), "score_after": s.get("score"),
             "grade_before": b.get("grade"), "grade_after": s.get("grade"),
             "new_findings": [], "resolved_findings": [], "escalated_findings": [],
             "new_exposures": [], "resolved_exposures": [], "unavailable": None}
    bad = [name for name, r in (("Baseline", base), ("Current", report)) if r["meta"].get("scan_status") == "failed"]
    if bad:
        empty["unavailable"] = (f"{' and '.join(bad)} scan failed, so a comparison would be meaningless "
                                "(everything would look new or resolved).")
        s["delta"] = empty
        return report
    old = {f["fingerprint"]: f for f in base["findings"]}
    cur_exp, old_exp = _exp_index(report), _exp_index(base)
    new_ids, escalated = [], []
    for f in report["findings"]:
        if f["fingerprint"] not in old:
            f["is_new"] = True
            new_ids.append(f["id"])
            continue
        ch = _changes(f, old[f["fingerprint"]], cur_exp, old_exp)
        if ch:
            f["is_escalated"], f["changes"] = True, ch
            escalated.append({"id": f["id"], "from_severity": old[f["fingerprint"]]["severity"],
                              "to_severity": f["severity"], "changes": ch})
    cur = {f["fingerprint"] for f in report["findings"]}
    empty.update(
        new_findings=new_ids, escalated_findings=escalated,
        resolved_findings=[{k: f[k] for k in ("rule_id", "title", "severity", "resources", "fingerprint")}
                           for fp, f in old.items() if fp not in cur],
        new_exposures=sorted(set(cur_exp) - set(old_exp)), resolved_exposures=sorted(set(old_exp) - set(cur_exp)))
    if base["meta"].get("scan_status") == "partial" or report["meta"].get("scan_status") == "partial":
        empty["note"] = "One of the scans is partial; resources it could not read may appear new or resolved."
    s["delta"] = empty
    return report


def _worst(sevs):
    sevs = [s for s in sevs if s]
    return min(sevs, key=SEVERITY_ORDER.index) if sevs else None


def build_report(inv: Inventory, reach: Reachability, findings) -> dict:
    nodes: list[dict] = []
    edges: list[dict] = []
    ids: set[str] = set()
    eid = iter(range(1, 10**9))

    def add_node(n: dict):
        n.setdefault("parent", None)
        for k in ("vpc_id", "subnet_id", "az"):
            n.setdefault(k, None)
        n.setdefault("attrs", {})
        n.setdefault("tags", {})
        n.setdefault("exposed", False)
        n.setdefault("severity", None)
        nodes.append(n)
        ids.add(n["id"])

    def add_edge(src, tgt, typ, label="", attrs=None):
        if src in ids and tgt in ids:
            edges.append({"id": f"e-{next(eid)}", "source": src, "target": tgt, "type": typ, "label": label,
                          "attrs": attrs or {}})

    flow_covered = {f.get("ResourceId") for f in inv.flow_logs if f.get("FlowLogStatus", "ACTIVE") == "ACTIVE"}
    if any(g.type in ("igw", "eigw") for g in inv.gateways.values()):
        add_node({"id": "internet", "type": "internet", "label": "Internet",
                  "attrs": {"description": "Public internet (0.0.0.0/0, ::/0)"}})

    for v in inv.vpcs.values():
        add_node({"id": v.id, "type": "vpc", "label": v.name, "vpc_id": v.id, "tags": v.tags, "cidr": v.cidrs[0],
                  "attrs": {"cidrs": v.cidrs + v.ipv6_cidrs, "default_vpc": v.is_default,
                            "flow_logs": v.id in flow_covered}})
    for s in inv.subnets.values():
        add_node({"id": s.id, "type": "subnet", "label": s.name, "parent": s.vpc_id, "vpc_id": s.vpc_id,
                  "subnet_id": s.id, "az": s.az, "public": subnet_is_public(inv, s.id), "cidr": s.cidr,
                  "tags": s.tags,
                  "attrs": {"cidr": s.cidr, "ipv6_cidrs": s.ipv6_cidrs, "availability_zone": s.az,
                            "route_table": s.route_table, "network_acl": s.nacl,
                            "auto_assign_public_ip": s.map_public_ip}})

    # external peer VPCs (not in this snapshot / other account)
    for g in inv.gateways.values():
        if g.type == "pcx":
            for side in ("requester", "accepter"):
                vid = g.attrs.get(f"{side}_vpc")
                if vid and vid not in ids:
                    add_node({"id": vid, "type": "vpc", "label": f"{vid} (external)", "vpc_id": vid,
                              "cidr": g.attrs.get(f"{side}_cidr"),
                              "attrs": {"external": True, "account": g.attrs.get(f"{side}_account"),
                                        "cidrs": [g.attrs.get(f"{side}_cidr")]}})

    for g in inv.gateways.values():
        parent = g.subnet_id if g.type == "nat" and g.subnet_id in ids else (g.vpc_id if g.vpc_id in ids else None)
        add_node({"id": g.id, "type": g.type, "label": g.label, "parent": parent, "vpc_id": g.vpc_id,
                  "subnet_id": g.subnet_id, "tags": g.tags, "attrs": {k: v for k, v in g.attrs.items()},
                  "security_groups": g.attrs.get("security_groups") or []})

    for w in inv.workloads.values():
        first = w.ifaces[0] if w.ifaces else None
        sub = inv.subnets.get(first.subnet_id) if first else None
        attrs = dict(w.attrs)
        if len(w.subnet_ids) > 1:
            attrs["subnets"] = w.subnet_ids
        add_node({"id": w.id, "type": w.type, "label": w.label,
                  "parent": first.subnet_id if first and first.subnet_id in ids else w.vpc_id,
                  "vpc_id": w.vpc_id, "subnet_id": first.subnet_id if first else None, "az": sub.az if sub else None,
                  "tags": w.tags, "attrs": attrs, "security_groups": w.sg_ids,
                  "private_ips": [ip for i in w.ifaces for ip in i.private_ips],
                  "public_ips": [ip for i in w.ifaces for ip in i.public_ipv4]})

    # ---- edges
    for g in inv.gateways.values():
        if g.type in ("igw", "eigw"):
            add_edge("internet", g.id, "internet", "0.0.0.0/0" if g.type == "igw" else "egress only (IPv6)")
    for s in inv.subnets.values():
        if not s.route_table:
            continue
        by_target: dict[str, list[str]] = {}
        for r in inv.route_tables[s.route_table].routes:
            if r.target_type == "local":
                continue
            by_target.setdefault(r.target, []).append(r.destination + (" (blackhole)" if r.state == "blackhole" else ""))
        for tgt, dests in by_target.items():
            add_edge(s.id, tgt, "route", ", ".join(dests), {"route_table": s.route_table})
    for g in inv.gateways.values():
        if g.type == "pcx":
            for side in ("requester", "accepter"):
                add_edge(g.attrs.get(f"{side}_vpc"), g.id, "peering", side)
        if g.type == "tgw":
            for vid in g.attrs.get("vpcs", []):
                add_edge(vid, g.id, "tgw", "attachment")
    for lb in [w for w in inv.workloads.values() if w.type == "lb"]:
        seen = set()
        for lst in [x for x in inv.lb_listeners if x.get("LoadBalancerArn") == lb.id]:
            for tg in _listener_tgs(lst):
                for th in inv.target_health.get(tg, []):
                    t = th.get("Target", {})
                    if t.get("Id") in seen:
                        continue
                    seen.add(t.get("Id"))
                    add_edge(lb.id, t.get("Id"), "lb_target", f"{lst.get('Protocol')}:{lst.get('Port')} → {t.get('Port')}",
                             {"health": (th.get("TargetHealth") or {}).get("State")})
    # SG-to-SG references between drawn resources
    users = {sid: [a for a in g.attached_to if a in ids] for sid, g in inv.sgs.items()}
    n_ref = 0
    seen_pairs = set()
    for g in inv.sgs.values():
        for r in g.inbound:
            if r.source_type != "sg":
                continue
            for src in users.get(r.source, []):
                for dst in users.get(g.id, []):
                    if src == dst or (src, dst) in seen_pairs or n_ref >= SG_REF_EDGE_CAP:
                        continue
                    seen_pairs.add((src, dst))
                    n_ref += 1
                    add_edge(src, dst, "sg_ref", f"{r.protocol}/{r.from_port}" if r.from_port is not None else r.protocol,
                             {"rule_sg": g.id, "source_sg": r.source})

    # ---- annotate nodes with exposure + severity
    exposures = [e.to_dict() for e in reach.exposures]
    exposed_ids = {e["resource"] for e in exposures}
    sev_by_node: dict[str, list[str]] = {}
    for f in findings:
        for rid in f.resources:
            sev_by_node.setdefault(rid, []).append(f.severity)
    for n in nodes:
        n["exposed"] = n["id"] in exposed_ids
        n["severity"] = _worst(sev_by_node.get(n["id"], []))
        if n["id"] in reach.blocked:
            n["blocked"] = reach.blocked[n["id"]]

    by_sev = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        by_sev[f.severity] += 1

    sgs = {}
    for g in inv.sgs.values():
        if g.vpc_id and g.vpc_id not in inv.vpcs:
            continue
        sgs[g.id] = {"id": g.id, "name": g.name, "vpc_id": g.vpc_id, "description": g.description,
                     "inbound": [r.to_dict() for r in g.inbound], "outbound": [r.to_dict() for r in g.outbound],
                     "attached_to": [a for a in g.attached_to if a != "(eni)"]}
    nacls = {n.id: {"id": n.id, "vpc_id": n.vpc_id, "is_default": n.is_default, "subnets": n.subnets,
                    "entries": [{"rule_number": e.rule_number, "egress": e.egress, "protocol": e.protocol,
                                 "from_port": e.from_port, "to_port": e.to_port, "cidr": e.cidr, "action": e.action}
                                for e in n.entries]} for n in inv.nacls.values()}
    rts = {r.id: {"id": r.id, "vpc_id": r.vpc_id, "main": r.main, "subnets": r.subnets,
                  "routes": [{"destination": x.destination, "target": x.target, "target_type": x.target_type,
                              "state": x.state} for x in r.routes]} for r in inv.route_tables.values()}

    meta = inv.meta
    status, reason = scan_status(inv.errors)
    if status == "failed":
        score, grade = None, None
        grade_reason = "No grade: the scan failed, so the absence of findings means nothing. " + reason
    else:
        score = posture_score(findings)
        grade, grade_reason = grade_for(by_sev)
    return {
        "meta": {"tool": "vpclens", "version": __version__, "contract": CONTRACT_VERSION,
                 "generated_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "collected_at": meta.get("collected_at"), "account_id": meta.get("account_id"),
                 "region": meta.get("region"), "source": meta.get("source", "snapshot"),
                 "scan_status": status, "scan_status_reason": reason,
                 "collection_errors": inv.errors},
        "summary": {"vpcs": len(inv.vpcs), "subnets": len(inv.subnets), "resources": len(inv.workloads),
                    "internet_exposed": len(exposed_ids), "findings_by_severity": by_sev,
                    "score": score, "grade": grade, "grade_reason": grade_reason,
                    "grade_rubric": GRADE_RUBRIC, "delta": None},
        "nodes": nodes, "edges": edges, "security_groups": sgs, "nacls": nacls, "route_tables": rts,
        "findings": [f.to_dict() for f in findings], "exposures": exposures,
    }
