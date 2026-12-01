#!/usr/bin/env python3
"""Cross-check VPC Lens exposures against AWS Network Access Analyzer (NAA), AWS's own path analyser.

    python scripts/validate_against_naa.py --profile lab --region us-west-2 [--keep-scope] [--out RESULTS.md]

What it does
  1. Collects a VPC Lens snapshot and computes internet exposures (same as `vpclens scan`).
  2. Creates an NAA access scope matching every path whose source is an internet gateway,
     runs an analysis, and downloads the findings (paths IGW → … → network interface).
  3. Maps both sides to the owning resource (instance / load balancer / RDS / ENI) and compares
     which resources are reachable, and on which TCP/UDP ports.
  4. Prints (and optionally writes) an agreement table. Exit 0 if both tools agree, 4 otherwise.

Cost: NAA bills per ENI analysed (about $0.002 each at the time of writing). The lab in
examples/terraform-lab analyses a handful of ENIs. The scope and analysis are deleted afterwards
unless --keep-scope is passed.

Extra IAM permissions (beyond docs/iam-policy.json):
  ec2:CreateNetworkInsightsAccessScope, ec2:StartNetworkInsightsAccessScopeAnalysis,
  ec2:DescribeNetworkInsightsAccessScopeAnalyses, ec2:GetNetworkInsightsAccessScopeAnalysisFindings,
  ec2:DeleteNetworkInsightsAccessScope, ec2:DeleteNetworkInsightsAccessScopeAnalysis, tiros:CreateQuery,
  tiros:GetQueryAnswer, tiros:GetQueryExplanation  (NAA's underlying reasoning service)
"""
from __future__ import annotations

import argparse
import sys
import time
from collections import defaultdict

INTERNET_INBOUND_SCOPE = [{"Source": {"ResourceStatement": {"ResourceTypes": ["AWS::EC2::InternetGateway"]}}}]


# --------------------------------------------------------------------------- AWS side
def run_naa(ec2, timeout_s: int = 900, keep: bool = False, log=print) -> list[dict]:
    scope = ec2.create_network_insights_access_scope(
        MatchPaths=INTERNET_INBOUND_SCOPE,
        TagSpecifications=[{"ResourceType": "network-insights-access-scope",
                            "Tags": [{"Key": "Name", "Value": "vpclens-validation"}]}],
    )["NetworkInsightsAccessScope"]["NetworkInsightsAccessScopeId"]
    log(f"  created access scope {scope}")
    analysis = None
    try:
        analysis = ec2.start_network_insights_access_scope_analysis(NetworkInsightsAccessScopeId=scope)[
            "NetworkInsightsAccessScopeAnalysis"]["NetworkInsightsAccessScopeAnalysisId"]
        log(f"  started analysis {analysis} (usually 1–5 minutes)")
        deadline = time.time() + timeout_s
        while True:
            a = ec2.describe_network_insights_access_scope_analyses(
                NetworkInsightsAccessScopeAnalysisIds=[analysis])["NetworkInsightsAccessScopeAnalyses"][0]
            if a["Status"] == "succeeded":
                break
            if a["Status"] == "failed":
                raise RuntimeError(f"NAA analysis failed: {a.get('StatusMessage')}")
            if time.time() > deadline:
                raise TimeoutError("NAA analysis did not finish in time")
            time.sleep(10)
        findings, token = [], None
        while True:
            kw = {"NetworkInsightsAccessScopeAnalysisId": analysis, "MaxResults": 100}
            if token:
                kw["NextToken"] = token
            page = ec2.get_network_insights_access_scope_analysis_findings(**kw)
            findings += page.get("AnalysisFindings", [])
            token = page.get("NextToken")
            if not token:
                return findings
    finally:
        if not keep:
            if analysis:
                ec2.delete_network_insights_access_scope_analysis(NetworkInsightsAccessScopeAnalysisId=analysis)
            ec2.delete_network_insights_access_scope(NetworkInsightsAccessScopeId=scope)
            log("  deleted scope and analysis")


# --------------------------------------------------------------------------- comparison (pure, unit-tested)
def eni_owner_map(snapshot: dict) -> dict[str, str]:
    """ENI id -> owning resource id as VPC Lens names it (instance id, LB ARN, RDS identifier, or the ENI)."""
    lbs = {lb["LoadBalancerName"]: lb["LoadBalancerArn"]
           for lb in snapshot.get("elbv2", {}).get("load_balancers", [])}
    out = {}
    for n in snapshot.get("ec2", {}).get("network_interfaces", []):
        nid, desc = n["NetworkInterfaceId"], n.get("Description", "")
        owner = (n.get("Attachment") or {}).get("InstanceId")
        if not owner and desc.startswith("ELB "):              # "ELB app/<name>/<id>" or "ELB net/<name>/<id>"
            parts = desc[4:].split("/")
            owner = lbs.get(parts[1]) if len(parts) > 1 else None
        if not owner and desc == "RDSNetworkInterface":
            owner = "rds:" + nid  # NAA can't tell which DB; matched by ENI subnet below
        out[nid] = owner or nid
    return out


def naa_exposures(findings: list[dict], owners: dict[str, str]) -> dict[str, set[str]]:
    """resource -> set of 'proto/port' (or 'proto/lo-hi') reachable from an IGW, per NAA."""
    proto_name = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "-1": "all"}
    out: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        comps = sorted(f.get("FindingComponents", []), key=lambda c: c.get("SequenceNumber", 0))
        dest = None
        for c in comps:
            cid = (c.get("Component") or {}).get("Id", "")
            if cid.startswith("eni-"):
                dest = owners.get(cid, cid)
        if not dest:
            continue
        for c in comps:
            hdr = c.get("InboundHeader") or {}
            proto = proto_name.get(str(hdr.get("Protocol", "")), str(hdr.get("Protocol", "")))
            for r in hdr.get("DestinationPortRanges", []) or []:
                lo, hi = r.get("From"), r.get("To")
                if lo is None:
                    continue
                out[dest].add(f"{proto}/{lo}" if lo == hi else f"{proto}/{lo}-{hi}")
        out.setdefault(dest, set())
    return dict(out)


def lens_exposures(report: dict) -> dict[str, set[str]]:
    """All exposures, direct and through load balancers. NAA analyses paths through ELBs to their targets,
    and naa_exposures() attributes each NAA path to the LAST network interface on it (the destination)."""
    out: dict[str, set[str]] = defaultdict(set)
    for e in report["exposures"]:
        out[e["resource"]].update(e["ports"])
    return dict(out)


def _expand(ports: set[str]) -> set[tuple[str, int]]:
    s = set()
    for p in ports:
        if "/" not in p:
            continue
        proto, rng = p.split("/", 1)
        if rng == "all":
            lo, hi = 0, 65535
        elif "-" in rng:
            lo, hi = (int(x) for x in rng.split("-"))
        else:
            lo = hi = int(rng)
        if hi - lo > 2048:  # summarise huge ranges instead of materialising them
            s.add((proto, -lo - 1))
            continue
        s.update((proto, i) for i in range(lo, hi + 1))
    return s


def compare(lens: dict[str, set[str]], naa: dict[str, set[str]], report: dict) -> list[dict]:
    """One row per resource seen by either tool. RDS ENIs from NAA are matched to VPC Lens RDS
    exposures by elimination when there's exactly one exposed RDS instance."""
    naa = dict(naa)
    rds_lens = [r for r in lens if not r.startswith(("i-", "arn:", "eni-"))]
    rds_naa = [r for r in naa if r.startswith("rds:")]
    if len(rds_lens) == 1 and len(rds_naa) == 1:
        naa[rds_lens[0]] = naa.pop(rds_naa[0])
    labels = {n["id"]: n["label"] for n in report["nodes"]}
    rows = []
    for rid in sorted(set(lens) | set(naa)):
        a, b = lens.get(rid), naa.get(rid)
        if a is not None and b is not None:
            if not b:
                verdict = "reachable (ports unverified)"  # NAA returned the path without port detail
            else:
                verdict = "agree" if _expand(a) == _expand(b) else "ports differ"
        else:
            verdict = "VPC Lens only" if b is None else "NAA only"
        rows.append({"resource": rid, "label": labels.get(rid, rid), "vpclens": sorted(a or []),
                     "naa": sorted(b or []), "verdict": verdict})
    return rows


def to_markdown(rows: list[dict], meta: dict) -> str:
    agree = sum(r["verdict"] == "agree" for r in rows)
    unverified = sum(r["verdict"].startswith("reachable") for r in rows)
    lines = [f"# VPC Lens vs AWS Network Access Analyzer — {meta.get('region')}", "",
             f"Collected {meta.get('collected_at')}. {agree}/{len(rows)} internet-reachable resources agree"
             + (f"; {unverified} reachable in both but NAA gave no port detail" if unverified else "") + ".", "",
             "| Resource | VPC Lens ports | NAA ports | Verdict |", "|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['label']} | {', '.join(r['vpclens']) or '—'} | {', '.join(r['naa']) or '—'} | "
                     f"{r['verdict']} |")
    lines += ["", "Disagreements are not automatically VPC Lens bugs: see docs/DESIGN.md (approximations) and "
              "check the specific path in the NAA console before concluding."]
    md = "\n".join(lines) + "\n"
    # RESULTS.md is meant to be committed: keep the account ID out of it (labels can be ARNs)
    acct = str(meta.get("account_id") or "")
    return md.replace(acct, "<account-id>") if acct else md


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--profile"), ap.add_argument("--region")
    ap.add_argument("--keep-scope", action="store_true", help="don't delete the NAA scope/analysis afterwards")
    ap.add_argument("--out", help="write the comparison as Markdown (e.g. examples/terraform-lab/RESULTS.md)")
    a = ap.parse_args(argv)

    import boto3
    from vpclens.collect import collect
    from vpclens.report import analyze

    session = boto3.Session(profile_name=a.profile, region_name=a.region)
    region = a.region or session.region_name
    print("VPC Lens: collecting…", file=sys.stderr)
    snap = collect(a.profile, region, log=lambda m: None)
    report = analyze(snap)
    if report["meta"]["scan_status"] != "complete":
        print(f"warning: {report['meta']['scan_status_reason']}", file=sys.stderr)
    print("Network Access Analyzer: analysing internet-gateway-sourced paths…", file=sys.stderr)
    findings = run_naa(session.client("ec2", region_name=region), keep=a.keep_scope,
                       log=lambda m: print(m, file=sys.stderr))
    rows = compare(lens_exposures(report), naa_exposures(findings, eni_owner_map(snap)), report)
    md = to_markdown(rows, report["meta"])
    print(md)
    if a.out:
        with open(a.out, "w") as f:
            f.write(md)
    return 0 if all(r["verdict"] in ("agree", "reachable (ports unverified)") for r in rows) else 4


if __name__ == "__main__":
    sys.exit(main())
