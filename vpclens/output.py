"""Text exports of a report: Markdown, CSV, SARIF 2.1.0, and the human-readable delta."""
from __future__ import annotations

import csv
import io
import json

from . import PROJECT_URL, __version__
from .rules import RULE_INFO, SEVERITY_ORDER

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub code scanning reads `security-severity` (0-10) to bucket alerts into critical/high/medium/low.
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def filter_findings(report: dict, min_severity: str = "info") -> list[dict]:
    cut = SEVERITY_ORDER.index(min_severity)
    return [f for f in report["findings"] if SEVERITY_ORDER.index(f["severity"]) <= cut]


def _short(rid: str) -> str:
    return rid.split("/")[-1] if rid.startswith("arn:") else rid


def _where(f: dict) -> str:
    if f.get("primary_label"):
        pid = _short(f["primary_resource"]) if f.get("primary_resource") else ""
        return f"{f['primary_label']} ({pid})" if pid and pid != f["primary_label"] else f["primary_label"]
    return ", ".join(_short(r) for r in f["resources"][:3]) + ("…" if len(f["resources"]) > 3 else "")


_MD_SPECIAL = "\\`*_[]()<>!|#"


def md_escape(s) -> str:
    """Escape Markdown/HTML syntax in text that may come from AWS tags or descriptions, so a resource
    named `![x](https://evil/pixel)` can't inject links, images or HTML into tickets and PR comments."""
    return "".join("\\" + c if c in _MD_SPECIAL else c for c in str(s)).replace("\n", " ")


def _fence(lines: list[str]) -> str:
    """A code fence longer than any backtick run inside, so tag text can't close the block early."""
    import re
    longest = max((len(m) for ln in lines for m in re.findall(r"`+", ln)), default=0)
    return "`" * max(3, longest + 1)


def _md_cell(s: str) -> str:
    return md_escape(s)


_CSV_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(v) -> str:
    """Neutralise spreadsheet formula injection (CWE-1236): a tag value like =HYPERLINK(...) must stay text."""
    s = "" if v is None else str(v)
    return "'" + s if s.startswith(_CSV_TRIGGERS) else s


def to_json(report: dict, findings: list[dict]) -> str:
    """Versioned, self-describing JSON: a failed scan can never be mistaken for an empty (clean) list."""
    m = report["meta"]
    doc = {"tool": "vpclens", "version": m.get("version"), "contract": m.get("contract"),
           "account_id": m.get("account_id"), "region": m.get("region"), "collected_at": m.get("collected_at"),
           "scan_status": m.get("scan_status"), "scan_status_reason": m.get("scan_status_reason"),
           "summary": {k: report["summary"].get(k) for k in ("grade", "score", "internet_exposed",
                                                              "findings_by_severity", "suppressed")},
           "findings": findings, "suppressed": report.get("suppressed", [])}
    return json.dumps(doc, indent=2) + "\n"


def to_markdown(report: dict, findings: list[dict]) -> str:
    m, s = report["meta"], report["summary"]
    lines = [f"## VPC Lens findings — account {m.get('account_id')} / {m.get('region')}",
             "",
             f"Collected {m.get('collected_at') or m.get('generated_at')} · scan {m.get('scan_status', 'complete')} · "
             f"grade **{s.get('grade') or 'N/A'}** (score {s.get('score') if s.get('score') is not None else 'N/A'}) · "
             f"{s['internet_exposed']} internet-exposed resource(s)", ""]
    if m.get("scan_status") in ("failed", "partial"):
        lines += [f"> ⚠️ **Scan {m.get('scan_status')}:** {md_escape(m.get('scan_status_reason'))}"
                  + (" No findings below means nothing was analysed — not that the account is clean."
                     if m.get("scan_status") == "failed" else ""), ""]
    lines += ["| Severity | Finding | Resource | Fix |", "|---|---|---|---|"]
    for f in findings:
        lines.append(f"| {f['severity'].upper()} | {_md_cell(f['title'])} | {_md_cell(_where(f))} | "
                     f"{_md_cell(f['remediation'])} |")
    for f in findings:
        lines += ["", f"### {f['id']} · {f['severity'].upper()} · {_md_cell(f['title'])}", "",
                  md_escape(f["description"]), "", "**Evidence**", ""] + [f"- {md_escape(e)}" for e in f["evidence"]]
        lines += ["", f"**Remediation:** {md_escape(f['remediation'])}"]
        if f.get("fix_commands"):
            fence = _fence(f["fix_commands"])
            lines += ["", fence + "sh"] + f["fix_commands"] + [fence]
        if f.get("compliance"):
            lines += ["", "Compliance: " + ", ".join(f["compliance"])]
    sup = report.get("suppressed", [])
    if sup:
        lines += ["", f"### Suppressed ({len(sup)})", "", "| Finding | Reason | Owner | Expires |", "|---|---|---|---|"]
        lines += [f"| {_md_cell(f['title'])} | {_md_cell(f['suppression'].get('reason', ''))} | "
                  f"{_md_cell(f['suppression'].get('owner', ''))} | {_md_cell(f['suppression'].get('expires', ''))} |"
                  for f in sup]
    return "\n".join(lines) + "\n"


def to_csv(report: dict, findings: list[dict]) -> str:
    buf = io.StringIO()
    m = report["meta"]
    if m.get("scan_status") in ("failed", "partial"):
        buf.write(f"# scan {m['scan_status']}: {m.get('scan_status_reason', '')}\n")
    w = csv.writer(buf)
    w.writerow(["id", "severity", "rule_id", "title", "resource", "resources", "category", "remediation",
                "fix_commands", "compliance", "fingerprint", "is_new", "suppressed"])
    rows = [(f, "") for f in findings] + [(f, f["suppression"].get("reason", "yes"))
                                          for f in report.get("suppressed", [])]
    for f, sup in rows:
        w.writerow([csv_safe(x) for x in (
            f["id"], f["severity"], f["rule_id"], f["title"], _where(f), " ".join(f["resources"]), f["category"],
            f["remediation"], " && ".join(c for c in f.get("fix_commands", []) if not c.startswith("#")),
            "; ".join(f.get("compliance", [])), f.get("fingerprint", ""), str(bool(f.get("is_new"))).lower(), sup)])
    return buf.getvalue()


def _names(report: dict) -> dict[str, str]:
    names = {n["id"]: n["label"] for n in report["nodes"]}
    names.update({sid: g.get("name") or sid for sid, g in report.get("security_groups", {}).items()})
    return names


def to_sarif(report: dict, findings: list[dict], artifact_uri: str = "vpclens-snapshot.json") -> str:
    """SARIF 2.1.0 for GitHub code scanning and other SARIF consumers.

    - Rules are split by severity (`IMDSV1/high`, `IMDSV1/low`) because GitHub reads `security-severity`
      only from rule metadata; one rule id per severity keeps each alert's severity correct.
    - Cloud resources have no source file: results point at the analysed snapshot (physical location) and
      name each AWS resource as a logical location.
    - A failed/partial scan is reported in `invocations` (executionSuccessful=false), so an empty result list
      can't silently close existing alerts.
    - Suppressed findings are emitted with `suppressions` (kind external) instead of being dropped.
    """
    m, names = report["meta"], _names(report)
    rules, index = [], {}

    def rule_for(f):
        rid = f"{f['rule_id']}/{f['severity']}"
        if rid not in index:
            index[rid] = len(rules)
            info = RULE_INFO.get(f["rule_id"], f["rule_id"])
            rules.append({
                "id": rid, "name": f["rule_id"].title().replace("-", ""),
                "shortDescription": {"text": info},
                "fullDescription": {"text": f"{info} ({f['severity']} severity in VPC Lens's model)."},
                "helpUri": f"{PROJECT_URL}#rules",
                "help": {"text": f["remediation"], "markdown": md_escape(f["remediation"])},
                "properties": {"tags": ["security", "aws", f["category"]] + f.get("compliance", []),
                               "security-severity": SECURITY_SEVERITY[f["severity"]], "problem.severity":
                               SARIF_LEVEL[f["severity"]]},
            })
        return rid

    def result(f, suppression=None):
        rid = rule_for(f)
        r = {"ruleId": rid, "ruleIndex": index[rid], "level": SARIF_LEVEL[f["severity"]],
             "message": {"text": f"{f['title']}. {f['remediation']}"},
             "locations": [{
                 "physicalLocation": {"artifactLocation": {"uri": artifact_uri}},
                 "logicalLocations": [{"name": names.get(rid_, rid_), "kind": "resource",
                                       "fullyQualifiedName": f"aws:{m.get('account_id')}:{m.get('region')}:{rid_}"}
                                      for rid_ in f["resources"][:5]]}],
             "partialFingerprints": {"vpclens/v1": f["fingerprint"]},
             "properties": {"severity": f["severity"], "evidence": f["evidence"],
                            "fix_commands": f.get("fix_commands", [])}}
        if suppression:
            r["suppressions"] = [{"kind": "external", "justification": suppression.get("reason", ""),
                                  "properties": {k: suppression.get(k) for k in ("owner", "expires", "source")}}]
        return r

    results = [result(f) for f in findings] + [result(f, f["suppression"]) for f in report.get("suppressed", [])]
    ok = m.get("scan_status", "complete") == "complete"
    invocation = {"executionSuccessful": ok}
    if not ok:
        invocation["toolExecutionNotifications"] = [
            {"level": "error" if m["scan_status"] == "failed" else "warning",
             "message": {"text": m.get("scan_status_reason", "")}}] + [
            {"level": "warning", "message": {"text": f"{e['service']}.{e['call']}: {e['error']}"}}
            for e in m.get("collection_errors", [])[:50]]
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "VPC Lens", "version": __version__, "informationUri": PROJECT_URL,
                                         "rules": rules}},
                     "invocations": [invocation],
                     "automationDetails": {"id": f"vpclens/{m.get('account_id')}/{m.get('region')}/"},
                     "results": results}]}
    return json.dumps(doc, indent=2)


def delta_text(report: dict, markdown: bool = False) -> str:
    d = report["summary"].get("delta")
    if not d:
        return "no baseline\n"
    h = "### " if markdown else ""
    b = "- " if markdown else "  "
    if d.get("unavailable"):
        return f"{h}Comparison not possible\n{b}{d['unavailable']}\n"
    byid = {f["id"]: f for f in report["findings"]}
    new = [byid[i] for i in d["new_findings"]]
    na = lambda v: "N/A" if v is None else v  # noqa: E731
    out = [f"{h}Changes since {d['baseline_collected_at']}",
           f"{b}grade {na(d['grade_before'])} → {na(d['grade_after'])}, score "
           f"{na(d['score_before'])} → {na(d['score_after'])}",
           f"{b}{len(new)} new, {len(d.get('escalated_findings', []))} escalated, "
           f"{len(d['resolved_findings'])} resolved finding(s); "
           f"{len(d['new_exposures'])} newly exposed, {len(d['resolved_exposures'])} no longer exposed"]
    if d.get("note"):
        out.append(f"{b}note: {d['note']}")
    out.append("")
    if new:
        out.append(f"{h}New")
        out += [f"{b}{f['severity'].upper():8} {f['title']}" for f in new]
        out.append("")
    if d.get("escalated_findings"):
        out.append(f"{h}Escalated")
        for e in d["escalated_findings"]:
            f = byid[e["id"]]
            out.append(f"{b}{f['severity'].upper():8} {f['title']}  ({'; '.join(e['changes'])})")
        out.append("")
    if d["resolved_findings"]:
        out.append(f"{h}Resolved")
        out += [f"{b}{f['severity'].upper():8} {f['title']}" for f in d["resolved_findings"]]
    return "\n".join(out).rstrip() + "\n"
