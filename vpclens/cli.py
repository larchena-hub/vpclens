"""vpclens command line.

  vpclens demo     [-o demo.html]
  vpclens scan     [--profile P] [--region R] [-o report.html] [--snapshot-out snap.json] [--fail-on high]
  vpclens report   SNAPSHOT.json [-o report.html] [--compare BASELINE.json]
  vpclens findings SNAPSHOT.json [--format text|json|markdown|csv|sarif] [--min-severity low] [--fail-on high]
  vpclens diff     BASELINE.json CURRENT.json [--format text|markdown|json] [--fail-on-new high]

Exit codes: 0 ok · 1 bad input / AWS auth problem · 2 --fail-on / --fail-on-new gate tripped ·
            3 scan failed or (with a gate and without --allow-partial) partial.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .rules import SEVERITY_ORDER

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m",
          "info": "\033[2m", "warn": "\033[1;33m", "bad": "\033[1;31m"}
RESET = "\033[0m"
EXIT_OK, EXIT_INPUT, EXIT_GATE, EXIT_INCOMPLETE = 0, 1, 2, 3


class UserError(Exception):
    """An error the user can fix: printed as one line, no traceback."""


def _suppressions(a):
    from .suppress import SuppressionError, load
    try:
        entries, src = load(getattr(a, "suppressions", None))
    except SuppressionError as e:
        raise UserError(str(e)) from None
    if src:
        print(f"  using {len(entries)} suppression(s) from {src}", file=sys.stderr)
    return entries, src


def _write(path: str, text: str):
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    except OSError as e:
        raise UserError(f"cannot write {path}: {e.strerror}") from None
    print(f"  wrote {path}", file=sys.stderr)


def _load(path: str) -> dict:
    from .collect import SNAPSHOT_FORMAT
    try:
        with open(path, encoding="utf-8") as f:
            snap = json.load(f)
    except FileNotFoundError:
        raise UserError(f"{path}: no such file") from None
    except IsADirectoryError:
        raise UserError(f"{path}: is a directory, expected a snapshot .json file") from None
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise UserError(f"{path}: not valid JSON — expected a snapshot written by "
                        "`vpclens scan --snapshot-out`") from None
    if not isinstance(snap, dict) or snap.get("format") != SNAPSHOT_FORMAT:
        hint = " (this looks like a report JSON, not a snapshot)" if isinstance(snap, dict) and "findings" in snap else ""
        raise UserError(f"{path}: not a {SNAPSHOT_FORMAT} file{hint}")
    return snap


def _colorizer(stream):
    on = stream.isatty() and not os.environ.get("NO_COLOR")
    return (lambda k, t: f"{COLORS[k]}{t}{RESET}") if on else (lambda k, t: t)


def _status_banner(report: dict, out):
    m, c = report["meta"], _colorizer(out)
    st = m.get("scan_status", "complete")
    if st == "failed":
        print(c("bad", f"\n✖ SCAN FAILED — {m.get('scan_status_reason')}"), file=out)
    elif st == "partial":
        print(c("warn", f"\n! PARTIAL SCAN — {m.get('scan_status_reason')}"), file=out)


def _print_summary(report: dict, out, min_sev="info"):
    s, m, c = report["summary"], report["meta"], _colorizer(out)
    _status_banner(report, out)
    grade = s.get("grade") or "N/A"
    score = s["score"] if s.get("score") is not None else "N/A"
    print(f"\nVPC Lens {m['version']} — account {m.get('account_id') or 'unknown'} {m.get('region')} "
          f"({m.get('source')}, collected {m.get('collected_at') or 'unknown'})", file=out)
    print(f"  {s['vpcs']} VPCs · {s['subnets']} subnets · {s['resources']} resources · "
          f"{s['internet_exposed']} internet-exposed · grade {grade} (score {score})", file=out)
    if s.get("grade_reason"):
        print(f"  {s['grade_reason']}", file=out)
    print("  " + "  ".join(c(k, f"{k}:{v}") for k, v in s["findings_by_severity"].items()), file=out)
    cutoff = SEVERITY_ORDER.index(min_sev)
    shown = 0
    for f in report["findings"]:
        if SEVERITY_ORDER.index(f["severity"]) <= cutoff:
            shown += 1
            new = (c("warn", " NEW") if f.get("is_new") else c("warn", " ESCALATED") if f.get("is_escalated")
                   else c("warn", " (suppression expired)") if f.get("suppression_expired") else "")
            print(f"  {c(f['severity'], format(f['severity'].upper(), '<8'))} {f['rule_id']:<24} "
                  f"{f['title']}{new}", file=out)
    if s.get("suppressed"):
        print(f"  ({s['suppressed']} finding(s) suppressed — see the report's Suppressed section)", file=out)
    for st in m.get("stale_suppressions", []):
        print(c("warn", f"  ! stale suppression (matches nothing): {st.get('fingerprint') or st.get('rule')}"
                        f" — {st.get('reason')}"), file=out)
    hidden = len(report["findings"]) - shown
    if hidden:
        print(f"  ({hidden} finding(s) below {min_sev} not shown — use --min-severity info)", file=out)


def _emit(report: dict, args):
    from .render import render_html
    if getattr(args, "json_out", None):
        _write(args.json_out, json.dumps(report, indent=2))
    if args.output:
        _write(args.output, render_html(report))
    _print_summary(report, sys.stderr, getattr(args, "min_severity", "low"))
    if report["summary"].get("delta"):
        from .output import delta_text
        print("\n" + delta_text(report), file=sys.stderr)


def _gate(report: dict, fail_on: str | None, allow_partial: bool) -> int:
    st = report["meta"].get("scan_status", "complete")
    if st == "failed":
        print("✖ exit 3: scan failed — refusing to report a pass on an empty inventory", file=sys.stderr)
        return EXIT_INCOMPLETE
    if fail_on:
        if st == "partial" and not allow_partial:
            print("✖ exit 3: partial scan (use --allow-partial to gate on what was collected)", file=sys.stderr)
            return EXIT_INCOMPLETE
        hits = [f for f in report["findings"]
                if SEVERITY_ORDER.index(f["severity"]) <= SEVERITY_ORDER.index(fail_on)]
        if hits:
            print(f"✖ exit 2: {len(hits)} finding(s) at or above {fail_on}", file=sys.stderr)
            return EXIT_GATE
    return EXIT_OK


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        "vpclens", description="See what the internet can actually reach in your AWS VPCs.",
        epilog="Exit codes: 0 ok, 1 bad input/credentials, 2 severity gate tripped, 3 scan failed/incomplete.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")
    sev = dict(choices=SEVERITY_ORDER, metavar="SEVERITY")

    dm = sub.add_parser("demo", help="render the built-in demo environment (no AWS account needed)")
    dm.add_argument("-o", "--output", default="vpclens-demo.html", help="HTML report path (default: %(default)s)")
    dm.add_argument("--json-out", metavar="PATH", help="also write the analysed report as JSON")
    dm.add_argument("--snapshot-out", metavar="PATH", help="also write the demo's raw snapshot JSON")

    sc = sub.add_parser("scan", help="scan a live AWS account (read-only; see docs/iam-policy.json)")
    sc.add_argument("--profile", help="AWS CLI profile to use (default: environment / default profile)")
    sc.add_argument("--region", help="region to scan (default: the profile's region)")
    sc.add_argument("-o", "--output", default="vpclens-report.html", help="HTML report path (default: %(default)s)")
    sc.add_argument("--snapshot-out", metavar="PATH", help="save the raw snapshot to re-analyse offline later")
    sc.add_argument("--json-out", metavar="PATH", help="also write the analysed report as JSON")
    sc.add_argument("--compare", metavar="BASELINE", help="earlier snapshot to show new/resolved findings against")
    sc.add_argument("--fail-on", help="exit 2 if any finding is at or above this severity", **sev)
    sc.add_argument("--allow-partial", action="store_true", help="with --fail-on: gate even if some API calls failed")

    rp = sub.add_parser("report", help="render an HTML report from a saved snapshot")
    rp.add_argument("snapshot", help="snapshot JSON written by `scan --snapshot-out`")
    rp.add_argument("-o", "--output", default="vpclens-report.html", help="HTML report path (default: %(default)s)")
    rp.add_argument("--json-out", metavar="PATH", help="also write the analysed report as JSON")
    rp.add_argument("--compare", metavar="BASELINE", help="earlier snapshot to show new/resolved findings against")

    fd = sub.add_parser("findings", help="print findings for tickets or CI (text, JSON, Markdown, CSV, SARIF)")
    fd.add_argument("snapshot", help="snapshot JSON written by `scan --snapshot-out`")
    fd.add_argument("--format", choices=["text", "json", "markdown", "csv", "sarif"], default="text",
                    help="output format (default: %(default)s)")
    fd.add_argument("--min-severity", default="low", help="lowest severity to include (default: %(default)s)", **sev)
    fd.add_argument("--fail-on", help="exit 2 if any finding is at or above this severity", **sev)
    fd.add_argument("--allow-partial", action="store_true", help="with --fail-on: gate even if some API calls failed")
    fd.add_argument("-o", "--output", metavar="PATH", help="write to a file instead of stdout")

    df = sub.add_parser("diff", help="compare two snapshots: new and resolved findings/exposures")
    df.add_argument("baseline", help="the earlier snapshot")
    df.add_argument("current", help="the newer snapshot")
    df.add_argument("--format", choices=["text", "markdown", "json"], default="text",
                    help="output format (default: %(default)s)")
    df.add_argument("--fail-on-new", help="exit 2 if a NEW or ESCALATED finding is at or above this severity", **sev)
    for sp in (dm, sc, rp, fd, df):
        sp.add_argument("--suppressions", metavar="FILE",
                        help="TOML file of accepted findings (default: ./.vpclens.toml if present)")
    return p


def _run(a) -> int:
    from .report import analyze
    if a.cmd == "demo":
        from .demo import build_demo_snapshot
        snap = build_demo_snapshot()
        if a.snapshot_out:
            _write(a.snapshot_out, json.dumps(snap, indent=1))
        _emit(analyze(snap, None, *_suppressions(a)), a)
        return EXIT_OK

    if a.cmd == "scan":
        from .collect import collect
        baseline = _load(a.compare) if a.compare else None
        print("Collecting (read-only) from AWS…", file=sys.stderr)
        snap = collect(a.profile, a.region, log=lambda msg: print(msg, file=sys.stderr))
        if a.snapshot_out:
            _write(a.snapshot_out, json.dumps(snap, indent=1))
        report = analyze(snap, baseline, *_suppressions(a))
        _emit(report, a)
        return _gate(report, a.fail_on, a.allow_partial)

    if a.cmd == "report":
        report = analyze(_load(a.snapshot), _load(a.compare) if a.compare else None, *_suppressions(a))
        _emit(report, a)
        return EXIT_OK if report["meta"]["scan_status"] != "failed" else EXIT_INCOMPLETE

    if a.cmd == "findings":
        from . import output
        report = analyze(_load(a.snapshot), None, *_suppressions(a))
        fs = output.filter_findings(report, a.min_severity)
        if a.format == "text":
            if a.output:
                import io
                buf = io.StringIO()
                _print_summary(report, buf, a.min_severity)
                _write(a.output, buf.getvalue())
            else:
                _print_summary(report, sys.stdout, a.min_severity)
        else:
            text = {"json": lambda: output.to_json(report, fs),
                    "markdown": lambda: output.to_markdown(report, fs),
                    "csv": lambda: output.to_csv(report, fs),
                    "sarif": lambda: output.to_sarif(report, fs, os.path.basename(a.snapshot)) + "\n"}[a.format]()
            if a.output:
                _write(a.output, text)
            else:
                sys.stdout.write(text)
            _status_banner(report, sys.stderr)
        return _gate(report, a.fail_on, a.allow_partial)

    if a.cmd == "diff":
        from .output import delta_text
        report = analyze(_load(a.current), _load(a.baseline), *_suppressions(a))
        d = report["summary"]["delta"]
        if d.get("unavailable"):
            _status_banner(report, sys.stderr)
            print(f"✖ exit 3: comparison not possible — {d['unavailable']}", file=sys.stderr)
            if a.format == "json":
                sys.stdout.write(json.dumps(d, indent=2) + "\n")
            return EXIT_INCOMPLETE
        if a.format == "json":
            byid = {f["id"]: f for f in report["findings"]}
            sys.stdout.write(json.dumps({**d, "new_findings": [byid[i] for i in d["new_findings"]]}, indent=2) + "\n")
        else:
            sys.stdout.write(delta_text(report, markdown=a.format == "markdown"))
        _status_banner(report, sys.stderr)
        if report["meta"]["scan_status"] == "failed":
            return EXIT_INCOMPLETE
        if a.fail_on_new:
            cut = SEVERITY_ORDER.index(a.fail_on_new)
            if any(SEVERITY_ORDER.index(f["severity"]) <= cut for f in report["findings"]
                   if f.get("is_new") or f.get("is_escalated")):
                print(f"✖ exit 2: new or escalated finding(s) at or above {a.fail_on_new}", file=sys.stderr)
                return EXIT_GATE
        return EXIT_OK
    return EXIT_INPUT


def main(argv=None) -> int:
    a = _parser().parse_args(argv)
    try:
        return _run(a)
    except UserError as e:
        print(f"vpclens: error: {e}", file=sys.stderr)
        return EXIT_INPUT
    except BrokenPipeError:  # e.g. `vpclens findings snap.json | head`
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        return EXIT_OK
    except KeyboardInterrupt:
        return 130
    except Exception as e:  # noqa: BLE001 - map AWS SDK auth/config errors to one readable line
        name = type(e).__name__
        if name == "AWSConnectionError":
            print(f"vpclens: cannot reach AWS: {e}\n  Check network/proxy settings and the --region.",
                  file=sys.stderr)
            return EXIT_INCOMPLETE
        if name in ("AWSCredentialsError", "NoCredentialsError", "ProfileNotFound", "PartialCredentialsError", "NoRegionError",
                    "TokenRetrievalError", "SSOTokenLoadError", "UnauthorizedSSOTokenError"):
            print(f"vpclens: AWS credentials problem: {e}\n  Configure credentials (aws configure / "
                  "aws sso login / AWS_PROFILE) for a principal with docs/iam-policy.json attached.", file=sys.stderr)
            return EXIT_INPUT
        raise


if __name__ == "__main__":
    sys.exit(main())
