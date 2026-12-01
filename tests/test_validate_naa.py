"""Comparison logic of scripts/validate_against_naa.py, using NAA-shaped findings (no AWS calls)."""
import importlib.util
import os

from vpclens.report import analyze

_spec = importlib.util.spec_from_file_location(
    "naa", os.path.join(os.path.dirname(__file__), "..", "scripts", "validate_against_naa.py"))
naa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(naa)


def _finding(eni, port, igw="igw-0prod1a2b3c4d5e6f"):
    return {"FindingId": f"f-{eni}", "FindingComponents": [
        {"SequenceNumber": 1, "Component": {"Id": igw},
         "InboundHeader": {"Protocol": "6", "DestinationPortRanges": [{"From": port, "To": port}]}},
        {"SequenceNumber": 2, "Component": {"Id": "acl-0proddefault0001"}},
        {"SequenceNumber": 3, "Component": {"Id": eni}}]}


def test_agreement_on_demo(demo):
    report = analyze(demo)
    owners = naa.eni_owner_map(demo)
    assert owners["eni-0bastion00000001"] == "i-0b4571on1a2b3c4d5"
    assert owners["eni-0alba00000000001"].endswith("app/prod-web-alb/50dc6c495c0c9188")
    findings = [_finding("eni-0bastion00000001", 22), _finding("eni-0jenkins00000001", 443),
                _finding("eni-0jenkins00000001", 8080), _finding("eni-0jenkins00000001", 50000),
                _finding("eni-0alba00000000001", 443), _finding("eni-0albb00000000001", 80),
                _finding("eni-0rdsrep000000001", 3306),
                _finding("eni-0ecspreview00001", 3000, "igw-0dev9a8b7c6d5e4f"),
                _finding("eni-0devbox000000001", 22, "igw-0dev9a8b7c6d5e4f"),
                # NAA follows ALB paths to the targets: the last ENI on the path is the destination
                _finding("eni-0web100000000001", 8080), _finding("eni-0web200000000001", 8080)]
    rows = naa.compare(naa.lens_exposures(report), naa.naa_exposures(findings, owners), report)
    assert {r["verdict"] for r in rows} == {"agree"}, rows
    assert len(rows) == 8


def test_disagreements_are_reported(demo):
    report = analyze(demo)
    owners = naa.eni_owner_map(demo)
    findings = [_finding("eni-0bastion00000001", 2222), _finding("eni-0web100000000001", 22)]
    rows = {r["label"]: r["verdict"] for r in naa.compare(
        naa.lens_exposures(report), naa.naa_exposures(findings, owners), report)}
    assert rows["prod-bastion"] == "ports differ"
    assert rows["web-1"] == "ports differ"
    assert rows["jenkins"] == "VPC Lens only"
    md = naa.to_markdown(naa.compare(naa.lens_exposures(report), naa.naa_exposures(findings, owners), report),
                         report["meta"])
    assert md.startswith("# VPC Lens vs AWS Network Access Analyzer") and "| web-1 |" in md


def test_results_markdown_omits_account_id(demo):
    """RESULTS.md gets committed, so the account ID must not appear in it (not even inside ARN labels)."""
    report = analyze(demo)
    acct = report["meta"]["account_id"]
    assert acct
    owners = naa.eni_owner_map(demo)
    rows = naa.compare(naa.lens_exposures(report), naa.naa_exposures([], owners), report)
    rows.append({"resource": "x", "label": f"arn:aws:lambda:us-west-2:{acct}:function:f", "vpclens": ["tcp/22"],
                 "naa": [], "verdict": "VPC Lens only"})
    md = naa.to_markdown(rows, report["meta"])
    assert acct not in md and "<account-id>" in md


def test_naa_without_port_detail_is_unverified_not_agree(demo):
    report = analyze(demo)
    owners = naa.eni_owner_map(demo)
    f = _finding("eni-0bastion00000001", 22)
    f["FindingComponents"][0].pop("InboundHeader")
    rows = {r["label"]: r["verdict"] for r in naa.compare(
        naa.lens_exposures(report), naa.naa_exposures([f], owners), report)}
    assert rows["prod-bastion"] == "reachable (ports unverified)"
