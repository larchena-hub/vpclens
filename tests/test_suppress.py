import datetime as dt
import json

import pytest

from vpclens.cli import main
from vpclens.report import analyze
from vpclens.suppress import SuppressionError, load

TOML = '''
[[suppress]]
fingerprint = "EXPOSED-ADMIN:i-0b4571on1a2b3c4d5"
reason = "honeypot"
owner = "secops"
expires = 2099-01-01

[[suppress]]
rule = "VPC-NO-FLOW-LOGS"
resource = "dev-*"
reason = "cost"
expires = 2000-01-01

[[suppress]]
rule = "NO-SUCH-RULE"
reason = "stale on purpose"
expires = 2099-01-01
'''


@pytest.fixture
def sup_file(tmp_path):
    p = tmp_path / "s.toml"
    p.write_text(TOML)
    return str(p)


def test_suppression_moves_finding_out_of_grade(demo, sup_file):
    entries, src = load(sup_file)
    r = analyze(demo, suppressions=entries, suppression_source=src)
    assert not any(f["fingerprint"] == "EXPOSED-ADMIN:i-0b4571on1a2b3c4d5" for f in r["findings"])
    s = r["suppressed"]
    assert len(s) == 1 and s[0]["id"] == "S-001" and s[0]["suppression"]["reason"] == "honeypot"
    assert r["summary"]["suppressed"] == 1 and r["summary"]["findings_by_severity"]["critical"] == 2
    assert [f["id"] for f in r["findings"]][:2] == ["F-001", "F-002"]   # ids renumbered without gaps


def test_expired_and_stale(demo, sup_file):
    entries, src = load(sup_file)
    r = analyze(demo, suppressions=entries, suppression_source=src)
    dev = next(f for f in r["findings"] if f["rule_id"] == "VPC-NO-FLOW-LOGS" and "dev-sandbox" in f["title"])
    assert dev["suppression_expired"] == {"reason": "cost", "expired": "2000-01-01"}
    assert [x["rule"] for x in r["meta"]["stale_suppressions"]] == ["NO-SUCH-RULE"]


@pytest.mark.parametrize("bad,msg", [
    ('[[suppress]]\nrule = "X"\nexpires = 2099-01-01\n', "needs a `reason`"),
    ('[[suppress]]\nrule = "X"\nreason = "r"\n', "needs an `expires`"),
    ('[[suppress]]\nreason = "r"\nexpires = 2099-01-01\n', "needs `fingerprint` or `rule`"),
    ('[[suppress]\n', "invalid TOML"),
])
def test_invalid_files_are_rejected(tmp_path, bad, msg):
    p = tmp_path / "bad.toml"
    p.write_text(bad)
    with pytest.raises(SuppressionError, match=msg):
        load(str(p))


def test_suppressed_findings_do_not_trip_gates(tmp_path, demo, capsys):
    snap = tmp_path / "s.json"
    snap.write_text(json.dumps(demo))
    sup = tmp_path / "sup.toml"
    lines = []
    from vpclens.report import analyze as an
    for f in an(demo)["findings"]:
        if f["severity"] == "critical":
            lines.append(f'[[suppress]]\nfingerprint = "{f["fingerprint"]}"\nreason = "accepted"\n'
                         f'expires = {(dt.date.today() + dt.timedelta(days=30)).isoformat()}\n')
    sup.write_text("\n".join(lines))
    assert main(["findings", str(snap), "--fail-on", "critical", "--suppressions", str(sup)]) == 0
    capsys.readouterr()
    main(["findings", str(snap), "--format", "sarif", "--suppressions", str(sup)])
    sarif = json.loads(capsys.readouterr().out)
    supp = [r for r in sarif["runs"][0]["results"] if r.get("suppressions")]
    assert len(supp) == 3 and supp[0]["suppressions"][0]["justification"] == "accepted"


def test_default_file_is_picked_up(tmp_path, demo, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".vpclens.toml").write_text(TOML)
    (tmp_path / "s.json").write_text(json.dumps(demo))
    main(["findings", "s.json"])
    err = capsys.readouterr().err
    assert "using 3 suppression(s) from .vpclens.toml" in err
