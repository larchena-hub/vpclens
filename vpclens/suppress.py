"""Suppressions: accept a known finding, with a reason, an owner and an expiry date.

`.vpclens.toml` (picked up automatically from the working directory, or passed with --suppressions):

    [[suppress]]
    fingerprint = "EXPOSED-ADMIN:i-0b4571on1a2b3c4d5"   # exact match (shown in every report/finding)
    reason = "Bastion is a monitored honeypot"
    owner = "secops@example.com"
    expires = 2027-01-31                                # required: suppressions must be revisited

    [[suppress]]
    rule = "SUBNET-AUTO-PUBLIC-IP"                      # or match by rule + resource (glob on id or name)
    resource = "dev-*"
    reason = "Dev sandbox subnets are public by design"
    expires = 2026-12-31

Suppressed findings are removed from findings[], the grade and every --fail-on gate, but are kept in
report["suppressed"] (and SARIF `suppressions`) so they stay visible. An expired suppression puts the
finding back, marked `suppression_expired`. Entries that match nothing are reported as stale.
"""
from __future__ import annotations

import datetime as _dt
import fnmatch
import os

DEFAULT_FILE = ".vpclens.toml"


class SuppressionError(ValueError):
    pass


def load(path: str | None) -> tuple[list[dict], str | None]:
    """Load suppressions from `path`, or from ./.vpclens.toml if present. Returns (entries, source)."""
    if path is None:
        if not os.path.exists(DEFAULT_FILE):
            return [], None
        path = DEFAULT_FILE
    import tomllib
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except FileNotFoundError:
        raise SuppressionError(f"{path}: no such file") from None
    except tomllib.TOMLDecodeError as e:
        raise SuppressionError(f"{path}: invalid TOML: {e}") from None
    entries = doc.get("suppress", [])
    if not isinstance(entries, list):
        raise SuppressionError(f"{path}: expected [[suppress]] tables")
    for i, e in enumerate(entries, 1):
        where = f"{path}: [[suppress]] #{i}"
        if not (e.get("fingerprint") or e.get("rule")):
            raise SuppressionError(f"{where}: needs `fingerprint` or `rule`")
        if not str(e.get("reason", "")).strip():
            raise SuppressionError(f"{where}: needs a `reason`")
        exp = e.get("expires")
        if exp is None:
            raise SuppressionError(f"{where}: needs an `expires` date (e.g. expires = 2027-01-31)")
        if isinstance(exp, str):
            try:
                exp = _dt.date.fromisoformat(exp)
            except ValueError:
                raise SuppressionError(f"{where}: `expires` must be a date like 2027-01-31") from None
        if isinstance(exp, _dt.datetime):
            exp = exp.date()
        e["expires"] = exp
    return entries, path


def _matches(e: dict, f) -> bool:
    if e.get("fingerprint"):
        return e["fingerprint"] == f.fingerprint
    if e["rule"] != f.rule_id:
        return False
    pat = e.get("resource")
    if not pat:
        return True
    cands = [x for x in [f.primary_resource, f.primary_label, *f.resources] if x]
    return any(fnmatch.fnmatchcase(c, pat) for c in cands)


def apply(findings: list, entries: list[dict], source: str | None, today: _dt.date | None = None):
    """Split findings into (active, suppressed, expired_info, stale_entries).

    suppressed: list of (finding, suppression dict); expired_info: {fingerprint: info} for findings that
    stay active because their suppression expired.
    """
    today = today or _dt.date.today()
    active, suppressed, expired, used = [], [], {}, set()
    for f in findings:
        hit = next((i for i, e in enumerate(entries) if _matches(e, f)), None)
        if hit is None:
            active.append(f)
            continue
        used.add(hit)
        e = entries[hit]
        info = {"reason": e["reason"], "owner": e.get("owner", ""), "expires": e["expires"].isoformat(),
                "source": source}
        if e["expires"] < today:
            expired[f.fingerprint] = {"reason": e["reason"], "expired": e["expires"].isoformat()}
            active.append(f)
        else:
            suppressed.append((f, info))
    stale = [{k: (v.isoformat() if isinstance(v, _dt.date) else v) for k, v in e.items()}
             for i, e in enumerate(entries) if i not in used]
    return active, suppressed, expired, stale
