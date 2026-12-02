# Changelog

## Unreleased: feedback from the real-AWS lab run

- **Fix commands run in every shell.** Double quotes instead of single, and no `$(...)` substitution, so the
  same line works in bash, zsh, PowerShell and Windows Command Prompt. The default-SG fix now lists one
  revoke per rule instead of a nested `describe` call. Tested.
- **Safer, complete fix commands.**
  - 0.0.0.0/0 hidden in a prefix list gets a complete `modify-managed-prefix-list` command (list ID, version
    from the scan, entry), the other groups and route tables that use the list, and the narrower alternative.
  - NACL deny entries get rule numbers that are free and sit just before the entry that currently allows
    the port, instead of fixed numbers that could collide or land after the allow.
  - IMDSv2 enforcement warns that software still using IMDSv1 loses credentials (check `MetadataNoToken`).
  - Flow-log fixes say the bucket placeholder must be replaced.
- **Attack-path highlights follow the drawn route.** A hop from a gateway to a resource now reuses the
  gateway's route to the resource's subnet and adds a short leg inside it, instead of being routed in a lane
  of its own beside the line it stands for.
- **Hover card no longer sticks** when the pointer leaves the window straight from a map item (also clears
  the finding-list hover preview).
- **Verdict panel reorganised:** grade and score as one labelled block, the reason for the grade, findings by
  severity as their own labelled group, then exposure and a labelled "Scanned" row. axe: 0 violations.
- **Terraform lab:** `var.instance_type` (new accounts have a 4-vCPU limit: use `t2.micro`), README notes on
  `PendingVerification` and Windows, and `.gitignore` covers the lab's `*-report.html` / `*-snapshot.json`.
- README screenshots regenerated.

## Unreleased — secret hygiene

- **Snapshots no longer store Lambda environment variables.** `list_functions` returns them, and they often hold
  secrets; the collector now keeps only the fields the analysis uses. Regression test with a moto canary.
- **`validate_against_naa.py` keeps the account ID out of `RESULTS.md`** (heading and ARN labels), since that
  file is meant to be committed.
- **`.gitignore` covers real-scan output and Terraform state:** `report.html`, `snap.json`, `snapshot.json`,
  SARIF, `*.tfstate`, `.terraform/`, `.env`.
- The GitHub Action example now says to run it in a private repository and limits artifact retention.

## Unreleased — chip-trace map layout and routing

The map is now placed and wired like a circuit board ([docs/ROUTING.md](docs/ROUTING.md)).

- **Orthogonal traces that never cross an icon, a label or an unrelated subnet.** Each connection is routed
  through the hierarchy (resource → subnet door → VPC door → …), with each container routed on its own by libavoid
  (WebAssembly, embedded). Before, traces passed through 12–14 icons on the sample maps; now none do, and none
  cross a box boundary they don't have to.
- **Lanes and bridges.** Connections that share a route run side by side in separate lanes (10px pitch, 14px for
  attack paths, one coloured lane per attack) and never overlap. Where two traces cross, the horizontal one hops
  over the other with a small bridge. Gutters are sized from the number of lanes that use them. Every bend gets a
  45° chamfer.
- **Cleaner crossings and lanes.** Ports on a resource are swapped when their traces cross (attack lanes into a
  gateway now nest instead of tangling). A clean-up pass separates any traces the router left on one line and
  removes short Z-jogs. Every crossing gets a bridge on whichever trace has straight track for it, with no
  chamfer right next to it, and a bundle of crossings gets one wide bridge.
- **Layout scorecard** (`bench/routing/score.mjs`): 18 criteria for connections and placement, 0–100. Demo 76.5 →
  86.9, sample 70.7 → 86.4.
- Gateways in a row are placed by weighted least squares, so a per-AZ NAT gateway stays above its column.
- **Structured placement on an 8px grid.**
  - Gateway row above a routing channel above an AZ × tier grid, with equal-width columns and equal-height rows.
  - Each gateway sits above the subnets it serves, and internet-facing VPCs go on top.
  - Peering and transit-gateway connectors are placed in free space between the VPCs they join.
  - Resource labels sit beside the icon, like part designators.
- Attack paths ride the same traces (hops follow existing routes, or are routed on demand), and attack-surface
  mode re-routes just the visible subgraph.
- If WebAssembly is unavailable the viewer falls back to the previous layout.
- The comparison bench is in `bench/routing/`: libavoid (flat and hierarchical), libavoided-js and grid-router
  were evaluated against the old Cytoscape `taxi` edges.

## Unreleased — "Drafting Line" UI redesign

The viewer now follows a written design system ([docs/DESIGN-SYSTEM.md](docs/DESIGN-SYSTEM.md)) instead of
generic dark-dashboard styling. The engine and the report contract are unchanged.

- **Ink on paper, light first, dark too.** All colour comes from design tokens; a theme toggle in the top bar
  remembers the choice. Exports (PNG, print) are always drawn in the light theme.
- **Colour has two jobs only:** severity (AWS Security Hub labels, Critical is the only red) and one
  Okabe–Ito colour per attack path, drawn bold on an ink casing with numbered hops.
- **Shape carries topology:** line weight and dash say what a connection is (internet trunk, route, NAT,
  peering, endpoint, SG reference); public subnets are hatched; peer VPCs are dashed.
- **Official AWS Architecture Icons**, unmodified, on the map and in lists (state is drawn outside the icon).
- **Report rail in numbered sections:** 1 Exposed now, 2 One change away, 3 Fixes, 4 Hardening. Grade letter is
  the headline, score beside it.
- **Hover a finding to preview its path; click to pin it.** Unrelated lines and labels go faint, icons never fade.
- **Title block** on the map (grade, account, Region, VPC, scan time, scope): a collapsed strip that expands on click.
- Map controls moved to one ink-ruled strip along the bottom edge. Failed scans are hatched and stamped, never red.
- Atkinson Hyperlegible Next and Mono are embedded (the report is still one offline file).
- axe-core: no serious or critical issues in either theme.

## 0.3.0 — 2026-11

### Fixed
- **Exact NACL evaluation.** The source range is partitioned at every NACL entry boundary and evaluated
  first-match per block. This removes the v0.2 approximations:
  - Two partial denies that together cover the range now correctly block.
  - deny-then-allow on the same block is correct.
  - Inbound and return traffic must match the same addresses.
  - Exposure sources are narrowed to what the NACL admits: an SG allowing `0.0.0.0/0` behind a NACL that
    only admits a corporate /24 is now medium, not critical.
- **Return path uses the attacker's source port.** Blocking only 1024–65535 outbound no longer counts as
  protection, because the attacker picks the source port.
- **`diff` and `--fail-on-new` missed escalations.** They now report *escalated* findings: higher severity,
  ports added, or source widened (e.g. SSH from a /32 to `0.0.0.0/0`). These fail `--fail-on-new`.
- **Comparing against a failed scan** listed everything as new or resolved. It is now refused (exit 3) with an
  explanation.
- **CSV formula injection** from tag values: cells are neutralised. **Markdown injection**: tag text is escaped,
  and code fences are longer than any backtick run inside them.
- **Failed and partial scans in machine outputs.** JSON is a versioned object with `scan_status`, CSV starts
  with a `# scan failed` line, and SARIF sets `invocations[].executionSuccessful=false`.
- **SARIF:**
  - Rule descriptions are generic per rule.
  - Rule ids are split by severity (`IMDSV1/high`), so GitHub shows the right severity.
  - Logical locations carry each resource's own name, and `informationUri` points at the project.
- **Risky fix commands now carry `# ⚠` warnings:** lockout, shared security groups, public-endpoint clients,
  NACL scope. "Empty the default SG" is withheld while the group is in use.
- **Load balancers:**
  - LB-target evidence now lists only the LB rules for the listener that reaches the target.
  - The partial-scan message names every failed call.
  - Unreachable AWS endpoints fail fast instead of 20 timeouts.
- `SG-UNUSED` no longer re-reports groups already covered by `SG-OPEN-LATENT`, which now offers a delete command.
- **Terraform lab:** the prefix-list rule is inline, avoiding inline vs `aws_security_group_rule` drift.
- **NAA cross-check script:** paths are attributed to their destination ENI (load-balancer targets are compared too).
  Rows without NAA port detail are "unverified", not "agree".

### Fixed from adversarial testing
About 60 hostile or unusual configurations were tested against v0.2.0. Each fix below has a regression test
in `tests/test_adversarial.py`.

- **Crashes:**
  - Any account with a **Gateway Load Balancer**: its listeners have no port.
  - **IPv6-only subnets**: they have no `CidrBlock`.
- **Missed exposure:**
  - **NLB → ALB chains**: load-balancer hops are now followed transitively with a worklist.
  - **Prefix-list route destinations** towards an IGW.
  - **IPv6 prefix delegation**: EKS pods.
  - **Protocols other than TCP/UDP/ICMP** (ESP, GRE…) behind an allow-all NACL.
  - **NACL egress allowing only some ports**: the attacker chooses the source port.
- **Wrong exposure:**
  - **Instance-id targets** now use the primary ENI's security groups only.
  - **Weight-0 forwards** and **unused targets** receive no traffic.
  - **Stopped instances** that keep an EIP are now latent.
  - **Disassociated route tables** and **detached IGWs** are ignored.
  - Null `Attachment` / `MetadataOptions` no longer crash.
- **Performance**, measured with the same synthetic environments:

  | Environment | v0.2 | v0.3 |
  |---|---|---|
  | 2,000 ENIs | 11.9 s | 1.6 s |
  | 2,000 ENIs, NACL blocking all TCP | 84 s | 5 s |
  | Worst case (30 rules/SG, 40 NACL entries, 50 routes) | 162 s | 10 s |
  | 5,000 ENIs | 29 s | 4.3 s |

  The gains come from NACL block evaluation memoised per (NACL, source, rule) and cached address parsing.

### Added
- **Suppressions** (`.vpclens.toml` or `--suppressions FILE`): match by fingerprint or rule plus resource glob.
  A reason and expiry date are required. Suppressed findings are excluded from grade and gates but listed in
  the report, Markdown and SARIF. Expired entries resurface, and stale entries are reported.
- **Workflows:**
  - GitHub Pages workflow publishing the live demo.
  - Tag-triggered PyPI release with trusted publishing.
  - CI runs the browser XSS test (Playwright Chromium) and `terraform validate` on the lab.

### Changed
- Python ≥ 3.11 (3.10 reached end of life in October 2026; `tomllib` is used for suppressions).
- Report contract 3: `suppressed[]`, `delta.escalated_findings` / `delta.unavailable`, `finding.is_escalated` / `changes`.

## 0.2.0 — 2026-11

### Fixed
- **False critical on hardened NACLs.** A NACL that only allows the VPC's own range (e.g. `allow 10.0.0.0/16`)
  was treated as admitting internet traffic. Allow rules now count only if they overlap *public* address
  space (`reachability.nacl_allowed`).
- **A failed scan was reported as a clean account.** No credentials or missing core permissions produced
  "100 / grade A" and exit 0. The report now carries `scan_status` (`complete` / `partial` / `failed`), shows
  no grade on failure, and every CLI command exits 3. Missing credentials stop the scan with a one-line error.
- `subnet_is_public` now agrees with the reachability engine (split default routes such as `0.0.0.0/1` + `128.0.0.0/1`).
- `findings --format json` ignored `--min-severity`.
- Python tracebacks on missing or invalid input files and on `| head` (broken pipe). These are now one-line errors.

### Added
- **Explanations:** every exposure lists `allowed_by` (the exact route, NACL rules, SG rule and LB listener).
  Every internet SG rule that is *not* effective gets a specific reason (`blocked`), which latent findings
  cite as evidence.
- **Customer-managed prefix lists** in SG rules are expanded. A prefix list hiding `0.0.0.0/0` is now caught.
  This needs `ec2:DescribeManagedPrefixLists` and `ec2:GetManagedPrefixListEntries`.
- **`vpclens diff BASELINE CURRENT`** with `--fail-on-new`, and `report/scan --compare BASELINE`. Findings have
  stable fingerprints; the report shows the score/grade trend and new/resolved findings.
- **Output formats:** `findings --format markdown | csv | sarif` (SARIF 2.1.0 with `security-severity` and partial
  fingerprints for GitHub code scanning); `scan --fail-on`, `--allow-partial`, `-o FILE`.
- **Copy-paste remediation:** findings carry `fix_commands` (AWS CLI) that revoke the exact offending rule.
- **New rule `EXPOSED-MGMT`** (high): Docker API, kubelet, Kubernetes API, Jenkins agent, Consul… reachable from the internet.
- **`scripts/validate_against_naa.py`:** cross-checks exposures against AWS Network Access Analyzer.
- `docs/DESIGN.md`: semantics, approximations, severity model, threat model.

### Changed
- **Grade** is now based on the worst open issue (F any critical, D any high, C more than 3 medium, B any medium,
  A otherwise), with an explanation of what would raise it. The numeric score remains for trends.
- **Finding titles name the resource** (e.g. "SSH (22) reachable from the internet on prod-bastion").
- **Severity calibration:**
  - IMDSv1 is high only when an application port is exposed and the instance has a role (SSRF needs an app).
  - NACL findings on private-only subnets are rolled into one low finding.
- **Removed** `RDS-UNENCRYPTED`: a general posture check outside this tool's focus.
- **CI:** ruff lint, `permissions: contents: read`, actions pinned to commit SHAs.
- **Viewer:** keyboard and screen-reader accessibility, failed/partial scan states, filters that "show only"
  the chosen severity, filtered exports (Markdown/CSV/JSON) and copy buttons, "Allowed by" and "Not effective"
  explanations, a glossary and help overlay, short-screen layout, and light-themed print/PNG with a header.

## 0.1.0 — 2026-11

- Initial release: read-only collector, effective-reachability engine, 20 rules, interactive single-file report,
  demo environment, Terraform lab.
