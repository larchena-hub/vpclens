# VPC Lens

*Effective internet-exposure analysis for AWS VPCs — every finding comes with the path that proves it.*

**[Live demo →](https://larchena-hub.github.io/vpclens/)** (a fictional account; nothing to install)

**What can the internet actually reach in your AWS account?** VPC Lens doesn't just ask which security
groups are open. It works out which workloads are *effectively* reachable once route tables, network ACLs
(IPv4 and IPv6), security groups and load balancers are evaluated together. It runs read-only, draws each
attack path on an interactive map, and separates **live** exposures from **latent** ones that are one route
change away. It's free, works offline, and the whole report is one HTML file.

![VPC Lens report](docs/screenshot-overview.png)

| Hover a finding to preview its path, click to pin it | Attack-surface mode | Why it's exposed, and why it isn't |
|---|---|---|
| ![finding](docs/screenshot-finding.png) | ![attack surface](docs/screenshot-attack-surface.png) | ![inspector](docs/screenshot-inspector.png) |

The report reads like an engineering drawing: the network in ink, official AWS icons, and colour spent on only
two things — how severe a finding is and which attack you're tracing. Light and dark themes
([design system](docs/DESIGN-SYSTEM.md)); connections are routed like traces on a chip ([how](docs/ROUTING.md)).

**Run it locally without an AWS account:** `pip install -e . && vpclens demo -o demo.html`, then open `demo.html`.

## Why not just use…

| | What it answers | Where VPC Lens differs |
|---|---|---|
| **AWS Network Access Analyzer** | Authoritative path analysis for scopes you write | No scopes to write and no per-ENI billing. Gives an account-wide map plus severity, explanations and fixes, and runs offline from a snapshot. Ships a [cross-check script](scripts/validate_against_naa.py) that runs NAA on the same account and compares results per resource and port. |
| **Prowler / posture scanners** | Hundreds of per-resource checks ("SG allows 0.0.0.0/0 on 22") | Models the *whole path*: an open SG on a private instance is latent, on a routed public instance it's critical. Leaves general posture checks to them. |
| **Cloudcraft / Hava / diagram tools** | What the network looks like | Computes what's *reachable*, and why. |

## What makes it different

- **Effective reachability.** A workload is exposed only if public addressing, the IGW return route
  (longest-prefix match), ordered and stateless NACLs (inbound and ephemeral return), SG rules and the
  listening ports all agree.
  - It follows internet-facing ALBs and NLBs to their targets, including listener rules and ECS/EKS IP targets.
  - It's IPv6-aware: the demo includes a NACL that blocks SSH over IPv4 while `::/0` stays wide open.
- **It explains itself.** Every exposure lists the exact route, NACL rule, SG rule and listener that allow it.
  Every internet rule that *doesn't* work gets a reason, e.g. "NACL acl-… inbound rule 50 denies it" or
  "no public IPv4 address, and subnet prod-app-a has no route to an internet gateway".
- **Fixes, not just findings.** Findings name their resource and include copy-paste AWS CLI remediation
  that targets the exact offending rule.
- **Built for CI and change tracking.** `--fail-on` gates, SARIF for GitHub code scanning, and
  `vpclens diff` / `--compare`, which reports new, *escalated* (more ports, wider source, higher severity) and
  resolved findings. Accepted risks go in a `.vpclens.toml` suppressions file with a reason, owner and
  mandatory expiry date. A scan that failed is never reported as clean, in the report or in any export.
- **Least privilege, offline, single file.** It uses 25 read-only API actions ([`docs/iam-policy.json`](docs/iam-policy.json)),
  kept in sync with the code by a test. Snapshots can be re-analysed anywhere. The report has no CDN,
  no telemetry and no server.

## Quick start

```bash
git clone https://github.com/larchena-hub/vpclens && cd vpclens
pip install -e .                      # Python 3.11+; runtime dependency: boto3

vpclens demo -o demo.html             # built-in "Acme Payments" environment, no AWS needed

# real account (read-only): use a principal with docs/iam-policy.json attached
vpclens scan --profile audit --region us-west-2 -o report.html --snapshot-out snap.json
```

| Command | Purpose |
|---|---|
| `vpclens scan` | Collect and analyse a live account; `--fail-on high`, `--compare old.json`, `--snapshot-out` |
| `vpclens report SNAP` | Re-render a saved snapshot, optionally `--compare BASELINE` |
| `vpclens findings SNAP` | `--format text \| json \| markdown \| csv \| sarif`, `--min-severity`, `--fail-on` |
| `vpclens diff OLD NEW` | New, escalated and resolved findings; `--fail-on-new high` fails on new *or* escalated |
| `vpclens demo` | Demo report (also `--snapshot-out` to get a sample snapshot) |

Every command accepts `--suppressions FILE` and picks up `./.vpclens.toml` automatically
(see [`examples/vpclens.example.toml`](examples/vpclens.example.toml)). Suppressed findings leave the grade and
the gates but stay listed in the report, the Markdown and SARIF (`suppressions`). Expired ones come back.

Exit codes: `0` ok · `1` bad input or credentials · `2` severity gate tripped · `3` scan failed or incomplete.

For a scheduled scan with OIDC, SARIF upload and a report artifact, see
[`docs/github-action-example.yml`](docs/github-action-example.yml). Comparing against last week's snapshot shows
exactly what changed:

![Changes since baseline](docs/screenshot-delta.png)

## Try it on real AWS

[`examples/terraform-lab/`](examples/terraform-lab/) deploys a small, deliberately misconfigured VPC
(three free-tier `t3.micro`s, no key pairs). It covers four cases with known correct answers:

- an exposed bastion
- a latent private instance
- a hardened subnet whose NACL blocks the internet
- `0.0.0.0/0` hidden inside a prefix list

Then [`scripts/validate_against_naa.py`](scripts/validate_against_naa.py) runs **AWS Network Access Analyzer**
on the same account and prints a per-resource agreement table. Results go in
`examples/terraform-lab/RESULTS.md`.

## How it works

```
 boto3 (read-only)          model.py                 reachability.py           rules.py              viewer
┌──────────────┐  raw   ┌───────────────┐       ┌────────────────────┐   ┌───────────────┐   ┌───────────────┐
│ collect.py   │──JSON─▶│ Inventory:    │──────▶│ Internet → ENI:    │──▶│ 21 rules →    │──▶│ single HTML   │
│ 25 read-only │snapshot│ VPCs, subnets,│       │ RT ∩ NACL ∩ SG ∩   │   │ findings,     │   │ map, attack   │
│ API actions  │        │ RTs, NACLs,   │       │ listeners; LB →    │   │ fixes, grade, │   │ paths, filters│
└──────────────┘        │ SGs, workloads│       │ targets; allowed_by│   │ fingerprints  │   │ exports       │
                        └───────────────┘       │ + blocked reasons  │   └───────────────┘   └───────────────┘
                                                └────────────────────┘
```

[`docs/DESIGN.md`](docs/DESIGN.md) covers the reasoning: exact reachability semantics, how NACLs are
evaluated exactly for a source *range*, the severity model, what isn't modelled, and the tool's own threat model.

## Rules

| Rule | Severity | What it catches |
|---|---|---|
| `EXPOSED-ADMIN` | critical / medium | SSH, RDP, WinRM, VNC or Telnet reachable from the internet (directly, or forwarded by an NLB). Critical when the source is broad, medium for a narrow allow-listed range |
| `EXPOSED-DATA` | critical / high | Database, cache or search ports, or an RDS endpoint, reachable from the internet |
| `EXPOSED-ALL` | critical / high | All TCP ports reachable |
| `EXPOSED-MGMT` | high / medium | Docker API, kubelet, Kubernetes API, Jenkins agent, Consul, Prometheus… reachable |
| `SG-OPEN-LATENT` | high / medium | Admin or data port open to `0.0.0.0/0`/`::/0` where no user of the SG is reachable *yet*; evidence says exactly why |
| `RDS-PUBLIC-FLAG` | high | `PubliclyAccessible=true` even though it's currently unreachable |
| `IMDSV1` | high → low | IMDSv1 allowed. High only when an app port is exposed **and** the instance has a role (SSRF → credential theft) |
| `EXPOSED-SERVICE` | medium | Other non-HTTP(S) ports reachable |
| `NACL-ADMIN-INGRESS` | medium / low | NACL lets 22/3389 through from the internet, evaluated in rule order (CIS 5.1); private-only NACLs are rolled into one low finding |
| `SG-DEFAULT-IN-USE` | medium / low | Default SG attached to workloads (CIS 5.4) |
| `VPC-NO-FLOW-LOGS` | medium | No active flow log (CIS 3.7) |
| `VPCE-FULL-ACCESS-POLICY` | medium | VPC endpoint with the default `*` policy, a data-exfiltration path |
| `PEERING-BROAD` | medium / low | Peering routes the entire peer VPC; escalated when cross-account (CIS 5.5) |
| `DATA-IN-PUBLIC-SUBNET` | medium | DB subnet group contains public subnets |
| `DIRECT-PUBLIC-INSTANCE` | low | Instance serves HTTP/S directly instead of behind a load balancer |
| `SG-DEFAULT-HAS-RULES` | low | Default SG not empty (CIS 5.4) |
| `SG-FLAT-INTERNAL` | low | All traffic allowed from an internal /16 or wider |
| `SUBNET-AUTO-PUBLIC-IP` | low | Subnet auto-assigns public IPv4 |
| `ROUTE-BLACKHOLE` | low | Routes to deleted targets |
| `DEFAULT-VPC-IN-USE` | low | Workloads in the default VPC |
| `SG-UNUSED` | info | Unattached, unreferenced SGs |

**Grade** is based on the worst open issue: F if anything is critical, D if anything is high, C for more
than 3 medium, B for any medium, A otherwise. The report says what would raise it. A numeric score is kept
for trend lines.

## Known limitations

- Not modelled yet: Network Firewall / Gateway Load Balancer inspection, IGW ingress routing, Classic Load
  Balancers, and CloudFront, API Gateway or Global Accelerator front doors.
- LB → target NACLs aren't evaluated. NLB client-IP preservation is assumed.
- One region per scan.

Details are in [`docs/DESIGN.md`](docs/DESIGN.md#7-not-modelled-yet). Planned next: multi-region and
multi-account (assume-role), Terraform plan input (find exposure before deploy), and what-if remediation.

## Why I built this

<!-- DRAFT written for you — rewrite in your own words before publishing. -->
In my pursuit of becoming cloud/security/IT professional, I decided to undertake a project that combined
many of the skills that I'd recently acquired; via AWS and CompTIA certs. Along with my desire to 
visualize complex digital networks into neat, subway-like graphics ("just like those satisfying, 
breadboard wiring videos"), I ultimately decided that a VPC visualization tool, with specialized elements
of security baked in, would be a fun and interesting tool that I could even use in my career.

## Development

```bash
pip install -e ".[dev]"
ruff check vpclens tests scripts && pytest -q     # unit + edge-case + moto end-to-end tests
```

Add a rule by decorating a generator with `@rule("MY-RULE")` in `vpclens/rules.py` and yielding `Finding`s.
The report data contract is in [`docs/CONTRACT.md`](docs/CONTRACT.md). Changes are listed in [`CHANGELOG.md`](CHANGELOG.md).

---
Built by **Luca Archenault** · MIT licensed · Third-party: Cytoscape.js (MIT), vendored in `vpclens/viewer/vendor/`;
libavoid-js (LGPL-2.1+, for map routing; WebAssembly unmodified, two lines of JS glue patched, see
[`docs/ROUTING.md`](docs/ROUTING.md#licence)); Atkinson Hyperlegible Next and Mono (SIL OFL 1.1) and AWS Architecture Icons (CC BY-ND 2.0, unmodified), in
`vpclens/viewer/assets/`. AWS Architecture Icons © Amazon.com, Inc. or its affiliates. VPC Lens is not affiliated
with or endorsed by AWS.
