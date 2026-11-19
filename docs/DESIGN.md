# VPC Lens: design notes

This document explains *why* VPC Lens works the way it does: the questions it answers, the
semantics it implements, where it approximates, and how it protects itself.

## 1. The question

> "What can the internet actually reach in this AWS account, on which ports, and through which path?"

Most tooling answers a different question:

- **Posture scanners** (Prowler and similar) ask whether a security group contains `0.0.0.0/0`, one rule
  at a time. That's useful, but it can't tell a live exposure from a dormant one.
- **Diagram tools** (Cloudcraft, Hava) draw the topology but don't compute reachability.
- **AWS Network Access Analyzer** computes reachability authoritatively, but you write the scopes,
  it runs per region in the console, it's billed per ENI, and it doesn't give you a map of the account.

VPC Lens sits in the gap. It models the whole path, separates **live** exposures from **latent** ones,
draws both on one map, and ships the result as one offline HTML file.

## 2. Pipeline

```
collect.py ─► snapshot (raw AWS JSON) ─► model.py (Inventory) ─► reachability.py ─► rules.py ─► report.py ─► viewer
```

- **The snapshot is the unit of work.** Collection and analysis are separate, so:
  - analysis is deterministic and testable offline (every test runs from a snapshot);
  - one collection can be re-analysed after engine fixes;
  - `diff` and `--compare` work on any two points in time.
- **Collection is read-only and keeps going on errors.** Every API call is isolated; a failure is
  recorded in `snapshot.errors` and the scan continues. `report.scan_status` decides whether results
  can be trusted:
  - `failed`: a core inventory call failed. There is no score, the report never says "clean", and the CLI exits 3.
  - `partial`: some other call failed. The report shows a banner, and a CI gate needs `--allow-partial` to pass.
  - Missing credentials stop the scan before any further calls.

## 3. Reachability semantics

A workload interface is **exposed** on `(proto, port)` only if every layer agrees.

| Layer | What's checked | Notes |
|---|---|---|
| Address | Public IPv4/EIP, IPv6 address, or public by design (internet-facing LB, `PubliclyAccessible` RDS) | LB/RDS IPv6 only when dual-stack |
| Route (return path) | The subnet's effective route table (explicit association, else main) routes the *client's* address to an attached IGW | Longest-prefix match: a more specific public route to a TGW/firewall/blackhole carves those sources out |
| NACL inbound | Rules in order, first match wins, for *public* source addresses | See §3.1 |
| NACL outbound | Return traffic to ephemeral ports 1024–65535 | NACLs are stateless |
| Security group | Any inbound rule (stateful) admitting a public CIDR | Customer-managed prefix lists are expanded |
| Service | LB listeners / RDS engine port, when known | Instances: unknown, so any port the SG allows counts |

**Second hop.** An internet-facing LB exposes its targets. A target is exposed on its target port if
its SG admits the LB:

- by SG reference;
- by the LB subnets' CIDRs; or
- for NLB with client IP preservation, by an internet CIDR.

Listener rules (path/host routing) and IP-type targets (ECS/EKS) are included.

**Explanations both ways.** Every exposure lists `allowed_by`: the route, NACL rules, SG rule and
listener that permit it. Every internet-sourced SG rule that is *not* effective gets a specific `blocked`
reason, such as "no public IPv4 address, and subnet prod-app-a has no route to an internet gateway" or
"NACL acl-123 inbound rule 50 denies it". Latent findings show these reasons as evidence.

### 3.1 NACL evaluation: exact, per address block

An SG rule's source is a *range* (often `0.0.0.0/0`), but a NACL can treat different parts of that range
differently. VPC Lens therefore **partitions the source range at every NACL entry boundary**, in both directions.
On each resulting block, every entry either fully contains the block or doesn't touch it, so ordinary
first-match evaluation is exact. The partition stays small: NACLs have at most 40 entries, so a few hundred
blocks at worst.

- **Only public blocks count.** "allow 10.0.0.0/16" admits no internet client. v0.1 got this wrong and
  reported a false critical on hardened NACLs.
- **Inbound and return path are checked on the same block**, so "inbound allowed from A, return traffic
  allowed only to B" is correctly *not* a path.
- **Partial denies that jointly cover the range** (e.g. deny `0.0.0.0/1` + deny `128.0.0.0/1`, then allow all)
  block the traffic, as AWS does.
- **The exposure's source is narrowed to the admitted blocks.** An SG allowing `0.0.0.0/0` behind a NACL
  that only admits a corporate `/24` is an exposure to that `/24`. With a narrow source, admin ports are
  medium severity, not critical.

**Return path and the attacker's source port.** NACLs are stateless, so replies must be allowed outbound
to the client's source port. The *attacker* chooses that port on their own machine, any of 0–65535. So
the return path is open if the outbound rules allow **any** port for the protocol back to the attacker's
block. Restricting outbound to 1024–65535, or to 443 only, does not stop someone who connects from source
port 443. An earlier version only checked 1024–65535, which under-reported.

v0.2 approximated all of this with "exists an address" semantics. Those approximations are gone, and each
former counter-example is now a regression test.

## 4. Severity model

Severity reflects **exploitability given reachability**, not the rule in isolation.

| Situation | Severity |
|---|---|
| Admin (SSH/RDP/WinRM/VNC/Telnet) or data-store port effectively reachable from a broad source (wider than /16 for IPv4, /32 for IPv6) | critical |
| The same, but from a narrow allow-listed public range | medium (admin) / high (data) |
| Infrastructure control-plane ports reachable (Docker API, kubelet, Jenkins agent, Consul…) | high |
| Admin/data port open to `0.0.0.0/0` in an SG, but no user of that SG is reachable ("latent") | high (medium if the SG is unattached) |
| IMDSv1 + instance role + internet-reachable *application* port | high (SSRF needs an app; SSH-only exposure is medium) |
| Hygiene and defence-in-depth (flow logs, default SG, NACL admin ingress, endpoint policies) | medium / low |

**Change tracking.** Findings have stable fingerprints (`rule:resource`). Comparing two scans gives new,
resolved and **escalated** findings. A finding escalates when the same finding gets worse: higher severity,
more exposed ports, or a wider source. Escalations count for `--fail-on-new`, because "SSH from a /32
became SSH from 0.0.0.0/0" is exactly what a CI gate must catch. If either scan failed, the comparison is
refused rather than reporting everything as new or resolved.

**Suppressions.** Accepted risks need a reason and an expiry date. They are excluded from grade and gates
but stay visible: in the report's Suppressed section, the Markdown output and SARIF `suppressions`. Expired
entries resurface, and entries that match nothing are reported as stale.

**Grade.** Driven by the worst open issue: F if any critical, D if any high, C if more than 3 medium,
B if any medium, A otherwise. Fixing every critical always changes the grade, which the earlier
penalty-sum score didn't guarantee. The numeric score (`100 / (1 + penalty/60)`) is kept only for trend lines.

## 5. Threat model of the tool itself

| Concern | Mitigation |
|---|---|
| Over-privileged scanner credentials | `docs/iam-policy.json` lists exactly the 25 read-only actions the collector calls; a test fails if code and policy drift. No `Resource` scoping is possible for these `Describe*` calls. |
| Attacker-controlled strings (tag values, SG descriptions) injected into the HTML report | Report JSON is embedded with `<`, `>`, `&`, U+2028/9 escaped (`render.py`), so it can't break out of its `<script>` block. The viewer HTML-escapes every data field before rendering (`esc()`). `tests/test_xss.py` plants script payloads in tags and SG descriptions, opens the report in a headless browser and asserts that nothing executes. |
| The report is sensitive: a map of your exposures | Single local file, no network calls, no telemetry. Treat it like a pentest report. |
| Supply chain | Runtime dependency is only `boto3`; viewer JS (Cytoscape) is vendored with licences; CI actions pinned to commit SHAs with `permissions: contents: read`. |
| A broken scan read as "all clear" | `scan_status`, no grade on failure, exit code 3 from every command; JSON/CSV/Markdown/SARIF carry the status in-band (SARIF `executionSuccessful=false`), so an empty result can't silently close existing alerts. |
| Attacker-controlled strings in *exports* | CSV cells starting with `= + - @` are neutralised (formula injection, CWE-1236); Markdown escapes tag text and uses code fences longer than any backtick run inside them. |
| Copy-paste remediation causing an outage | Fix commands carry `# ⚠` warnings: lockout risk, shared security groups, public-endpoint clients. Revoke-all on a default SG is withheld while the group is in use. |

## 6. Validation

- **Adversarial testing.** An independent pass built about 60 hostile or unusual configurations: multi-ENI
  instances, IPv6-only subnets, prefix-list routes, NLB→ALB chains, weighted forwards, malformed API data
  and more. Each wrong answer it found is now a regression test.
- **Unit and regression tests.** Each test flips one control on the demo environment (public IP, route,
  NACL order, return traffic, SG source, prefix list, LB listener rules, IP targets…) and asserts the
  exact effect.
- **Mocked AWS end-to-end.** moto creates real API objects, the collector reads them, and the analyser
  must flag them.
- **Lab ground truth.** `tests/test_lab_expectations.py` rebuilds `examples/terraform-lab` in moto and asserts
  the expected-results table in its README.
- **AWS ground truth.** `scripts/validate_against_naa.py` runs AWS Network Access Analyzer over the same
  account and produces an agreement table per resource and port. Rows where NAA gives no port detail are
  marked *unverified*, not agreed. It hasn't been run against a real account yet; the results will go in
  `examples/terraform-lab/RESULTS.md`.

## 7. Not modelled (yet)

- **Inspection paths and other entry points.** Gateway Load Balancer / Network Firewall inspection
  paths, IGW ingress routing, CloudFront/API Gateway/Global Accelerator front doors. Where these exist,
  VPC Lens's paths are pessimistic.
- **LB-to-target details.** NACLs between an LB and its targets aren't evaluated, and NLB client-IP
  preservation is assumed rather than read from target group attributes.
- **Classic Load Balancers** aren't collected. (Stopped instances that keep an Elastic IP are treated as
  latent, with the reason "instance is stopped".)
- **Gateway Load Balancers** are collected but their inspection path isn't modelled. Their port-less
  listeners are skipped.
- **Scope.** One region per scan.
- **Diff granularity.** Fingerprints are per rule and resource. Two different problems of the same rule on
  the same resource are tracked as one finding; their change still shows as an escalation.
