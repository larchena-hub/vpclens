# VPC Lens — report data contract (v1)

The Python backend produces ONE JSON object (the "report"). The viewer is a single
self-contained HTML file; the backend injects the report into it by replacing the
literal token `/*__VPCLENS_REPORT__*/null` inside a `<script>` tag:

```html
<script id="vpclens-data">window.VPCLENS_REPORT = /*__VPCLENS_REPORT__*/null;</script>
```

Vendored lib (cytoscape.min.js) is
inlined by the backend by replacing `<!--__VPCLENS_VENDOR__-->`. The viewer must work
fully offline (no CDN, no fetch).

## Top-level

```jsonc
{
  "meta": {
    "tool": "vpclens", "version": "0.1.0",
    "generated_at": "2026-11-14T20:00:00Z",
    "account_id": "123456789012", "region": "us-west-2",
    "source": "live" | "snapshot" | "demo"
  },
  "summary": {
    "vpcs": 2, "subnets": 6, "resources": 14,
    "internet_exposed": 3,                     // resources reachable from 0.0.0.0/0 or ::/0
    "findings_by_severity": {"critical":1,"high":3,"medium":4,"low":2,"info":1},
    "score": 62                                // 0-100 posture score (100 = no findings)
  },
  "nodes": [Node],
  "edges": [Edge],
  "security_groups": {"sg-...": SecurityGroup},
  "nacls": {"acl-...": Nacl},
  "route_tables": {"rtb-...": RouteTable},
  "findings": [Finding],
  "exposures": [Exposure]
}
```

## Node

```jsonc
{
  "id": "i-0abc",                // AWS id; synthetic ids: "internet"
  "type": "vpc" | "subnet" | "internet" | "igw" | "eigw" | "nat" | "vgw" | "tgw" | "pcx"
        | "vpce" | "instance" | "lb" | "rds" | "lambda" | "eni",
  "label": "web-1",              // Name tag or fallback id
  "parent": "subnet-123" | "vpc-1" | null,   // compound nesting: vpc > subnet > resource
                                             // gateways (igw/nat/vgw/vpce/eigw) parent = vpc (nat parent = its subnet)
  "vpc_id": "vpc-1" | null,
  "subnet_id": "subnet-1" | null,
  "az": "us-west-2a" | null,
  "severity": "critical"|"high"|"medium"|"low"|"info"|null,   // worst finding touching node
  "exposed": true|false,          // reachable from the internet (see exposures)
  "attrs": { ... },               // free-form key/values to show in detail panel (strings/numbers/bools/lists)
  "tags": {"Name": "web-1", ...},
  // subnet-only:
  "public": true|false,           // route table has 0.0.0.0/0 or ::/0 -> igw
  "cidr": "10.0.1.0/24",
  // resource-only:
  "security_groups": ["sg-1"],
  "private_ips": ["10.0.1.10"], "public_ips": ["54.1.2.3"]
}
```

## Edge

```jsonc
{
  "id": "e-17",
  "source": "subnet-1", "target": "igw-1",
  "type": "route" | "internet" | "peering" | "tgw" | "sg_ref" | "lb_target",
  "label": "0.0.0.0/0",          // routes: destination(s) joined by ", "
  "attrs": {}
}
```
- `internet`: internet -> igw / eigw.
- `route`: subnet -> gateway target (one edge per subnet/target pair; label lists destinations).
- `peering` / `tgw`: vpc <-> pcx / tgw node.
- `sg_ref`: SG-to-SG reference; source = resource whose SG is referenced, target = resource allowed in. Off by default in viewer (toggle).
- `lb_target`: lb -> target instance.

## SecurityGroup

```jsonc
{ "id":"sg-1","name":"web-sg","vpc_id":"vpc-1","description":"...",
  "inbound":  [Rule], "outbound": [Rule], "attached_to": ["i-0abc", "lb-arn..."] }
Rule = { "protocol":"tcp"|"udp"|"icmp"|"-1", "from_port": 22, "to_port": 22,
         "source": "0.0.0.0/0" | "sg-2" | "pl-123", "source_type":"cidr4"|"cidr6"|"sg"|"prefix_list",
         "description": "" }
```

## Nacl / RouteTable

```jsonc
Nacl = { "id":"acl-1","vpc_id":"vpc-1","is_default":true,"subnets":["subnet-1"],
         "entries":[{"rule_number":100,"egress":false,"protocol":"-1","from_port":null,"to_port":null,
                     "cidr":"0.0.0.0/0","action":"allow"}] }
RouteTable = { "id":"rtb-1","vpc_id":"vpc-1","main":true,"subnets":["subnet-1"],
               "routes":[{"destination":"0.0.0.0/0","target":"igw-1","target_type":"igw","state":"active"}] }
```

## Finding

```jsonc
{
  "id": "F-001",
  "rule_id": "SG-OPEN-ADMIN",          // stable rule identifier
  "title": "SSH open to the internet",
  "severity": "critical",
  "category": "exposure" | "segmentation" | "logging" | "hygiene" | "data",
  "resources": ["sg-1", "i-0abc"],     // node ids or sg/acl/rtb ids
  "description": "Plain-English explanation of what is wrong and why it matters.",
  "evidence": ["sg-1 inbound tcp/22 from 0.0.0.0/0", "..."],   // list of strings
  "remediation": "What to change.",
  "path": ["internet","igw-1","subnet-1","i-0abc"],             // optional, highlight in graph
  "compliance": ["CIS AWS 5.2"]       // optional mapping refs
}
```

## Exposure

```jsonc
{ "resource": "i-0abc", "path": ["internet","igw-1","subnet-1","i-0abc"],
  "ports": ["tcp/22","tcp/443"],          // effective: SG ∩ NACL inbound
  "via": "public_ip" | "load_balancer", "entry": "54.1.2.3" }
```

## Viewer requirements (summary)
- Compound layout: VPC boxes containing subnet boxes (public subnets visually distinct from private),
  resources inside subnets, gateways at VPC edge, Internet node outside.
- Severity-colored badges/borders on nodes. Exposed nodes clearly marked.
- Left/right panels: posture summary + score, findings list (filter by severity/category, search),
  detail panel on node click (attrs, SG rules table, NACL, route table, related findings).
- Clicking a finding highlights its resources and its `path` (fade everything else).
- "Attack surface" mode: show only internet-exposed paths.
- Toggles: show SG references, show route edges.
- Export: PNG of graph, JSON of findings.
- Works offline, dark theme default, readable at 1440px and 1920px.

---

# v2 additions (VPC Lens 0.2)

All v2 fields are additive and optional for the viewer (old reports must still render).
`meta.contract` = `2`.

## meta
```jsonc
"meta": {
  "contract": 2,
  "collected_at": "2026-11-14T18:00:00Z",      // when AWS data was read — use THIS for "Scanned ..." (not generated_at)
  "scan_status": "complete" | "partial" | "failed",
  "scan_status_reason": "19 of 19 API calls failed (e.g. ec2.describe_vpcs: AuthFailure)",   // "" when complete
  "collection_errors": [{"service":"ec2","call":"describe_vpcs","error":"AccessDenied: ..."}]
}
```
- `failed`: core inventory calls failed (sts / describe_vpcs / subnets / security groups / network interfaces).
  Results are meaningless: viewer must NOT say "clean"/"no findings"; show a prominent "Scan failed" state.
- `partial`: some non-core calls failed: show a visible warning banner (not only a chip).

## summary
```jsonc
"summary": {
  "score": 35 | null,                  // null when scan_status == "failed"
  "grade": "A".."F" | null,            // backend-computed; viewer must use this, not its own formula
  "grade_reason": "Worst open issue: 3 critical findings (internet-reachable SSH/DB). Fixing all critical → grade D.",
  "grade_rubric": [                    // for a "how is this calculated" popover
    {"grade":"A","rule":"No findings above low"}, {"grade":"B","rule":"Medium findings only (≤3)"},
    {"grade":"C","rule":"More than 3 medium findings"}, {"grade":"D","rule":"Any high finding"},
    {"grade":"F","rule":"Any critical finding"} ],
  "delta": null | {                    // present when rendered with --compare BASELINE
    "baseline_collected_at": "2026-11-01T18:00:00Z",
    "score_before": 22, "score_after": 35, "grade_before": "F", "grade_after": "F",
    "new_findings": ["F-003"],                          // ids of findings in THIS report that are new
    "resolved_findings": [{"rule_id":"...","title":"...","severity":"high","resources":["..."]}],
    "new_exposures": ["i-0abc"], "resolved_exposures": ["i-0def"]
  }
}
```

## Finding (added fields)
```jsonc
{
  "title": "SSH (22) reachable from the internet on prod-bastion",  // titles now name the resource
  "primary_resource": "i-0abc" | null,          // the main node the finding is about (for card subtitle / focus)
  "primary_label": "prod-bastion",
  "fingerprint": "EXPOSED-ADMIN:i-0abc",        // stable across scans (used for diff/suppress)
  "fix_commands": ["aws ec2 revoke-security-group-ingress --group-id sg-1 --protocol tcp --port 22 --cidr 0.0.0.0/0"],
  "is_new": true | false                        // only meaningful when summary.delta present
}
```

## Exposure (added fields)
```jsonc
{
  "allowed_by": [                                // the exact controls that permit the path, in path order
    {"kind":"route","ref":"rtb-1","detail":"0.0.0.0/0 → igw-1 (prod-public-rt)"},
    {"kind":"nacl","ref":"acl-1","detail":"inbound rule 100: allow all from 0.0.0.0/0; outbound rule 100 allows return traffic"},
    {"kind":"sg","ref":"sg-1","detail":"prod-bastion-sg: tcp/22 from 0.0.0.0/0 \"ssh\""},
    {"kind":"listener","ref":"arn:...","detail":"HTTPS:443 → prod-web-tg :8080"}     // LB second hop
  ],
  "entry_kind": "public_ip" | "ipv6" | "dns"     // what `entry` is (viewer labels DNS names as "endpoint", not "public IP")
}
```

## Node (added field, workloads only)
```jsonc
"blocked": [   // SG rules that admit internet sources but are NOT effective, with the specific reason
  {"ports": "tcp/22", "source": "0.0.0.0/0", "sg": "sg-web",
   "reason": "subnet prod-app-a has no route to an internet gateway"}
]
```
Reason vocabulary (backend picks the first that applies): no public IPv4 address / no IPv6 address;
subnet X has no route to an internet gateway; return traffic routed via <target> (more-specific route);
NACL acl-X inbound rule N denies it; NACL acl-X outbound rule N blocks return traffic;
not a listening port (LB listeners / DB port).

---

# v3 additions (VPC Lens 0.3)

`meta.contract` = `3`. All additive.

## Suppressions
```jsonc
"suppressed": [ Finding & { "suppression": {"reason": "Bastion is a honeypot", "owner": "luca",
                                             "expires": "2027-01-31", "source": ".vpclens.toml"} } ],
"summary": { ..., "suppressed": 2 }        // suppressed findings are excluded from findings[], score, grade, gates
```
A finding whose suppression has **expired** stays in `findings[]` with
`"suppression_expired": {"reason": "...", "expired": "2026-10-01"}` (show it, e.g. "suppression expired").

## Delta (summary.delta)
```jsonc
"delta": {
  ...,                                   // v2 fields unchanged
  "escalated_findings": [ {"id": "F-001", "from_severity": "medium", "to_severity": "critical",
                           "changes": ["source widened: 198.51.100.7/32 → 0.0.0.0/0", "ports added: tcp/3389"]} ],
  "unavailable": null | "Baseline scan failed (…); comparison not possible."   // when set, all lists are empty
}
```
Finding (when a baseline is given): `"is_escalated": true|false`, `"changes": [...]` (same strings as above).

## fix_commands
Entries starting with `# ` are **warnings/notes for the next command**, not commands (e.g.
`"# ⚠ prod-ci-sg… is attached to jenkins: detach it first"`). Render them as warning text above the command;
include them as comments when copying.
