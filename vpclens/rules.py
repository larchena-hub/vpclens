"""Security rules. Each rule is a function (ctx) -> iterable[Finding], registered with @rule.

Rules are deliberately grounded in *effective* reachability where possible: an SG that allows
SSH from 0.0.0.0/0 on an instance in a private subnet is reported as a latent (high) issue,
while the same SG on an instance that is actually reachable from the internet is critical.

Every finding names its primary resource in the title, carries a stable `fingerprint`
(rule + resource, used by `vpclens diff` / `--compare`) and, where a safe one-liner exists,
`fix_commands` (AWS CLI) that the report shows with a copy button.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable

from .model import Inventory, subnet_is_public
from .netutil import PortSet, contains, fmt_rule_ports, is_any, is_internet_source, net
from .reachability import Reachability, nacl_allowed, nacl_decision

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

ADMIN_PORTS = {22: "SSH", 3389: "RDP", 5985: "WinRM", 5986: "WinRM/TLS", 23: "Telnet", 5900: "VNC"}
DATA_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 1521: "Oracle", 27017: "MongoDB",
              6379: "Redis", 11211: "Memcached", 9200: "Elasticsearch", 5601: "Kibana", 9042: "Cassandra",
              5984: "CouchDB", 2379: "etcd", 9092: "Kafka", 2049: "NFS", 445: "SMB", 389: "LDAP"}
# Infrastructure control planes / CI agents: rarely meant to be public, often unauthenticated or RCE-by-design.
MGMT_PORTS = {2375: "Docker API", 2376: "Docker API/TLS", 6443: "Kubernetes API", 10250: "kubelet",
              50000: "Jenkins agent", 8500: "Consul", 4646: "Nomad", 9090: "Prometheus", 8086: "InfluxDB",
              4848: "GlassFish admin", 8161: "ActiveMQ console", 15672: "RabbitMQ mgmt"}
WEB_PORTS = {80, 443}


# One-line, resource-independent description per rule (SARIF rule metadata, docs, help text).
RULE_INFO = {
    "EXPOSED-ADMIN": "Remote administration port (SSH/RDP/WinRM/VNC/Telnet) effectively reachable from the internet",
    "EXPOSED-DATA": "Database, cache or search port (or RDS endpoint) effectively reachable from the internet",
    "EXPOSED-ALL": "All TCP ports effectively reachable from the internet",
    "EXPOSED-MGMT": "Infrastructure management or agent port (Docker API, kubelet, Jenkins agent…) reachable from the internet",
    "EXPOSED-SERVICE": "Non-HTTP(S) service ports reachable from the internet",
    "DIRECT-PUBLIC-INSTANCE": "Instance serves HTTP/S directly on a public IP instead of behind a load balancer",
    "IMDSV1": "Instance allows IMDSv1, enabling SSRF-based credential theft",
    "SG-OPEN-LATENT": "Security group opens admin/data ports to the internet, but no user is reachable yet",
    "SG-DEFAULT-IN-USE": "Default security group attached to workloads",
    "SG-DEFAULT-HAS-RULES": "Default security group is not empty",
    "SG-FLAT-INTERNAL": "Security group allows all traffic from a broad internal range",
    "SG-UNUSED": "Unused security groups",
    "NACL-ADMIN-INGRESS": "Network ACL lets SSH/RDP through from the internet",
    "SUBNET-AUTO-PUBLIC-IP": "Subnet auto-assigns public IPv4 addresses",
    "ROUTE-BLACKHOLE": "Route table contains blackhole routes",
    "RDS-PUBLIC-FLAG": "RDS instance is marked publicly accessible",
    "DATA-IN-PUBLIC-SUBNET": "Database subnet group includes public subnets",
    "VPC-NO-FLOW-LOGS": "VPC flow logs are disabled",
    "DEFAULT-VPC-IN-USE": "Workloads running in the default VPC",
    "VPCE-FULL-ACCESS-POLICY": "VPC endpoint uses the default full-access policy",
    "PEERING-BROAD": "Peering routes cover the entire peer VPC",
}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    resources: list[str]
    description: str
    evidence: list[str]
    remediation: str
    path: list[str] = field(default_factory=list)
    compliance: list[str] = field(default_factory=list)
    fix_commands: list[str] = field(default_factory=list)
    id: str = ""
    primary_resource: str | None = None
    primary_label: str | None = None

    def __post_init__(self):
        # helpers may return a block of lines for one fix; flatten and de-duplicate
        out = []
        for c in self.fix_commands:
            for line in ([c] if isinstance(c, str) else c):
                if line not in out:
                    out.append(line)
        self.fix_commands = out

    @property
    def fingerprint(self) -> str:
        return f"{self.rule_id}:{self.primary_resource or ','.join(sorted(self.resources))}"

    def to_dict(self):
        d = {k: getattr(self, k) for k in ("id", "rule_id", "title", "severity", "category", "resources",
                                           "description", "evidence", "remediation", "path", "compliance",
                                           "fix_commands", "primary_resource", "primary_label")}
        d["fingerprint"] = self.fingerprint
        d["is_new"] = False
        return d


@dataclass
class Ctx:
    inv: Inventory
    reach: Reachability


RULES: list[tuple[str, Callable[[Ctx], Iterable[Finding]]]] = []


def rule(rule_id: str):
    def deco(fn):
        RULES.append((rule_id, fn))
        return fn
    return deco


def _named_ports(ps: PortSet, table: dict[int, str]) -> list[str]:
    return [f"{name} ({port})" for port, name in table.items() if ps.has("tcp", port)]


def _wl_label(ctx: Ctx, rid: str) -> str:
    w = ctx.inv.workloads.get(rid)
    return f"{w.label} ({w.type})" if w else rid


def _name(ctx: Ctx, rid: str) -> str:
    """Human name for any resource id (workload, SG, NACL, subnet, VPC, gateway, route table)."""
    inv = ctx.inv
    for coll in (inv.workloads, inv.gateways):
        if rid in coll:
            return coll[rid].label
    if rid in inv.sgs:
        return inv.sgs[rid].name or rid
    if rid in inv.subnets:
        return inv.subnets[rid].name
    if rid in inv.vpcs:
        return inv.vpcs[rid].name
    if rid in inv.nacls:
        return inv.nacls[rid].name or rid
    if rid in inv.route_tables:
        return inv.route_tables[rid].name or rid
    return rid


def _region(ctx: Ctx) -> str:
    r = ctx.inv.meta.get("region")
    return f" --region {r}" if r else ""


# Fix commands use double quotes and no shell substitution, so the same line runs in bash, zsh,
# PowerShell and Windows Command Prompt (single quotes and $(...) don't work in cmd.exe).

def _perm(r) -> str:
    """AWS CLI shorthand for one SG rule (either direction): IpProtocol, ports and exactly one source."""
    proto = {"all": "-1"}.get(r.protocol, r.protocol)
    ports = "" if proto in ("-1", "icmp", "icmpv6") or r.from_port is None else \
        f",FromPort={r.from_port},ToPort={r.to_port}"
    if r.via_prefix_list:
        src = f"PrefixListIds=[{{PrefixListId={_pl_id(r.via_prefix_list)}}}]"
    elif r.source_type == "cidr6":
        src = f"Ipv6Ranges=[{{CidrIpv6={r.source}}}]"
    elif r.source_type == "sg":
        src = f"UserIdGroupPairs=[{{GroupId={r.source}}}]"
    elif r.source_type == "prefix_list":
        src = f"PrefixListIds=[{{PrefixListId={r.source}}}]"
    else:
        src = f"IpRanges=[{{CidrIp={r.source}}}]"
    return f"IpProtocol={proto}{ports},{src}"


def _pl_id(label: str) -> str:
    """'partner-ranges (pl-0abc)' -> 'pl-0abc'."""
    return label.rsplit("(", 1)[-1].rstrip(")") if "(" in label else label


def _pl_users(ctx: Ctx, pl_id: str) -> list[str]:
    """Names of security groups and route tables that reference a managed prefix list."""
    ec2 = ctx.inv.raw.get("ec2", {})
    out = []
    for g in ec2.get("security_groups", []):
        perms = g.get("IpPermissions", []) + g.get("IpPermissionsEgress", [])
        if any(p2.get("PrefixListId") == pl_id for p in perms for p2 in p.get("PrefixListIds", [])):
            out.append(_name(ctx, g["GroupId"]))
    for rt in ec2.get("route_tables", []):
        if any(r.get("DestinationPrefixListId") == pl_id for r in rt.get("Routes", [])):
            out.append(_name(ctx, rt["RouteTableId"]))
    return out


def _revoke(ctx: Ctx, sid: str, r) -> str | list[str]:
    """AWS CLI to remove exactly one SG ingress rule. A CIDR that came from a customer-managed prefix list
    is fixed in the list itself (keeps the list's legitimate ranges), with its blast radius spelled out."""
    if not r.via_prefix_list:
        return (f"aws ec2 revoke-security-group-ingress --group-id {sid} "
                f"--ip-permissions \"{_perm(r)}\"{_region(ctx)}")
    pl = _pl_id(r.via_prefix_list)
    raw = next((x for x in ctx.inv.raw.get("ec2", {}).get("managed_prefix_lists", [])
                if x.get("PrefixListId") == pl), {})
    users = [u for u in _pl_users(ctx, pl) if u != _name(ctx, sid)]
    version = raw.get("Version")
    lines = [f"# {r.source} comes from prefix list {r.via_prefix_list}. Remove that entry from the list:"]
    if users:
        lines.append(f"# ⚠ The list is also used by {', '.join(users[:4])}{'…' if len(users) > 4 else ''}: "
                     "the change applies there too.")
    if version is not None:
        lines.append(f"# version {version} at scan time; if the command fails with a version mismatch, get the current "
                     f"one with: aws ec2 describe-managed-prefix-lists --prefix-list-ids {pl} "
                     f"--query \"PrefixLists[0].Version\"{_region(ctx)}")
    lines.append(f"aws ec2 modify-managed-prefix-list --prefix-list-id {pl} "
                 f"--current-version {version if version is not None else 'VERSION'} "
                 f"--remove-entries Cidr={r.source}{_region(ctx)}")
    lines.append("# or stop this group using the list on this port (drops every range in the list from the rule):")
    lines.append(f"# aws ec2 revoke-security-group-ingress --group-id {sid} "
                 f"--ip-permissions \"{_perm(r)}\"{_region(ctx)}")
    return lines


def _impact(ctx: Ctx, sids: list[str]) -> list[str]:
    """'# ' warning line(s) shown above SG revoke commands: who else uses the group(s)."""
    out = []
    for sid in dict.fromkeys(sids):
        users = [a for a in ctx.inv.sgs[sid].attached_to if a != "(eni)"] if sid in ctx.inv.sgs else []
        if len(users) > 1:
            out.append(f"# ⚠ {ctx.inv.sgs[sid].name or sid} is shared by {len(users)} resources "
                       f"({', '.join(_name(ctx, u) for u in users[:4])}{'…' if len(users) > 4 else ''}): "
                       "the change applies to all of them.")
    return out


def _internet_rules(ctx: Ctx, rid: str, table: dict | None):
    """(sg_id, rule) pairs on workload `rid` that admit internet sources on ports in `table` (None = any)."""
    w = ctx.inv.workloads.get(rid)
    out = []
    for sid in (w.sg_ids if w else []):
        g = ctx.inv.sgs.get(sid)
        for r in (g.inbound if g else []):
            if r.source_type in ("cidr4", "cidr6") and is_internet_source(r.source) and \
                    (table is None or _named_ports(r.ports, table)):
                out.append((sid, r))
    return out


# CIS AWS Foundations v3.0 5.2 / 5.3 define "remote server administration ports" as 22 and 3389 only,
# and are scoped by address family (5.2 = 0.0.0.0/0, 5.3 = ::/0).
CIS_ADMIN_PORTS = (22, 3389)


def _cis_admin(ps: PortSet, sources: Iterable[str]) -> list[str]:
    if not any(ps.has("tcp", p) for p in CIS_ADMIN_PORTS):
        return []
    sources = set(sources)
    return (["CIS AWS 5.2"] if "0.0.0.0/0" in sources else []) + (["CIS AWS 5.3"] if "::/0" in sources else [])


def _broad(sources: Iterable[str]) -> bool:
    """True if any source is effectively 'the internet' rather than a specific allow-listed range
    (shorter than /16 for IPv4, shorter than /32 for IPv6)."""
    return any(net(s).prefixlen < (16 if net(s).version == 4 else 32) for s in sources)


def _via_nlb(ctx: Ctx, e) -> bool:
    """NLBs pass TCP/UDP through untouched, so a target port behind one is as exposed as a public IP."""
    lb = ctx.inv.workloads.get(e.path[2]) if e.via == "load_balancer" and len(e.path) > 2 else None
    return bool(lb and lb.attrs.get("lb_type") == "network")


# =========================================================================== exposure
@rule("EXPOSED-ADMIN")
def exposed_admin(ctx: Ctx):
    for e in ctx.reach.exposures:
        named = _named_ports(e.ports, ADMIN_PORTS)
        if not named or not (e.via == "public_ip" or _via_nlb(ctx, e)):
            continue
        broad = _broad(e.sources)
        label = _name(ctx, e.resource)
        yield Finding(
            "EXPOSED-ADMIN", f"{', '.join(named)} reachable from the internet on {label}",
            "critical" if broad else "medium",
            "exposure", [e.resource] + _sgs_allowing(ctx, e.resource, ADMIN_PORTS),
            f"{_wl_label(ctx, e.resource)} is reachable from {', '.join(e.sources)} on {', '.join(named)}. "
            + ("Route table, NACL and security group all permit the traffic, so this port is effectively open to "
               "the internet and will be continuously brute-forced." if broad else
               "Access is limited to specific public address ranges, so this is not open to the whole internet, "
               "but the service is still directly internet-facing and depends on those ranges staying trusted.")
            + (" The exposure is over IPv6 only — a path that IPv4-focused reviews and NACL rules commonly miss."
               if e.sources and all(":" in s for s in e.sources) else ""),
            [f"entry point {e.entry}", f"effective ports: {', '.join(e.ports.describe())}",
             f"path: {' → '.join(e.path)}"] + e.notes,
            ("Remove the 0.0.0.0/0 (and ::/0) admin rules. " if broad else
             "Review that every allowed range is still owned and trusted. ")
            + "Use SSM Session Manager or EC2 Instance Connect Endpoint instead of exposing SSH/RDP; if direct "
            "access is unavoidable restrict the source to a known corporate/VPN CIDR.",
            e.path, _cis_admin(e.ports, e.sources) + ["NIST 800-53 SC-7"],
            (["# ⚠ This removes SSH/RDP from everywhere: confirm SSM Session Manager or EC2 Instance Connect "
              "Endpoint access works first, or you may lock yourself out."]
             + _impact(ctx, [sid for sid, _ in _internet_rules(ctx, e.resource, ADMIN_PORTS)])
             + [_revoke(ctx, sid, r) for sid, r in _internet_rules(ctx, e.resource, ADMIN_PORTS)]) if broad else [],
            primary_resource=e.resource, primary_label=label)


@rule("EXPOSED-DATA")
def exposed_data(ctx: Ctx):
    for e in ctx.reach.exposures:
        named = _named_ports(e.ports, DATA_PORTS)
        w = ctx.inv.workloads.get(e.resource)
        if w and w.type == "rds" and w.listen and not named:
            named = [f"{w.attrs.get('engine', 'database')} ({w.attrs.get('port')})"]
        if not named:
            continue
        broad = _broad(e.sources)
        is_rds = bool(w and w.type == "rds")
        label = _name(ctx, e.resource)
        fixes = [_revoke(ctx, sid, r) for sid, r in
                 _internet_rules(ctx, e.resource, None if is_rds else DATA_PORTS)]
        if is_rds and w.attrs.get("publicly_accessible"):
            fixes[:0] = ["# ⚠ Clients that connect over the public endpoint will lose access; --apply-immediately "
                         "applies the change now instead of in the maintenance window.",
                         f"aws rds modify-db-instance --db-instance-identifier {w.id} --no-publicly-accessible "
                         f"--apply-immediately{_region(ctx)}"]
        yield Finding(
            "EXPOSED-DATA", f"{', '.join(named)} reachable from the internet on {label}",
            "critical" if broad else "high",
            "data", [e.resource] + _sgs_allowing(ctx, e.resource, DATA_PORTS if not is_rds else None),
            f"{_wl_label(ctx, e.resource)} accepts connections from {', '.join(e.sources)} on {', '.join(named)}. "
            + ("" if broad else "Access is limited to specific public ranges, but the data store is still "
               "directly internet-facing. ")
            + "Databases and caches should never be directly internet-reachable; this is a leading cause of "
            "data breaches and ransomware against cloud data stores.",
            [f"entry point {e.entry}", "reachable " + ("directly via its public address" if e.via == "public_ip"
                                                       else "through a load balancer"),
             f"path: {' → '.join(e.path)}"] + e.notes,
            "Move the data store into a private subnet, set PubliclyAccessible=false (RDS), and allow the port "
            "only from the application tier's security group.",
            e.path, (["CIS AWS 2.3.3", "AWS FSBP RDS.2"] if is_rds else []) + ["NIST 800-53 SC-7"],
            fixes, primary_resource=e.resource, primary_label=label)


@rule("EXPOSED-ALL")
def exposed_all(ctx: Ctx):
    for e in ctx.reach.exposures:
        if e.via == "public_ip" and e.ports.covers_all_tcp():
            yield Finding(
                "EXPOSED-ALL", f"All TCP ports reachable from the internet on {_name(ctx, e.resource)}",
                "critical" if _broad(e.sources) else "high",
                "exposure", [e.resource] + _sgs_allowing(ctx, e.resource, None),
                f"{_wl_label(ctx, e.resource)} has no effective port filtering from {', '.join(e.sources)}: every "
                "TCP port is reachable. Any service that starts listening (debug servers, agents, metadata proxies) "
                "is immediately exposed.",
                [f"effective ports: {', '.join(e.ports.describe())}", f"path: {' → '.join(e.path)}"],
                "Replace all-traffic rules with explicit ports, ideally fronting the workload with a load balancer "
                "and removing its public IP.", e.path, _cis_admin(e.ports, e.sources) + ["NIST 800-53 SC-7(5)"],
                [_revoke(ctx, sid, r) for sid, r in _internet_rules(ctx, e.resource, None)
                 if r.ports.covers_all_tcp()],
                primary_resource=e.resource, primary_label=_name(ctx, e.resource))


@rule("EXPOSED-SERVICE")
def exposed_service(ctx: Ctx):
    for e in ctx.reach.exposures:
        if e.via != "public_ip" or e.ports.covers_all_tcp():
            continue
        w = ctx.inv.workloads.get(e.resource)
        if w and w.type == "lb":
            continue  # LBs are meant to be public; listeners covered by LB rules
        if w and w.type == "rds":
            continue
        label = _name(ctx, e.resource)
        other = e.ports.minus(PortSet({"tcp": [(80, 80), (443, 443)]}))
        for port in list(ADMIN_PORTS) + list(DATA_PORTS):
            other = other.minus(PortSet({"tcp": [(port, port)]}))
        mgmt = _named_ports(other, MGMT_PORTS)
        if mgmt:
            yield Finding(
                "EXPOSED-MGMT", f"{', '.join(mgmt)} reachable from the internet on {label}",
                "high" if _broad(e.sources) else "medium", "exposure",
                [e.resource] + sorted({sid for sid, _ in _internet_rules(ctx, e.resource, MGMT_PORTS)}),
                f"{_wl_label(ctx, e.resource)} exposes infrastructure management/agent ports ({', '.join(mgmt)}) to "
                f"{', '.join(e.sources)}. These services are frequently unauthenticated or allow code execution "
                "by design (Docker API, kubelet, Jenkins agents), and are actively mass-scanned.",
                [f"entry point {e.entry}", f"effective ports: {', '.join(e.ports.describe())}",
                 f"path: {' → '.join(e.path)}"],
                "Remove these ports from internet-facing security groups; reach them over a VPN, SSM port "
                "forwarding, or from specific security groups only.", e.path, ["NIST 800-53 SC-7", "NIST 800-53 CM-7"],
                [_revoke(ctx, sid, r) for sid, r in _internet_rules(ctx, e.resource, MGMT_PORTS)],
                primary_resource=e.resource, primary_label=label)
            for port in MGMT_PORTS:
                other = other.minus(PortSet({"tcp": [(port, port)]}))
        if not other.is_empty() and not other.p.keys() <= {"icmp", "icmpv6"}:
            yield Finding(
                "EXPOSED-SERVICE", f"Non-standard ports reachable from the internet on {label}", "medium", "exposure",
                [e.resource], f"{_wl_label(ctx, e.resource)} is reachable from the internet on ports beyond HTTP/S: "
                f"{', '.join(other.describe())}.",
                [f"entry point {e.entry}", f"path: {' → '.join(e.path)}"],
                "Confirm each port is intentionally public. Prefer fronting services with an ALB/NLB and removing "
                "the instance's public IP.", e.path, ["NIST 800-53 SC-7"],
                primary_resource=e.resource, primary_label=label)
        elif not mgmt and w and w.type == "instance" and (e.ports.has("tcp", 80) or e.ports.has("tcp", 443)):
            yield Finding(
                "DIRECT-PUBLIC-INSTANCE", f"{label} serves web traffic directly with a public IP", "low", "exposure",
                [e.resource], f"{_wl_label(ctx, e.resource)} is reachable on HTTP/S directly via its public IP rather "
                "than through a load balancer, so it gets no WAF, TLS offload or DDoS absorption layer.",
                [f"entry point {e.entry}", f"ports: {', '.join(e.ports.describe())}"],
                "Place the instance in a private subnet behind an ALB (optionally with AWS WAF).", e.path, [],
                primary_resource=e.resource, primary_label=label)


@rule("IMDSV1")
def imdsv1(ctx: Ctx):
    for w in ctx.inv.workloads.values():
        if w.type != "instance" or w.attrs.get("imds_endpoint") == "disabled":
            continue
        if w.attrs.get("imds_http_tokens") != "required":
            exps = ctx.reach.exposed(w.id)
            exposed = bool(exps)
            # SSRF needs an app that fetches attacker-supplied URLs: only count exposure on non-admin ports
            app_ports = PortSet()
            for e in exps:
                app_ports = app_ports.union(e.ports)
            for port in ADMIN_PORTS:
                app_ports = app_ports.minus(PortSet({"tcp": [(port, port)]}))
            app_exposed = not app_ports.is_empty()
            role = w.attrs.get("iam_instance_profile")
            sev = "high" if app_exposed and role else "medium" if exposed or role else "low"
            yield Finding(
                "IMDSV1", f"{w.label} allows IMDSv1 (SSRF credential theft)", sev, "exposure", [w.id],
                f"{w.label} does not require IMDSv2 session tokens. An SSRF bug in any app on this host can read "
                f"instance-role credentials from 169.254.169.254 (the Capital One breach pattern)."
                + (" The instance serves internet-reachable application ports" if app_exposed else
                   " The instance is internet-reachable (admin ports only)" if exposed else "")
                + (f" and has instance profile '{role}'." if role else "."),
                [f"MetadataOptions.HttpTokens = {w.attrs.get('imds_http_tokens')}"]
                + ([f"instance profile: {role}"] if role else []),
                "Set HttpTokens=required (aws ec2 modify-instance-metadata-options --http-tokens required) and "
                "enforce it account-wide with the ec2:MetadataHttpTokens condition or the IMDS default setting.",
                [], ["AWS FSBP EC2.8", "CIS AWS 5.6"],
                [f"# ⚠ Software on {w.label or w.id} that still uses IMDSv1 (old AWS SDKs/CLI, custom scripts) will lose "
                 "access to instance metadata and role credentials. Check the instance's MetadataNoToken CloudWatch "
                 "metric is 0 first.",
                 f"aws ec2 modify-instance-metadata-options --instance-id {w.id} --http-tokens required "
                 f"--http-endpoint enabled{_region(ctx)}"],
                primary_resource=w.id, primary_label=w.label)


# =========================================================================== latent SG risk
@rule("SG-OPEN-LATENT")
def sg_open_latent(ctx: Ctx):
    sensitive = {**ADMIN_PORTS, **DATA_PORTS}
    exposed_ids = {e.resource for e in ctx.reach.exposures if _named_ports(e.ports, sensitive)}
    for g in ctx.inv.sgs.values():
        bad = [r for r in g.inbound if r.source_type in ("cidr4", "cidr6") and is_any(r.source)
               and _named_ports(r.ports, {**ADMIN_PORTS, **DATA_PORTS})]
        if not bad:
            continue
        live = [a for a in g.attached_to if a in exposed_ids]
        if live and len(live) == len([a for a in g.attached_to if a != "(eni)"]):
            continue  # every user of this SG already has an effective-exposure finding
        names = sorted({n for r in bad for n in _named_ports(r.ports, {**ADMIN_PORTS, **DATA_PORTS})})
        users = [a for a in g.attached_to if a != "(eni)"]
        other_enis = "(eni)" in g.attached_to
        cis = sorted({c for r in bad for c in _cis_admin(r.ports, [r.source])})
        reasons = []
        for u in users:
            for b in ctx.reach.blocked.get(u, []):
                if b["sg"] == g.id and any(b["source"] == r.source for r in bad):
                    line = f"{_name(ctx, u)} — {b['ports']} from {b['source']}: {b['reason']}"
                    if line not in reasons:
                        reasons.append(line)
        yield Finding(
            "SG-OPEN-LATENT", f"{g.name or g.id} allows {', '.join(names)} from anywhere",
            "high" if users or "(eni)" in g.attached_to else "medium", "segmentation",
            [g.id] + [u for u in users if u not in exposed_ids],
            f"{g.name} ({g.id}) permits {', '.join(names)} from the whole internet. "
            + ("No resource using it is currently reachable from the internet on these ports (see the evidence for "
               "the exact control blocking each one), so this is a latent risk — a single route-table, NACL or "
               "public-IP change makes it exploitable."
               if users else
               "It is only attached to network interfaces this tool does not model (e.g. Classic Load Balancer or "
               "other managed-service ENIs), so their reachability has not been evaluated — verify them manually."
               if other_enis else "It is not attached to anything yet, but will expose whatever it is attached to — if it is no longer needed, delete it."),
            [f"inbound {fmt_rule_ports(r.protocol, r.from_port, r.to_port)} from {r.source}" for r in bad]
            + [f"attached to: {', '.join(_wl_label(ctx, u) for u in users) or ('unmodelled ENI(s) only' if other_enis else 'nothing')}"]
            + [f"not reachable: {r}" for r in reasons],
            "Restrict the source to a specific CIDR or security group, or remove the rule and use SSM Session "
            "Manager.", [], cis, _impact(ctx, [g.id]) + [_revoke(ctx, g.id, r) for r in bad]
            + (["# or, if the group is no longer needed:", f"aws ec2 delete-security-group --group-id {g.id}"
                f"{_region(ctx)}"] if not g.attached_to else []),
            primary_resource=g.id, primary_label=g.name or g.id)


@rule("SG-DEFAULT-IN-USE")
def sg_default(ctx: Ctx):
    for g in ctx.inv.sgs.values():
        if not g.is_default:
            continue
        users = [a for a in g.attached_to if a != "(eni)"]
        # only claim "all traffic between members" if the self-reference rule is actually still there
        self_ref = [r for r in g.inbound if r.source_type == "sg" and r.source == g.id]
        if users:
            yield Finding(
                "SG-DEFAULT-IN-USE", f"Default security group of {_name(ctx, g.vpc_id)} attached to "
                f"{len(users)} resource(s)",
                "medium" if self_ref else "low", "segmentation", [g.id] + users,
                f"The default security group of {g.vpc_id} is attached to {len(users)} resource(s). "
                + ("Its self-referencing rule allows "
                   f"{', '.join(fmt_rule_ports(r.protocol, r.from_port, r.to_port) for r in self_ref)} between all "
                   "members, so these resources are not segmented from each other." if self_ref else
                   "It currently has no self-referencing rule, but it is a shared catch-all: any rule later added "
                   "to it applies to every one of these resources at once."),
                [f"attached to: {', '.join(_wl_label(ctx, u) for u in users)}"],
                "Create purpose-specific security groups and detach the default one.", [], ["CIS AWS 5.4"],
                primary_resource=g.id, primary_label=f"default SG ({_name(ctx, g.vpc_id)})")
        if g.inbound or g.outbound:
            yield Finding(
                "SG-DEFAULT-HAS-RULES", f"Default security group of {_name(ctx, g.vpc_id)} is not empty", "low",
                "hygiene", [g.id],
                f"CIS recommends the default security group in every VPC ({g.vpc_id}) restrict all traffic, so that "
                "resources launched without an explicit SG are isolated by default.",
                [f"{len(g.inbound)} inbound / {len(g.outbound)} outbound rule(s)"],
                "Remove all inbound and outbound rules from the default security group.", [], ["CIS AWS 5.4"],
                [f"# ⚠ Not safe yet: {g.id} is attached to "
                 f"{', '.join(_name(ctx, u) for u in [a for a in g.attached_to if a != '(eni)'][:4]) or 'network interfaces'}"
                 " — revoking its rules would cut their traffic. Move them to purpose-built security groups first "
                 "(see SG-DEFAULT-IN-USE), then empty it."] if g.attached_to else
                ([f"aws ec2 revoke-security-group-ingress --group-id {g.id} --ip-permissions \"{_perm(r)}\"{_region(ctx)}"
                  for r in g.inbound]
                 + [f"aws ec2 revoke-security-group-egress --group-id {g.id} --ip-permissions \"{_perm(r)}\"{_region(ctx)}"
                    for r in g.outbound]),
                primary_resource=g.id, primary_label=f"default SG ({_name(ctx, g.vpc_id)})")


@rule("SG-FLAT-INTERNAL")
def sg_flat(ctx: Ctx):
    for g in ctx.inv.sgs.values():
        if g.is_default:
            continue
        for r in g.inbound:
            if r.protocol == "all" and r.source_type == "cidr4" and not is_internet_source(r.source) \
                    and int(r.source.split("/")[1]) <= 16:
                yield Finding(
                    "SG-FLAT-INTERNAL", f"{g.name} allows all traffic from {r.source}", "low", "segmentation",
                    [g.id], f"{g.name} allows every protocol and port from {r.source}. A compromise anywhere in that "
                    "range can move laterally to these resources without restriction.",
                    [f"inbound all traffic from {r.source}"],
                    "Replace with specific ports from specific security groups (least privilege).", [],
                    ["NIST 800-53 AC-4"], primary_resource=g.id, primary_label=g.name)
                break


@rule("SG-UNUSED")
def sg_unused(ctx: Ctx):
    unused = [g for g in ctx.inv.sgs.values() if not g.attached_to and not g.is_default]
    referenced = {r.source for g in ctx.inv.sgs.values() for r in g.inbound + g.outbound if r.source_type == "sg"}
    unused = [g for g in unused if g.id not in referenced]
    # an unused SG that already has an SG-OPEN-LATENT finding is reported there (with a delete hint), not twice
    sensitive = {**ADMIN_PORTS, **DATA_PORTS}
    unused = [g for g in unused if not any(r.source_type in ("cidr4", "cidr6") and is_any(r.source)
                                           and _named_ports(r.ports, sensitive) for r in g.inbound)]
    if unused:
        yield Finding(
            "SG-UNUSED", f"{len(unused)} unused security group(s)", "info", "hygiene", [g.id for g in unused],
            "Security groups not attached to any network interface or referenced by another group add review "
            "noise and can be attached later with stale, overly broad rules.",
            [f"{g.name} ({g.id})" for g in unused], "Delete unused security groups.", [], [],
            [f"aws ec2 delete-security-group --group-id {g.id}{_region(ctx)}" for g in unused])


# =========================================================================== NACL / routing
def _nacl_deny_cmds(ctx: Ctx, n, open_ports: list[str], probes: dict[str, str]) -> list[str]:
    """Deny entries numbered just ahead of the entry that currently admits each port, in numbers that are
    free, so the deny is evaluated first and doesn't collide with an existing entry."""
    used = {e.rule_number for e in n.entries if not e.egress}
    out = [f"# ⚠ Applies to every host in {len(n.subnets)} subnet(s), for all traffic on these ports from the "
           "internet. Rule numbers are chosen to sit just before the entry that currently allows each port."]
    for p in open_ports:
        port, fam = int(p.split("(")[1].split(")")[0]), p.split(" from ")[1]
        _, entry = nacl_decision(n, probes[fam], False, "tcp", port)
        limit = entry.rule_number if entry else 32767
        num = next((k for k in range(limit - 1, 0, -1) if k not in used), None)
        if num is None:
            out.append(f"# No free rule number below {limit} for {p}: renumber the NACL's entries first.")
            continue
        used.add(num)
        out.append(f"aws ec2 create-network-acl-entry --network-acl-id {n.id} --ingress --rule-number {num} "
                   f"--protocol tcp --port-range From={port},To={port} "
                   f"--{'ipv6-cidr-block ::/0' if fam == '::/0' else 'cidr-block 0.0.0.0/0'} "
                   f"--rule-action deny{_region(ctx)}")
    return out


@rule("NACL-ADMIN-INGRESS")
def nacl_admin(ctx: Ctx):
    """CIS 5.1 — evaluated in rule order for a representative internet address per IP family.

    NACLs on public subnets are reported individually (medium). NACLs that only cover private subnets
    are rolled into one low finding: they still miss CIS 5.1, but one finding per default NACL is noise.
    """
    probes = {"0.0.0.0/0": "8.8.8.8/32", "::/0": "2001:4860:4860::8888/128"}
    private_only = []
    for n in ctx.inv.nacls.values():
        if not n.subnets:
            continue
        open_ports = []
        for fam, probe in probes.items():
            ok = nacl_allowed(n, probe, egress=False)
            for port, name in ((22, "SSH"), (3389, "RDP")):
                if ok.has("tcp", port):
                    open_ports.append(f"{name} ({port}) from {fam}")
        v6_subnets = [s for s in n.subnets if s in ctx.inv.subnets and ctx.inv.subnets[s].ipv6_cidrs]
        if not v6_subnets:
            open_ports = [p for p in open_ports if "::/0" not in p]
        if not open_ports:
            continue
        public = [s for s in n.subnets if subnet_is_public(ctx.inv, s)]
        if not public:
            private_only.append((n, open_ports))
            continue
        label = n.name or n.id
        yield Finding(
            "NACL-ADMIN-INGRESS", f"NACL {label} lets admin ports through to "
            f"{', '.join(_name(ctx, x) for x in public[:2])}{'…' if len(public) > 2 else ''}", "medium",
            "segmentation", [n.id] + n.subnets,
            f"NACL {n.id}{' (default)' if n.is_default else ''} lets {', '.join(open_ports)} through to "
            f"{len(public)} public subnet(s), so the subnet layer provides no defence-in-depth if a security group "
            "is misconfigured.",
            [f"first matching rule permits {p}" for p in open_ports],
            "Add explicit deny (or narrowly scoped allow) entries for 22/3389 ahead of the allow-all rule for both "
            "0.0.0.0/0 and ::/0.", [],
            ["CIS AWS 5.1"] if any("0.0.0.0/0" in p for p in open_ports) else [],
            _nacl_deny_cmds(ctx, n, open_ports, probes),
            primary_resource=n.id, primary_label=label)
    if private_only:
        yield Finding(
            "NACL-ADMIN-INGRESS", f"{len(private_only)} NACL(s) on private subnets allow admin ports from the internet",
            "low", "segmentation", [n.id for n, _ in private_only] + [s for n, _ in private_only for s in n.subnets],
            "These network ACLs only cover subnets with no internet-gateway route, so nothing is reachable today, "
            "but they would provide no protection for SSH/RDP if a subnet were ever made public. Usually these "
            "are untouched default NACLs.",
            [f"{n.name or n.id}{' (default)' if n.is_default else ''}: {', '.join(ps)}" for n, ps in private_only],
            "Optionally add deny entries for 22/3389 ahead of the allow-all rule so the subnet layer is a real "
            "second control.", [], ["CIS AWS 5.1"],
            primary_resource=None, primary_label=None)


@rule("SUBNET-AUTO-PUBLIC-IP")
def auto_public(ctx: Ctx):
    for s in ctx.inv.subnets.values():
        if s.map_public_ip and not ctx.inv.vpcs[s.vpc_id].is_default:
            yield Finding(
                "SUBNET-AUTO-PUBLIC-IP", f"{s.name} auto-assigns public IPv4 addresses", "low", "hygiene", [s.id],
                f"{s.name} assigns a public IP to every instance launched in it, so a mis-chosen subnet silently "
                "makes a workload internet-addressable.", ["MapPublicIpOnLaunch = true"],
                "Disable auto-assign public IP and allocate public addresses explicitly where needed.", [],
                ["AWS FSBP EC2.15"],
                [f"aws ec2 modify-subnet-attribute --subnet-id {s.id} --no-map-public-ip-on-launch{_region(ctx)}"],
                primary_resource=s.id, primary_label=s.name)


@rule("ROUTE-BLACKHOLE")
def blackhole(ctx: Ctx):
    for rt in ctx.inv.route_tables.values():
        bh = [r for r in rt.routes if r.state == "blackhole"]
        if bh:
            yield Finding(
                "ROUTE-BLACKHOLE", f"Route table {rt.name or rt.id} has blackhole routes", "low", "hygiene",
                [rt.id] + rt.subnets,
                f"Route table {rt.id} contains routes whose target (NAT gateway, TGW attachment, ENI, peering…) no "
                "longer exists or is detached. Matching traffic is silently dropped, and because a blackhole route "
                "still wins longest-prefix match it overrides any broader route for that range.",
                [f"{r.destination} → {r.target} (blackhole)" for r in bh],
                "Remove stale routes, or repoint them at the replacement target.", [], [],
                [f"aws ec2 delete-route --route-table-id {rt.id} "
                 f"--{'destination-ipv6-cidr-block' if ':' in r.destination else 'destination-prefix-list-id' if r.destination.startswith('pl-') else 'destination-cidr-block'} "
                 f"{r.destination}{_region(ctx)}" for r in bh],
                primary_resource=rt.id, primary_label=rt.name or rt.id)


@rule("DATA-IN-PUBLIC-SUBNET")
def data_public_subnet(ctx: Ctx):
    for w in ctx.inv.workloads.values():
        if w.type != "rds":
            continue
        group = w.attrs.get("subnet_group_subnets", [])
        pub = [s for s in group if subnet_is_public(ctx.inv, s)]
        exposed = bool(ctx.reach.exposed(w.id))
        if w.attrs.get("publicly_accessible") and not exposed:
            yield Finding(
                "RDS-PUBLIC-FLAG", f"{w.label} is marked publicly accessible", "high", "data", [w.id],
                f"{w.label} has PubliclyAccessible=true, so it receives a public DNS/IP. It is not currently "
                "reachable (subnet routing or security groups block it), but one change away from exposure.",
                ["PubliclyAccessible = true"] + ([f"public subnets in group: {', '.join(pub)}"] if pub else []),
                "Set PubliclyAccessible=false.", [], ["CIS AWS 2.3.3", "AWS FSBP RDS.2"],
                [f"aws rds modify-db-instance --db-instance-identifier {w.id} --no-publicly-accessible "
                 f"--apply-immediately{_region(ctx)}"], primary_resource=w.id, primary_label=w.label)
        if pub and not exposed:
            yield Finding(
                "DATA-IN-PUBLIC-SUBNET", f"{w.label}'s subnet group includes public subnets", "medium", "segmentation",
                [w.id] + pub, f"{w.label}'s DB subnet group contains subnet(s) that route 0.0.0.0/0 to an internet "
                "gateway. The database (or its Multi-AZ standby after failover) can be placed in one, where a "
                "single PubliclyAccessible=true change makes it directly internet-reachable.",
                [f"public subnet: {s}" for s in pub],
                "Use a DB subnet group made only of private (no IGW route) subnets.", [], [],
                primary_resource=w.id, primary_label=w.label)


@rule("VPC-NO-FLOW-LOGS")
def flow_logs(ctx: Ctx):
    covered = {f.get("ResourceId") for f in ctx.inv.flow_logs if f.get("FlowLogStatus", "ACTIVE") == "ACTIVE"}
    for v in ctx.inv.vpcs.values():
        if v.id in covered:
            continue
        yield Finding(
            "VPC-NO-FLOW-LOGS", f"Flow logs are disabled on {v.name}", "medium", "logging", [v.id],
            f"{v.name} has no active flow log, so there is no network-level record for incident response, "
            "detection of scanning/exfiltration, or validating these findings.",
            ["no ACTIVE flow log with ResourceId = " + v.id],
            "Enable VPC flow logs (at least REJECT, ideally ALL) to CloudWatch Logs or S3.", [],
            ["CIS AWS 3.7", "AWS FSBP EC2.6"],
            ["# Replace YOUR-FLOW-LOG-BUCKET with an existing S3 bucket (create one with: aws s3 mb s3://NAME). "
             "Logs are billed per GB.",
             f"aws ec2 create-flow-logs --resource-type VPC --resource-ids {v.id} --traffic-type ALL "
             f"--log-destination-type s3 --log-destination arn:aws:s3:::YOUR-FLOW-LOG-BUCKET{_region(ctx)}"],
            primary_resource=v.id, primary_label=v.name)


@rule("DEFAULT-VPC-IN-USE")
def default_vpc(ctx: Ctx):
    for v in ctx.inv.vpcs.values():
        users = [w.id for w in ctx.inv.workloads.values() if w.vpc_id == v.id]
        if v.is_default and users:
            yield Finding(
                "DEFAULT-VPC-IN-USE", f"{len(users)} workload(s) running in the default VPC", "low", "segmentation",
                [v.id] + users,
                "The default VPC has only public subnets that auto-assign public IPs. Resources launched there are "
                "internet-addressable by default.", [f"{len(users)} resource(s) in {v.id}"],
                "Migrate workloads to a purpose-built VPC with private subnets and delete the default VPC.", [],
                ["NIST 800-53 SC-7"], primary_resource=v.id, primary_label=v.name)


@rule("VPCE-FULL-ACCESS-POLICY")
def vpce_policy(ctx: Ctx):
    import json as _json
    for g in ctx.inv.gateways.values():
        if g.type != "vpce":
            continue
        doc = g.raw.get("PolicyDocument")
        if not doc:
            continue
        try:
            pol = _json.loads(doc) if isinstance(doc, str) else doc
        except ValueError:
            continue
        stmts = pol.get("Statement", [])
        stmts = stmts if isinstance(stmts, list) else [stmts]
        for s in stmts:
            if s.get("Effect") == "Allow" and s.get("Principal") in ("*", {"AWS": "*"}) \
                    and s.get("Action") in ("*", ["*"]) and s.get("Resource") in ("*", ["*"]) and not s.get("Condition"):
                yield Finding(
                    "VPCE-FULL-ACCESS-POLICY", f"Endpoint {g.label} uses the default full-access policy", "medium",
                    "data", [g.id],
                    f"Endpoint {g.label} ({g.attrs.get('service')}) allows any principal to perform any action on any "
                    "resource. Compromised workloads can use it to exfiltrate data to attacker-owned buckets/accounts "
                    "without traversing the internet.",
                    ['Statement: Allow "*" on "*" for Principal "*"'],
                    "Scope the endpoint policy to your own resources/accounts, e.g. with aws:ResourceOrgID or "
                    "aws:ResourceAccount conditions.", [], ["AWS data perimeter guidance"],
                    [f"aws ec2 modify-vpc-endpoint --vpc-endpoint-id {g.id} --policy-document file://scoped-policy.json"
                     f"{_region(ctx)}"], primary_resource=g.id, primary_label=g.label)
                break


@rule("PEERING-BROAD")
def peering(ctx: Ctx):
    for g in ctx.inv.gateways.values():
        if g.type != "pcx":
            continue
        cross = g.attrs.get("requester_account") != g.attrs.get("accepter_account")
        broad = []
        for rt in ctx.inv.route_tables.values():
            for r in rt.routes:
                if r.target == g.id:
                    peer_cidr = g.attrs["accepter_cidr"] if rt.vpc_id == g.attrs["requester_vpc"] else g.attrs["requester_cidr"]
                    # equal to (or wider than) the whole peer VPC CIDR; prefix-list destinations can't be judged
                    if peer_cidr and "/" in r.destination and contains(r.destination, peer_cidr):
                        broad.append(f"{rt.id}: {r.destination} → {g.id}")
        if broad:
            yield Finding(
                "PEERING-BROAD", f"Peering {g.label} routes the entire peer VPC" + (" (cross-account)" if cross else ""),
                "medium" if cross else "low", "segmentation", [g.id],
                "Route tables send the whole peer VPC CIDR over the peering connection instead of only the subnets "
                "that need to communicate, widening the blast radius if either VPC is compromised."
                + (" The peer is in a different AWS account." if cross else ""),
                broad, "Route only the specific subnet CIDRs required, and pair this with security group rules that "
                "reference the peer's security groups.", [], ["CIS AWS 5.5", "NIST 800-53 AC-4"],
                primary_resource=g.id, primary_label=g.label)


# =========================================================================== helpers
def _sgs_allowing(ctx: Ctx, rid: str, table: dict | None) -> list[str]:
    w = ctx.inv.workloads.get(rid)
    if not w:
        return []
    out = []
    for sid in w.sg_ids:
        g = ctx.inv.sgs.get(sid)
        if not g:
            continue
        for r in g.inbound:
            if r.source_type in ("cidr4", "cidr6") and is_internet_source(r.source) and \
                    (table is None or _named_ports(r.ports, table)):
                out.append(sid)
                break
    return out


def run_rules(inv: Inventory, reach: Reachability) -> list[Finding]:
    ctx = Ctx(inv, reach)
    out: list[Finding] = []
    for _, fn in RULES:
        out.extend(fn(ctx))
    out.sort(key=lambda f: (SEVERITY_ORDER.index(f.severity), f.rule_id))
    for i, f in enumerate(out, 1):
        f.id = f"F-{i:03d}"
    return out
