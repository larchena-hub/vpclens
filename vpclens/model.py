"""Normalize a raw snapshot into an Inventory of typed objects the analyzer works on."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .netutil import PortSet, is_v6, norm_proto


def tags_of(obj: dict) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in (obj.get("Tags") or obj.get("TagList") or obj.get("TagSet") or [])}


def name_of(obj: dict, fallback: str) -> str:
    return tags_of(obj).get("Name") or fallback


# --------------------------------------------------------------------------- types
@dataclass
class SGRule:
    protocol: str
    from_port: int | None
    to_port: int | None
    source: str
    source_type: str  # cidr4 | cidr6 | sg | prefix_list
    description: str = ""
    via_prefix_list: str | None = None  # set when this CIDR came from expanding a managed prefix list

    @property
    def ports(self) -> PortSet:
        return PortSet.from_rule(self.protocol, self.from_port, self.to_port)

    def to_dict(self):
        return {"protocol": self.protocol, "from_port": self.from_port, "to_port": self.to_port,
                "source": self.source, "source_type": self.source_type, "description": self.description,
                "via_prefix_list": self.via_prefix_list}


@dataclass
class SecurityGroup:
    id: str
    name: str
    vpc_id: str
    description: str
    inbound: list[SGRule]
    outbound: list[SGRule]
    attached_to: list[str] = field(default_factory=list)

    @property
    def is_default(self) -> bool:
        return self.name == "default"


@dataclass
class NaclEntry:
    rule_number: int
    egress: bool
    protocol: str
    from_port: int | None
    to_port: int | None
    cidr: str
    action: str

    @property
    def ports(self) -> PortSet:
        return PortSet.from_rule(self.protocol, self.from_port, self.to_port)


@dataclass
class Nacl:
    id: str
    vpc_id: str
    is_default: bool
    subnets: list[str]
    entries: list[NaclEntry]
    name: str = ""


@dataclass
class Route:
    destination: str
    target: str
    target_type: str
    state: str


@dataclass
class RouteTable:
    id: str
    vpc_id: str
    main: bool
    subnets: list[str]
    routes: list[Route]
    name: str = ""


@dataclass
class Subnet:
    id: str
    vpc_id: str
    cidr: str
    ipv6_cidrs: list[str]
    az: str
    name: str
    map_public_ip: bool
    tags: dict
    route_table: str | None = None
    nacl: str | None = None


@dataclass
class Vpc:
    id: str
    cidrs: list[str]
    ipv6_cidrs: list[str]
    name: str
    is_default: bool
    tags: dict


@dataclass
class Gateway:
    id: str
    type: str  # igw | eigw | nat | vgw | tgw | pcx | vpce
    label: str
    vpc_id: str | None
    subnet_id: str | None = None
    attrs: dict = field(default_factory=dict)
    tags: dict = field(default_factory=dict)
    raw: dict = field(default_factory=dict)


@dataclass
class Iface:
    """One network presence of a workload in one subnet."""
    subnet_id: str
    sg_ids: list[str]
    public_ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    private_ips: list[str] = field(default_factory=list)
    eni_id: str | None = None
    # some workloads (internet-facing LBs) are public by design without per-ENI public IPs (IPv4)...
    public_by_scheme: bool = False
    # ...and, separately, over IPv6 (dual-stack LB / dual-stack RDS)
    ipv6_by_scheme: bool = False
    # DeviceIndex 0: ELB delivers to an instance-id target's primary ENI only
    primary: bool = False


@dataclass
class Workload:
    id: str
    type: str  # instance | lb | rds | lambda | eni
    label: str
    vpc_id: str
    ifaces: list[Iface]
    attrs: dict = field(default_factory=dict)
    tags: dict = field(default_factory=dict)
    listen: PortSet | None = None  # None = unknown, assume any port the SG allows
    raw: dict = field(default_factory=dict)

    @property
    def sg_ids(self) -> list[str]:
        seen = []
        for i in self.ifaces:
            for s in i.sg_ids:
                if s not in seen:
                    seen.append(s)
        return seen

    @property
    def subnet_ids(self) -> list[str]:
        return list(dict.fromkeys(i.subnet_id for i in self.ifaces))


@dataclass
class Inventory:
    meta: dict
    vpcs: dict[str, Vpc]
    subnets: dict[str, Subnet]
    route_tables: dict[str, RouteTable]
    nacls: dict[str, Nacl]
    sgs: dict[str, SecurityGroup]
    gateways: dict[str, Gateway]
    workloads: dict[str, Workload]
    flow_logs: list[dict]
    lb_listeners: list[dict]
    target_groups: list[dict]
    target_health: dict[str, list]
    errors: list[dict]
    raw: dict[str, Any]


# --------------------------------------------------------------------------- parsing
def _sg_rules(perms: list[dict], prefix_lists: dict[str, dict] | None = None) -> list[SGRule]:
    """Flatten IpPermissions into one SGRule per source.

    Customer-managed prefix lists are expanded into their CIDRs (so "0.0.0.0/0 hidden inside a
    prefix list" is analysed like any other internet rule). AWS-managed lists (service ranges) and
    lists whose entries could not be read stay as opaque `prefix_list` sources.
    """
    prefix_lists = prefix_lists or {}
    out = []
    for p in perms:
        proto = norm_proto(p.get("IpProtocol", "-1"))
        fp, tp = p.get("FromPort"), p.get("ToPort")
        if proto == "all":
            fp = tp = None
        for r in p.get("IpRanges", []):
            out.append(SGRule(proto, fp, tp, r["CidrIp"], "cidr4", r.get("Description", "")))
        for r in p.get("Ipv6Ranges", []):
            out.append(SGRule(proto, fp, tp, r["CidrIpv6"], "cidr6", r.get("Description", "")))
        for r in p.get("UserIdGroupPairs", []):
            out.append(SGRule(proto, fp, tp, r["GroupId"], "sg", r.get("Description", "")))
        for r in p.get("PrefixListIds", []):
            pl = prefix_lists.get(r["PrefixListId"])
            if pl and pl.get("Entries") is not None and pl.get("OwnerId") != "AWS":
                label = f"{pl.get('PrefixListName') or r['PrefixListId']} ({r['PrefixListId']})"
                for ent in pl["Entries"]:
                    cidr = ent["Cidr"]
                    out.append(SGRule(proto, fp, tp, cidr, "cidr6" if ":" in cidr else "cidr4",
                                      r.get("Description", "") or ent.get("Description", ""), label))
            else:
                out.append(SGRule(proto, fp, tp, r["PrefixListId"], "prefix_list", r.get("Description", "")))
    return out


def _route_target(r: dict) -> tuple[str, str]:
    for key, typ in (("GatewayId", None), ("NatGatewayId", "nat"), ("TransitGatewayId", "tgw"),
                     ("VpcPeeringConnectionId", "pcx"), ("EgressOnlyInternetGatewayId", "eigw"),
                     ("NetworkInterfaceId", "eni"), ("InstanceId", "instance"), ("LocalGatewayId", "lgw"),
                     ("CarrierGatewayId", "cagw"), ("CoreNetworkArn", "cloudwan")):
        if r.get(key):
            v = r[key]
            if typ is None:
                typ = ("local" if v == "local" else "igw" if v.startswith("igw-") else
                       "vgw" if v.startswith("vgw-") else "vpce" if v.startswith("vpce-") else "gateway")
            return v, typ
    return "unknown", "unknown"


def listener_protos(protocol: str | None) -> list[str]:
    """Transport protocols an ELBv2 listener accepts (TCP_UDP listeners accept both)."""
    p = (protocol or "").upper()
    if p in ("UDP", "QUIC"):
        return ["udp"]
    if p in ("TCP_UDP", "TCP_QUIC"):
        return ["tcp", "udp"]
    return ["tcp"]  # HTTP, HTTPS, TCP, TLS


def build_inventory(snap: dict) -> Inventory:
    ec2 = snap.get("ec2", {})
    vpcs = {v["VpcId"]: Vpc(
        id=v["VpcId"],
        cidrs=[a["CidrBlock"] for a in v.get("CidrBlockAssociationSet", [])
               if a.get("CidrBlockState", {}).get("State", "associated") == "associated"] or [v.get("CidrBlock")],
        ipv6_cidrs=[a["Ipv6CidrBlock"] for a in v.get("Ipv6CidrBlockAssociationSet", []) if a.get("Ipv6CidrBlock")],
        name=name_of(v, v["VpcId"]), is_default=bool(v.get("IsDefault")), tags=tags_of(v))
        for v in ec2.get("vpcs", [])}

    subnets = {s["SubnetId"]: Subnet(
        id=s["SubnetId"], vpc_id=s["VpcId"], cidr=s.get("CidrBlock"),  # None for IPv6-only subnets
        ipv6_cidrs=[a["Ipv6CidrBlock"] for a in s.get("Ipv6CidrBlockAssociationSet", []) if a.get("Ipv6CidrBlock")],
        az=s.get("AvailabilityZone", ""), name=name_of(s, s["SubnetId"]),
        map_public_ip=bool(s.get("MapPublicIpOnLaunch")), tags=tags_of(s))
        for s in ec2.get("subnets", []) if s.get("VpcId") in vpcs}

    # ---- route tables (explicit association beats main)
    pls = {pl["PrefixListId"]: pl for pl in ec2.get("managed_prefix_lists", [])}
    rts: dict[str, RouteTable] = {}
    main_rt: dict[str, str] = {}
    for rt in ec2.get("route_tables", []):
        # ignore associations that are being torn down / failed (only "associated" ones route traffic)
        assoc = [a for a in rt.get("Associations", [])
                 if (a.get("AssociationState") or {}).get("State", "associated") == "associated"]
        is_main = any(a.get("Main") for a in assoc)
        routes = []
        for r in rt.get("Routes", []):
            dest = r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock") or r.get("DestinationPrefixListId")
            if not dest:
                continue
            tgt, typ = _route_target(r)
            pl = pls.get(dest) if dest.startswith("pl-") else None
            if pl and pl.get("Entries"):
                # prefix-list destination: expand to one route per CIDR (longest-prefix match applies per CIDR)
                routes.extend(Route(e["Cidr"], tgt, typ, r.get("State", "active")) for e in pl["Entries"])
            else:
                routes.append(Route(dest, tgt, typ, r.get("State", "active")))
        obj = RouteTable(rt["RouteTableId"], rt["VpcId"], is_main,
                         [a["SubnetId"] for a in assoc if a.get("SubnetId")], routes, name_of(rt, ""))
        rts[obj.id] = obj
        if is_main:
            main_rt[obj.vpc_id] = obj.id
    for rt in rts.values():
        for sid in rt.subnets:
            if sid in subnets:
                subnets[sid].route_table = rt.id
    for s in subnets.values():
        if s.route_table is None and s.vpc_id in main_rt:
            s.route_table = main_rt[s.vpc_id]
            rts[main_rt[s.vpc_id]].subnets.append(s.id)

    # ---- NACLs
    nacls = {}
    for n in ec2.get("network_acls", []):
        entries = [NaclEntry(e["RuleNumber"], bool(e.get("Egress")), norm_proto(e.get("Protocol", "-1")),
                             (e.get("PortRange") or {}).get("From"), (e.get("PortRange") or {}).get("To"),
                             e.get("CidrBlock") or e.get("Ipv6CidrBlock"), e.get("RuleAction", "deny"))
                   for e in n.get("Entries", [])]
        entries.sort(key=lambda e: e.rule_number)
        obj = Nacl(n["NetworkAclId"], n["VpcId"], bool(n.get("IsDefault")),
                   [a["SubnetId"] for a in n.get("Associations", []) if a.get("SubnetId")], entries, name_of(n, ""))
        nacls[obj.id] = obj
        for sid in obj.subnets:
            if sid in subnets:
                subnets[sid].nacl = obj.id

    # ---- security groups (customer-managed prefix lists expanded)
    pls = {pl["PrefixListId"]: pl for pl in ec2.get("managed_prefix_lists", [])}
    sgs = {g["GroupId"]: SecurityGroup(g["GroupId"], g.get("GroupName", ""), g.get("VpcId", ""),
                                       g.get("Description", ""), _sg_rules(g.get("IpPermissions", []), pls),
                                       _sg_rules(g.get("IpPermissionsEgress", []), pls))
           for g in ec2.get("security_groups", [])}

    # ---- gateways
    gws: dict[str, Gateway] = {}
    for g in ec2.get("internet_gateways", []):
        for a in g.get("Attachments", []) or []:
            if a.get("VpcId") in vpcs and a.get("State", "available") in ("available", "attached"):
                gws[g["InternetGatewayId"]] = Gateway(g["InternetGatewayId"], "igw", name_of(g, "Internet Gateway"),
                                                      a["VpcId"], tags=tags_of(g), raw=g)
    for g in ec2.get("egress_only_internet_gateways", []):
        for a in g.get("Attachments", []) or []:
            if a.get("VpcId") in vpcs and a.get("State", "attached") in ("available", "attached"):
                gws[g["EgressOnlyInternetGatewayId"]] = Gateway(g["EgressOnlyInternetGatewayId"], "eigw",
                                                                name_of(g, "Egress-only IGW"), a["VpcId"], tags=tags_of(g), raw=g)
    for g in ec2.get("nat_gateways", []):
        if g.get("State") in ("deleted", "failed") or g.get("VpcId") not in vpcs:
            continue
        pub = [a.get("PublicIp") for a in g.get("NatGatewayAddresses", []) if a.get("PublicIp")]
        gws[g["NatGatewayId"]] = Gateway(g["NatGatewayId"], "nat", name_of(g, "NAT Gateway"), g["VpcId"],
                                         subnet_id=g.get("SubnetId"),
                                         attrs={"connectivity": g.get("ConnectivityType", "public"), "public_ips": pub},
                                         tags=tags_of(g), raw=g)
    for g in ec2.get("vpn_gateways", []):
        for a in g.get("VpcAttachments", []):
            if a.get("State") == "attached" and a.get("VpcId") in vpcs:
                gws[g["VpnGatewayId"]] = Gateway(g["VpnGatewayId"], "vgw", name_of(g, "VPN Gateway"), a["VpcId"],
                                                 tags=tags_of(g), raw=g)
    for e in ec2.get("vpc_endpoints", []):
        if e.get("VpcId") not in vpcs or e.get("State", "").lower() in ("deleted", "rejected", "failed"):
            continue
        svc = e.get("ServiceName", "").split(".")[-1]
        gws[e["VpcEndpointId"]] = Gateway(
            e["VpcEndpointId"], "vpce", name_of(e, f"{svc} endpoint"), e["VpcId"],
            attrs={"service": e.get("ServiceName"), "endpoint_type": e.get("VpcEndpointType"),
                   "private_dns": e.get("PrivateDnsEnabled"), "subnets": e.get("SubnetIds", []),
                   "route_tables": e.get("RouteTableIds", []),
                   "security_groups": [g["GroupId"] for g in e.get("Groups", [])]},
            tags=tags_of(e), raw=e)
    for p in ec2.get("vpc_peering_connections", []):
        if p.get("Status", {}).get("Code") not in ("active", "provisioning", "pending-acceptance"):
            continue
        req, acc = p.get("RequesterVpcInfo", {}), p.get("AccepterVpcInfo", {})
        gws[p["VpcPeeringConnectionId"]] = Gateway(
            p["VpcPeeringConnectionId"], "pcx", name_of(p, "VPC peering"), None,
            attrs={"requester_vpc": req.get("VpcId"), "requester_account": req.get("OwnerId"),
                   "requester_cidr": req.get("CidrBlock"), "accepter_vpc": acc.get("VpcId"),
                   "accepter_account": acc.get("OwnerId"), "accepter_cidr": acc.get("CidrBlock"),
                   "status": p.get("Status", {}).get("Code")},
            tags=tags_of(p), raw=p)
    for t in ec2.get("transit_gateway_attachments", []):
        if t.get("ResourceType") != "vpc" or t.get("State") not in ("available", "pending"):
            continue
        tid = t["TransitGatewayId"]
        g = gws.setdefault(tid, Gateway(tid, "tgw", "Transit Gateway", None, attrs={"vpcs": []},
                                        tags={}, raw=t))
        if t.get("ResourceId") not in g.attrs["vpcs"]:
            g.attrs["vpcs"].append(t.get("ResourceId"))

    # ---- workloads
    workloads: dict[str, Workload] = {}
    enis = ec2.get("network_interfaces", [])
    eni_by_instance: dict[str, list[dict]] = {}
    for n in enis:
        iid = (n.get("Attachment") or {}).get("InstanceId")
        if iid:
            eni_by_instance.setdefault(iid, []).append(n)

    def iface_from_eni(n: dict) -> Iface:
        pub = []
        if (n.get("Association") or {}).get("PublicIp"):
            pub.append(n["Association"]["PublicIp"])
        for pa in n.get("PrivateIpAddresses", []):
            ip = (pa.get("Association") or {}).get("PublicIp")
            if ip and ip not in pub:
                pub.append(ip)
        return Iface(n["SubnetId"], [g["GroupId"] for g in n.get("Groups", [])], pub,
                     # delegated IPv6 prefixes (e.g. EKS pods) are addresses on this ENI too
                     [a["Ipv6Address"] for a in n.get("Ipv6Addresses", []) or []]
                     + [a["Ipv6Prefix"] for a in n.get("Ipv6Prefixes", []) or [] if a.get("Ipv6Prefix")],
                     [p["PrivateIpAddress"] for p in n.get("PrivateIpAddresses", []) or []] or
                     ([n["PrivateIpAddress"]] if n.get("PrivateIpAddress") else []), n["NetworkInterfaceId"],
                     primary=(n.get("Attachment") or {}).get("DeviceIndex") == 0)

    claimed_enis: set[str] = set()
    for i in ec2.get("instances", []):
        if i.get("VpcId") not in vpcs:
            continue
        iid = i["InstanceId"]
        if iid in eni_by_instance:
            ifaces = [iface_from_eni(n) for n in eni_by_instance[iid]]
            claimed_enis.update(n["NetworkInterfaceId"] for n in eni_by_instance[iid])
        else:  # fall back to the instance's own view of its interfaces
            ifaces = []
            for n in i.get("NetworkInterfaces", []) or [{
                "SubnetId": i.get("SubnetId"), "Groups": i.get("SecurityGroups", []),
                "Association": {"PublicIp": i.get("PublicIpAddress")} if i.get("PublicIpAddress") else {},
                "PrivateIpAddress": i.get("PrivateIpAddress"), "NetworkInterfaceId": None}]:
                ifaces.append(iface_from_eni({**n, "NetworkInterfaceId": n.get("NetworkInterfaceId")}))
        md = i.get("MetadataOptions") or {}
        prof = (i.get("IamInstanceProfile") or {}).get("Arn")
        workloads[iid] = Workload(
            iid, "instance", name_of(i, iid), i["VpcId"], ifaces,
            attrs={"instance_type": i.get("InstanceType"), "state": i.get("State", {}).get("Name"),
                   "platform": i.get("PlatformDetails") or i.get("Platform") or "Linux/UNIX",
                   "imds_http_tokens": md.get("HttpTokens", "optional"),
                   "imds_endpoint": md.get("HttpEndpoint", "enabled"),
                   "iam_instance_profile": prof.split("/")[-1] if prof else None,
                   "image_id": i.get("ImageId"), "launch_time": i.get("LaunchTime")},
            tags=tags_of(i), raw=i)

    lbs = snap.get("elbv2", {}).get("load_balancers", [])
    for lb in lbs:
        if lb.get("VpcId") not in vpcs:
            continue
        arn = lb["LoadBalancerArn"]
        public = lb.get("Scheme") == "internet-facing"
        ip_type = lb.get("IpAddressType", "ipv4")
        # dualstack-without-public-ipv4 ALBs have no public IPv4; only dual-stack LBs are reachable over IPv6
        public_v4 = public and ip_type != "dualstack-without-public-ipv4"
        public_v6 = public and ip_type.startswith("dualstack")
        ifaces = []
        for az in lb.get("AvailabilityZones", []):
            pub = [a.get("IpAddress") for a in az.get("LoadBalancerAddresses", []) if a.get("IpAddress")]
            ifaces.append(Iface(az["SubnetId"], list(lb.get("SecurityGroups", [])), pub if public_v4 else [],
                                public_by_scheme=public_v4, ipv6_by_scheme=public_v6))
        listen = PortSet()
        lst = [x for x in snap["elbv2"].get("listeners", []) if x.get("LoadBalancerArn") == arn]
        lst = [li for li in lst if li.get("Port") is not None]  # GWLB listeners have no port/protocol
        for li in lst:
            for proto in listener_protos(li.get("Protocol")):
                listen = listen.union(PortSet({proto: [(li["Port"], li["Port"])]}))
        workloads[arn] = Workload(
            arn, "lb", lb.get("LoadBalancerName", arn.split("/")[-2]), lb["VpcId"], ifaces,
            attrs={"lb_type": lb.get("Type"), "scheme": lb.get("Scheme"), "dns_name": lb.get("DNSName"),
                   "listeners": [f"{li.get('Protocol')}:{li['Port']}" for li in lst],
                   "has_security_groups": bool(lb.get("SecurityGroups"))},
            listen=listen if lst else PortSet(), raw=lb)
    # ENIs belonging to LBs are claimed by description
    for n in enis:
        d = n.get("Description", "")
        if d.startswith("ELB ") or n.get("InterfaceType") in ("network_load_balancer", "gateway_load_balancer"):
            claimed_enis.add(n["NetworkInterfaceId"])

    for db in snap.get("rds", {}).get("db_instances", []):
        sng = db.get("DBSubnetGroup") or {}
        if sng.get("VpcId") not in vpcs:
            continue
        sub_ids = [s["SubnetIdentifier"] for s in sng.get("Subnets", [])]
        az = db.get("AvailabilityZone")
        home = [s for s in sub_ids if s in subnets and subnets[s].az == az] or sub_ids[:1]
        port = (db.get("Endpoint") or {}).get("Port") or db.get("DbInstancePort") or 0
        pub = bool(db.get("PubliclyAccessible"))
        # RDS only has IPv6 addresses in dual-stack mode (NetworkType=DUAL); IPV4 instances have none
        ifaces = [Iface(s, [g["VpcSecurityGroupId"] for g in db.get("VpcSecurityGroups", [])], [],
                        public_by_scheme=pub, ipv6_by_scheme=pub and db.get("NetworkType") == "DUAL")
                  for s in home]
        workloads[db["DBInstanceIdentifier"]] = Workload(
            db["DBInstanceIdentifier"], "rds", db["DBInstanceIdentifier"], sng["VpcId"], ifaces,
            attrs={"engine": f"{db.get('Engine')} {db.get('EngineVersion', '')}".strip(),
                   "instance_class": db.get("DBInstanceClass"), "publicly_accessible": pub,
                   "storage_encrypted": db.get("StorageEncrypted"), "multi_az": db.get("MultiAZ"),
                   "port": port, "subnet_group": sng.get("DBSubnetGroupName"), "subnet_group_subnets": sub_ids,
                   "endpoint": (db.get("Endpoint") or {}).get("Address")},
            tags=tags_of(db), listen=PortSet({"tcp": [(port, port)]}) if port else None, raw=db)
    for n in enis:
        if n.get("Description") == "RDSNetworkInterface" or (n.get("Attachment") or {}).get("InstanceOwnerId") == "amazon-rds":
            claimed_enis.add(n["NetworkInterfaceId"])

    for fn in snap.get("lambda", {}).get("functions", []):
        vc = fn.get("VpcConfig", {})
        if vc.get("VpcId") not in vpcs:
            continue
        ifaces = [Iface(s, list(vc.get("SecurityGroupIds", []))) for s in vc.get("SubnetIds", [])]
        workloads[fn["FunctionArn"]] = Workload(
            fn["FunctionArn"], "lambda", fn["FunctionName"], vc["VpcId"], ifaces,
            attrs={"runtime": fn.get("Runtime"), "role": (fn.get("Role") or "").split("/")[-1],
                   "subnets": vc.get("SubnetIds", [])}, listen=PortSet(), raw=fn)
    for n in enis:
        if n.get("InterfaceType") in ("lambda", "nat_gateway", "vpc_endpoint", "gateway_load_balancer_endpoint",
                                      "transit_gateway") or "Lambda" in n.get("Description", ""):
            claimed_enis.add(n["NetworkInterfaceId"])

    # anything else with an ENI (ECS tasks, EKS pods, appliances...) becomes a generic ENI workload
    for n in enis:
        nid = n["NetworkInterfaceId"]
        if nid in claimed_enis or n.get("VpcId") not in vpcs or n.get("SubnetId") not in subnets:
            continue
        if (n.get("Attachment") or {}).get("InstanceId"):
            continue
        workloads[nid] = Workload(nid, "eni", name_of(n, n.get("Description") or nid), n["VpcId"],
                                  [iface_from_eni(n)],
                                  attrs={"interface_type": n.get("InterfaceType"), "status": n.get("Status"),
                                         "description": n.get("Description"),
                                         "requester": n.get("RequesterId")}, tags=tags_of(n), raw=n)

    # ---- SG attachments (workloads + endpoints)
    for w in workloads.values():
        for sid in w.sg_ids:
            if sid in sgs and w.id not in sgs[sid].attached_to:
                sgs[sid].attached_to.append(w.id)
    for g in gws.values():
        for sid in g.attrs.get("security_groups", []) or []:
            if sid in sgs and g.id not in sgs[sid].attached_to:
                sgs[sid].attached_to.append(g.id)
    # any ENI (even ones we don't draw) counts as "SG in use" to avoid unused-SG false positives
    sg_in_use_by_eni: set[str] = {g["GroupId"] for n in enis for g in n.get("Groups", [])}
    for sid in sg_in_use_by_eni:
        if sid in sgs and not sgs[sid].attached_to:
            sgs[sid].attached_to.append("(eni)")

    meta = dict(snap.get("meta", {}))
    return Inventory(meta, vpcs, subnets, rts, nacls, sgs, gws, workloads,
                     ec2.get("flow_logs", []), snap.get("elbv2", {}).get("listeners", []),
                     snap.get("elbv2", {}).get("target_groups", []), snap.get("elbv2", {}).get("target_health", {}),
                     snap.get("errors", []), snap)


def subnet_is_public(inv: Inventory, subnet_id: str) -> bool:
    """A subnet is public if it routes any public address space to an attached internet gateway.

    Matches the reachability engine (so split defaults like 0.0.0.0/1 + 128.0.0.0/1 count too).
    """
    from .netutil import is_internet_source
    s = inv.subnets.get(subnet_id)
    if not s or not s.route_table:
        return False
    return any(r.target_type == "igw" and r.state == "active" and r.target in inv.gateways
               and "/" in r.destination and is_internet_source(r.destination)
               for r in inv.route_tables[s.route_table].routes)


__all__ = ["Inventory", "build_inventory", "subnet_is_public", "is_v6"]
