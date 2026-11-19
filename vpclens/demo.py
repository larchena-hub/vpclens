"""Generate a realistic demo snapshot (raw AWS API shapes) for "Acme Payments".

The environment contains a deliberate mix of good practice and realistic misconfigurations so the
report shows every class of finding. Nothing here touches AWS.
"""
from __future__ import annotations

import json

from .collect import SNAPSHOT_FORMAT

ACCT = "111122223333"
VENDOR_ACCT = "444455556666"
REGION = "us-west-2"


def T(**kw):
    return [{"Key": k, "Value": v} for k, v in kw.items()]


def perm(proto, lo=None, hi=None, cidrs=(), cidrs6=(), sgs=(), desc=""):
    p = {"IpProtocol": proto, "IpRanges": [{"CidrIp": c, "Description": desc} for c in cidrs],
         "Ipv6Ranges": [{"CidrIpv6": c, "Description": desc} for c in cidrs6],
         "UserIdGroupPairs": [{"GroupId": g, "UserId": ACCT, "Description": desc} for g in sgs], "PrefixListIds": []}
    if proto != "-1":
        p["FromPort"], p["ToPort"] = lo, (hi if hi is not None else lo)
    return p


EGRESS_ALL = [perm("-1", cidrs=["0.0.0.0/0"])]


def sg(gid, name, vpc, desc, inbound, egress=None):
    return {"GroupId": gid, "GroupName": name, "VpcId": vpc, "Description": desc, "OwnerId": ACCT,
            "IpPermissions": inbound, "IpPermissionsEgress": EGRESS_ALL if egress is None else egress,
            "Tags": T(Name=name) if name != "default" else []}


def subnet(sid, vpc, cidr, az, name, public_ip=False, v6=None):
    s = {"SubnetId": sid, "VpcId": vpc, "CidrBlock": cidr, "AvailabilityZone": f"{REGION}{az}",
         "MapPublicIpOnLaunch": public_ip, "State": "available", "Tags": T(Name=name), "OwnerId": ACCT}
    if v6:
        s["Ipv6CidrBlockAssociationSet"] = [{"Ipv6CidrBlock": v6, "Ipv6CidrBlockState": {"State": "associated"}}]
    return s


def route(dest, **target):
    r = {"Origin": "CreateRoute", "State": target.pop("state", "active")}
    r["DestinationIpv6CidrBlock" if ":" in dest else "DestinationCidrBlock"] = dest
    r.update(target)
    return r


def local(cidr):
    return {"DestinationCidrBlock": cidr, "GatewayId": "local", "Origin": "CreateRouteTable", "State": "active"}


def rtb(rid, vpc, name, routes, subnets=(), main=False):
    assoc = [{"RouteTableAssociationId": f"rtbassoc-{rid[-6:]}{i}", "RouteTableId": rid, "SubnetId": s,
              "Main": False} for i, s in enumerate(subnets)]
    if main:
        assoc.append({"RouteTableAssociationId": f"rtbassoc-{rid[-6:]}m", "RouteTableId": rid, "Main": True})
    return {"RouteTableId": rid, "VpcId": vpc, "Routes": routes, "Associations": assoc, "Tags": T(Name=name)}


def nacl_entry(n, egress, action, cidr, proto="-1", ports=None):
    e = {"RuleNumber": n, "Egress": egress, "RuleAction": action, "Protocol": proto}
    e["Ipv6CidrBlock" if ":" in cidr else "CidrBlock"] = cidr
    if ports:
        e["PortRange"] = {"From": ports[0], "To": ports[1]}
    return e


def default_nacl_entries(v6=False):
    out = [nacl_entry(100, False, "allow", "0.0.0.0/0"), nacl_entry(32767, False, "deny", "0.0.0.0/0"),
           nacl_entry(100, True, "allow", "0.0.0.0/0"), nacl_entry(32767, True, "deny", "0.0.0.0/0")]
    if v6:
        out += [nacl_entry(101, False, "allow", "::/0"), nacl_entry(32768, False, "deny", "::/0"),
                nacl_entry(101, True, "allow", "::/0"), nacl_entry(32768, True, "deny", "::/0")]
    return out


def nacl(aid, vpc, subnets, entries, default=False, name=""):
    return {"NetworkAclId": aid, "VpcId": vpc, "IsDefault": default, "Entries": entries,
            "Associations": [{"NetworkAclId": aid, "SubnetId": s} for s in subnets], "Tags": T(Name=name) if name else []}


def eni(nid, subnet, vpc, sgs, priv, pub=None, instance=None, desc="", itype="interface", v6=None, requester=None):
    n = {"NetworkInterfaceId": nid, "SubnetId": subnet, "VpcId": vpc, "Description": desc,
         "InterfaceType": itype, "Status": "in-use", "PrivateIpAddress": priv,
         "Groups": [{"GroupId": g} for g in sgs],
         "PrivateIpAddresses": [{"PrivateIpAddress": priv, "Primary": True,
                                 **({"Association": {"PublicIp": pub}} if pub else {})}],
         "Ipv6Addresses": [{"Ipv6Address": v6}] if v6 else []}
    if pub:
        n["Association"] = {"PublicIp": pub, "IpOwnerId": "amazon"}
    if instance:
        n["Attachment"] = {"InstanceId": instance, "DeviceIndex": 0, "Status": "attached"}
    if requester:
        n["RequesterId"] = requester
    return n


def instance(iid, name, subnet, vpc, itype, priv, sgs, pub=None, imds="required", profile=None, **tags):
    i = {"InstanceId": iid, "InstanceType": itype, "SubnetId": subnet, "VpcId": vpc, "PrivateIpAddress": priv,
         "State": {"Name": "running"}, "ImageId": "ami-0abcdef1234567890", "LaunchTime": "2026-09-02T17:21:44+00:00",
         "SecurityGroups": [{"GroupId": g} for g in sgs], "PlatformDetails": tags.pop("platform", "Linux/UNIX"),
         "MetadataOptions": {"HttpTokens": imds, "HttpEndpoint": "enabled", "HttpPutResponseHopLimit": 1},
         "Tags": T(Name=name, **tags)}
    if pub:
        i["PublicIpAddress"] = pub
    if profile:
        i["IamInstanceProfile"] = {"Arn": f"arn:aws:iam::{ACCT}:instance-profile/{profile}"}
    return i


FULL_POLICY = json.dumps({"Version": "2008-10-17", "Statement": [
    {"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]})
SCOPED_POLICY = json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": "*", "Action": "secretsmanager:GetSecretValue", "Resource": "*",
     "Condition": {"StringEquals": {"aws:PrincipalAccount": ACCT}}}]})


def build_demo_snapshot() -> dict:
    PROD, SHARED, DEV = "vpc-0a1b2c3d4e5f60001", "vpc-0a1b2c3d4e5f60002", "vpc-0a1b2c3d4e5f60003"
    VENDOR = "vpc-0vend0r9f8e7d6c5b"
    S = {k: f"subnet-0{k}{'0' * (16 - len(k))}"[:24] for k in
         ("pubA", "pubB", "appA", "appB", "dataA", "dataB", "toolsA", "toolsB", "devpub", "devpriv")}
    IGW, IGW_DEV, NAT = "igw-0prod1a2b3c4d5e6f", "igw-0dev9a8b7c6d5e4f", "nat-0prod1a2b3c4d5e6f7"
    PCX_SH, PCX_VENDOR, TGW = "pcx-0shared1a2b3c4d5e", "pcx-0vendor9f8e7d6c5", "tgw-0core1a2b3c4d5e6f"
    VPCE_S3, VPCE_SM = "vpce-0s3prod1a2b3c4d5", "vpce-0smprod1a2b3c4d5"
    DEV_V6 = "2600:1f14:abc:3000::/56"

    vpcs = [
        {"VpcId": PROD, "CidrBlock": "10.0.0.0/16", "IsDefault": False, "State": "available", "OwnerId": ACCT,
         "CidrBlockAssociationSet": [{"CidrBlock": "10.0.0.0/16", "CidrBlockState": {"State": "associated"}}],
         "Tags": T(Name="prod-payments", Environment="prod")},
        {"VpcId": SHARED, "CidrBlock": "10.20.0.0/16", "IsDefault": False, "State": "available", "OwnerId": ACCT,
         "CidrBlockAssociationSet": [{"CidrBlock": "10.20.0.0/16", "CidrBlockState": {"State": "associated"}}],
         "Tags": T(Name="shared-services", Environment="shared")},
        {"VpcId": DEV, "CidrBlock": "10.30.0.0/16", "IsDefault": False, "State": "available", "OwnerId": ACCT,
         "CidrBlockAssociationSet": [{"CidrBlock": "10.30.0.0/16", "CidrBlockState": {"State": "associated"}}],
         "Ipv6CidrBlockAssociationSet": [{"Ipv6CidrBlock": DEV_V6, "Ipv6CidrBlockState": {"State": "associated"}}],
         "Tags": T(Name="dev-sandbox", Environment="dev")},
    ]
    subnets = [
        subnet(S["pubA"], PROD, "10.0.0.0/24", "a", "prod-public-a"),
        subnet(S["pubB"], PROD, "10.0.1.0/24", "b", "prod-public-b"),
        subnet(S["appA"], PROD, "10.0.10.0/24", "a", "prod-app-a"),
        subnet(S["appB"], PROD, "10.0.11.0/24", "b", "prod-app-b"),
        subnet(S["dataA"], PROD, "10.0.20.0/24", "a", "prod-data-a"),
        subnet(S["dataB"], PROD, "10.0.21.0/24", "b", "prod-data-b"),
        subnet(S["toolsA"], SHARED, "10.20.1.0/24", "a", "shared-tools-a"),
        subnet(S["toolsB"], SHARED, "10.20.2.0/24", "b", "shared-tools-b"),
        subnet(S["devpub"], DEV, "10.30.0.0/24", "a", "dev-public", public_ip=True, v6="2600:1f14:abc:3000::/64"),
        subnet(S["devpriv"], DEV, "10.30.10.0/24", "a", "dev-private"),
    ]
    route_tables = [
        rtb("rtb-0prodpublic00001", PROD, "prod-public-rt",
            [local("10.0.0.0/16"), route("0.0.0.0/0", GatewayId=IGW)], [S["pubA"], S["pubB"]]),
        rtb("rtb-0prodapp0000001", PROD, "prod-app-rt",
            [local("10.0.0.0/16"), route("0.0.0.0/0", NatGatewayId=NAT),
             route("10.20.0.0/16", VpcPeeringConnectionId=PCX_SH),
             route("172.31.0.0/16", VpcPeeringConnectionId=PCX_VENDOR),
             {"DestinationPrefixListId": "pl-68a54001", "GatewayId": VPCE_S3, "State": "active"}],
            [S["appA"], S["appB"]]),
        rtb("rtb-0prodmain000001", PROD, "prod-main-rt",
            [local("10.0.0.0/16"), {"DestinationPrefixListId": "pl-68a54001", "GatewayId": VPCE_S3, "State": "active"},
             route("172.16.0.0/16", TransitGatewayId="tgw-0decommissioned01", state="blackhole")], main=True),
        rtb("rtb-0sharedmain0001", SHARED, "shared-main-rt",
            [local("10.20.0.0/16"), route("10.0.0.0/16", VpcPeeringConnectionId=PCX_SH),
             route("10.30.0.0/16", TransitGatewayId=TGW)], main=True),
        rtb("rtb-0devpublic00001", DEV, "dev-public-rt",
            [local("10.30.0.0/16"), {"DestinationIpv6CidrBlock": DEV_V6, "GatewayId": "local", "State": "active"},
             route("0.0.0.0/0", GatewayId=IGW_DEV), route("::/0", GatewayId=IGW_DEV)], [S["devpub"]]),
        rtb("rtb-0devmain0000001", DEV, "dev-main-rt",
            [local("10.30.0.0/16"), route("10.20.0.0/16", TransitGatewayId=TGW)], main=True),
    ]
    data_nacl_entries = [
        nacl_entry(100, False, "allow", "10.0.10.0/23", "6", (5432, 5432)),
        nacl_entry(110, False, "allow", "10.0.0.0/16", "6", (1024, 65535)),
        nacl_entry(32767, False, "deny", "0.0.0.0/0"),
        nacl_entry(100, True, "allow", "10.0.0.0/16", "6", (1024, 65535)),
        nacl_entry(110, True, "allow", "10.0.0.0/16", "6", (443, 443)),
        nacl_entry(32767, True, "deny", "0.0.0.0/0"),
    ]
    dev_pub_entries = [
        nacl_entry(90, False, "deny", "0.0.0.0/0", "6", (22, 22)),  # blocks SSH over IPv4 ... only
        nacl_entry(100, False, "allow", "0.0.0.0/0"), nacl_entry(101, False, "allow", "::/0"),
        nacl_entry(32767, False, "deny", "0.0.0.0/0"), nacl_entry(32768, False, "deny", "::/0"),
        nacl_entry(100, True, "allow", "0.0.0.0/0"), nacl_entry(101, True, "allow", "::/0"),
        nacl_entry(32767, True, "deny", "0.0.0.0/0"), nacl_entry(32768, True, "deny", "::/0"),
    ]
    network_acls = [
        nacl("acl-0proddefault0001", PROD, [S["pubA"], S["pubB"], S["appA"], S["appB"]], default_nacl_entries(),
             default=True),
        nacl("acl-0proddata000001", PROD, [S["dataA"], S["dataB"]], data_nacl_entries, name="prod-data-nacl"),
        nacl("acl-0shareddefault01", SHARED, [S["toolsA"], S["toolsB"]], default_nacl_entries(), default=True),
        nacl("acl-0devpublic00001", DEV, [S["devpub"]], dev_pub_entries, name="dev-public-nacl"),
        nacl("acl-0devdefault00001", DEV, [S["devpriv"]], default_nacl_entries(True), default=True),
    ]

    SG = {k: f"sg-0{k}{'0' * (16 - len(k))}"[:20] for k in
          ("alb", "web", "bastion", "db", "legacy", "ci", "mon", "lambda", "vpce", "unused", "dc", "devbox",
           "devapp", "proddef", "shdef", "devdef")}
    security_groups = [
        sg(SG["alb"], "prod-alb-sg", PROD, "Public ALB",
           [perm("tcp", 443, cidrs=["0.0.0.0/0"], cidrs6=["::/0"], desc="HTTPS"),
            perm("tcp", 80, cidrs=["0.0.0.0/0"], desc="HTTP redirect")]),
        sg(SG["web"], "prod-web-sg", PROD, "Web tier",
           [perm("tcp", 8080, sgs=[SG["alb"]], desc="from ALB"),
            perm("tcp", 22, cidrs=["0.0.0.0/0"], desc="temp debug - remove")]),
        sg(SG["bastion"], "prod-bastion-sg", PROD, "Bastion host",
           [perm("tcp", 22, cidrs=["0.0.0.0/0"], desc="ssh")]),
        sg(SG["db"], "prod-orders-db-sg", PROD, "Orders DB",
           [perm("tcp", 5432, sgs=[SG["web"], SG["lambda"]], desc="app tier")], egress=[]),
        sg(SG["legacy"], "legacy-reporting-sg", PROD, "Legacy BI access",
           [perm("tcp", 3306, cidrs=["0.0.0.0/0"], desc="BI vendor - ask finance"),
            perm("tcp", 3306, sgs=[SG["web"]])]),
        sg(SG["ci"], "prod-ci-sg", PROD, "Jenkins",
           [perm("tcp", 443, cidrs=["0.0.0.0/0"]), perm("tcp", 8080, cidrs=["0.0.0.0/0"], desc="jenkins ui"),
            perm("tcp", 50000, cidrs=["0.0.0.0/0"], desc="agents")]),
        sg(SG["mon"], "prod-monitoring-sg", PROD, "Monitoring agents",
           [perm("-1", cidrs=["10.0.0.0/8"], desc="scrape everything")]),
        sg(SG["lambda"], "prod-worker-fn-sg", PROD, "Payment worker lambda", []),
        sg(SG["vpce"], "prod-endpoints-sg", PROD, "Interface endpoints",
           [perm("tcp", 443, cidrs=["10.0.0.0/16"])]),
        sg(SG["unused"], "old-migration-sg", PROD, "2024 data migration",
           [perm("tcp", 1433, cidrs=["0.0.0.0/0"], desc="DMS")]),
        sg("sg-0loadtest00000000", "loadtest-2025-sg", PROD, "Q3 2025 load test runners",
           [perm("tcp", 8080, cidrs=["10.0.0.0/16"], desc="locust")]),
        sg(SG["proddef"], "default", PROD, "default VPC security group",
           [perm("-1", sgs=[SG["proddef"]])]),
        sg(SG["dc"], "shared-ad-sg", SHARED, "Directory services",
           [perm("tcp", 389, cidrs=["10.0.0.0/8"]), perm("tcp", 445, cidrs=["10.0.0.0/8"]),
            perm("tcp", 88, cidrs=["10.0.0.0/8"])]),
        sg(SG["shdef"], "default", SHARED, "default VPC security group", [], egress=[]),
        sg(SG["devbox"], "dev-sandbox-sg", DEV, "Dev sandbox",
           [perm("tcp", 22, cidrs=["10.0.0.0/8"], cidrs6=["::/0"], desc="ssh"),
            perm("tcp", 8888, cidrs=["203.0.113.0/24"], desc="jupyter - office")]),
        sg(SG["devapp"], "dev-preview-sg", DEV, "Preview environments",
           [perm("tcp", 3000, cidrs=["0.0.0.0/0"], desc="preview app")]),
        sg(SG["devdef"], "default", DEV, "default VPC security group", [perm("-1", sgs=[SG["devdef"]])]),
    ]

    INST = {"bastion": "i-0b4571on1a2b3c4d5", "web1": "i-0web1a2b3c4d5e6f7", "web2": "i-0web2a2b3c4d5e6f7",
         "ci": "i-0jenk1a2b3c4d5e6f7", "dc": "i-0addc1a2b3c4d5e6f7", "devbox": "i-0devbox2b3c4d5e6f"}
    instances = [
        instance(INST["bastion"], "prod-bastion", S["pubA"], PROD, "t3.micro", "10.0.0.10", [SG["bastion"]],
                 pub="54.212.18.77", imds="optional", profile="bastion-admin-role", Owner="platform"),
        instance(INST["web1"], "web-1", S["appA"], PROD, "m6i.large", "10.0.10.21", [SG["web"], SG["mon"]],
                 profile="web-app-role", Owner="payments"),
        instance(INST["web2"], "web-2", S["appB"], PROD, "m6i.large", "10.0.11.21", [SG["web"], SG["mon"]],
                 profile="web-app-role", Owner="payments"),
        instance(INST["ci"], "jenkins", S["pubB"], PROD, "c6i.xlarge", "10.0.1.40", [SG["ci"], SG["proddef"]],
                 pub="35.86.140.12", imds="optional", profile="jenkins-deployer", Owner="devops"),
        instance(INST["dc"], "ad-dc-01", S["toolsA"], SHARED, "m6i.large", "10.20.1.10", [SG["dc"]],
                 platform="Windows", Owner="it"),
        instance(INST["devbox"], "dev-sandbox-01", S["devpub"], DEV, "t3.large", "10.30.0.15", [SG["devbox"]],
                 imds="optional", Owner="data-science"),
    ]
    network_interfaces = [
        eni("eni-0bastion00000001", S["pubA"], PROD, [SG["bastion"]], "10.0.0.10", "54.212.18.77", INST["bastion"]),
        eni("eni-0web100000000001", S["appA"], PROD, [SG["web"], SG["mon"]], "10.0.10.21", instance=INST["web1"]),
        eni("eni-0web200000000001", S["appB"], PROD, [SG["web"], SG["mon"]], "10.0.11.21", instance=INST["web2"]),
        eni("eni-0jenkins00000001", S["pubB"], PROD, [SG["ci"], SG["proddef"]], "10.0.1.40", "35.86.140.12", INST["ci"]),
        eni("eni-0addc00000000001", S["toolsA"], SHARED, [SG["dc"]], "10.20.1.10", instance=INST["dc"]),
        eni("eni-0devbox000000001", S["devpub"], DEV, [SG["devbox"]], "10.30.0.15", instance=INST["devbox"],
            v6="2600:1f14:abc:3000::15"),
        eni("eni-0alba00000000001", S["pubA"], PROD, [SG["alb"]], "10.0.0.50", desc="ELB app/prod-web-alb/50dc6c495c0c9188"),
        eni("eni-0albb00000000001", S["pubB"], PROD, [SG["alb"]], "10.0.1.50", desc="ELB app/prod-web-alb/50dc6c495c0c9188"),
        eni("eni-0rds000000000001", S["dataA"], PROD, [SG["db"]], "10.0.20.30", desc="RDSNetworkInterface"),
        eni("eni-0rdsrep000000001", S["pubA"], PROD, [SG["legacy"]], "10.0.0.80", "52.10.44.201",
            desc="RDSNetworkInterface"),
        eni("eni-0lambda000000001", S["appA"], PROD, [SG["lambda"]], "10.0.10.99", itype="lambda",
            desc="AWS Lambda VPC ENI-payment-worker"),
        eni("eni-0nat000000000001", S["pubA"], PROD, [], "10.0.0.5", "44.230.9.18", itype="nat_gateway",
            desc="Interface for NAT Gateway " + NAT),
        eni("eni-0vpcesm000000001", S["appA"], PROD, [SG["vpce"]], "10.0.10.200", itype="vpc_endpoint",
            desc="VPC Endpoint Interface " + VPCE_SM),
        eni("eni-0ecspreview00001", S["devpub"], DEV, [SG["devapp"]], "10.30.0.77", "18.237.66.140",
            desc="arn:aws:ecs:us-west-2:111122223333:attachment/7c1f-preview", requester="578734482556"),
    ]
    network_interfaces[-1]["TagSet"] = T(Name="ecs-preview-task")

    gateways = {
        "internet_gateways": [
            {"InternetGatewayId": IGW, "Attachments": [{"VpcId": PROD, "State": "available"}], "Tags": T(Name="prod-igw")},
            {"InternetGatewayId": IGW_DEV, "Attachments": [{"VpcId": DEV, "State": "available"}], "Tags": T(Name="dev-igw")},
        ],
        "egress_only_internet_gateways": [],
        "nat_gateways": [{"NatGatewayId": NAT, "VpcId": PROD, "SubnetId": S["pubA"], "State": "available",
                          "ConnectivityType": "public",
                          "NatGatewayAddresses": [{"PublicIp": "44.230.9.18", "PrivateIp": "10.0.0.5"}],
                          "Tags": T(Name="prod-nat-a")}],
        "vpn_gateways": [],
        "vpc_endpoints": [
            {"VpcEndpointId": VPCE_S3, "VpcId": PROD, "ServiceName": f"com.amazonaws.{REGION}.s3",
             "VpcEndpointType": "Gateway", "State": "available", "PolicyDocument": FULL_POLICY,
             "RouteTableIds": ["rtb-0prodapp0000001", "rtb-0prodmain000001"], "Tags": T(Name="prod-s3-gw")},
            {"VpcEndpointId": VPCE_SM, "VpcId": PROD, "ServiceName": f"com.amazonaws.{REGION}.secretsmanager",
             "VpcEndpointType": "Interface", "State": "available", "PolicyDocument": SCOPED_POLICY,
             "SubnetIds": [S["appA"], S["appB"]], "Groups": [{"GroupId": SG["vpce"]}], "PrivateDnsEnabled": True,
             "Tags": T(Name="prod-secrets-ep")},
        ],
        "vpc_peering_connections": [
            {"VpcPeeringConnectionId": PCX_SH, "Status": {"Code": "active"},
             "RequesterVpcInfo": {"VpcId": PROD, "OwnerId": ACCT, "CidrBlock": "10.0.0.0/16"},
             "AccepterVpcInfo": {"VpcId": SHARED, "OwnerId": ACCT, "CidrBlock": "10.20.0.0/16"},
             "Tags": T(Name="prod-to-shared")},
            {"VpcPeeringConnectionId": PCX_VENDOR, "Status": {"Code": "active"},
             "RequesterVpcInfo": {"VpcId": PROD, "OwnerId": ACCT, "CidrBlock": "10.0.0.0/16"},
             "AccepterVpcInfo": {"VpcId": VENDOR, "OwnerId": VENDOR_ACCT, "CidrBlock": "172.31.0.0/16"},
             "Tags": T(Name="fraud-vendor-peering")},
        ],
        "transit_gateway_attachments": [
            {"TransitGatewayAttachmentId": "tgw-attach-0shared01", "TransitGatewayId": TGW, "ResourceType": "vpc",
             "ResourceId": SHARED, "State": "available"},
            {"TransitGatewayAttachmentId": "tgw-attach-0dev00001", "TransitGatewayId": TGW, "ResourceType": "vpc",
             "ResourceId": DEV, "State": "available"},
        ],
    }
    flow_logs = [{"FlowLogId": "fl-0prod1a2b3c4d5e6f7", "ResourceId": PROD, "FlowLogStatus": "ACTIVE",
                  "TrafficType": "ALL", "LogDestinationType": "s3"}]

    ALB = f"arn:aws:elasticloadbalancing:{REGION}:{ACCT}:loadbalancer/app/prod-web-alb/50dc6c495c0c9188"
    TG = f"arn:aws:elasticloadbalancing:{REGION}:{ACCT}:targetgroup/prod-web-tg/73e2d6bc24d8a067"
    elbv2 = {
        "load_balancers": [{
            "LoadBalancerArn": ALB, "LoadBalancerName": "prod-web-alb", "Scheme": "internet-facing",
            "Type": "application", "VpcId": PROD, "SecurityGroups": [SG["alb"]],
            "DNSName": "prod-web-alb-1234567890.us-west-2.elb.amazonaws.com",
            "AvailabilityZones": [{"ZoneName": f"{REGION}a", "SubnetId": S["pubA"]},
                                  {"ZoneName": f"{REGION}b", "SubnetId": S["pubB"]}]}],
        "listeners": [
            {"ListenerArn": ALB.replace("loadbalancer", "listener") + "/443", "LoadBalancerArn": ALB, "Port": 443,
             "Protocol": "HTTPS", "DefaultActions": [{"Type": "forward", "TargetGroupArn": TG}]},
            {"ListenerArn": ALB.replace("loadbalancer", "listener") + "/80", "LoadBalancerArn": ALB, "Port": 80,
             "Protocol": "HTTP", "DefaultActions": [{"Type": "redirect", "RedirectConfig": {"Port": "443"}}]},
        ],
        "target_groups": [{"TargetGroupArn": TG, "TargetGroupName": "prod-web-tg", "Port": 8080, "Protocol": "HTTP",
                           "VpcId": PROD, "LoadBalancerArns": [ALB]}],
        "target_health": {TG: [
            {"Target": {"Id": INST["web1"], "Port": 8080}, "TargetHealth": {"State": "healthy"}},
            {"Target": {"Id": INST["web2"], "Port": 8080}, "TargetHealth": {"State": "healthy"}}]},
    }
    rds = {"db_instances": [
        {"DBInstanceIdentifier": "orders-db", "Engine": "postgres", "EngineVersion": "16.4",
         "DBInstanceClass": "db.r6g.large", "PubliclyAccessible": False, "StorageEncrypted": True, "MultiAZ": True,
         "AvailabilityZone": f"{REGION}a", "Endpoint": {"Address": "orders-db.c9akciq32.us-west-2.rds.amazonaws.com",
                                                        "Port": 5432},
         "VpcSecurityGroups": [{"VpcSecurityGroupId": SG["db"], "Status": "active"}],
         "DBSubnetGroup": {"DBSubnetGroupName": "prod-data", "VpcId": PROD,
                           "Subnets": [{"SubnetIdentifier": S["dataA"]}, {"SubnetIdentifier": S["dataB"]}]},
         "TagList": T(Owner="payments", DataClass="pci")},
        {"DBInstanceIdentifier": "reporting-db", "Engine": "mysql", "EngineVersion": "8.0.39",
         "DBInstanceClass": "db.t3.medium", "PubliclyAccessible": True, "StorageEncrypted": False, "MultiAZ": False,
         "AvailabilityZone": f"{REGION}a",
         "Endpoint": {"Address": "reporting-db.c9akciq32.us-west-2.rds.amazonaws.com", "Port": 3306},
         "VpcSecurityGroups": [{"VpcSecurityGroupId": SG["legacy"], "Status": "active"}],
         "DBSubnetGroup": {"DBSubnetGroupName": "legacy-public", "VpcId": PROD,
                           "Subnets": [{"SubnetIdentifier": S["pubA"]}, {"SubnetIdentifier": S["pubB"]}]},
         "TagList": T(Owner="finance")},
    ]}
    lam = {"functions": [{
        "FunctionName": "payment-worker", "Runtime": "python3.12",
        "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCT}:function:payment-worker",
        "Role": f"arn:aws:iam::{ACCT}:role/payment-worker-role",
        "VpcConfig": {"VpcId": PROD, "SubnetIds": [S["appA"], S["appB"]], "SecurityGroupIds": [SG["lambda"]]}}]}

    return {
        "format": SNAPSHOT_FORMAT,
        "meta": {"account_id": ACCT, "region": REGION, "source": "demo", "collected_at": "2026-11-14T18:00:00Z"},
        "ec2": {"vpcs": vpcs, "subnets": subnets, "route_tables": route_tables, "network_acls": network_acls,
                "security_groups": security_groups, "instances": instances,
                "network_interfaces": network_interfaces, "flow_logs": flow_logs, **gateways},
        "elbv2": elbv2, "rds": rds, "lambda": lam, "errors": [],
    }
