"""Rebuild examples/terraform-lab in moto and check the 'Expected results' table in its README."""
import pytest

moto = pytest.importorskip("moto")
boto3 = pytest.importorskip("boto3")


@pytest.fixture
def lab(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": "us-west-2"}.items():
        monkeypatch.setenv(k, v)
    with moto.mock_aws():
        s = boto3.Session(region_name="us-west-2")
        ec2 = s.client("ec2")
        tag = lambda rt, n: [{"ResourceType": rt, "Tags": [{"Key": "Name", "Value": n}]}]  # noqa: E731
        vpc = ec2.create_vpc(CidrBlock="10.99.0.0/16", TagSpecifications=tag("vpc", "vpclens-lab"))["Vpc"]["VpcId"]
        igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
        ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
        sub = {n: ec2.create_subnet(VpcId=vpc, CidrBlock=c, TagSpecifications=tag("subnet", n))["Subnet"]["SubnetId"]
               for n, c in (("lab-public", "10.99.0.0/24"), ("lab-private", "10.99.10.0/24"),
                            ("lab-hardened", "10.99.20.0/24"))}
        ec2.modify_subnet_attribute(SubnetId=sub["lab-public"], MapPublicIpOnLaunch={"Value": True})
        rt = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
        ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
        for n in ("lab-public", "lab-hardened"):
            ec2.associate_route_table(RouteTableId=rt, SubnetId=sub[n])
        acl = ec2.create_network_acl(VpcId=vpc)["NetworkAcl"]["NetworkAclId"]
        ec2.create_network_acl_entry(NetworkAclId=acl, RuleNumber=100, Protocol="-1", RuleAction="allow",
                                     Egress=False, CidrBlock="10.99.0.0/16")
        ec2.create_network_acl_entry(NetworkAclId=acl, RuleNumber=100, Protocol="-1", RuleAction="allow",
                                     Egress=True, CidrBlock="0.0.0.0/0")
        assoc = next(a["NetworkAclAssociationId"] for n in ec2.describe_network_acls()["NetworkAcls"]
                     for a in n["Associations"] if a["SubnetId"] == sub["lab-hardened"])
        ec2.replace_network_acl_association(AssociationId=assoc, NetworkAclId=acl)
        bastion_sg = ec2.create_security_group(GroupName="lab-bastion-sg", Description="x", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=bastion_sg, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        app_sg = ec2.create_security_group(GroupName="lab-app-sg", Description="x", VpcId=vpc)["GroupId"]
        pl = ec2.create_managed_prefix_list(PrefixListName="lab-partner-ranges", MaxEntries=2, AddressFamily="IPv4",
                                            Entries=[{"Cidr": "0.0.0.0/0"}])["PrefixList"]["PrefixListId"]
        ec2.authorize_security_group_ingress(GroupId=app_sg, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 6379, "ToPort": 6379, "PrefixListIds": [{"PrefixListId": pl}]}])

        def launch(name, subnet, sg, public, imds):
            ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1, InstanceType="t3.micro",
                              MetadataOptions={"HttpTokens": imds},
                              NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [sg],
                                                  "AssociatePublicIpAddress": public}],
                              TagSpecifications=tag("instance", name))
        launch("lab-bastion", sub["lab-public"], bastion_sg, True, "optional")
        launch("lab-app", sub["lab-private"], app_sg, False, "required")
        launch("lab-hardened", sub["lab-hardened"], bastion_sg, True, "required")
        from vpclens.collect import Collector
        from vpclens.report import analyze
        yield analyze(Collector(s, "us-west-2").collect())


def by(report, rule, label):
    return [f for f in report["findings"] if f["rule_id"] == rule and f["primary_label"] == label]


def test_case1_bastion_critical(lab):
    assert by(lab, "EXPOSED-ADMIN", "lab-bastion")[0]["severity"] == "critical"
    assert by(lab, "IMDSV1", "lab-bastion")[0]["severity"] == "medium"


def test_case2_and_4_latent_with_prefix_list(lab):
    f = by(lab, "SG-OPEN-LATENT", "lab-app-sg")[0]
    assert f["severity"] == "high"
    assert {"SSH (22)", "PostgreSQL (5432)", "Redis (6379)"} <= set(f["title"].split(" allows ")[1]
                                                                    .replace(" from anywhere", "").split(", "))
    assert any("no public IPv4 address, and subnet lab-private has no route to an internet gateway" in e
               for e in f["evidence"])


def test_case3_hardened_not_exposed(lab):
    node = next(n for n in lab["nodes"] if n["label"] == "lab-hardened" and n["type"] == "instance")
    assert node["exposed"] is False
    assert "inbound rule * denies it" in node["blocked"][0]["reason"]
    assert not by(lab, "EXPOSED-ADMIN", "lab-hardened")


def test_vpc_level_findings(lab):
    ids = {f["rule_id"] for f in lab["findings"]}
    assert {"VPC-NO-FLOW-LOGS", "SUBNET-AUTO-PUBLIC-IP", "NACL-ADMIN-INGRESS"} <= ids
    assert lab["summary"]["internet_exposed"] == 1


def test_prefix_list_fix_is_a_complete_command(lab):
    """The fix for 0.0.0.0/0 hidden in a prefix list is runnable as-is: list id, version and entry."""
    f = by(lab, "SG-OPEN-LATENT", "lab-app-sg")[0]
    cmds = [c for c in f["fix_commands"] if c.startswith("aws ec2 modify-managed-prefix-list")]
    assert cmds, f["fix_commands"]
    assert "--prefix-list-id pl-" in cmds[0] and "--current-version " in cmds[0] and "VERSION" not in cmds[0]
    assert "--remove-entries Cidr=0.0.0.0/0" in cmds[0]
