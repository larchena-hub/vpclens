"""Regression tests for wrong answers found by adversarial testing of v0.2.0 (one test per case)."""
import copy

from vpclens.demo import nacl_entry  # noqa: F401  (kept for parity with other suites)
from vpclens.model import build_inventory, subnet_is_public
from vpclens.reachability import Reachability
from vpclens.report import analyze

BASTION, WEB1, WEB2 = "i-0b4571on1a2b3c4d5", "i-0web1a2b3c4d5e6f7", "i-0web2a2b3c4d5e6f7"
ALB = "arn:aws:elasticloadbalancing:us-west-2:111122223333:loadbalancer/app/prod-web-alb/50dc6c495c0c9188"
TG = "arn:aws:elasticloadbalancing:us-west-2:111122223333:targetgroup/prod-web-tg/73e2d6bc24d8a067"


def ex(snap):
    r = Reachability(build_inventory(snap))
    r.run()
    return {e.resource: e for e in r.exposures}


def _f(lst, key, val):
    return next(x for x in lst if x[key] == val)


def test_gwlb_listener_without_port_does_not_crash(demo):
    demo["elbv2"]["load_balancers"].append({
        "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-west-2:111122223333:loadbalancer/gwy/fw/1",
        "LoadBalancerName": "fw", "Type": "gateway", "Scheme": "internal", "VpcId": "vpc-0a1b2c3d4e5f60001",
        "AvailabilityZones": [{"SubnetId": "subnet-0appA000000000000"}]})
    demo["elbv2"]["listeners"].append({"LoadBalancerArn": "arn:aws:elasticloadbalancing:us-west-2:111122223333:"
                                       "loadbalancer/gwy/fw/1", "DefaultActions": []})
    assert analyze(demo)["meta"]["scan_status"] == "complete"


def test_ipv6_only_subnet_does_not_crash_and_is_analysed(demo):
    s = _f(demo["ec2"]["subnets"], "SubnetId", "subnet-0devpub0000000000")
    s.pop("CidrBlock")
    r = analyze(demo)
    assert any(n["id"] == "subnet-0devpub0000000000" for n in r["nodes"])
    assert "i-0devbox2b3c4d5e6f" in {e["resource"] for e in r["exposures"]}


def test_nlb_to_alb_chain_exposes_final_instances(demo):
    """Internet-facing NLB → ALB-type target group → the ALB's own instance targets."""
    nlb = "arn:aws:elasticloadbalancing:us-west-2:111122223333:loadbalancer/net/edge-nlb/1"
    tg2 = "arn:aws:elasticloadbalancing:us-west-2:111122223333:targetgroup/to-alb/2"
    alb = _f(demo["elbv2"]["load_balancers"], "LoadBalancerArn", ALB)
    alb["Scheme"] = "internal"                                     # the ALB itself is not internet-facing
    demo["elbv2"]["load_balancers"].append({
        "LoadBalancerArn": nlb, "LoadBalancerName": "edge-nlb", "Type": "network", "Scheme": "internet-facing",
        "VpcId": "vpc-0a1b2c3d4e5f60001", "AvailabilityZones": [{"SubnetId": "subnet-0pubA000000000000"}]})
    demo["elbv2"]["listeners"].append({"LoadBalancerArn": nlb, "Port": 443, "Protocol": "TCP",
                                       "DefaultActions": [{"Type": "forward", "TargetGroupArn": tg2}]})
    demo["elbv2"]["target_groups"].append({"TargetGroupArn": tg2, "TargetGroupName": "to-alb", "Port": 443,
                                           "TargetType": "alb"})
    demo["elbv2"]["target_health"][tg2] = [{"Target": {"Id": ALB, "Port": 443}, "TargetHealth": {"State": "healthy"}}]
    e = ex(demo)
    assert ALB in e and WEB1 in e
    assert e[WEB1].path[-3:] == [nlb, ALB, WEB1]


def test_prefix_list_route_to_igw_counts(demo):
    rt = _f(demo["ec2"]["route_tables"], "RouteTableId", "rtb-0prodpublic00001")
    rt["Routes"] = [r for r in rt["Routes"] if r.get("DestinationCidrBlock") != "0.0.0.0/0"] + [
        {"DestinationPrefixListId": "pl-0everyone", "GatewayId": "igw-0prod1a2b3c4d5e6f", "State": "active"}]
    demo["ec2"]["managed_prefix_lists"] = [{"PrefixListId": "pl-0everyone", "OwnerId": "111122223333",
                                            "Entries": [{"Cidr": "0.0.0.0/0"}]}]
    assert subnet_is_public(build_inventory(demo), "subnet-0pubA000000000000")
    assert BASTION in ex(demo)


def test_ipv6_prefix_delegation_counts_as_ipv6_presence(demo):
    eni = _f(demo["ec2"]["network_interfaces"], "NetworkInterfaceId", "eni-0devbox000000001")
    eni["Ipv6Addresses"] = []
    eni["Ipv6Prefixes"] = [{"Ipv6Prefix": "2600:1f14:abc:3000:1::/80"}]
    assert "i-0devbox2b3c4d5e6f" in ex(demo)


def test_instance_target_uses_primary_eni_security_groups(demo):
    """ELB sends instance-id targets to the primary ENI; an SG on a secondary ENI admitting the LB doesn't count."""
    for g in demo["ec2"]["security_groups"]:
        if g["GroupId"] in ("sg-0web0000000000000", "sg-0mon0000000000000"):
            g["IpPermissions"] = []
    primary = _f(demo["ec2"]["network_interfaces"], "NetworkInterfaceId", "eni-0web100000000001")
    primary["Attachment"]["DeviceIndex"] = 0
    second = copy.deepcopy(primary)
    second.update(NetworkInterfaceId="eni-0web1second00001", PrivateIpAddress="10.0.10.22",
                  PrivateIpAddresses=[{"PrivateIpAddress": "10.0.10.22", "Primary": True}],
                  Groups=[{"GroupId": "sg-0alb0000000000000"}])
    second["Attachment"] = {**primary["Attachment"], "DeviceIndex": 1}
    demo["ec2"]["network_interfaces"].append(second)
    for g in demo["ec2"]["security_groups"]:
        if g["GroupId"] == "sg-0alb0000000000000":
            g["IpPermissions"].append({"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080,
                                       "UserIdGroupPairs": [{"GroupId": "sg-0alb0000000000000"}],
                                       "IpRanges": [], "Ipv6Ranges": [], "PrefixListIds": []})
    assert WEB1 not in ex(demo)


def test_weight_zero_target_group_receives_nothing(demo):
    lst = _f(demo["elbv2"]["listeners"], "Port", 443)
    lst["DefaultActions"] = [{"Type": "forward", "ForwardConfig": {"TargetGroups": [
        {"TargetGroupArn": TG, "Weight": 0}]}}]
    e = ex(demo)
    assert WEB1 not in e and WEB2 not in e


def test_unused_targets_receive_nothing(demo):
    for th in demo["elbv2"]["target_health"][TG]:
        th["TargetHealth"] = {"State": "unused", "Reason": "Target.NotInUse"}
    assert WEB1 not in ex(demo)


def test_disassociated_route_table_falls_back_to_main(demo):
    rt = _f(demo["ec2"]["route_tables"], "RouteTableId", "rtb-0prodpublic00001")
    for a in rt["Associations"]:
        a["AssociationState"] = {"State": "disassociated"}
    assert BASTION not in ex(demo)   # main route table has no internet route


def test_detached_igw_attachment_is_ignored(demo):
    igw = _f(demo["ec2"]["internet_gateways"], "InternetGatewayId", "igw-0prod1a2b3c4d5e6f")
    igw["Attachments"][0]["State"] = "detached"
    assert BASTION not in ex(demo)


def test_null_attachment_and_metadata_do_not_crash(demo):
    demo["ec2"]["network_interfaces"].append({"NetworkInterfaceId": "eni-0orphan", "SubnetId": "subnet-0appA000000000000",
                                              "VpcId": "vpc-0a1b2c3d4e5f60001", "Attachment": None, "Groups": []})
    demo["ec2"]["instances"][0]["MetadataOptions"] = None
    analyze(demo)
