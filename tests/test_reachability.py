"""Reachability semantics, each test flips one control on the demo bastion host."""
from vpclens.model import build_inventory
from vpclens.reachability import Reachability, nacl_allowed
from vpclens.demo import nacl_entry

BASTION = "i-0b4571on1a2b3c4d5"


def exposures(snap):
    r = Reachability(build_inventory(snap))
    r.run()
    return {e.resource: e for e in r.exposures}


def _find(lst, key, val):
    return next(x for x in lst if x[key] == val)


def test_bastion_exposed_on_ssh(demo):
    e = exposures(demo)[BASTION]
    assert e.ports.describe() == ["tcp/22"]
    assert e.path[0] == "internet" and e.path[1].startswith("igw-")


def test_no_public_ip_means_not_exposed(demo):
    eni = _find(demo["ec2"]["network_interfaces"], "NetworkInterfaceId", "eni-0bastion00000001")
    eni.pop("Association")
    eni["PrivateIpAddresses"][0].pop("Association")
    assert BASTION not in exposures(demo)


def test_no_igw_route_means_not_exposed(demo):
    rt = _find(demo["ec2"]["route_tables"], "RouteTableId", "rtb-0prodpublic00001")
    rt["Routes"] = [r for r in rt["Routes"] if r.get("GatewayId", "").startswith("igw-") is False]
    assert BASTION not in exposures(demo)


def test_nacl_deny_before_allow_blocks(demo):
    acl = _find(demo["ec2"]["network_acls"], "NetworkAclId", "acl-0proddefault0001")
    acl["Entries"].append(nacl_entry(50, False, "deny", "0.0.0.0/0", "6", (22, 22)))
    assert BASTION not in exposures(demo)


def test_nacl_deny_after_allow_does_not_block(demo):
    acl = _find(demo["ec2"]["network_acls"], "NetworkAclId", "acl-0proddefault0001")
    acl["Entries"].append(nacl_entry(200, False, "deny", "0.0.0.0/0", "6", (22, 22)))
    assert BASTION in exposures(demo)


def test_stateless_return_traffic_blocked(demo):
    acl = _find(demo["ec2"]["network_acls"], "NetworkAclId", "acl-0proddefault0001")
    acl["Entries"].append(nacl_entry(10, True, "deny", "0.0.0.0/0", "6", (0, 65535)))
    assert BASTION not in exposures(demo)


def test_return_path_uses_attacker_chosen_source_port(demo):
    """Blocking only 1024-65535 outbound does NOT stop an attacker: they pick a low source port
    (e.g. 443) on their own machine, and replies to it are still allowed by the outbound allow-all."""
    acl = _find(demo["ec2"]["network_acls"], "NetworkAclId", "acl-0proddefault0001")
    acl["Entries"].append(nacl_entry(10, True, "deny", "0.0.0.0/0", "6", (1024, 65535)))
    assert BASTION in exposures(demo)


def test_partial_source_still_exposed(demo):
    """SG allows a single public /24: still internet exposure (to that range)."""
    sg = _find(demo["ec2"]["security_groups"], "GroupId", "sg-0bastion000000000")
    sg["IpPermissions"][0]["IpRanges"] = [{"CidrIp": "198.51.100.0/24"}]
    assert exposures(demo)[BASTION].sources == ["198.51.100.0/24"]


def test_private_source_not_internet(demo):
    sg = _find(demo["ec2"]["security_groups"], "GroupId", "sg-0bastion000000000")
    sg["IpPermissions"][0]["IpRanges"] = [{"CidrIp": "10.0.0.0/8"}]
    assert BASTION not in exposures(demo)


def test_ipv6_only_exposure(demo):
    e = exposures(demo)["i-0devbox2b3c4d5e6f"]
    assert e.sources == ["::/0"] and e.ports.describe() == ["tcp/22"]


def test_lb_targets_exposed_via_alb(demo):
    ex = exposures(demo)
    web = ex["i-0web1a2b3c4d5e6f7"]
    assert web.via == "load_balancer" and web.ports.describe() == ["tcp/8080"]


def test_lb_target_sg_must_admit_lb(demo):
    sg = _find(demo["ec2"]["security_groups"], "GroupId", "sg-0web0000000000000")
    sg["IpPermissions"] = [p for p in sg["IpPermissions"] if not p["UserIdGroupPairs"]]
    # web-1 is still admitted by the monitoring SG (all traffic from 10.0.0.0/8 covers the ALB subnets)
    assert "i-0web1a2b3c4d5e6f7" in exposures(demo)
    mon = _find(demo["ec2"]["security_groups"], "GroupId", "sg-0mon0000000000000")
    mon["IpPermissions"] = []
    assert "i-0web1a2b3c4d5e6f7" not in exposures(demo)


def test_rds_public_flag_and_sg(demo):
    ex = exposures(demo)
    assert ex["reporting-db"].ports.describe() == ["tcp/3306"]
    assert "orders-db" not in ex


def test_nacl_allowed_exists_semantics():
    from vpclens.model import Nacl, NaclEntry
    n = Nacl("acl-1", "vpc-1", False, ["s"], [
        NaclEntry(10, False, "tcp", 22, 22, "198.51.100.0/24", "allow"),
        NaclEntry(20, False, "tcp", 22, 22, "0.0.0.0/0", "deny"),
    ])
    # some internet addresses (198.51.100.0/24) can reach 22
    assert nacl_allowed(n, "0.0.0.0/0", egress=False).has("tcp", 22)
    # a specific other address cannot
    assert not nacl_allowed(n, "8.8.8.8/32", egress=False).has("tcp", 22)


# ---------------------------------------------------------------- edge cases & regressions
ALB_ARN = "arn:aws:elasticloadbalancing:us-west-2:111122223333:loadbalancer/app/prod-web-alb/50dc6c495c0c9188"
TG_ARN = "arn:aws:elasticloadbalancing:us-west-2:111122223333:targetgroup/prod-web-tg/73e2d6bc24d8a067"
WEB1, WEB2 = "i-0web1a2b3c4d5e6f7", "i-0web2a2b3c4d5e6f7"


def _to_nlb(demo, listeners):
    """Turn the demo ALB into an internet-facing NLB without security groups."""
    lb = demo["elbv2"]["load_balancers"][0]
    lb.update(Type="network", SecurityGroups=[])
    demo["elbv2"]["listeners"] = [
        {"ListenerArn": f"{ALB_ARN}/l{i}", "LoadBalancerArn": ALB_ARN, "Port": port, "Protocol": proto,
         "DefaultActions": [{"Type": "forward", "TargetGroupArn": TG_ARN}]} for i, (proto, port) in enumerate(listeners)]


def test_more_specific_non_igw_route_wins_return_path(demo):
    """LPM: SG allows only 198.51.100.0/24, but that range routes to a TGW, so replies never reach the IGW."""
    sg = _find(demo["ec2"]["security_groups"], "GroupId", "sg-0bastion000000000")
    sg["IpPermissions"][0]["IpRanges"] = [{"CidrIp": "198.51.100.0/24"}]
    rt = _find(demo["ec2"]["route_tables"], "RouteTableId", "rtb-0prodpublic00001")
    rt["Routes"].append({"DestinationCidrBlock": "198.51.0.0/16", "TransitGatewayId": "tgw-0core1a2b3c4d5e6f",
                         "State": "active"})
    assert BASTION not in exposures(demo)


def test_more_specific_route_only_carves_out_its_range(demo):
    rt = _find(demo["ec2"]["route_tables"], "RouteTableId", "rtb-0prodpublic00001")
    rt["Routes"].append({"DestinationCidrBlock": "198.51.0.0/16", "TransitGatewayId": "tgw-0core1a2b3c4d5e6f",
                         "State": "blackhole"})
    # SG still allows 0.0.0.0/0 -> the rest of the internet still reaches the bastion
    assert exposures(demo)[BASTION].ports.describe() == ["tcp/22"]


def test_ip_type_targets_are_resolved(demo):
    """target_type=ip registers private IPs (ECS/Fargate, EKS pods), not instance ids."""
    demo["elbv2"]["target_health"][TG_ARN] = [
        {"Target": {"Id": "10.0.10.21", "Port": 8080, "AvailabilityZone": "us-west-2a"},
         "TargetHealth": {"State": "healthy"}}]
    ex = exposures(demo)
    assert ex[WEB1].via == "load_balancer" and ex[WEB1].ports.describe() == ["tcp/8080"]
    assert WEB2 not in ex


def test_alb_listener_rules_forward_targets(demo):
    """Targets reachable only through a path/host rule (not the default action) are still exposed."""
    lst = demo["elbv2"]["listeners"][0]
    lst["DefaultActions"] = [{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "404"}}]
    assert WEB1 not in exposures(demo)
    lst["Rules"] = [{"Priority": "10", "IsDefault": False,
                     "Actions": [{"Type": "forward", "ForwardConfig": {"TargetGroups": [{"TargetGroupArn": TG_ARN}]}}]}]
    assert exposures(demo)[WEB1].ports.describe() == ["tcp/8080"]


def test_tcp_udp_listener_exposes_udp(demo):
    _to_nlb(demo, [("TCP_UDP", 53)])
    demo["elbv2"]["target_groups"][0].update(Port=53, Protocol="TCP_UDP")
    demo["elbv2"]["target_health"][TG_ARN] = [{"Target": {"Id": WEB1, "Port": 53}, "TargetHealth": {}}]
    sg = _find(demo["ec2"]["security_groups"], "GroupId", "sg-0web0000000000000")
    sg["IpPermissions"].append({"IpProtocol": "udp", "FromPort": 53, "ToPort": 53,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [], "UserIdGroupPairs": [],
                                "PrefixListIds": []})
    ex = exposures(demo)
    assert ex[ALB_ARN].ports.has("udp", 53) and ex[ALB_ARN].ports.has("tcp", 53)
    assert ex[WEB1].ports.has("udp", 53)


def _prod_public_v6(demo):
    """Give the prod public subnets IPv6 the way AWS does: subnet CIDR, ::/0 -> IGW, default NACL v6 rules."""
    for s in demo["ec2"]["subnets"]:
        if s["SubnetId"] in ("subnet-0pubA000000000000", "subnet-0pubB000000000000"):
            s["Ipv6CidrBlockAssociationSet"] = [{"Ipv6CidrBlock": "2600:1f14:abc:1000::/64"}]
    rt = _find(demo["ec2"]["route_tables"], "RouteTableId", "rtb-0prodpublic00001")
    rt["Routes"].append({"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-0prod1a2b3c4d5e6f", "State": "active"})
    acl = _find(demo["ec2"]["network_acls"], "NetworkAclId", "acl-0proddefault0001")
    acl["Entries"] += [nacl_entry(101, False, "allow", "::/0"), nacl_entry(101, True, "allow", "::/0")]


def test_lb_ipv6_only_when_dualstack(demo):
    _prod_public_v6(demo)
    assert exposures(demo)[ALB_ARN].sources == ["0.0.0.0/0"]  # IpAddressType defaults to ipv4
    demo["elbv2"]["load_balancers"][0]["IpAddressType"] = "dualstack"
    assert exposures(demo)[ALB_ARN].sources == ["0.0.0.0/0", "::/0"]
    demo["elbv2"]["load_balancers"][0]["IpAddressType"] = "dualstack-without-public-ipv4"
    assert exposures(demo)[ALB_ARN].sources == ["::/0"]


def test_rds_ipv6_only_in_dual_stack_mode(demo):
    _prod_public_v6(demo)
    sg = _find(demo["ec2"]["security_groups"], "GroupId", "sg-0legacy0000000000")
    sg["IpPermissions"][0]["Ipv6Ranges"] = [{"CidrIpv6": "::/0"}]
    assert exposures(demo)["reporting-db"].sources == ["0.0.0.0/0"]
    _find(demo["rds"]["db_instances"], "DBInstanceIdentifier", "reporting-db")["NetworkType"] = "DUAL"
    assert exposures(demo)["reporting-db"].sources == ["0.0.0.0/0", "::/0"]


def test_lb_target_inherits_lb_sources(demo):
    sg = _find(demo["ec2"]["security_groups"], "GroupId", "sg-0alb0000000000000")
    for p in sg["IpPermissions"]:
        p["IpRanges"], p["Ipv6Ranges"] = [{"CidrIp": "198.51.100.0/24"}], []
    assert exposures(demo)[WEB1].sources == ["198.51.100.0/24"]


def test_broad_source_recorded_even_after_narrow_one(demo):
    sg = _find(demo["ec2"]["security_groups"], "GroupId", "sg-0bastion000000000")
    sg["IpPermissions"][0]["IpRanges"] = [{"CidrIp": "198.51.100.0/24"}, {"CidrIp": "0.0.0.0/0"}]
    assert exposures(demo)[BASTION].sources == ["0.0.0.0/0", "198.51.100.0/24"]


# ---------------------------------------------------------------- explanations, prefix lists, routing
def test_nacl_allowing_only_private_space_blocks_internet(demo):
    """Hardened NACL that only admits the VPC's own range: the internet must NOT get through."""
    acl = _find(demo["ec2"]["network_acls"], "NetworkAclId", "acl-0proddefault0001")
    acl["Entries"] = [nacl_entry(100, False, "allow", "10.0.0.0/16"),
                      nacl_entry(32767, False, "deny", "0.0.0.0/0"),
                      nacl_entry(100, True, "allow", "0.0.0.0/0"), nacl_entry(32767, True, "deny", "0.0.0.0/0")]
    ex = exposures(demo)
    assert BASTION not in ex
    from vpclens.model import build_inventory
    r = Reachability(build_inventory(demo))
    r.run()
    assert "inbound rule *" in r.blocked[BASTION][0]["reason"]


def test_split_default_route_counts_as_public(demo):
    from vpclens.model import build_inventory, subnet_is_public
    rt = _find(demo["ec2"]["route_tables"], "RouteTableId", "rtb-0prodpublic00001")
    rt["Routes"] = [r for r in rt["Routes"] if r.get("DestinationCidrBlock") != "0.0.0.0/0"] + [
        {"DestinationCidrBlock": "0.0.0.0/1", "GatewayId": "igw-0prod1a2b3c4d5e6f", "State": "active"},
        {"DestinationCidrBlock": "128.0.0.0/1", "GatewayId": "igw-0prod1a2b3c4d5e6f", "State": "active"}]
    assert subnet_is_public(build_inventory(demo), "subnet-0pubA000000000000")
    assert BASTION in exposures(demo)


def test_prefix_list_hiding_0_0_0_0_is_expanded(demo):
    sg = _find(demo["ec2"]["security_groups"], "GroupId", "sg-0bastion000000000")
    sg["IpPermissions"][0]["IpRanges"] = []
    sg["IpPermissions"][0]["PrefixListIds"] = [{"PrefixListId": "pl-0corp"}]
    demo["ec2"]["managed_prefix_lists"] = [{"PrefixListId": "pl-0corp", "PrefixListName": "corp-admins",
                                            "OwnerId": "111122223333", "Entries": [{"Cidr": "0.0.0.0/0"}]}]
    e = exposures(demo)[BASTION]
    assert e.sources == ["0.0.0.0/0"]
    assert any("prefix list corp-admins" in a["detail"] for a in e.allowed_by)


def test_aws_managed_prefix_list_not_expanded(demo):
    sg = _find(demo["ec2"]["security_groups"], "GroupId", "sg-0bastion000000000")
    sg["IpPermissions"][0]["IpRanges"] = []
    sg["IpPermissions"][0]["PrefixListIds"] = [{"PrefixListId": "pl-aws"}]
    demo["ec2"]["managed_prefix_lists"] = [{"PrefixListId": "pl-aws", "OwnerId": "AWS"}]
    assert BASTION not in exposures(demo)


def test_allowed_by_lists_route_nacl_sg(demo):
    e = exposures(demo)[BASTION]
    kinds = [a["kind"] for a in e.allowed_by]
    assert kinds[:3] == ["route", "nacl", "sg"]
    assert "rule 100" in e.allowed_by[1]["detail"] and "tcp/22" in e.allowed_by[2]["detail"]


def test_lb_target_allowed_by_includes_listener_and_target_sg(demo):
    e = exposures(demo)["i-0web1a2b3c4d5e6f7"]
    assert e.entry_kind == "dns"
    assert any(a["kind"] == "listener" and ":8080" in a["detail"] for a in e.allowed_by)
    assert any(a["kind"] == "sg" and "from prod-alb-sg" in a["detail"] for a in e.allowed_by)


def test_blocked_reasons_are_specific(demo):
    from vpclens.model import build_inventory
    r = Reachability(build_inventory(demo))
    r.run()
    web = r.blocked["i-0web1a2b3c4d5e6f7"][0]
    assert web["ports"] == "tcp/22" and "no public IPv4" in web["reason"] and "no route to an internet gateway" in web["reason"]
    # NACL-denied: add an explicit deny for 22 on the bastion's NACL
    acl = _find(demo["ec2"]["network_acls"], "NetworkAclId", "acl-0proddefault0001")
    acl["Entries"].append(nacl_entry(50, False, "deny", "0.0.0.0/0", "6", (22, 22)))
    r = Reachability(build_inventory(demo))
    r.run()
    assert r.blocked[BASTION][0]["reason"] == "NACL acl-0proddefault0001 inbound rule 50 denies it"


# ---------------------------------------------------------------- exact NACL evaluation (former approximations)
def _set_nacl(demo, entries):
    acl = _find(demo["ec2"]["network_acls"], "NetworkAclId", "acl-0proddefault0001")
    acl["Entries"] = entries + [nacl_entry(32767, False, "deny", "0.0.0.0/0"),
                                nacl_entry(32767, True, "deny", "0.0.0.0/0")]


def test_two_partial_denies_jointly_block(demo):
    """deny 0.0.0.0/1, deny 128.0.0.0/1, then allow all: AWS blocks everything."""
    _set_nacl(demo, [nacl_entry(10, False, "deny", "0.0.0.0/1"), nacl_entry(20, False, "deny", "128.0.0.0/1"),
                     nacl_entry(100, False, "allow", "0.0.0.0/0"), nacl_entry(100, True, "allow", "0.0.0.0/0")])
    assert BASTION not in exposures(demo)


def test_partial_deny_then_partial_allow_same_block(demo):
    """deny 198.51.100.0/24, then allow 198.51.100.0/24, nothing else: blocked."""
    _set_nacl(demo, [nacl_entry(10, False, "deny", "198.51.100.0/24"),
                     nacl_entry(20, False, "allow", "198.51.100.0/24"), nacl_entry(100, True, "allow", "0.0.0.0/0")])
    assert BASTION not in exposures(demo)


def test_inbound_and_return_must_match_same_addresses(demo):
    """inbound allowed only from A, return traffic allowed only to B (disjoint): no client completes a handshake."""
    _set_nacl(demo, [nacl_entry(100, False, "allow", "198.51.100.0/24"),
                     nacl_entry(100, True, "allow", "203.0.113.0/24")])
    assert BASTION not in exposures(demo)


def test_nacl_narrows_exposure_source_and_severity(demo):
    """SG allows 0.0.0.0/0, NACL only admits a corporate /24 → exposure to that /24, medium not critical."""
    _set_nacl(demo, [nacl_entry(100, False, "allow", "198.51.100.0/24"), nacl_entry(100, True, "allow", "0.0.0.0/0")])
    e = exposures(demo)[BASTION]
    assert e.sources == ["198.51.100.0/24"]
    from vpclens.report import analyze
    f = next(f for f in analyze(demo)["findings"] if f["rule_id"] == "EXPOSED-ADMIN"
             and f["primary_resource"] == BASTION)
    assert f["severity"] == "medium"


def test_nacl_block_partition_is_small():
    from vpclens.model import Nacl, NaclEntry
    from vpclens.reachability import nacl_atoms
    entries = [NaclEntry(i, False, "tcp", 22, 22, f"{i}.0.0.0/8", "deny") for i in range(1, 41)]
    blocks = nacl_atoms(Nacl("a", "v", False, ["s"], entries), "0.0.0.0/0")
    assert 40 < len(blocks) < 400


def test_esp_through_allow_all_nacl_is_exposed(demo):
    """Protocols other than TCP/UDP/ICMP (here ESP, 50) pass an allow-all NACL like anything else."""
    sg = _find(demo["ec2"]["security_groups"], "GroupId", "sg-0bastion000000000")
    sg["IpPermissions"].append({"IpProtocol": "50", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [],
                                "UserIdGroupPairs": [], "PrefixListIds": []})
    assert "ESP (50)" in exposures(demo)[BASTION].ports.describe()


def test_stopped_instance_with_eip_is_latent_not_exposed(demo):
    for i in demo["ec2"]["instances"]:
        if i["InstanceId"] == BASTION:
            i["State"] = {"Name": "stopped"}
    assert BASTION not in exposures(demo)
    from vpclens.report import analyze
    r = analyze(demo)
    node = next(n for n in r["nodes"] if n["id"] == BASTION)
    assert node["blocked"][0]["reason"].startswith("instance is stopped")
    assert any(f["rule_id"] == "SG-OPEN-LATENT" and "prod-bastion-sg" in f["title"] for f in r["findings"])
