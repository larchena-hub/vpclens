from collections import Counter
from vpclens.report import analyze


def rules(snap):
    return Counter(f["rule_id"] for f in analyze(snap)["findings"])


def test_demo_findings_cover_rule_set(demo):
    c = rules(demo)
    for rid in ["EXPOSED-ADMIN", "EXPOSED-DATA", "IMDSV1", "SG-OPEN-LATENT", "EXPOSED-SERVICE",
                "NACL-ADMIN-INGRESS", "PEERING-BROAD", "EXPOSED-MGMT", "SG-DEFAULT-IN-USE",
                "VPC-NO-FLOW-LOGS", "VPCE-FULL-ACCESS-POLICY", "ROUTE-BLACKHOLE", "SG-DEFAULT-HAS-RULES",
                "SG-FLAT-INTERNAL", "SUBNET-AUTO-PUBLIC-IP", "SG-UNUSED"]:
        assert c[rid] >= 1, rid
    assert c["EXPOSED-ADMIN"] == 2 and c["EXPOSED-DATA"] == 1


def test_fixing_bastion_removes_critical(demo):
    for g in demo["ec2"]["security_groups"]:
        if g["GroupId"] == "sg-0bastion000000000":
            g["IpPermissions"] = []
    r = analyze(demo)
    assert not [f for f in r["findings"] if f["rule_id"] == "EXPOSED-ADMIN" and "i-0b4571on1a2b3c4d5" in f["resources"]]


def test_latent_vs_effective(demo):
    """Same SG rule (22 from 0/0): latent in private subnet, critical once the instance gets a public route."""
    r = analyze(demo)
    latent = [f for f in r["findings"] if f["rule_id"] == "SG-OPEN-LATENT" and "sg-0web0000000000000" in f["resources"]]
    assert latent and latent[0]["severity"] == "high"


def test_empty_snapshot_is_clean():
    from vpclens.collect import SNAPSHOT_FORMAT
    r = analyze({"format": SNAPSHOT_FORMAT, "ec2": {}, "meta": {}})
    assert r["findings"] == [] and r["summary"]["score"] == 100 and r["nodes"] == []


def test_report_contract_shape(demo):
    r = analyze(demo)
    ids = {n["id"] for n in r["nodes"]}
    for n in r["nodes"]:
        assert n["parent"] is None or n["parent"] in ids, n["id"]
        assert n["type"] in {"vpc", "subnet", "internet", "igw", "eigw", "nat", "vgw", "tgw", "pcx", "vpce",
                             "instance", "lb", "rds", "lambda", "eni"}
    for e in r["edges"]:
        assert e["source"] in ids and e["target"] in ids
    for f in r["findings"]:
        assert all(p in ids for p in f["path"])
    for e in r["exposures"]:
        assert all(p in ids for p in e["path"])


# ---------------------------------------------------------------- edge cases & regressions
def _f(r, rule_id, resource=None):
    return [f for f in r["findings"] if f["rule_id"] == rule_id and (resource is None or resource in f["resources"])]


def _sg(demo, gid):
    return next(g for g in demo["ec2"]["security_groups"] if g["GroupId"] == gid)


def test_admin_from_specific_public_range_is_not_critical(demo):
    _sg(demo, "sg-0bastion000000000")["IpPermissions"][0]["IpRanges"] = [{"CidrIp": "198.51.100.7/32"}]
    f = _f(analyze(demo), "EXPOSED-ADMIN", "i-0b4571on1a2b3c4d5")[0]
    assert f["severity"] == "medium"
    assert "brute-forced" not in f["description"] and "CIS AWS 5.2" not in f["compliance"]


def test_cis_admin_mapping_is_family_and_port_scoped(demo):
    r = analyze(demo)
    assert _f(r, "EXPOSED-ADMIN", "i-0b4571on1a2b3c4d5")[0]["compliance"][:1] == ["CIS AWS 5.2"]   # IPv4 SSH
    dev = _f(r, "EXPOSED-ADMIN", "i-0devbox2b3c4d5e6f")[0]["compliance"]                         # IPv6-only SSH
    assert "CIS AWS 5.3" in dev and "CIS AWS 5.2" not in dev
    # MSSQL/MySQL are not CIS "remote administration ports"
    assert not [c for c in _f(r, "SG-OPEN-LATENT", "sg-0unused0000000000")[0]["compliance"] if c.startswith("CIS")]
    data = _f(r, "EXPOSED-DATA", "reporting-db")[0]["compliance"]
    assert "CIS AWS 5.2" not in data and "CIS AWS 2.3.3" in data
    assert "CIS AWS 5.5" in _f(r, "PEERING-BROAD")[0]["compliance"]


def test_admin_port_forwarded_by_nlb_is_reported(demo):
    alb = demo["elbv2"]["load_balancers"][0]
    tg = demo["elbv2"]["target_groups"][0]["TargetGroupArn"]
    alb.update(Type="network", SecurityGroups=[])
    demo["elbv2"]["listeners"] = [{"ListenerArn": alb["LoadBalancerArn"] + "/ssh", "LoadBalancerArn": alb["LoadBalancerArn"],
                                   "Port": 22, "Protocol": "TCP",
                                   "DefaultActions": [{"Type": "forward", "TargetGroupArn": tg}]}]
    demo["elbv2"]["target_health"][tg] = [{"Target": {"Id": "i-0web1a2b3c4d5e6f7", "Port": 22}, "TargetHealth": {}}]
    f = _f(analyze(demo), "EXPOSED-ADMIN", "i-0web1a2b3c4d5e6f7")
    assert f and f[0]["severity"] == "critical"


def test_default_sg_without_self_reference_not_described_as_flat(demo):
    _sg(demo, "sg-0proddef000000000")["IpPermissions"] = []
    f = _f(analyze(demo), "SG-DEFAULT-IN-USE")[0]
    assert f["severity"] == "low" and "between all members" not in f["description"]


def test_sg_used_only_by_unmodelled_eni_is_not_called_unattached(demo):
    demo["ec2"]["network_interfaces"].append({
        "NetworkInterfaceId": "eni-0clb000000000001", "SubnetId": "subnet-0pubA000000000000",
        "VpcId": "vpc-0a1b2c3d4e5f60001", "Description": "ELB legacy-clb", "InterfaceType": "interface",
        "Groups": [{"GroupId": "sg-0unused0000000000"}], "PrivateIpAddresses": []})
    f = _f(analyze(demo), "SG-OPEN-LATENT", "sg-0unused0000000000")[0]
    assert "not attached to anything" not in f["description"] and "not model" in f["description"]


def test_nacl_cis_5_1_only_for_ipv4_any(demo):
    acl = next(a for a in demo["ec2"]["network_acls"] if a["NetworkAclId"] == "acl-0devpublic00001")
    acl["Entries"].append({"RuleNumber": 91, "Egress": False, "RuleAction": "deny", "Protocol": "6",
                           "CidrBlock": "0.0.0.0/0", "PortRange": {"From": 3389, "To": 3389}})
    f = _f(analyze(demo), "NACL-ADMIN-INGRESS", "acl-0devpublic00001")[0]
    assert all("::/0" in e for e in f["evidence"]) and "CIS AWS 5.1" not in f["compliance"]


def test_peering_route_wider_than_peer_and_prefix_list_routes(demo):
    rt = next(t for t in demo["ec2"]["route_tables"] if t["RouteTableId"] == "rtb-0prodapp0000001")
    for r in rt["Routes"]:
        if r.get("VpcPeeringConnectionId") == "pcx-0vendor9f8e7d6c5":
            r["DestinationCidrBlock"] = "172.16.0.0/12"
    rt["Routes"].append({"DestinationPrefixListId": "pl-0abc", "VpcPeeringConnectionId": "pcx-0vendor9f8e7d6c5",
                         "State": "active"})
    f = _f(analyze(demo), "PEERING-BROAD", "pcx-0vendor9f8e7d6c5")
    assert f and any("172.16.0.0/12" in e for e in f[0]["evidence"])


def test_blackhole_wording_is_accurate(demo):
    f = _f(analyze(demo), "ROUTE-BLACKHOLE")[0]
    assert "recreated" not in f["description"] and "longest-prefix" in f["description"]


def test_titles_name_the_resource(demo):
    r = analyze(demo)
    titles = [f["title"] for f in r["findings"] if f["rule_id"] == "EXPOSED-ADMIN"]
    assert len(set(titles)) == len(titles) == 2 and any("prod-bastion" in t for t in titles)
    assert len({f["fingerprint"] for f in r["findings"]}) == len(r["findings"])


def test_grade_moves_when_criticals_fixed(demo):
    r = analyze(demo)
    assert r["summary"]["grade"] == "F" and "raises the grade to D" in r["summary"]["grade_reason"]


def test_fix_commands_target_the_offending_rule(demo):
    r = analyze(demo)
    f = next(f for f in r["findings"] if f["rule_id"] == "EXPOSED-ADMIN" and "prod-bastion" in f["title"])
    assert f["fix_commands"][0].startswith("# ⚠ This removes SSH/RDP from everywhere")
    assert f["fix_commands"][1:] == ["aws ec2 revoke-security-group-ingress --group-id sg-0bastion000000000 "
                                 "--ip-permissions \"IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0}]\""
                                 " --region us-west-2"]


def test_latent_finding_explains_why_not_reachable(demo):
    r = analyze(demo)
    f = next(f for f in r["findings"] if f["rule_id"] == "SG-OPEN-LATENT" and "prod-web-sg" in f["title"])
    assert any(e.startswith("not reachable: web-1") and "no public IPv4" in e for e in f["evidence"])
    web1 = next(n for n in r["nodes"] if n["id"] == "i-0web1a2b3c4d5e6f7")
    assert web1["blocked"][0]["ports"] == "tcp/22"


def test_imdsv1_severity_needs_app_exposure(demo):
    r = analyze(demo)
    sev = {f["primary_label"]: f["severity"] for f in r["findings"] if f["rule_id"] == "IMDSV1"}
    assert sev["jenkins"] == "high"          # app ports exposed + instance role
    assert sev["prod-bastion"] == "medium"   # only SSH exposed: SSRF needs an app


def test_mgmt_ports_are_high(demo):
    r = analyze(demo)
    f = next(f for f in r["findings"] if f["rule_id"] == "EXPOSED-MGMT")
    assert f["severity"] == "high" and "Jenkins agent (50000)" in f["title"]


def test_failed_scan_has_no_grade():
    from vpclens.collect import SNAPSHOT_FORMAT
    r = analyze({"format": SNAPSHOT_FORMAT, "ec2": {}, "meta": {},
                 "errors": [{"service": "ec2", "call": "describe_vpcs", "error": "AuthFailure: x"}]})
    assert r["meta"]["scan_status"] == "failed" and r["summary"]["score"] is None and r["summary"]["grade"] is None


def test_compare_marks_new_findings(demo):
    import copy
    base = copy.deepcopy(demo)
    for g in demo["ec2"]["security_groups"]:
        if g["GroupId"] == "sg-0bastion000000000":
            g["IpPermissions"][0]["IpRanges"].append({"CidrIp": "0.0.0.0/0"})  # no-op duplicate: no change
    r = analyze(demo, base)
    assert r["summary"]["delta"]["new_findings"] == [] and not any(f["is_new"] for f in r["findings"])


def test_default_sg_revoke_withheld_while_in_use(demo):
    r = analyze(demo)
    f = next(f for f in r["findings"] if f["rule_id"] == "SG-DEFAULT-HAS-RULES" and "prod-payments" in f["title"])
    assert len(f["fix_commands"]) == 1 and f["fix_commands"][0].startswith("# ⚠ Not safe yet")
    dev = next(f for f in r["findings"] if f["rule_id"] == "SG-DEFAULT-HAS-RULES" and "dev-sandbox" in f["title"])
    assert not dev["fix_commands"][0].startswith("#")  # unused default SG: safe to empty


def test_unused_sg_not_double_reported(demo):
    r = analyze(demo)
    unused = next(f for f in r["findings"] if f["rule_id"] == "SG-UNUSED")
    assert unused["resources"] == ["sg-0loadtest00000000"]


def test_fix_commands_run_in_every_shell(demo):
    """bash, zsh, PowerShell and cmd.exe: no single-quoted arguments and no $(...) substitution."""
    for f in analyze(demo)["findings"]:
        for c in f["fix_commands"]:
            if c.startswith("#"):
                continue
            assert "'" not in c and "$(" not in c, c


def test_nacl_deny_numbers_precede_the_allow_and_are_free(demo):
    nacls = {n["NetworkAclId"]: n for n in demo["ec2"]["network_acls"]}
    for f in analyze(demo)["findings"]:
        if f["rule_id"] != "NACL-ADMIN-INGRESS":
            continue
        for c in f["fix_commands"]:
            if not c.startswith("aws ec2 create-network-acl-entry"):
                continue
            acl = c.split("--network-acl-id ")[1].split()[0]
            num = int(c.split("--rule-number ")[1].split()[0])
            ingress = [e for e in nacls[acl]["Entries"] if not e["Egress"]]
            assert num not in {e["RuleNumber"] for e in ingress}
            assert num < min(e["RuleNumber"] for e in ingress if e["RuleAction"] == "allow"
                             and e.get("CidrBlock", e.get("Ipv6CidrBlock")) in ("0.0.0.0/0", "::/0"))


def test_default_sg_fix_lists_each_rule(demo):
    f = next(f for f in analyze(demo)["findings"] if f["rule_id"] == "SG-DEFAULT-HAS-RULES"
             and "sg-0devdef0000000000" in f["resources"])
    assert any("revoke-security-group-ingress" in c and "UserIdGroupPairs=[{GroupId=sg-0devdef0000000000}]" in c
               for c in f["fix_commands"])
