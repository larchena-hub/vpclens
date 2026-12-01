"""End-to-end: build a small environment in moto's mocked AWS, collect it, analyze it."""
import pytest

moto = pytest.importorskip("moto")
boto3 = pytest.importorskip("boto3")


@pytest.fixture
def aws(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": "us-east-1"}.items():
        monkeypatch.setenv(k, v)
    with moto.mock_aws():
        yield boto3.Session(region_name="us-east-1")


def test_collect_and_detect_open_ssh(aws):
    from vpclens.collect import Collector
    from vpclens.report import analyze

    ec2 = aws.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.1.1.0/24")["Subnet"]["SubnetId"]
    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    rt = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    ec2.associate_route_table(RouteTableId=rt, SubnetId=sub)
    sg = ec2.create_security_group(GroupName="ssh-open", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1, InstanceType="t3.micro",
                      NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": sub, "Groups": [sg],
                                          "AssociatePublicIpAddress": True}],
                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "box"}]}])

    snap = Collector(aws, "us-east-1").collect()
    assert snap["meta"]["account_id"]
    rep = analyze(snap)
    subnet_node = next(n for n in rep["nodes"] if n["id"] == sub)
    assert subnet_node["public"] is True
    box = next(n for n in rep["nodes"] if n["label"] == "box")
    assert box["exposed"] is True
    crit = [f for f in rep["findings"] if f["rule_id"] == "EXPOSED-ADMIN"]
    assert crit and box["id"] in crit[0]["resources"]


def test_collect_alb_listener_rules(aws):
    """Targets behind a path-based listener rule (not the default action) must be collected and analysed."""
    from vpclens.collect import Collector
    from vpclens.report import analyze

    ec2, elb = aws.client("ec2"), aws.client("elbv2")
    vpc = ec2.create_vpc(CidrBlock="10.2.0.0/16")["Vpc"]["VpcId"]
    subs = [ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.2.{i}.0/24", AvailabilityZone=f"us-east-1{az}")
            ["Subnet"]["SubnetId"] for i, az in ((1, "a"), (2, "b"))]
    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    rt = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    for s in subs:
        ec2.associate_route_table(RouteTableId=rt, SubnetId=s)
    lb_sg = ec2.create_security_group(GroupName="alb", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=lb_sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    app_sg = ec2.create_security_group(GroupName="app", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=app_sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080, "UserIdGroupPairs": [{"GroupId": lb_sg}]}])
    iid = ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1, InstanceType="t3.micro",
                            SubnetId=subs[0], SecurityGroupIds=[app_sg])["Instances"][0]["InstanceId"]
    lb = elb.create_load_balancer(Name="alb", Subnets=subs, SecurityGroups=[lb_sg], Scheme="internet-facing",
                                  Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
    tg = elb.create_target_group(Name="api", Protocol="HTTP", Port=8080, VpcId=vpc,
                                 TargetType="instance")["TargetGroups"][0]["TargetGroupArn"]
    elb.register_targets(TargetGroupArn=tg, Targets=[{"Id": iid, "Port": 8080}])
    lst = elb.create_listener(LoadBalancerArn=lb, Protocol="HTTP", Port=80, DefaultActions=[
        {"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "404", "ContentType": "text/plain"}}]
    )["Listeners"][0]["ListenerArn"]
    elb.create_rule(ListenerArn=lst, Priority=10, Conditions=[{"Field": "path-pattern", "Values": ["/api/*"]}],
                    Actions=[{"Type": "forward", "TargetGroupArn": tg}])

    snap = Collector(aws, "us-east-1").collect()
    assert not [e for e in snap["errors"] if e["call"] == "describe_rules"]
    rules = snap["elbv2"]["listeners"][0]["Rules"]
    assert rules and not any(r.get("IsDefault") for r in rules)
    exp = {e["resource"]: e for e in analyze(snap)["exposures"]}
    assert exp[iid]["via"] == "load_balancer" and exp[iid]["ports"] == ["tcp/8080"]


def test_iam_policy_covers_exactly_the_calls_made(aws):
    """Every API the collector calls is in docs/iam-policy.json, and nothing more."""
    import json
    import os
    import re
    from vpclens import collect as c

    src = open(c.__file__).read()
    called = {re.sub(r"(^|_)([a-z])", lambda m: m.group(2).upper(), m) for m in
              re.findall(r'"((?:describe|get|list)_[a-z_]+)"', src)}
    pol = json.load(open(os.path.join(os.path.dirname(__file__), "..", "docs", "iam-policy.json")))
    actions = {a.split(":")[1] for a in pol["Statement"][0]["Action"]}
    # API names differ from snake_case for a few (DB/VPC acronyms); normalise case for the comparison
    assert {x.lower() for x in called} == {x.lower() for x in actions}


def test_collect_expands_customer_prefix_list(aws):
    """SSH open via a customer-managed prefix list containing 0.0.0.0/0 is collected and flagged."""
    from vpclens.collect import Collector
    from vpclens.report import analyze

    ec2 = aws.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.2.0.0/16")["Vpc"]["VpcId"]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.2.1.0/24")["Subnet"]["SubnetId"]
    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    rt = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    ec2.associate_route_table(RouteTableId=rt, SubnetId=sub)
    pl = ec2.create_managed_prefix_list(PrefixListName="admins", MaxEntries=5, AddressFamily="IPv4",
                                        Entries=[{"Cidr": "0.0.0.0/0"}])["PrefixList"]["PrefixListId"]
    sg = ec2.create_security_group(GroupName="via-pl", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "PrefixListIds": [{"PrefixListId": pl}]}])
    ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1, InstanceType="t3.micro",
                      NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": sub, "Groups": [sg],
                                          "AssociatePublicIpAddress": True}],
                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "pl-box"}]}])
    snap = Collector(aws, "us-east-1").collect()
    assert any(p["PrefixListId"] == pl and p.get("Entries") for p in snap["ec2"]["managed_prefix_lists"])
    rep = analyze(snap)
    crit = [f for f in rep["findings"] if f["rule_id"] == "EXPOSED-ADMIN" and f["primary_label"] == "pl-box"]
    assert crit and crit[0]["severity"] == "critical"


def test_collect_never_stores_lambda_environment(aws):
    """list_functions returns environment variables (often secrets); the snapshot must not keep them."""
    import io
    import json
    import zipfile

    from vpclens.collect import Collector

    ec2 = aws.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.2.0.0/16")["Vpc"]["VpcId"]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.2.1.0/24")["Subnet"]["SubnetId"]
    sg = ec2.create_security_group(GroupName="fn", Description="x", VpcId=vpc)["GroupId"]
    role = aws.client("iam").create_role(
        RoleName="fn-role", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": []}))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", "def handler(e, c): return 1\n")
    aws.client("lambda").create_function(
        FunctionName="worker", Runtime="python3.12", Role=role["Role"]["Arn"], Handler="app.handler",
        Code={"ZipFile": buf.getvalue()}, VpcConfig={"SubnetIds": [sub], "SecurityGroupIds": [sg]},
        Environment={"Variables": {"DB_PASSWORD": "CANARY-secret-value"}})

    snap = Collector(aws, "us-east-1").collect()
    fns = snap["lambda"]["functions"]
    assert [f["FunctionName"] for f in fns] == ["worker"]
    assert fns[0]["VpcConfig"]["SubnetIds"] == [sub]
    assert "Environment" not in fns[0]
    assert "CANARY" not in json.dumps(snap)
