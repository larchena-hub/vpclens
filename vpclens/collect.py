"""Read-only AWS collector. Produces a JSON-serializable *snapshot* of raw API responses.

Only Describe*/List*/Get* calls are made (see docs/iam-policy.json). Each call is isolated:
an AccessDenied on one API is recorded in snapshot["errors"] and the scan continues.
"""
from __future__ import annotations

import datetime as _dt
import json
from typing import Any, Callable

SNAPSHOT_FORMAT = "vpclens-snapshot/1"

CREDENTIAL_ERRORS = {"NoCredentialsError", "PartialCredentialsError", "ProfileNotFound", "NoRegionError",
                     "TokenRetrievalError", "SSOTokenLoadError", "UnauthorizedSSOTokenError",
                     "ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId", "UnrecognizedClientException"}


CONNECTION_ERRORS = {"EndpointConnectionError", "ConnectTimeoutError", "ConnectionClosedError", "ReadTimeoutError",
                     "ProxyConnectionError", "SSLError"}


class AWSCredentialsError(RuntimeError):
    """No usable AWS credentials: raised before making any further API calls."""


class AWSConnectionError(RuntimeError):
    """AWS endpoints unreachable (network, proxy, TLS): every other call would time out the same way."""

# (snapshot key, client method, response key)
EC2_CALLS = [
    ("vpcs", "describe_vpcs", "Vpcs"),
    ("subnets", "describe_subnets", "Subnets"),
    ("route_tables", "describe_route_tables", "RouteTables"),
    ("internet_gateways", "describe_internet_gateways", "InternetGateways"),
    ("egress_only_internet_gateways", "describe_egress_only_internet_gateways", "EgressOnlyInternetGateways"),
    ("nat_gateways", "describe_nat_gateways", "NatGateways"),
    ("security_groups", "describe_security_groups", "SecurityGroups"),
    ("network_acls", "describe_network_acls", "NetworkAcls"),
    ("network_interfaces", "describe_network_interfaces", "NetworkInterfaces"),
    ("vpc_endpoints", "describe_vpc_endpoints", "VpcEndpoints"),
    ("vpc_peering_connections", "describe_vpc_peering_connections", "VpcPeeringConnections"),
    ("transit_gateway_attachments", "describe_transit_gateway_attachments", "TransitGatewayAttachments"),
    ("vpn_gateways", "describe_vpn_gateways", "VpnGateways"),
    ("flow_logs", "describe_flow_logs", "FlowLogs"),
]


def _json_default(o):
    if isinstance(o, (_dt.datetime, _dt.date)):
        return o.isoformat()
    return str(o)


_LAMBDA_FIELDS = ("FunctionName", "FunctionArn", "Runtime", "Role", "VpcConfig", "PackageType", "Architectures")


def _paginate(client, method: str, key: str, **kw) -> list:
    if client.can_paginate(method):
        out = []
        for page in client.get_paginator(method).paginate(**kw):
            out.extend(page.get(key, []))
        return out
    return client.__getattribute__(method)(**kw).get(key, [])


class Collector:
    def __init__(self, session, region: str, log: Callable[[str], None] = lambda s: None):
        self.session = session
        self.region = region
        self.log = log
        self.errors: list[dict] = []

    def _client(self, name):
        return self.session.client(name, region_name=self.region)

    def _safe(self, service: str, call: str, fn: Callable[[], Any], default):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001 - we want to keep scanning on any API failure
            code = getattr(e, "response", {}).get("Error", {}).get("Code", type(e).__name__)
            self.errors.append({"service": service, "call": call, "error": f"{code}: {e}"[:300]})
            self.log(f"  ! {service}.{call}: {code}")
            return default

    def collect(self) -> dict:
        snap: dict[str, Any] = {"format": SNAPSHOT_FORMAT, "ec2": {}, "elbv2": {}, "rds": {}, "lambda": {}}
        account = self._safe("sts", "get_caller_identity",
                             lambda: self._client("sts").get_caller_identity()["Account"], None)
        if account is None and self.errors and self.errors[-1]["error"].split(":")[0] in CREDENTIAL_ERRORS:
            # no usable credentials at all: every other call would fail the same way
            raise AWSCredentialsError(self.errors[-1]["error"])
        if account is None and self.errors and self.errors[-1]["error"].split(":")[0] in CONNECTION_ERRORS:
            raise AWSConnectionError(self.errors[-1]["error"])
        ec2 = self._client("ec2")
        for key, method, rkey in EC2_CALLS:
            self.log(f"  ec2.{method}")
            snap["ec2"][key] = self._safe("ec2", method, lambda m=method, r=rkey: _paginate(ec2, m, r), [])

        # customer-managed prefix lists referenced by SG rules are expanded during analysis
        self.log("  ec2.describe_managed_prefix_lists")
        pls = self._safe("ec2", "describe_managed_prefix_lists",
                         lambda: _paginate(ec2, "describe_managed_prefix_lists", "PrefixLists"), [])
        referenced = {r["PrefixListId"] for g in snap["ec2"].get("security_groups", [])
                      for perm in g.get("IpPermissions", []) + g.get("IpPermissionsEgress", [])
                      for r in perm.get("PrefixListIds", [])}
        # prefix lists used as route destinations towards an internet gateway decide the return path
        routed = {r["DestinationPrefixListId"] for rt in snap["ec2"].get("route_tables", [])
                  for r in rt.get("Routes", []) if r.get("DestinationPrefixListId")
                  and str(r.get("GatewayId", "")).startswith("igw-")}
        for pl in pls:
            if (pl.get("OwnerId") != "AWS" and pl["PrefixListId"] in referenced) or pl["PrefixListId"] in routed:
                pl["Entries"] = self._safe(
                    "ec2", "get_managed_prefix_list_entries",
                    lambda i=pl["PrefixListId"]: _paginate(ec2, "get_managed_prefix_list_entries", "Entries",
                                                           PrefixListId=i), None)
        snap["ec2"]["managed_prefix_lists"] = pls

        self.log("  ec2.describe_instances")
        res = self._safe("ec2", "describe_instances",
                         lambda: _paginate(ec2, "describe_instances", "Reservations"), [])
        snap["ec2"]["instances"] = [i for r in res for i in r.get("Instances", [])
                                    if i.get("State", {}).get("Name") != "terminated"]

        elb = self._client("elbv2")
        self.log("  elbv2.describe_load_balancers")
        lbs = self._safe("elbv2", "describe_load_balancers",
                         lambda: _paginate(elb, "describe_load_balancers", "LoadBalancers"), [])
        snap["elbv2"]["load_balancers"] = lbs
        listeners, tgs, health = [], [], {}
        for lb in lbs:
            arn = lb["LoadBalancerArn"]
            listeners += self._safe("elbv2", "describe_listeners",
                                    lambda a=arn: _paginate(elb, "describe_listeners", "Listeners", LoadBalancerArn=a), [])
            tgs += self._safe("elbv2", "describe_target_groups",
                              lambda a=arn: _paginate(elb, "describe_target_groups", "TargetGroups", LoadBalancerArn=a), [])
        # ALB listener rules (path/host routing) can forward to target groups the default action doesn't
        for lst in listeners:
            if lst.get("Protocol") in ("HTTP", "HTTPS"):
                lst["Rules"] = [r for r in self._safe(
                    "elbv2", "describe_rules",
                    lambda a=lst["ListenerArn"]: _paginate(elb, "describe_rules", "Rules", ListenerArn=a), [])
                    if not r.get("IsDefault")]
        seen = set()
        for tg in tgs:
            if tg["TargetGroupArn"] in seen:
                continue
            seen.add(tg["TargetGroupArn"])
            health[tg["TargetGroupArn"]] = self._safe(
                "elbv2", "describe_target_health",
                lambda a=tg["TargetGroupArn"]: elb.describe_target_health(TargetGroupArn=a)["TargetHealthDescriptions"], [])
        snap["elbv2"].update(listeners=listeners, target_groups=list({t["TargetGroupArn"]: t for t in tgs}.values()),
                             target_health=health)

        self.log("  rds.describe_db_instances")
        rds = self._client("rds")
        snap["rds"]["db_instances"] = self._safe(
            "rds", "describe_db_instances", lambda: _paginate(rds, "describe_db_instances", "DBInstances"), [])

        self.log("  lambda.list_functions")
        lam = self._client("lambda")
        fns = self._safe("lambda", "list_functions", lambda: _paginate(lam, "list_functions", "Functions"), [])
        # Keep only what the analysis uses. list_functions also returns each function's environment
        # variables, which often hold secrets; they must never reach a snapshot (snapshots get shared,
        # attached to tickets and uploaded as CI artifacts).
        snap["lambda"]["functions"] = [{k: f[k] for k in _LAMBDA_FIELDS if k in f}
                                       for f in fns if f.get("VpcConfig", {}).get("VpcId")]

        snap["meta"] = {
            "account_id": account, "region": self.region, "source": "live",
            "collected_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        snap["errors"] = self.errors
        # round-trip through JSON so datetimes become strings and the snapshot is portable
        return json.loads(json.dumps(snap, default=_json_default))


def collect(profile: str | None, region: str | None, log=print) -> dict:
    import boto3  # imported lazily so offline/demo usage needs no AWS SDK

    session = boto3.Session(profile_name=profile, region_name=region)
    region = region or session.region_name or "us-east-1"
    return Collector(session, region, log).collect()


def load_snapshot(path: str) -> dict:
    with open(path) as f:
        snap = json.load(f)
    if snap.get("format") != SNAPSHOT_FORMAT:
        raise ValueError(f"{path}: not a {SNAPSHOT_FORMAT} file")
    return snap
