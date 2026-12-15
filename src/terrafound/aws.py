"""Read-only AWS lookups that turn known config values into import IDs.

Every function here only calls Describe/List/Get APIs. Each returns a list of candidate
import IDs: one means resolved, several means ambiguous (the agent or the user picks).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Callable

from . import addr as A
from . import log
from .rules import V

if TYPE_CHECKING:
    from .plan import Pending, PlanIndex

try:
    import boto3
    import botocore
    from botocore.exceptions import BotoCoreError, ClientError, UnknownServiceError
except ImportError:  # pragma: no cover
    boto3 = botocore = None  # type: ignore[assignment]
    BotoCoreError = ClientError = UnknownServiceError = Exception  # type: ignore[assignment,misc]


@dataclass
class Lookup:
    """`weak` means the match isn't unique by construction (tags only, or a parent ID that isn't
    known yet), so objects owned by something else can match. Weak matches are never imported."""

    candidates: list[str] = field(default_factory=list)
    error: str = ""
    weak: bool = False
    evidence: str = ""


class OldBotocore(Exception):
    """The installed botocore predates an API that a lookup needs."""

    def __init__(self, service: str, op: str):
        ver = getattr(botocore, "__version__", "?")
        super().__init__(f"the installed botocore ({ver}) has no {service} {op}; upgrade boto3 and botocore")


class Aws:
    def __init__(self, profile: str | None = None, default_region: str | None = None):
        if boto3 is None:
            raise SystemExit("terrafound: boto3 is required for AWS lookups (pip install boto3)")
        self.session = boto3.Session(profile_name=profile, region_name=default_region)
        self.default_region = default_region or self.session.region_name or "us-east-1"
        self._clients: dict[tuple[str, str], object] = {}
        self._account: str | None = None
        self._partition = "aws"
        self._cache: dict[tuple, object] = {}

    def client(self, service: str, region: str | None = None):
        region = region or self.default_region
        k = (service, region)
        if k not in self._clients:
            self._clients[k] = self.session.client(service, region_name=region)
        return self._clients[k]

    def identity(self) -> tuple[str, str]:
        if self._account is None:
            ident = self.client("sts").get_caller_identity()
            self._account = ident["Account"]
            self._partition = ident["Arn"].split(":")[1]
        return self._account, self._partition

    def api(self, service: str, region: str | None, op: str):
        """The client for `service`, or OldBotocore if the installed botocore doesn't have `op`."""
        try:
            c = self.client(service, region)
        except UnknownServiceError:
            raise OldBotocore(service, op) from None
        if not hasattr(c, op):
            raise OldBotocore(service, op)
        return c

    def paginate(self, service: str, region: str | None, op: str, key: str, **kw) -> list:
        ck = (service, region, op, key, tuple(sorted((k, str(v)) for k, v in kw.items())))
        if ck in self._cache:
            return self._cache[ck]  # type: ignore[return-value]
        c = self.api(service, region, op)
        out: list = []
        if c.can_paginate(op):
            for page in c.get_paginator(op).paginate(**kw):
                out += page.get(key, [])
        else:
            out = getattr(c, op)(**kw).get(key, [])
        self._cache[ck] = out
        return out

    def pages(self, service: str, region: str | None, op: str, key: str, marker: str, wrapper: str = "", **kw) -> list:
        """Like paginate, for operations botocore can't paginate. These page with a marker: `marker` names
        the request parameter, the response returns NextMarker, inside `wrapper` if there is one."""
        ck = ("pages", service, region, op, key, tuple(sorted((k, str(v)) for k, v in kw.items())))
        if ck in self._cache:
            return self._cache[ck]  # type: ignore[return-value]
        c = self.api(service, region, op)
        out: list = []
        args = dict(kw)
        seen: set[str] = set()
        while True:
            resp = getattr(c, op)(**args)
            body = (resp.get(wrapper) or {}) if wrapper else resp
            items = body.get(key) or []
            out += items
            nxt = body.get("NextMarker")
            # Also stop on an empty page or a repeated marker, so a marker that never runs out can't loop.
            if not nxt or not items or nxt in seen:
                break
            seen.add(nxt)
            args[marker] = nxt
        self._cache[ck] = out
        return out

    def lookup(self, p: "Pending", idx: "PlanIndex") -> Lookup:
        fn = LOOKUPS.get(p.type)
        v = V(p.after, p.after_unknown)
        region = p.region or self.default_region
        try:
            if fn:
                got = fn(self, v, region, p, idx)
                if isinstance(got, Lookup):
                    return got
                if got:
                    why = _weak_reason(p.type, v)
                    return Lookup(sorted(set(got)), weak=bool(why), evidence=why or _matched_on(p.type, v))
            if p.type in TAGGED:
                got = sorted(set(self.by_tags(p.type, v, region)))
                return Lookup(got, weak=True, evidence="tags only: " + _tags_txt(v)) if got else Lookup()
        except (ClientError, BotoCoreError) as e:
            log.debug(f"lookup {p.address}: {e}")
            return Lookup(error=f"aws lookup failed: {describe_error(e)}")
        except OldBotocore as e:
            return Lookup(error=f"aws lookup failed: {e}")
        return Lookup()

    def by_tags(self, type_: str, v: V, region: str) -> list[str]:
        tags = v["tags_all"] or v["tags"]
        if not isinstance(tags, dict) or not tags:
            return []
        rtype, parse = TAGGED[type_]
        if rtype.startswith("cloudfront:"):
            region = "us-east-1"
        filters = [{"Key": k, "Values": [str(val)]} for k, val in tags.items() if isinstance(val, str)]
        res = self.paginate(
            "resourcegroupstaggingapi", region, "get_resources", "ResourceTagMappingList",
            TagFilters=filters, ResourceTypeFilters=[rtype],
        )
        return [parse(r["ResourceARN"]) for r in res]


def _last(arn: str) -> str:
    return arn.rsplit("/", 1)[-1]


def _ident(arn: str) -> str:
    return arn


TAGGED: dict[str, tuple[str, Callable[[str], str]]] = {
    "aws_vpc": ("ec2:vpc", _last),
    "aws_subnet": ("ec2:subnet", _last),
    "aws_security_group": ("ec2:security-group", _last),
    "aws_route_table": ("ec2:route-table", _last),
    "aws_internet_gateway": ("ec2:internet-gateway", _last),
    "aws_nat_gateway": ("ec2:natgateway", _last),
    "aws_eip": ("ec2:elastic-ip", _last),
    "aws_instance": ("ec2:instance", _last),
    "aws_vpc_endpoint": ("ec2:vpc-endpoint", _last),
    "aws_launch_template": ("ec2:launch-template", _last),
    "aws_flow_log": ("ec2:vpc-flow-log", _last),
    "aws_network_acl": ("ec2:network-acl", _last),
    "aws_kms_key": ("kms:key", _last),
    "aws_lb": ("elasticloadbalancing:loadbalancer", _ident),
    "aws_lb_target_group": ("elasticloadbalancing:targetgroup", _ident),
    "aws_acm_certificate": ("acm:certificate", _ident),
    "aws_secretsmanager_secret": ("secretsmanager:secret", _ident),
    "aws_cloudfront_distribution": ("cloudfront:distribution", _last),
    "aws_efs_file_system": ("elasticfilesystem:file-system", _last),
    "aws_backup_plan": ("backup:backup-plan", lambda a: a.rsplit(":", 1)[-1]),
}


def describe_error(e: Exception) -> str:
    if isinstance(e, ClientError):
        err = e.response.get("Error", {})
        op = getattr(e, "operation_name", "")
        return f"{err.get('Code', 'error')} on {op}: {err.get('Message', '')}".strip(": ")
    return str(e)


# What each non-weak lookup matched on, for the report.
MATCHED_ON = {
    "aws_secretsmanager_secret": "secret name",
    "aws_secretsmanager_secret_version": "secret ID (AWSCURRENT version)",
    "aws_kms_key": "the alias that targets it",
    "aws_subnet": "VPC ID and CIDR block",
    "aws_internet_gateway": "attached VPC ID",
    "aws_route_table": "VPC ID and resource tags",
    "aws_nat_gateway": "subnet ID",
    "aws_eip_association": "allocation ID",
    "aws_security_group": "group name and VPC ID",
    "aws_vpc_endpoint": "VPC ID and service name",
    "aws_flow_log": "resource ID",
    "aws_acm_certificate": "domain name and SANs",
    "aws_sqs_queue": "queue name",
    "aws_route53_zone": "zone name and visibility",
    "aws_lb": "name",
    "aws_alb": "name",
    "aws_lb_target_group": "name",
    "aws_alb_target_group": "name",
    "aws_lb_listener": "load balancer ARN and port",
    "aws_rds_cluster_instance": "cluster membership",
    "aws_wafv2_ip_set": "name and scope",
    "aws_wafv2_web_acl": "name and scope",
    "aws_vpclattice_resource_configuration": "name",
    "aws_service_discovery_private_dns_namespace": "namespace name and its hosted zone's VPC association",
}


def _tags_txt(v: V) -> str:
    tags = v["tags_all"] or v["tags"] or {}
    return ", ".join(f"{k}={val}" for k, val in sorted(tags.items()) if isinstance(val, str)) or "(none)"


def _matched_on(type_: str, v: V) -> str:
    if type_ == "aws_vpc":
        return f"CIDR block {v['cidr_block']} and tags {_tags_txt(v)}"
    return MATCHED_ON.get(type_, "")


def _weak_reason(type_: str, v: V) -> str:
    unknown_tags = any(isinstance(v.unknown.get(k), dict) and any(v.unknown[k].values()) for k in ("tags", "tags_all"))
    if type_ == "aws_instance":
        return "tags only: " + _tags_txt(v) + (" (some tag values unknown)" if unknown_tags else "")
    if type_ == "aws_vpc" and not v["cidr_block"]:
        return "tags only: " + _tags_txt(v)
    if type_ == "aws_vpc" and not _tag_filters(v):
        return f"CIDR block {v['cidr_block']} only (no tags)"
    if type_ == "aws_route_table" and not v["tags"]:
        return "VPC ID only (no resource tags; default tags are shared by every resource)"
    if type_ == "aws_security_group" and not v["vpc_id"]:
        return "group name only (VPC ID not known yet)"
    if unknown_tags and type_ in TAGGED:
        return "tags, some of them unknown: " + _tags_txt(v)
    return ""


def _f(name: str, *values: object) -> dict:
    return {"Name": name, "Values": [str(x) for x in values]}


def _tag_filters(v: V) -> list[dict]:
    tags = v["tags_all"] or v["tags"] or {}
    return [_f(f"tag:{k}", val) for k, val in tags.items() if isinstance(val, str)]


def l_secret(a: Aws, v: V, region: str, p, idx) -> list[str]:
    name = v["name"]
    if not name:
        return []
    try:
        return [a.client("secretsmanager", region).describe_secret(SecretId=name)["ARN"]]
    except ClientError as e:
        if e.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def l_secret_version(a: Aws, v: V, region: str, p, idx) -> list[str]:
    sid = v["secret_id"]
    if not sid:
        return []
    d = a.client("secretsmanager", region).describe_secret(SecretId=sid)
    for vid, stages in (d.get("VersionIdsToStages") or {}).items():
        if "AWSCURRENT" in stages:
            return [f"{sid}|{vid}"]
    return []


def l_kms_key(a: Aws, v: V, region: str, p: "Pending", idx: "PlanIndex") -> list[str]:
    key = p.addr.config_key
    mod = p.addr.module_path
    for addr, rc in idx.changes.items():
        if rc.get("type") != "aws_kms_alias" or not addr.startswith(mod):
            continue
        cfg_key = (mod + "." if mod else "") + f"aws_kms_alias.{rc['name']}"
        alias_cfg = cfg_key.split(".")
        refs = idx.references.get(".".join(x for x in alias_cfg if not x.endswith("]")), set())
        if key not in refs and key not in idx.references.get(_strip_keys(cfg_key), set()):
            continue
        ch = rc.get("change") or {}
        name = (ch.get("after") or {}).get("name") or (ch.get("before") or {}).get("name")
        if name:
            try:
                return [a.client("kms", region).describe_key(KeyId=name)["KeyMetadata"]["KeyId"]]
            except ClientError:
                continue
    return []


def _strip_keys(k: str) -> str:
    from . import addr as A

    pa = A.try_parse(k)
    return pa.config_key if pa else k


def l_vpc(a: Aws, v: V, region: str, p, idx) -> list[str]:
    f = _tag_filters(v)
    if v["cidr_block"]:
        f.append(_f("cidr-block", v["cidr_block"]))
    if not f:
        return []
    return [x["VpcId"] for x in a.paginate("ec2", region, "describe_vpcs", "Vpcs", Filters=f)]


def l_subnet(a: Aws, v: V, region: str, p, idx) -> list[str]:
    if not v["vpc_id"] or not (v["cidr_block"] or v["ipv6_cidr_block"]):
        return []
    f = [_f("vpc-id", v["vpc_id"])]
    f.append(_f("cidr-block", v["cidr_block"]) if v["cidr_block"] else _f("ipv6-cidr-block-association.ipv6-cidr-block", v["ipv6_cidr_block"]))
    return [x["SubnetId"] for x in a.paginate("ec2", region, "describe_subnets", "Subnets", Filters=f)]


def l_igw(a: Aws, v: V, region: str, p, idx) -> list[str]:
    if not v["vpc_id"]:
        return []
    return [
        x["InternetGatewayId"]
        for x in a.paginate("ec2", region, "describe_internet_gateways", "InternetGateways", Filters=[_f("attachment.vpc-id", v["vpc_id"])])
    ]


def l_nat(a: Aws, v: V, region: str, p, idx) -> list[str]:
    if not v["subnet_id"]:
        return []
    f = [_f("subnet-id", v["subnet_id"]), _f("state", "available", "pending")]
    return [x["NatGatewayId"] for x in a.paginate("ec2", region, "describe_nat_gateways", "NatGateways", Filter=f)]


def l_eip(a: Aws, v: V, region: str, p, idx) -> "Lookup | list[str]":
    """By tags, which is weak on its own. An already-imported NAT gateway or EIP association whose
    `allocation_id` refers to this EIP in the configuration is evidence: a tag match it uses is
    accepted, and so is its allocation for an EIP without tags or instance keys."""
    used = _allocations_in_use(p, idx)
    f = _tag_filters(v)
    cands = sorted({x["AllocationId"] for x in a.client("ec2", region).describe_addresses(Filters=f).get("Addresses", [])}) if f else []
    hit = [c for c in cands if c in used]
    if len(hit) == 1:
        return Lookup(hit, evidence=f"tags {_tags_txt(v)}, and in use by `{used[hit[0]]}`")
    if cands:
        return Lookup(cands, weak=True, evidence="tags only: " + _tags_txt(v))
    if p.addr.key is None and len(used) == 1:
        alloc, user = next(iter(used.items()))
        return Lookup([alloc], evidence=f"the allocation `{user}` uses")
    return []


def _allocations_in_use(p: "Pending", idx: "PlanIndex") -> dict[str, str]:
    """allocation ID -> address, for imported NAT gateways and EIP associations in the same module
    instance whose configured `allocation_id` refers to this EIP. For an EIP with an instance key,
    only references to that exact instance count (`aws_eip.nat[0]`, not `aws_eip.nat[count.index]`)."""
    from .plan import _absolute, _collect_refs, _normalize

    out: dict[str, str] = {}
    for address, rc in sorted(idx.changes.items()):
        if rc.get("type") not in ("aws_nat_gateway", "aws_eip_association"):
            continue
        before = (rc.get("change") or {}).get("before")
        pa = A.try_parse(address)
        if not isinstance(before, dict) or not isinstance(before.get("allocation_id"), str) or pa is None:
            continue
        if pa.modules != p.addr.modules:
            continue
        cfg = idx.config_resources.get(pa.config_key) or {}
        refs: set[str] = set()
        _collect_refs(((cfg.get("expressions") or {}).get("allocation_id")) or {}, refs)
        prefix = "".join(f"module.{m.name}." for m in pa.modules)
        keys = {_absolute(prefix, r) for r in idx.through_locals(prefix, refs) if _normalize(r)}
        if p.addr.config_key not in keys:
            continue
        if p.addr.key is not None and str(A.Address((), "managed", p.type, p.addr.name, p.addr.key)) not in refs:
            continue
        out[before["allocation_id"]] = address
    return out


def l_eip_assoc(a: Aws, v: V, region: str, p, idx) -> list[str]:
    if not v["allocation_id"]:
        return []
    addrs = a.client("ec2", region).describe_addresses(AllocationIds=[v["allocation_id"]]).get("Addresses", [])
    return [x["AssociationId"] for x in addrs if x.get("AssociationId")]


def l_route_table(a: Aws, v: V, region: str, p, idx) -> list[str]:
    if not v["vpc_id"]:
        return []
    f = [_f("vpc-id", v["vpc_id"]), *_tag_filters(v)]
    rts = a.paginate("ec2", region, "describe_route_tables", "RouteTables", Filters=f)
    return [r["RouteTableId"] for r in rts if not any(x.get("Main") for x in r.get("Associations", []))]


def l_sg(a: Aws, v: V, region: str, p, idx) -> list[str]:
    name = v["name"]
    if not name:
        return []
    f = [_f("group-name", name)]
    if v["vpc_id"]:
        f.append(_f("vpc-id", v["vpc_id"]))
    return [x["GroupId"] for x in a.paginate("ec2", region, "describe_security_groups", "SecurityGroups", Filters=f)]


def _sg_rule(egress: bool):
    def fn(a: Aws, v: V, region: str, p, idx) -> list[str]:
        sg = v["security_group_id"]
        if not sg:
            return []
        rules = a.paginate("ec2", region, "describe_security_group_rules", "SecurityGroupRules", Filters=[_f("group-id", sg)])
        want_proto = str(v["ip_protocol"] or "")
        want_proto = {"all": "-1"}.get(want_proto, want_proto)
        out = []
        for r in rules:
            if r.get("IsEgress") != egress:
                continue
            proto = str(r.get("IpProtocol"))
            if proto != want_proto and not (want_proto.isdigit() and {"6": "tcp", "17": "udp", "1": "icmp"}.get(want_proto) == proto):
                continue
            if want_proto != "-1":
                if v.values.get("from_port") is not None and r.get("FromPort") != v.values.get("from_port"):
                    continue
                if v.values.get("to_port") is not None and r.get("ToPort") != v.values.get("to_port"):
                    continue
            if (v["cidr_ipv4"] or None) != r.get("CidrIpv4"):
                continue
            if (v["cidr_ipv6"] or None) != r.get("CidrIpv6"):
                continue
            if (v["prefix_list_id"] or None) != r.get("PrefixListId"):
                continue
            ref = (r.get("ReferencedGroupInfo") or {}).get("GroupId")
            if (v["referenced_security_group_id"] or None) != ref:
                continue
            out.append(r["SecurityGroupRuleId"])
        if len(out) > 1 and v["description"]:
            narrowed = [r["SecurityGroupRuleId"] for r in rules if r["SecurityGroupRuleId"] in out and r.get("Description") == v["description"]]
            out = narrowed or out
        return out

    return fn


def l_vpce(a: Aws, v: V, region: str, p, idx) -> list[str] | Lookup:
    if not v["vpc_id"] or not v["service_name"]:
        return []
    f = [_f("vpc-id", v["vpc_id"]), _f("service-name", v["service_name"]), _f("vpc-endpoint-state", "available", "pending", "pendingAcceptance")]
    if v["vpc_endpoint_type"]:
        f.append(_f("vpc-endpoint-type", v["vpc_endpoint_type"]))
    eps = a.paginate("ec2", region, "describe_vpc_endpoints", "VpcEndpoints", Filters=f)
    if len(eps) < 2:
        return [x["VpcEndpointId"] for x in eps]
    # A VPC can hold several endpoints for one service (two S3 gateways on different route tables).
    # Narrow on what the config pins down; a step that matches nothing is skipped.
    checks = []
    if v["route_table_ids"]:
        want_rt = set(v["route_table_ids"])
        checks.append(("route tables", lambda x: set(x.get("RouteTableIds") or []) == want_rt))
    if v["subnet_ids"]:
        want_sn = set(v["subnet_ids"])
        checks.append(("subnets", lambda x: set(x.get("SubnetIds") or []) == want_sn))
    tags = v["tags_all"] or v["tags"]
    if isinstance(tags, dict):
        checks.append(("tags", lambda x: tags.items() <= {t["Key"]: t["Value"] for t in x.get("Tags") or []}.items()))
    used = []
    for what, keep in checks:
        narrowed = [x for x in eps if keep(x)]
        if narrowed and len(narrowed) < len(eps):
            eps, used = narrowed, used + [what]
    ids = [x["VpcEndpointId"] for x in eps]
    if not used:
        return ids
    evidence = "VPC ID, service name and " + ", ".join(used)
    if "tags" not in used:
        return Lookup(ids, evidence=evidence)
    # tags_all alone is the provider's default_tags, which every endpoint from this stack (or another
    # stack with the same defaults) carries, and plan JSON leaves unknown tag values out. So only the
    # resource's own tags, all known, are strong evidence.
    unknown = any(isinstance(v.unknown.get(k), dict) and any(v.unknown[k].values()) for k in ("tags", "tags_all"))
    if v["tags"] and not unknown:
        return Lookup(ids, evidence=evidence)
    why = "some tag values unknown" if unknown else "the resource sets no tags of its own, only default tags"
    return Lookup(ids, weak=True, evidence=f"{evidence} ({why})")


def l_flow_log(a: Aws, v: V, region: str, p, idx) -> list[str]:
    rid = v["vpc_id"] or v["subnet_id"] or v["eni_id"] or v["transit_gateway_id"]
    if not rid:
        return []
    return [x["FlowLogId"] for x in a.paginate("ec2", region, "describe_flow_logs", "FlowLogs", Filters=[_f("resource-id", rid)])]


def l_instance(a: Aws, v: V, region: str, p, idx) -> list[str]:
    f = _tag_filters(v)
    if not f:
        return []
    f.append(_f("instance-state-name", "pending", "running", "stopping", "stopped"))
    res = a.paginate("ec2", region, "describe_instances", "Reservations", Filters=f)
    return [i["InstanceId"] for r in res for i in r["Instances"]]


def l_acm(a: Aws, v: V, region: str, p, idx) -> list[str]:
    dn = v["domain_name"]
    if not dn:
        return []
    certs = a.paginate(
        "acm", region, "list_certificates", "CertificateSummaryList",
        Includes={"keyTypes": ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]},
    )
    hits = [c for c in certs if c.get("DomainName") == dn]
    sans = v["subject_alternative_names"]
    if sans and len(hits) > 1:
        want = set(sans) | {dn}
        hits = [c for c in hits if set(c.get("SubjectAlternativeNameSummaries") or [dn]) == want] or hits
    issued = [c for c in hits if c.get("Status") == "ISSUED"]
    if len(issued) == 1:
        return [issued[0]["CertificateArn"]]
    if len(issued) > 1:
        users = _consumer_arns(p, idx)
        used = [c["CertificateArn"] for c in issued if users and users & set(
            a.client("acm", region).describe_certificate(CertificateArn=c["CertificateArn"])
            ["Certificate"].get("InUseBy") or [])]
        if len(used) == 1:
            return Lookup(used, evidence="domain name, and the only issued certificate in use by "
                          + ", ".join(sorted(users)))
        hits = issued
    return [c["CertificateArn"] for c in hits]


def _imported_consumers(p: "Pending", idx: "PlanIndex"):
    """(address, type, state) of already-imported resources that reference `p` in the configuration."""
    users = idx.consumers_of(p.addr.config_key)
    for address, rc in idx.changes.items():
        pa = A.try_parse(address)
        before = (rc.get("change") or {}).get("before")
        if pa and pa.config_key in users and isinstance(before, dict):
            yield address, rc.get("type"), before


def _consumer_arns(p: "Pending", idx: "PlanIndex") -> set[str]:
    """ARNs of already-imported resources that reference this certificate in the configuration (for a
    listener, its load balancer). ACM lists those in InUseBy."""
    out: set[str] = set()
    for _, _, before in _imported_consumers(p, idx):
        for k in ("arn", "load_balancer_arn"):
            if isinstance(before.get(k), str):
                out.add(before[k])
    return out


def l_cf_dist(a: Aws, v: V, region: str, p, idx) -> list[str]:
    ck = ("cloudfront-distributions",)
    if ck not in a._cache:
        flat: list = []
        for page in a.client("cloudfront", "us-east-1").get_paginator("list_distributions").paginate():
            flat += (page.get("DistributionList") or {}).get("Items", []) or []
        a._cache[ck] = flat
    flat = a._cache[ck]  # type: ignore[assignment]
    aliases = set(v["aliases"] or [])
    if aliases:
        hit = [d["Id"] for d in flat if set((d.get("Aliases") or {}).get("Items") or []) == aliases]
        if hit:
            return hit
    if v["comment"]:
        return [d["Id"] for d in flat if d.get("Comment") == v["comment"]]
    return []


def _cf_named(op: str, list_key: str, item_key: str, **kw):
    def fn(a: Aws, v: V, region: str, p, idx) -> list[str]:
        name = v["name"]
        if not name:
            return []
        resp = a.client("cloudfront", "us-east-1")
        out = []
        marker = None
        while True:
            args = dict(kw)
            if marker:
                args["Marker"] = marker
            page = getattr(resp, op)(**args)[list_key]
            for it in page.get("Items", []) or []:
                body = it.get(item_key, it)
                cfg = next((val for k, val in body.items() if k.endswith("Config") and isinstance(val, dict)), body)
                if cfg.get("Name") == name or body.get("Name") == name:
                    out.append(body.get("Id") or it.get("Id"))
            marker = page.get("NextMarker")
            if not marker:
                break
        return [x for x in out if x]

    return fn


def l_pod_identity(a: Aws, v: V, region: str, p, idx) -> list[str]:
    c, ns, sa = v["cluster_name"], v["namespace"], v["service_account"]
    if not c or not ns or not sa:
        return []
    res = a.client("eks", region).list_pod_identity_associations(clusterName=c, namespace=ns, serviceAccount=sa)
    return [f"{c},{x['associationId']}" for x in res.get("associations", [])]


def l_backup_plan(a: Aws, v: V, region: str, p, idx) -> list[str]:
    name = v["name"]
    if not name:
        return []
    return [x["BackupPlanId"] for x in a.paginate("backup", region, "list_backup_plans", "BackupPlansList") if x.get("BackupPlanName") == name]


def l_backup_selection(a: Aws, v: V, region: str, p, idx) -> list[str]:
    plan, name = v["plan_id"], v["name"]
    if not plan or not name:
        return []
    sel = a.paginate("backup", region, "list_backup_selections", "BackupSelectionsList", BackupPlanId=plan)
    return [f"{plan}|{x['SelectionId']}" for x in sel if x.get("SelectionName") == name]


def l_guardduty(a: Aws, v: V, region: str, p, idx) -> list[str]:
    return a.client("guardduty", region).list_detectors().get("DetectorIds", [])


def l_cost_category(a: Aws, v: V, region: str, p, idx) -> list[str]:
    name = v["name"]
    if not name:
        return []
    res = a.paginate("ce", "us-east-1", "list_cost_category_definitions", "CostCategoryReferences")
    return [x["CostCategoryArn"] for x in res if x.get("Name") == name]


def l_anomaly_monitor(a: Aws, v: V, region: str, p, idx) -> list[str]:
    name = v["name"]
    if not name:
        return []
    res = a.client("ce", "us-east-1").get_anomaly_monitors().get("AnomalyMonitors", [])
    return [x["MonitorArn"] for x in res if x.get("MonitorName") == name]


def l_anomaly_sub(a: Aws, v: V, region: str, p, idx) -> list[str]:
    name = v["name"]
    if not name:
        return []
    res = a.client("ce", "us-east-1").get_anomaly_subscriptions().get("AnomalySubscriptions", [])
    return [x["SubscriptionArn"] for x in res if x.get("SubscriptionName") == name]


def l_sqs(a: Aws, v: V, region: str, p, idx) -> list[str]:
    name = v["name"]
    if not name:
        return []
    try:
        return [a.client("sqs", region).get_queue_url(QueueName=name)["QueueUrl"]]
    except ClientError:
        return []


def l_event_target(a: Aws, v: V, region: str, p, idx) -> list[str]:
    rule, arn = v["rule"], v["arn"]
    if not rule or not arn or v["target_id"]:
        return []
    bus = v["event_bus_name"] or "default"
    res = a.client("events", region).list_targets_by_rule(Rule=rule, EventBusName=bus).get("Targets", [])
    return [f"{bus}/{rule}/{t['Id']}" for t in res if t.get("Arn") == arn]


def l_route53_zone(a: Aws, v: V, region: str, p, idx) -> list[str]:
    name = v["name"]
    if not name:
        return []
    want = name.rstrip(".") + "."
    zones = a.paginate("route53", "us-east-1", "list_hosted_zones", "HostedZones")
    private = bool(v["vpc"])
    return [z["Id"].split("/")[-1] for z in zones if z["Name"] == want and bool(z.get("Config", {}).get("PrivateZone")) == private]


def l_lb(a: Aws, v: V, region: str, p, idx) -> list[str]:
    name = v["name"]
    if not name:
        return []
    try:
        res = a.client("elbv2", region).describe_load_balancers(Names=[name])
    except ClientError:
        return []
    return [x["LoadBalancerArn"] for x in res.get("LoadBalancers", [])]


def l_tg(a: Aws, v: V, region: str, p, idx) -> Lookup | list[str]:
    name = v["name"]
    if not name:
        return _tg_prefix(a, v, region)
    try:
        res = a.client("elbv2", region).describe_target_groups(Names=[name])
    except ClientError:
        return []
    return [x["TargetGroupArn"] for x in res.get("TargetGroups", [])]


def l_listener(a: Aws, v: V, region: str, p, idx) -> list[str]:
    lb, port = v["load_balancer_arn"], v.values.get("port")
    if not lb or port is None:
        return []
    res = a.client("elbv2", region).describe_listeners(LoadBalancerArn=lb).get("Listeners", [])
    return [x["ListenerArn"] for x in res if x.get("Port") == port]


def l_rds_instance(a: Aws, v: V, region: str, p, idx) -> list[str]:
    if v["identifier"] or not v["cluster_identifier"]:
        return []
    res = a.client("rds", region).describe_db_clusters(DBClusterIdentifier=v["cluster_identifier"])["DBClusters"]
    members = [m["DBInstanceIdentifier"] for c in res for m in c.get("DBClusterMembers", [])]
    prefix = v["identifier_prefix"]
    return [m for m in members if not prefix or m.startswith(prefix)]


def _mine(a: Aws, owner: str | None) -> bool:
    """False for objects that another account shares with this one. A missing owner counts as ours."""
    return not owner or owner == a.identity()[0]


def _arn_account(arn: str | None) -> str | None:
    parts = (arn or "").split(":")
    return parts[4] if len(parts) > 5 else None


def _block(v: V, name: str) -> V:
    """The first element of a nested block, with its unknown flags."""
    if v.unknown.get(name) is True:
        return V({})
    vals, unk = v.values.get(name), v.unknown.get(name)
    first = vals[0] if isinstance(vals, list) and vals and isinstance(vals[0], dict) else {}
    u = unk[0] if isinstance(unk, list) and unk and isinstance(unk[0], dict) else {}
    return V(first, u)


def l_cf_vpc_origin(a: Aws, v: V, region: str, p, idx) -> Lookup | list[str]:
    cfg = _block(v, "vpc_origin_endpoint_config")
    name = cfg["name"]
    if not name:
        return []
    items = a.pages("cloudfront", "us-east-1", "list_vpc_origins", "Items", "Marker", wrapper="VpcOriginList")
    hits = [x for x in items if x.get("Name") == name and _mine(a, x.get("AccountId"))]
    # CloudFront doesn't document VPC origin names as unique, so the name alone is weak; the
    # endpoint it fronts (the ALB, NLB or instance ARN) is known once that resource is imported.
    arn = cfg["arn"]
    if arn:
        return Lookup(sorted(x["Id"] for x in hits if x.get("OriginEndpointArn") == arn),
                      evidence="name and origin endpoint ARN")
    return Lookup(sorted(x["Id"] for x in hits), weak=True, evidence="name only (origin endpoint ARN not known yet)")


def _waf_named(op: str, key: str):
    # WAF rejects a second IP set or web ACL with the same name in one scope and Region
    # (WAFDuplicateItemException), so name and scope identify one object.
    def fn(a: Aws, v: V, region: str, p, idx) -> list[str]:
        name, scope = v["name"], v["scope"]
        if not name or not scope:
            return []
        reg = "us-east-1" if scope == "CLOUDFRONT" else region
        items = a.pages("wafv2", reg, op, key, "NextMarker", Scope=scope, Limit=100)
        return [f"{x['Id']}/{name}/{scope}" for x in items if x.get("Name") == name]

    return fn


def l_ram_share(a: Aws, v: V, region: str, p, idx) -> Lookup | list[str]:
    name = v["name"]
    if not name:
        return []
    shares = a.paginate("ram", region, "get_resource_shares", "resourceShares",
                        resourceOwner="SELF", name=name, resourceShareStatus="ACTIVE")
    hits = [s for s in shares if s.get("name") == name]
    if not hits:
        return []
    # RAM doesn't keep share names unique (CreateResourceShare has no already-exists error). The
    # resource's own tags are the extra evidence; default tags are on every resource, so they aren't.
    want = {k: val for k, val in (v["tags"] or {}).items() if isinstance(val, str)}
    if want:
        tags = {s["resourceShareArn"]: {t.get("key"): t.get("value") for t in s.get("tags") or []} for s in hits}
        tagged = [s for s in hits if want.items() <= tags[s["resourceShareArn"]].items()]
        if tagged:
            txt = ", ".join(f"{k}={val}" for k, val in sorted(want.items()))
            return Lookup(sorted(s["resourceShareArn"] for s in tagged), evidence=f"share name and tags {txt}")
    return Lookup(sorted(s["resourceShareArn"] for s in hits), weak=True,
                  evidence="share name only (RAM share names aren't unique)")


def l_lattice_rcfg(a: Aws, v: V, region: str, p, idx) -> list[str]:
    # Resource configuration names are unique within the account (CreateResourceConfiguration).
    name = v["name"]
    if not name:
        return []
    items = a.paginate("vpc-lattice", region, "list_resource_configurations", "items")
    return [x["id"] for x in items if x.get("name") == name and _mine(a, _arn_account(x.get("arn")))]


def l_lattice_rgw(a: Aws, v: V, region: str, p, idx) -> Lookup | list[str]:
    # Resource gateway names are unique within the account (VPC Lattice User Guide).
    name = v["name"]
    if not name:
        return []
    items = a.paginate("vpc-lattice", region, "list_resource_gateways", "items")
    hits = [x for x in items if x.get("name") == name and _mine(a, _arn_account(x.get("arn")))]
    vpc = v["vpc_id"]
    if vpc:
        hits = [x for x in hits if x.get("vpcIdentifier") == vpc]
    return Lookup(sorted(x["id"] for x in hits), evidence="name and VPC ID" if vpc else "name")


def l_private_dns_ns(a: Aws, v: V, region: str, p, idx) -> list[str]:
    name, vpc = v["name"], v["vpc"]
    if not name or not vpc:
        return []
    want = name.rstrip(".").lower()
    nss = a.paginate("servicediscovery", region, "list_namespaces", "Namespaces",
                     Filters=[{"Name": "TYPE", "Values": ["DNS_PRIVATE"], "Condition": "EQ"}])
    out = []
    for n in nss:
        if (n.get("Name") or "").rstrip(".").lower() != want or not _mine(a, n.get("ResourceOwner")):
            continue
        # Cloud Map doesn't document namespace names as unique, but Route 53 won't associate one VPC
        # with two private zones of the same name, so the namespace whose zone has this VPC is the one.
        zone = ((n.get("Properties") or {}).get("DnsProperties") or {}).get("HostedZoneId")
        if not zone:
            continue
        vpcs = a.api("route53", "us-east-1", "get_hosted_zone").get_hosted_zone(Id=zone).get("VPCs") or []
        if any(x.get("VPCId") == vpc for x in vpcs):
            out.append(f"{n['Id']}:{vpc}")
    return out


# A name generated from `bucket_prefix` or `name_prefix` is the prefix and 26 lowercase hex digits. The AWS
# provider draws them at random from a hex alphabet in v6; older versions used terraform-plugin-sdk's
# id.PrefixedUniqueId (a timestamp and a hex counter), which fits the same pattern.
_UNIQUE_SUFFIX = "[0-9a-f]{26}"


def _prefixed(prefix: str, suffix: str = "") -> re.Pattern:
    return re.compile(re.escape(prefix) + _UNIQUE_SUFFIX + re.escape(suffix))


def _prefix_match(v: V, label: str, ids: list[str], live_tags: Callable[[str], "dict | None"]) -> Lookup:
    """Pick between objects whose name fits a configured prefix. Another configuration can use the same
    prefix, so a prefix alone is weak. The resource's own `tags`, all known, carried by the live object
    make the match strong. `tags_all` alone holds only the provider's default_tags, which every resource
    from the same stack (or another stack with the same defaults) carries, so it narrows but stays weak.
    `live_tags` returns None when an object's tags can't be read; that object counts as untagged."""
    if not ids:
        return Lookup()
    own = {k: val for k, val in (v["tags"] or {}).items() if isinstance(val, str)}
    want = {k: val for k, val in (v["tags_all"] or v["tags"] or {}).items() if isinstance(val, str)}
    if want:
        partial = any(isinstance(v.unknown.get(k), dict) and any(v.unknown[k].values()) for k in ("tags", "tags_all"))
        txt = _tags_txt(v)
        tagged = [i for i in ids if want.items() <= (live_tags(i) or {}).items()]
        if tagged and own and not partial:
            return Lookup(tagged, evidence=f"{label} and tags {txt}")
        if tagged:
            why = "some tag values unknown" if partial else "the resource sets no tags of its own"
            return Lookup(tagged, weak=True, evidence=f"{label} and default tags {txt} only ({why})"
                          if not own else f"{label} and tags {txt} ({why})")
    if len(ids) == 1:
        why = "its tags differ from the configured tags" if want else "no known tags"
        return Lookup(ids, weak=True, evidence=f"{label} only ({why})")
    return Lookup(ids, weak=True, evidence=label + (", none with the configured tags" if want else ""))


def _accepts(client, op: str, param: str) -> bool:
    shape = client.meta.service_model.operation_model(op).input_shape
    return shape is not None and param in shape.members


def _code(e: ClientError) -> str:
    return e.response.get("Error", {}).get("Code", "")


# A bucket that is denied to us (an SCP or bucket policy) or deleted since ListBuckets. One such bucket
# shouldn't fail the lookup for the others.
_BUCKET_GONE = ("AccessDenied", "NoSuchBucket")


def _bucket_region(a: Aws, b: dict, region: str) -> str | None:
    """None when the bucket's location can't be read; the bucket is then skipped."""
    if b.get("BucketRegion"):
        return b["BucketRegion"]
    try:
        loc = a.client("s3", region).get_bucket_location(Bucket=b["Name"]).get("LocationConstraint")
    except ClientError as e:
        if _code(e) in _BUCKET_GONE:
            log.debug(f"skipping bucket {b['Name']}: {describe_error(e)}")
            return None
        raise
    return {None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}.get(loc, loc)


def _bucket_tags(a: Aws, bucket: str, region: str) -> dict[str, str] | None:
    """None when the tags can't be read, so the bucket stays a prefix-only candidate."""
    try:
        tag_set = a.client("s3", region).get_bucket_tagging(Bucket=bucket).get("TagSet", [])
    except ClientError as e:
        if _code(e) in ("NoSuchTagSet", "NoSuchTagSetError"):
            return {}
        if _code(e) in _BUCKET_GONE:
            log.debug(f"can't read the tags of bucket {bucket}: {describe_error(e)}")
            return None
        raise
    return {t["Key"]: t["Value"] for t in tag_set}


def l_s3_bucket_prefix(a: Aws, v: V, region: str, p, idx):
    """A bucket configured with `bucket_prefix`. With `bucket`, the rule has the import ID."""
    prefix = v["bucket_prefix"]
    if v["bucket"] or not isinstance(prefix, str):
        return []
    suffix = f"-{a.identity()[0]}-{region}-an" if v["bucket_namespace"] == "account-regional" else ""
    name = _prefixed(prefix, suffix)
    s3 = a.client("s3", region)
    # Older botocore models lack these parameters (1.34.0 has none, 1.34.162 no Prefix) and BucketRegion in the
    # result. AWS rejects unpaged ListBuckets for accounts with a bucket quota above 10,000.
    kw = {k: val for k, val in (("Prefix", prefix), ("MaxBuckets", 10000)) if _accepts(s3, "ListBuckets", k)}
    hits = [b for b in a.paginate("s3", region, "list_buckets", "Buckets", **kw) if name.fullmatch(b.get("Name", ""))]
    names = [b["Name"] for b in hits if _bucket_region(a, b, region) == region]
    return _prefix_match(v, f"bucket_prefix {prefix}", names, lambda b: _bucket_tags(a, b, region))


def l_iam_policy_prefix(a: Aws, v: V, region: str, p, idx):
    """A policy configured with `name_prefix`. With `name`, the rule has the import ID (the ARN)."""
    prefix = v["name_prefix"]
    if v["name"] or not isinstance(prefix, str) or v.unknown.get("path") is True:
        return []
    path = v["path"] or "/"
    name = _prefixed(prefix)
    pols = a.paginate("iam", region, "list_policies", "Policies", Scope="Local", PathPrefix=path)
    arns = [x["Arn"] for x in pols if x.get("Path") == path and name.fullmatch(x.get("PolicyName", ""))]
    label = f"name_prefix {prefix}" + (f" and path {path}" if path != "/" else "")
    return _prefix_match(v, label, arns, lambda arn: {
        t["Key"]: t["Value"] for t in a.paginate("iam", region, "list_policy_tags", "Tags", PolicyArn=arn)})


def _narrow(ids: list[str], checks: list[tuple[str, Callable[[str], bool], bool]]) -> tuple[list[str], list[str]]:
    """Apply each (label, keep, strict) check to `ids`. A strict check is a ForceNew argument: an object
    that differs would be replaced, so it isn't the one to import. A loose one is skipped when it would
    leave nothing, since the live value may have drifted from the config."""
    used: list[str] = []
    for what, keep, strict in checks:
        kept = [i for i in ids if keep(i)]
        if strict or (kept and len(kept) < len(ids)):
            ids, used = kept, used + [what]
    return ids, used


def _label(prefix: str, used: list[str]) -> str:
    parts = [f"name_prefix {prefix}", *used]
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]


def _no_prefix(v: V) -> str | None:
    """The configured name_prefix, or None when `name` is set or the prefix isn't known."""
    prefix = v["name_prefix"]
    return None if v["name"] or not isinstance(prefix, str) else prefix


def l_db_subnet_group_prefix(a: Aws, v: V, region: str, p, idx) -> Lookup | list[str]:
    """A DB subnet group configured with `name_prefix`. With `name`, the rule has the import ID."""
    prefix = _no_prefix(v)
    if prefix is None:
        return []
    name = _prefixed(prefix)
    groups = {g["DBSubnetGroupName"]: g for g in a.paginate("rds", region, "describe_db_subnet_groups", "DBSubnetGroups")
              if name.fullmatch(g.get("DBSubnetGroupName", ""))}
    checks = []
    if v["subnet_ids"] and True not in (v.unknown.get("subnet_ids") or []):
        want = set(v["subnet_ids"])
        checks.append(("subnet IDs", lambda n: {s.get("SubnetIdentifier") for s in groups[n].get("Subnets") or []} == want,
                       False))
    ids, used = _narrow(sorted(groups), checks)
    return _prefix_match(v, _label(prefix, used), ids, lambda n: {
        t["Key"]: t["Value"] for t in a.client("rds", region).list_tags_for_resource(
            ResourceName=groups[n]["DBSubnetGroupArn"]).get("TagList", [])})


def l_iam_role_prefix(a: Aws, v: V, region: str, p, idx) -> Lookup | list[str]:
    """A role configured with `name_prefix`. With `name`, the rule has the import ID."""
    prefix = _no_prefix(v)
    if prefix is None or v.unknown.get("path") is True:
        return []
    path = v["path"] or "/"
    name = _prefixed(prefix)
    roles = a.paginate("iam", region, "list_roles", "Roles", PathPrefix=path)
    names = sorted(x["RoleName"] for x in roles if x.get("Path") == path and name.fullmatch(x.get("RoleName", "")))
    label = f"name_prefix {prefix}" + (f" and path {path}" if path != "/" else "")
    return _prefix_match(v, label, names, lambda n: {
        t["Key"]: t["Value"] for t in a.paginate("iam", region, "list_role_tags", "Tags", RoleName=n)})


def l_launch_template(a: Aws, v: V, region: str, p, idx) -> Lookup | list[str]:
    """The import ID is the template ID. Names are unique in a Region, so a known name is enough; a
    name_prefix goes through _prefix_match. Neither found leaves the tag lookup to try."""
    if v["name"]:
        try:
            res = a.paginate("ec2", region, "describe_launch_templates", "LaunchTemplates",
                             LaunchTemplateNames=[v["name"]])
        except ClientError as e:
            if _code(e).startswith("InvalidLaunchTemplateName"):
                return []
            raise
        return Lookup([x["LaunchTemplateId"] for x in res], evidence="launch template name") if res else []
    prefix = _no_prefix(v)
    if prefix is None:
        return []
    name = _prefixed(prefix)
    lts = {x["LaunchTemplateId"]: x for x in a.paginate(
        "ec2", region, "describe_launch_templates", "LaunchTemplates",
        Filters=[_f("launch-template-name", prefix + "*")]) if name.fullmatch(x.get("LaunchTemplateName", ""))}
    if not lts:
        return []
    return _prefix_match(v, f"name_prefix {prefix}", sorted(lts),
                         lambda i: {t["Key"]: t["Value"] for t in lts[i].get("Tags") or []})


def _asg_tags(v: V) -> V:
    """An autoscaling group sets its tags in `tag` blocks, and the provider's default_tags don't reach
    them. Turn the blocks into the `tags` map _prefix_match reads."""
    blocks, unknown = v.values.get("tag"), v.unknown.get("tag")
    if unknown is True or not isinstance(blocks, list):
        return V({})
    tags: dict[str, str] = {}
    partial: dict[str, bool] = {}
    for i, b in enumerate(blocks):
        u = unknown[i] if isinstance(unknown, list) and i < len(unknown) and isinstance(unknown[i], dict) else {}
        if not isinstance(b, dict) or u.get("key") or not isinstance(b.get("key"), str):
            partial["?"] = True
        elif u.get("value") or not isinstance(b.get("value"), str):
            partial[b["key"]] = True
        else:
            tags[b["key"]] = b["value"]
    return V({"tags": tags}, {"tags": partial})


def l_asg_prefix(a: Aws, v: V, region: str, p, idx) -> Lookup | list[str]:
    """An autoscaling group configured with `name_prefix`. With `name`, the rule has the import ID."""
    prefix = _no_prefix(v)
    if prefix is None:
        return []
    name = _prefixed(prefix)
    groups = {g["AutoScalingGroupName"]: g for g in a.paginate(
        "autoscaling", region, "describe_auto_scaling_groups", "AutoScalingGroups")
        if name.fullmatch(g.get("AutoScalingGroupName", ""))}
    checks = []
    lt = _block(v, "launch_template")["id"]
    if lt:
        def uses(n: str) -> bool:
            g = groups[n]
            spec = g.get("LaunchTemplate") or ((g.get("MixedInstancesPolicy") or {}).get("LaunchTemplate") or {}).get(
                "LaunchTemplateSpecification") or {}
            return spec.get("LaunchTemplateId") == lt
        checks.append((f"launch template {lt}", uses, False))
    ids, used = _narrow(sorted(groups), checks)
    return _prefix_match(_asg_tags(v), _label(prefix, used), ids,
                         lambda n: {t["Key"]: t["Value"] for t in groups[n].get("Tags") or []})


def _tg_prefix(a: Aws, v: V, region: str) -> Lookup | list[str]:
    """A target group configured with `name_prefix`. The provider caps the prefix at 6 characters
    (32 minus the 26-character suffix) and rejects a longer one, so the name is never truncated.
    A short prefix such as `http-` fits many groups, so VPC, port, protocol and target type narrow
    them: all four force a replace, so a group that differs in one isn't the one to import."""
    prefix = _no_prefix(v)
    if prefix is None:
        return []
    name = _prefixed(prefix)
    tgs = {t["TargetGroupArn"]: t for t in a.paginate("elbv2", region, "describe_target_groups", "TargetGroups")
           if name.fullmatch(t.get("TargetGroupName", ""))}
    checks = []
    for arg, key, what in (("vpc_id", "VpcId", "VPC ID"), ("port", "Port", "port"), ("protocol", "Protocol", "protocol"),
                           ("target_type", "TargetType", "target type")):
        want = v[arg]
        if want is not None:
            checks.append((what if arg == "vpc_id" else f"{what} {want}",
                           lambda t, key=key, want=want: tgs[t].get(key) == want, True))
    ids, used = _narrow(sorted(tgs), checks)
    if not ids:
        return []

    def tags(arn: str) -> dict:
        desc = a.client("elbv2", region).describe_tags(ResourceArns=[arn]).get("TagDescriptions") or [{}]
        return {t["Key"]: t["Value"] for t in desc[0].get("Tags") or []}

    return _prefix_match(v, _label(prefix, used), ids, tags)


def _task_def(a: Aws, region: str, ref: str) -> dict | None:
    """`ref` is a family (its latest ACTIVE revision), family:revision, or an ARN."""
    try:
        return a.client("ecs", region).describe_task_definition(taskDefinition=ref)["taskDefinition"]
    except ClientError as e:
        if _code(e) == "ClientException":  # "Unable to describe task definition."
            return None
        raise


def _images(defs: object) -> dict:
    """Container name -> image, from container_definitions JSON or DescribeTaskDefinition's list."""
    if isinstance(defs, str):
        try:
            defs = json.loads(defs)
        except ValueError:
            return {}
    return {c.get("name"): c.get("image") for c in defs if isinstance(c, dict)} if isinstance(defs, list) else {}


def l_task_definition(a: Aws, v: V, region: str, p: "Pending", idx: "PlanIndex") -> Lookup | list[str]:
    """The import ID is one revision's ARN, and a family can have many ACTIVE revisions (deploy tools
    often register their own). Only the revision Terraform would read is strong: the latest when
    track_latest is set, else the one an imported aws_ecs_service that references this one runs."""
    family = v["family"]
    if not family:
        return []
    if v["track_latest"]:
        td = _task_def(a, region, family)
        return Lookup([td["taskDefinitionArn"]], evidence=f"family {family}; with track_latest set, Terraform "
                      "reads its latest ACTIVE revision") if td else []
    want = _images(v["container_definitions"])
    runs: dict[str, list[str]] = {}
    differ: list[str] = []
    for address, type_, before in _imported_consumers(p, idx):
        ref = before.get("task_definition")
        # The service stores family:revision, or the ARN if its configuration passes one.
        if type_ != "aws_ecs_service" or not isinstance(ref, str) or _last(ref).rsplit(":", 1)[0] != family:
            continue
        td = _task_def(a, region, ref)
        if not td or td.get("status") != "ACTIVE":  # the provider can't import an INACTIVE revision
            continue
        got = _images(td.get("containerDefinitions"))
        if any(got.get(n) != img for n, img in want.items()):
            # Registered by something else, e.g. a pipeline, with the service ignoring task_definition.
            differ.append(address)
            continue
        runs.setdefault(td["taskDefinitionArn"], []).append(address)
    if runs:
        users = ", ".join(sorted(x for xs in runs.values() for x in xs))
        on = f"the ACTIVE revision{'s' if len(runs) > 1 else ''} run by {users}"
        if not isinstance(v["container_definitions"], str):
            # Can't rule out a revision registered by something else yet; a later round re-checks.
            return Lookup(sorted(runs), weak=True, evidence=f"{on} only (container_definitions isn't known "
                          "yet, so its images can't be compared)")
        return Lookup(sorted(runs), evidence=on)
    td = _task_def(a, region, family)
    if not td:
        return []
    note = f"; {', '.join(differ)} runs a revision with other container images" if differ else ""
    return Lookup([td["taskDefinitionArn"]], weak=True,
                  evidence=f"family {family}, latest ACTIVE revision only (a family can have many){note}")


def l_listener_rule(a: Aws, v: V, region: str, p, idx) -> Lookup | list[str]:
    # ELBv2 allows one rule per priority on a listener, so this is unique by construction.
    listener, prio = v["listener_arn"], v["priority"]
    if not listener or not isinstance(prio, int):
        return []
    try:
        rules = a.paginate("elbv2", region, "describe_rules", "Rules", ListenerArn=listener)
    except ClientError as e:
        if _code(e) == "ListenerNotFound":
            return []
        raise
    hits = [r["RuleArn"] for r in rules if not r.get("IsDefault") and r.get("Priority") == str(prio)]
    return Lookup(hits, evidence=f"listener ARN and priority {prio}")


def l_network_interface(a: Aws, v: V, region: str, p, idx) -> Lookup | list[str]:
    subnet = v["subnet_id"]
    if not subnet:
        return []
    ips = {v["private_ip"]} if isinstance(v["private_ip"], str) else set()
    for k in ("private_ips", "private_ip_list"):
        ips |= {x for x in v[k] or [] if isinstance(x, str) and x}
    if ips:
        # A private IPv4 address belongs to one network interface at a time. If Terraform's interface is
        # gone, AWS can give the address to one it manages for a service (a load balancer, NAT gateway or
        # Lambda function); Terraform can't create those, so they're never a match.
        f = [_f("subnet-id", subnet), _f("addresses.private-ip-address", *sorted(ips))]
        enis = a.paginate("ec2", region, "describe_network_interfaces", "NetworkInterfaces", Filters=f)
        return Lookup(sorted(e["NetworkInterfaceId"] for e in enis if not e.get("RequesterManaged")),
                      evidence=f"subnet ID and private IP {', '.join(sorted(ips))}")
    tags, desc = _tag_filters(v), v["description"]
    if not tags and not desc:
        return []  # every interface in the subnet would match
    f = [_f("subnet-id", subnet), *tags] + ([_f("description", desc)] if desc else [])
    enis = a.paginate("ec2", region, "describe_network_interfaces", "NetworkInterfaces", Filters=f)
    # Interfaces that AWS services create for themselves (load balancers, NAT gateways) aren't Terraform's.
    got = sorted(e["NetworkInterfaceId"] for e in enis if not e.get("RequesterManaged"))
    on = " and ".join(([f"description {desc!r}"] if desc else []) + ([f"tags {_tags_txt(v)}"] if tags else []))
    return Lookup(got, weak=True, evidence=f"subnet ID and {on} only (no known private IP)")


def l_access_key(a: Aws, v: V, region: str, p, idx) -> Lookup | list[str]:
    # Never strong: nothing on a key says Terraform created it, so even a user's only key may not be its.
    user = v["user"]
    if not user:
        return []
    try:
        keys = a.paginate("iam", region, "list_access_keys", "AccessKeyMetadata", UserName=user)
    except ClientError as e:
        if _code(e) == "NoSuchEntity":
            return []
        raise
    status = v["status"]
    picked = [k for k in keys if k.get("Status") == status] if status else []
    on = f"user {user} and status {status}" if picked else f"user {user}"
    return Lookup(sorted(k["AccessKeyId"] for k in picked or keys), weak=True,
                  evidence=f"{on} only (a user can hold access keys that Terraform didn't create)")


def _named_queries(a: Aws, region: str, workgroup: str) -> tuple[list[dict], int]:
    """Every named query in the workgroup, and how many BatchGetNamedQuery left unprocessed."""
    ck = ("athena-named-queries", region, workgroup)
    if ck not in a._cache:
        ids = a.paginate("athena", region, "list_named_queries", "NamedQueryIds", WorkGroup=workgroup)
        got: list[dict] = []
        missed = 0
        for i in range(0, len(ids), 50):  # BatchGetNamedQuery takes at most 50 IDs
            res = a.client("athena", region).batch_get_named_query(NamedQueryIds=ids[i:i + 50])
            got += res.get("NamedQueries", [])
            missed += len(res.get("UnprocessedNamedQueryIds", []))
        a._cache[ck] = (got, missed)
    return a._cache[ck]  # type: ignore[return-value]


def l_athena_named_query(a: Aws, v: V, region: str, p, idx) -> Lookup | list[str]:
    """Athena doesn't keep names unique and gives each query a random ID. But every argument of this
    resource forces replacement, so a query that matches all of them is the one Terraform created, or
    one it can't be told apart from (two such are ambiguous). Name, database and workgroup alone can
    match a different query, so without the query string the match is weak."""
    name, db, wg = v["name"], v["database"], v["workgroup"]
    if not name or not db or not wg:
        return []
    queries, missed = _named_queries(a, region, wg)
    if missed:
        # A query we couldn't read could be a second match.
        return Lookup(error=f"aws lookup failed: BatchGetNamedQuery left {missed} named queries in workgroup "
                      f"{wg} unprocessed")
    same = [q for q in queries if q.get("Name") == name and q.get("Database") == db]
    where = f"name {name}, database {db} and workgroup {wg}"
    query = v["query"]
    if query is None:
        return Lookup(sorted(q["NamedQueryId"] for q in same), weak=True,
                      evidence=f"{where} only (query string not known yet)")
    desc_known = v.unknown.get("description") is not True
    exact = [q for q in same if q.get("QueryString") == query
             and (not desc_known or (q.get("Description") or "") == (v["description"] or ""))]
    if exact:
        return Lookup(sorted(q["NamedQueryId"] for q in exact),
                      evidence=f"{where}, query string" + (" and description" if desc_known else ""))
    return Lookup(sorted(q["NamedQueryId"] for q in same), weak=True,
                  evidence=f"{where} only (the query string or description differs)")


LOOKUPS: dict[str, Callable] = {
    "aws_secretsmanager_secret": l_secret,
    "aws_secretsmanager_secret_version": l_secret_version,
    "aws_kms_key": l_kms_key,
    "aws_vpc": l_vpc,
    "aws_subnet": l_subnet,
    "aws_internet_gateway": l_igw,
    "aws_nat_gateway": l_nat,
    "aws_eip": l_eip,
    "aws_eip_association": l_eip_assoc,
    "aws_route_table": l_route_table,
    "aws_security_group": l_sg,
    "aws_vpc_security_group_ingress_rule": _sg_rule(False),
    "aws_vpc_security_group_egress_rule": _sg_rule(True),
    "aws_vpc_endpoint": l_vpce,
    "aws_flow_log": l_flow_log,
    "aws_instance": l_instance,
    "aws_acm_certificate": l_acm,
    "aws_cloudfront_distribution": l_cf_dist,
    "aws_cloudfront_origin_access_control": _cf_named("list_origin_access_controls", "OriginAccessControlList", "OriginAccessControlSummary"),
    "aws_cloudfront_cache_policy": _cf_named("list_cache_policies", "CachePolicyList", "CachePolicy", Type="custom"),
    "aws_cloudfront_origin_request_policy": _cf_named("list_origin_request_policies", "OriginRequestPolicyList", "OriginRequestPolicy", Type="custom"),
    "aws_cloudfront_response_headers_policy": _cf_named("list_response_headers_policies", "ResponseHeadersPolicyList", "ResponseHeadersPolicy", Type="custom"),
    "aws_eks_pod_identity_association": l_pod_identity,
    "aws_backup_plan": l_backup_plan,
    "aws_backup_selection": l_backup_selection,
    "aws_guardduty_detector": l_guardduty,
    "aws_ce_cost_category": l_cost_category,
    "aws_ce_anomaly_monitor": l_anomaly_monitor,
    "aws_ce_anomaly_subscription": l_anomaly_sub,
    "aws_sqs_queue": l_sqs,
    "aws_cloudwatch_event_target": l_event_target,
    "aws_route53_zone": l_route53_zone,
    "aws_lb": l_lb,
    "aws_alb": l_lb,
    "aws_lb_target_group": l_tg,
    "aws_alb_target_group": l_tg,
    "aws_lb_listener": l_listener,
    "aws_rds_cluster_instance": l_rds_instance,
    "aws_cloudfront_vpc_origin": l_cf_vpc_origin,
    "aws_wafv2_ip_set": _waf_named("list_ip_sets", "IPSets"),
    "aws_wafv2_web_acl": _waf_named("list_web_acls", "WebACLs"),
    "aws_ram_resource_share": l_ram_share,
    "aws_vpclattice_resource_configuration": l_lattice_rcfg,
    "aws_vpclattice_resource_gateway": l_lattice_rgw,
    "aws_service_discovery_private_dns_namespace": l_private_dns_ns,
    "aws_s3_bucket": l_s3_bucket_prefix,
    "aws_iam_policy": l_iam_policy_prefix,
    "aws_iam_role": l_iam_role_prefix,
    "aws_db_subnet_group": l_db_subnet_group_prefix,
    "aws_launch_template": l_launch_template,
    "aws_autoscaling_group": l_asg_prefix,
    "aws_ecs_task_definition": l_task_definition,
    "aws_lb_listener_rule": l_listener_rule,
    "aws_alb_listener_rule": l_listener_rule,
    "aws_network_interface": l_network_interface,
    "aws_iam_access_key": l_access_key,
    "aws_athena_named_query": l_athena_named_query,
}
