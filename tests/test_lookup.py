import io
import urllib.error

from terrafound.addr import parse
from terrafound.aws import Lookup
from terrafound.other import Others
from terrafound.plan import Pending, PlanIndex
from terrafound.resolve import AMBIGUOUS, LOOKUP_ERROR, RESOLVED, resolve
from terrafound.rules import V


def pending(address, type_, after, provider="registry.terraform.io/hashicorp/aws"):
    return Pending(address=address, addr=parse(address), type=type_, provider=provider, after=after,
                   after_unknown={}, config=None, region="us-east-1")


class FakeAws:
    def __init__(self, result):
        self.result = result

    def lookup(self, p, idx):
        return self.result


def one(p, aws=None, others=None):
    return resolve([p], PlanIndex(raw={}), {}, ("111122223333", "aws"), aws=aws, others=others)[0]


def test_single_match_is_resolved():
    r = one(pending("aws_subnet.a", "aws_subnet", {}), aws=FakeAws(Lookup(["subnet-1"])))
    assert (r.status, r.id) == (RESOLVED, "subnet-1")


def test_lookup_error_is_reported():
    r = one(pending("aws_subnet.a", "aws_subnet", {}), aws=FakeAws(Lookup(error="aws lookup failed: AccessDenied")))
    assert (r.status, r.note) == (LOOKUP_ERROR, "aws lookup failed: AccessDenied")


def test_several_matches_are_ambiguous():
    r = one(pending("aws_subnet.a", "aws_subnet", {}), aws=FakeAws(Lookup(["subnet-1", "subnet-2"])))
    assert r.status == AMBIGUOUS and r.candidates == ["subnet-1", "subnet-2"]


def test_datadog_403_names_the_missing_scope(monkeypatch):
    def boom(url, headers):
        raise urllib.error.HTTPError(url, 403, "Forbidden", {}, io.BytesIO(b""))

    monkeypatch.setattr("terrafound.other._get", boom)
    monkeypatch.setenv("DD_API_KEY", "a")
    monkeypatch.setenv("DD_APP_KEY", "b")
    got = Others().lookup("datadog_monitor", {"name": "cpu"}, {})
    assert got.candidates == []
    assert got.error == "datadog lookup failed: 403 Forbidden (the application key needs the monitors_read scope)"


def test_tag_only_and_parentless_lookups_are_weak():
    from terrafound.aws import _weak_reason

    assert _weak_reason("aws_instance", V({"tags": {"Name": "web"}}))
    assert _weak_reason("aws_vpc", V({"tags": {"Name": "main"}}))
    assert not _weak_reason("aws_vpc", V({"cidr_block": "10.0.0.0/16", "tags": {"Name": "main"}}))
    assert _weak_reason("aws_route_table", V({"vpc_id": "vpc-1", "tags_all": {"env": "prod"}}))
    assert not _weak_reason("aws_route_table", V({"vpc_id": "vpc-1", "tags": {"Name": "private"}}))
    assert _weak_reason("aws_security_group", V({"name": "app"}, {"vpc_id": True}))
    assert not _weak_reason("aws_security_group", V({"name": "app", "vpc_id": "vpc-1"}))
    assert _weak_reason("aws_kms_key", V({"tags": {"a": "b"}}, {"tags_all": {"c": True}}))


def test_weak_single_match_needs_confirmation():
    from terrafound.resolve import NEEDS_CONFIRMATION

    r = one(pending("aws_instance.web", "aws_instance", {}), aws=FakeAws(Lookup(["i-1"], weak=True, evidence="tags only: Name=web")))
    assert (r.status, r.id, r.candidates) == (NEEDS_CONFIRMATION, None, ["i-1"])


def test_same_id_for_two_addresses_is_rejected():
    from terrafound.resolve import DUPLICATE, reject_duplicates

    res = resolve([pending("aws_route_table.a", "aws_route_table", {}), pending("aws_route_table.b", "aws_route_table", {})],
                  PlanIndex(raw={}), {}, None, aws=FakeAws(Lookup(["rtb-1"])))
    reject_duplicates(res, {}, {})
    assert [r.status for r in res] == [DUPLICATE, DUPLICATE]
    assert "aws_route_table.b" in res[0].note


def test_id_already_imported_elsewhere_is_rejected():
    from terrafound.resolve import DUPLICATE, reject_duplicates

    res = resolve([pending("aws_iam_role.b", "aws_iam_role", {"name": "app"})], PlanIndex(raw={}), {}, None)
    reject_duplicates(res, {"aws_iam_role.a": "app"}, {"aws_iam_role.a": res[0].scope})
    assert res[0].status == DUPLICATE


def test_same_name_in_two_regions_is_not_a_duplicate():
    from terrafound.resolve import reject_duplicates

    east = pending("aws_cloudwatch_log_group.east", "aws_cloudwatch_log_group", {"name": "/app/api"})
    west = pending("aws_cloudwatch_log_group.west", "aws_cloudwatch_log_group", {"name": "/app/api"})
    west.region = "us-west-2"
    res = resolve([east, west], PlanIndex(raw={}), {}, None)
    reject_duplicates(res, {}, {})
    assert [r.status for r in res] == [RESOLVED, RESOLVED]


def test_ids_entries_skip_the_duplicate_check():
    from terrafound.harvest import Harvested
    from terrafound.resolve import reject_duplicates

    ps = [pending("aws_route_table.a", "aws_route_table", {}), pending("aws_route_table.b", "aws_route_table", {})]
    h = {p.address: Harvested(p.address, "rtb-1", "ids:ids.txt:1", True) for p in ps}
    res = resolve(ps, PlanIndex(raw={}), h, None)
    reject_duplicates(res, {}, {})
    assert [r.status for r in res] == [RESOLVED, RESOLVED]


def test_untagged_vpc_on_cidr_alone_is_weak():
    from terrafound.aws import _matched_on, _weak_reason

    assert _weak_reason("aws_vpc", V({"cidr_block": "10.0.0.0/16"})) == "CIDR block 10.0.0.0/16 only (no tags)"
    v = V({"cidr_block": "10.0.0.0/16", "tags": {"Name": "main"}})
    assert not _weak_reason("aws_vpc", v)
    assert _matched_on("aws_vpc", v) == "CIDR block 10.0.0.0/16 and tags Name=main"


def test_same_id_in_two_modules_in_one_region_is_a_duplicate():
    from terrafound.resolve import DUPLICATE, reject_duplicates

    ps = [pending("module.a.aws_route_table.private", "aws_route_table", {}),
          pending("module.b.aws_route_table.private", "aws_route_table", {})]
    ps[0].config = {"provider_config_key": "module.a:aws"}
    ps[1].config = {"provider_config_key": "module.b:aws"}
    res = resolve(ps, PlanIndex(raw={}), {}, None, aws=FakeAws(Lookup(["rtb-1"])))
    reject_duplicates(res, {}, {})
    assert [r.status for r in res] == [DUPLICATE, DUPLICATE]


class FakeAcm:
    def __init__(self, certs, in_use):
        self.certs, self.in_use = certs, in_use

    def paginate(self, *a, **kw):
        return self.certs

    def client(self, service, region=None):
        return self

    def describe_certificate(self, CertificateArn):
        return {"Certificate": {"InUseBy": self.in_use.get(CertificateArn, [])}}


def acm_index(dist_before):
    raw = {
        "configuration": {"root_module": {"resources": [
            {"address": "aws_acm_certificate.site", "mode": "managed", "type": "aws_acm_certificate", "name": "site",
             "expressions": {}},
            {"address": "aws_cloudfront_distribution.site", "mode": "managed", "type": "aws_cloudfront_distribution",
             "name": "site", "expressions": {"viewer_certificate": [{"acm_certificate_arn": {
                 "references": ["aws_acm_certificate.site.arn", "aws_acm_certificate.site"]}}]}},
        ]}},
        "resource_changes": [
            {"address": "aws_cloudfront_distribution.site", "mode": "managed", "type": "aws_cloudfront_distribution",
             "change": {"actions": ["update"], "before": dist_before, "after": {}}},
        ],
    }
    return PlanIndex.load(raw)


CERTS = [{"CertificateArn": "arn:cert/1", "DomainName": "example.com", "Status": "ISSUED"},
         {"CertificateArn": "arn:cert/2", "DomainName": "example.com", "Status": "ISSUED"}]


def test_acm_prefers_the_cert_in_use_by_an_imported_consumer():
    from terrafound.aws import l_acm

    p = pending("aws_acm_certificate.site", "aws_acm_certificate", {"domain_name": "example.com"})
    a = FakeAcm(CERTS, {"arn:cert/2": ["arn:aws:cloudfront::1:distribution/D1"]})
    got = l_acm(a, V(p.after), "us-east-1", p, acm_index({"arn": "arn:aws:cloudfront::1:distribution/D1"}))
    assert isinstance(got, Lookup) and got.candidates == ["arn:cert/2"] and not got.weak
    assert "distribution/D1" in got.evidence


def test_acm_stays_ambiguous_without_evidence():
    from terrafound.aws import l_acm

    p = pending("aws_acm_certificate.site", "aws_acm_certificate", {"domain_name": "example.com"})
    a = FakeAcm(CERTS, {"arn:cert/2": ["arn:aws:cloudfront::1:distribution/OTHER"]})
    assert sorted(l_acm(a, V(p.after), "us-east-1", p, acm_index({"arn": "arn:aws:cloudfront::1:distribution/D1"}))) \
        == ["arn:cert/1", "arn:cert/2"]
    assert sorted(l_acm(a, V(p.after), "us-east-1", p, acm_index(None))) == ["arn:cert/1", "arn:cert/2"]


def test_region_guess_is_recorded():
    raw = {
        "configuration": {
            "provider_config": {
                "aws": {"name": "aws", "expressions": {"region": {"constant_value": "eu-west-1"}}},
                "aws.west": {"name": "aws", "expressions": {"region": {"references": ["local.region"]}}},
                "aws.env": {"name": "aws", "expressions": {}},
            },
            "root_module": {"resources": [
                {"address": "aws_sqs_queue.a", "mode": "managed", "type": "aws_sqs_queue", "name": "a",
                 "provider_config_key": "aws", "expressions": {}},
                {"address": "aws_sqs_queue.b", "mode": "managed", "type": "aws_sqs_queue", "name": "b",
                 "provider_config_key": "aws.west", "expressions": {}},
                {"address": "aws_sqs_queue.c", "mode": "managed", "type": "aws_sqs_queue", "name": "c",
                 "provider_config_key": "aws.env", "expressions": {}},
            ]},
        },
        "resource_changes": [
            {"address": f"aws_sqs_queue.{n}", "mode": "managed", "type": "aws_sqs_queue",
             "provider_name": "registry.terraform.io/hashicorp/aws",
             "change": {"actions": ["create"], "after": {"url": f"https://q/{n}"}, "after_unknown": {}}}
            for n in "abc"
        ],
    }
    idx = PlanIndex.load(raw, default_region="us-east-1")
    ps = {p.address: p for p in idx.pending(set())}
    assert (ps["aws_sqs_queue.a"].region, ps["aws_sqs_queue.a"].region_guess) == ("eu-west-1", "")
    assert ps["aws_sqs_queue.b"].region == "us-east-1" and "local.region" in ps["aws_sqs_queue.b"].region_guess
    assert ps["aws_sqs_queue.c"].region_guess == ""
    res = {r.address: r for r in resolve(list(ps.values()), idx, {}, None)}
    assert "region us-east-1 is a guess" in res["aws_sqs_queue.b"].region_guess
    assert "guess" not in res["aws_sqs_queue.b"].note
    assert res["aws_sqs_queue.a"].region_guess == ""
    assert "region_guess" in res["aws_sqs_queue.b"].to_json()
    from terrafound.harvest import Harvested

    h = {"aws_sqs_queue.b": Harvested("aws_sqs_queue.b", "https://q/b", "ids:ids.txt:1", True)}
    assert resolve([ps["aws_sqs_queue.b"]], idx, h, None)[0].region_guess == ""


class FakeEc2:
    def __init__(self, addresses):
        self.addresses = addresses

    def client(self, service, region=None):
        return self

    def describe_addresses(self, Filters):
        want = {f["Name"][4:]: f["Values"][0] for f in Filters}
        return {"Addresses": [a for a in self.addresses if all(a["tags"].get(k) == v for k, v in want.items())]}


def eip_index(nat_alloc):
    raw = {
        "configuration": {"root_module": {"resources": [
            {"address": "aws_eip.nat", "mode": "managed", "type": "aws_eip", "name": "nat", "expressions": {}},
            {"address": "aws_nat_gateway.nat", "mode": "managed", "type": "aws_nat_gateway", "name": "nat",
             "expressions": {"allocation_id": {"references": ["aws_eip.nat.id", "aws_eip.nat"]}}},
        ]}},
        "resource_changes": [] if nat_alloc is None else [
            {"address": "aws_nat_gateway.nat", "mode": "managed", "type": "aws_nat_gateway",
             "change": {"actions": ["update"], "before": {"allocation_id": nat_alloc}, "after": {}}}],
    }
    return PlanIndex.load(raw)


ADDRS = [{"AllocationId": "eipalloc-1", "tags": {"env": "prod"}}, {"AllocationId": "eipalloc-2", "tags": {"env": "prod"}}]


def test_eip_in_use_by_an_imported_nat_gateway_is_matched():
    from terrafound.aws import l_eip

    p = pending("aws_eip.nat", "aws_eip", {"tags_all": {"env": "prod"}})
    got = l_eip(FakeEc2(ADDRS), V(p.after), "us-east-1", p, eip_index("eipalloc-2"))
    assert got.candidates == ["eipalloc-2"] and not got.weak
    assert "aws_nat_gateway.nat" in got.evidence


def test_eip_without_that_evidence_stays_weak():
    from terrafound.aws import l_eip

    p = pending("aws_eip.nat", "aws_eip", {"tags_all": {"env": "prod"}})
    got = l_eip(FakeEc2(ADDRS), V(p.after), "us-east-1", p, eip_index(None))
    assert got.weak and got.candidates == ["eipalloc-1", "eipalloc-2"]
    got = l_eip(FakeEc2(ADDRS), V(p.after), "us-east-1", p, eip_index("eipalloc-9"))
    assert got.weak


def test_untagged_eip_uses_the_allocation_its_imported_consumer_uses():
    from terrafound.aws import l_eip

    p = pending("aws_eip.nat", "aws_eip", {})
    got = l_eip(FakeEc2(ADDRS), V(p.after), "us-east-1", p, eip_index("eipalloc-7"))
    assert got.candidates == ["eipalloc-7"] and not got.weak


def test_eip_evidence_stays_within_the_module_instance_and_instance_key():
    from terrafound.aws import l_eip

    def index(nat_addr, refs):
        mods = {"vpc": {"module": {"resources": [
            {"address": "aws_eip.nat", "mode": "managed", "type": "aws_eip", "name": "nat", "expressions": {}},
            {"address": "aws_nat_gateway.this", "mode": "managed", "type": "aws_nat_gateway", "name": "this",
             "expressions": {"allocation_id": {"references": refs}}}]}}}
        return PlanIndex.load({"configuration": {"root_module": {"module_calls": mods}}, "resource_changes": [
            {"address": nat_addr, "mode": "managed", "type": "aws_nat_gateway",
             "change": {"actions": ["update"], "before": {"allocation_id": "eipalloc-a"}, "after": {}}}]})

    p = pending('module.vpc["b"].aws_eip.nat', "aws_eip", {})
    assert l_eip(FakeEc2([]), V({}), "us-east-1", p, index('module.vpc["a"].aws_nat_gateway.this',
                                                           ["aws_eip.nat.id", "aws_eip.nat"])) == []
    tagged = FakeEc2([{"AllocationId": "eipalloc-a", "tags": {"env": "p"}}, {"AllocationId": "eipalloc-b", "tags": {"env": "p"}}])
    p1 = pending("module.vpc.aws_eip.nat[1]", "aws_eip", {"tags_all": {"env": "p"}})
    got = l_eip(tagged, V(p1.after), "us-east-1", p1, index("module.vpc.aws_nat_gateway.this[0]",
                                                             ["aws_eip.nat", "count.index"]))
    assert got.weak
    p0 = pending("module.vpc.aws_eip.nat[0]", "aws_eip", {"tags_all": {"env": "p"}})
    got = l_eip(tagged, V(p0.after), "us-east-1", p0, index("module.vpc.aws_nat_gateway.this",
                                                             ["aws_eip.nat[0].id", "aws_eip.nat[0]", "aws_eip.nat"]))
    assert got.candidates == ["eipalloc-a"] and not got.weak


class FakeVpcEndpoints:
    def __init__(self, endpoints):
        self.endpoints, self.filters = endpoints, None

    def paginate(self, service, region, op, key, Filters):
        self.filters = Filters
        want = {f["Name"]: f["Values"] for f in Filters}
        types = want.get("vpc-endpoint-type")
        return [e for e in self.endpoints if not types or e["VpcEndpointType"] in types]


S3_GATEWAYS = [
    {"VpcEndpointId": "vpce-1", "VpcEndpointType": "Gateway", "RouteTableIds": [],
     "Tags": [{"Key": "Name", "Value": "old"}]},
    {"VpcEndpointId": "vpce-2", "VpcEndpointType": "Gateway", "RouteTableIds": ["rtb-1", "rtb-2"],
     "Tags": [{"Key": "Name", "Value": "s3"}]},
    {"VpcEndpointId": "vpce-3", "VpcEndpointType": "Interface", "RouteTableIds": [], "Tags": []},
]
S3_GATEWAY_AFTER = {"vpc_id": "vpc-1", "service_name": "com.amazonaws.us-east-1.s3", "vpc_endpoint_type": "Gateway"}


def test_vpc_endpoint_filters_on_type_and_narrows_on_route_tables():
    from terrafound.aws import l_vpce

    ec2 = FakeVpcEndpoints(S3_GATEWAYS)
    v = V({**S3_GATEWAY_AFTER, "route_table_ids": ["rtb-2", "rtb-1"]})
    got = l_vpce(ec2, v, "us-east-1", None, None)
    assert {"Name": "vpc-endpoint-type", "Values": ["Gateway"]} in ec2.filters
    assert isinstance(got, Lookup) and got.candidates == ["vpce-2"] and not got.weak
    assert got.evidence == "VPC ID, service name and route tables"


def test_vpc_endpoint_narrows_on_tags():
    from terrafound.aws import l_vpce

    v = V({**S3_GATEWAY_AFTER, "tags": {"Name": "s3"}, "tags_all": {"Name": "s3"}})
    got = l_vpce(FakeVpcEndpoints(S3_GATEWAYS), v, "us-east-1", None, None)
    assert got.candidates == ["vpce-2"] and not got.weak and got.evidence == "VPC ID, service name and tags"


def test_vpc_endpoint_default_or_unknown_tags_narrow_but_stay_weak():
    from terrafound.aws import l_vpce

    # Only default tags: another stack's endpoint with the same defaults would match.
    v = V({**S3_GATEWAY_AFTER, "tags_all": {"Name": "s3"}})
    got = l_vpce(FakeVpcEndpoints(S3_GATEWAYS), v, "us-east-1", None, None)
    assert got.candidates == ["vpce-2"] and got.weak
    assert got.evidence == ("VPC ID, service name and tags (the resource sets no tags of its own, "
                            "only default tags)")
    # Plan JSON leaves the unknown tag out, so only the known ones were compared.
    v = V({**S3_GATEWAY_AFTER, "tags": {"Name": "s3"}}, {"tags": {"Owner": True}})
    got = l_vpce(FakeVpcEndpoints(S3_GATEWAYS), v, "us-east-1", None, None)
    assert got.candidates == ["vpce-2"] and got.weak and got.evidence.endswith("(some tag values unknown)")


def test_vpc_endpoint_stays_ambiguous_without_evidence():
    from terrafound.aws import l_vpce

    # Route tables unknown (not imported yet), and tags that match neither.
    v = V({**S3_GATEWAY_AFTER, "route_table_ids": None, "tags": {"Name": "other"}}, {"route_table_ids": True})
    assert sorted(l_vpce(FakeVpcEndpoints(S3_GATEWAYS), v, "us-east-1", None, None)) == ["vpce-1", "vpce-2"]
