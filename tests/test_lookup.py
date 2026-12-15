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


class FakeApi:
    """Stands in for Aws: `paginate` returns pages[op] (or calls it with the arguments), and client
    methods come from `methods`. Every call is recorded."""

    def __init__(self, pages=None, **methods):
        self.pages, self.methods, self.calls, self._cache = pages or {}, methods, [], {}

    def paginate(self, service, region, op, key, **kw):
        self.calls.append((op, kw))
        res = self.pages[op]
        if isinstance(res, Exception):
            raise res
        return res(**kw) if callable(res) else res

    def client(self, service, region=None):
        return self

    def __getattr__(self, name):
        methods = self.__dict__.get("methods", {})
        if name not in methods:
            raise AttributeError(name)

        def call(**kw):
            self.calls.append((name, kw))
            return methods[name](**kw)

        return call


def client_error(code, op):
    from botocore.exceptions import ClientError

    return ClientError({"Error": {"Code": code, "Message": "x"}}, op)


TD_ARN = "arn:aws:ecs:us-east-1:111122223333:task-definition/app:"
APP_DEFS = '[{"name": "app", "image": "example/app:1"}]'


def fake_ecs(revisions, latest):
    """`revisions` maps revision number -> (status, image)."""
    def td(rev):
        status, image = revisions[rev]
        return {"taskDefinitionArn": f"{TD_ARN}{rev}", "family": "app", "revision": rev, "status": status,
                "containerDefinitions": [{"name": "app", "image": image}]}

    def describe_task_definition(taskDefinition):
        ref = taskDefinition.rsplit("/", 1)[-1]
        if ref == "app":
            return {"taskDefinition": td(latest)}
        fam, _, rev = ref.partition(":")
        if fam != "app" or int(rev) not in revisions:
            raise client_error("ClientException", "DescribeTaskDefinition")
        return {"taskDefinition": td(int(rev))}

    return FakeApi(describe_task_definition=describe_task_definition)


def ecs_index(services):
    """`services` maps an aws_ecs_service instance key to its state (None when not imported)."""
    raw = {
        "configuration": {"root_module": {"resources": [
            {"address": "aws_ecs_task_definition.app", "mode": "managed", "type": "aws_ecs_task_definition",
             "name": "app", "expressions": {}},
            {"address": "aws_ecs_service.app", "mode": "managed", "type": "aws_ecs_service", "name": "app",
             "expressions": {"task_definition": {
                 "references": ["aws_ecs_task_definition.app.arn", "aws_ecs_task_definition.app"]}}},
        ]}},
        "resource_changes": [
            {"address": f'aws_ecs_service.app["{k}"]', "mode": "managed", "type": "aws_ecs_service",
             "change": {"actions": ["update"] if before else ["create"], "before": before, "after": {}}}
            for k, before in services.items()
        ],
    }
    return PlanIndex.load(raw)


def td_lookup(api, after, idx, unknown=None):
    from terrafound.aws import l_task_definition

    p = pending("aws_ecs_task_definition.app", "aws_ecs_task_definition", after)
    return l_task_definition(api, V(after, unknown), "us-east-1", p, idx)


TD_AFTER = {"family": "app", "track_latest": False, "container_definitions": APP_DEFS}


def test_task_definition_is_the_revision_an_imported_service_runs():
    api = fake_ecs({3: ("ACTIVE", "example/app:1"), 5: ("ACTIVE", "example/app:1")}, latest=5)
    got = td_lookup(api, TD_AFTER, ecs_index({"a": {"task_definition": "app:3"}}))
    assert got.candidates == [f"{TD_ARN}3"] and not got.weak
    assert 'aws_ecs_service.app["a"]' in got.evidence
    # The service stores the ARN when its configuration passes one.
    got = td_lookup(api, TD_AFTER, ecs_index({"a": {"task_definition": f"{TD_ARN}3"}}))
    assert got.candidates == [f"{TD_ARN}3"] and not got.weak


def test_task_definition_latest_revision_is_weak_without_a_service():
    api = fake_ecs({3: ("ACTIVE", "example/app:1"), 5: ("ACTIVE", "example/app:1")}, latest=5)
    for idx in (ecs_index({}), ecs_index({"a": None})):
        got = td_lookup(api, TD_AFTER, idx)
        assert got.candidates == [f"{TD_ARN}5"] and got.weak
        assert "latest ACTIVE revision" in got.evidence


def test_task_definition_with_track_latest_is_the_latest_revision():
    api = fake_ecs({3: ("ACTIVE", "example/app:1"), 5: ("ACTIVE", "example/app:1")}, latest=5)
    got = td_lookup(api, {**TD_AFTER, "track_latest": True}, ecs_index({"a": {"task_definition": "app:3"}}))
    assert got.candidates == [f"{TD_ARN}5"] and not got.weak


def test_task_definition_ignores_service_revisions_terraform_did_not_register():
    # Revision 4 has another image (a pipeline registered it); revision 2 is INACTIVE and can't be imported.
    api = fake_ecs({2: ("INACTIVE", "example/app:1"), 4: ("ACTIVE", "example/app:ci-77"),
                    5: ("ACTIVE", "example/app:ci-78")}, latest=5)
    got = td_lookup(api, TD_AFTER, ecs_index({"a": {"task_definition": "app:4"}, "b": {"task_definition": "app:2"}}))
    assert got.candidates == [f"{TD_ARN}5"] and got.weak
    assert 'aws_ecs_service.app["a"] runs a revision with other container images' in got.evidence


def test_task_definition_service_revision_is_weak_until_images_are_known():
    api = fake_ecs({3: ("ACTIVE", "example/app:1"), 5: ("ACTIVE", "example/app:1")}, latest=5)
    got = td_lookup(api, {**TD_AFTER, "container_definitions": None}, ecs_index({"a": {"task_definition": "app:3"}}),
                    {"container_definitions": True})
    assert got.candidates == [f"{TD_ARN}3"] and got.weak and "isn't known yet" in got.evidence


def test_task_definition_services_on_two_revisions_are_ambiguous():
    api = fake_ecs({3: ("ACTIVE", "example/app:1"), 4: ("ACTIVE", "example/app:1")}, latest=4)
    got = td_lookup(api, TD_AFTER, ecs_index({"a": {"task_definition": "app:3"}, "b": {"task_definition": "app:4"},
                                              "c": {"task_definition": "other:9"}}))
    assert got.candidates == [f"{TD_ARN}3", f"{TD_ARN}4"] and not got.weak


def test_task_definition_needs_a_known_family():
    api = fake_ecs({}, latest=1)
    assert td_lookup(api, {"family": None}, ecs_index({}), {"family": True}) == []
    assert api.calls == []
    assert td_lookup(fake_ecs({}, latest=1), {"family": "missing"}, ecs_index({})) == []


RULES_PAGE = [
    {"RuleArn": "arn:rule/default", "Priority": "default", "IsDefault": True},
    {"RuleArn": "arn:rule/10", "Priority": "10", "IsDefault": False},
    {"RuleArn": "arn:rule/20", "Priority": "20", "IsDefault": False},
]


def test_listener_rule_matches_on_listener_and_priority():
    from terrafound.aws import l_listener_rule

    api = FakeApi({"describe_rules": RULES_PAGE})
    got = l_listener_rule(api, V({"listener_arn": "arn:listener/1", "priority": 20}), "us-east-1", None, None)
    assert got.candidates == ["arn:rule/20"] and not got.weak
    assert api.calls == [("describe_rules", {"ListenerArn": "arn:listener/1"})]
    got = l_listener_rule(api, V({"listener_arn": "arn:listener/1", "priority": 30}), "us-east-1", None, None)
    assert got.candidates == []


def test_listener_rule_needs_listener_and_priority():
    from terrafound.aws import l_listener_rule

    api = FakeApi({"describe_rules": RULES_PAGE})
    assert l_listener_rule(api, V({"priority": 20}, {"listener_arn": True}), "us-east-1", None, None) == []
    # Without a priority the conditions and actions are needed.
    assert l_listener_rule(api, V({"listener_arn": "arn:l/1"}, {"priority": True}), "us-east-1", None, None) == []
    assert api.calls == []
    gone = FakeApi({"describe_rules": client_error("ListenerNotFound", "DescribeRules")})
    assert l_listener_rule(gone, V({"listener_arn": "arn:listener/1", "priority": 20}), "us-east-1", None, None) == []


TG_BLUE, TG_GREEN, TG_OTHER = "arn:tg/http-blue", "arn:tg/http-green", "arn:tg/other-stack"


def host(*names):
    return {"Field": "host-header", "Values": list(names), "HostHeaderConfig": {"Values": list(names)}}


def colour(c):
    return {"Field": "http-header", "HttpHeaderConfig": {"HttpHeaderName": "Colour", "Values": [c]}}


def fwd(*tgs):
    if len(tgs) == 1:
        return {"Type": "forward", "Order": 1, "TargetGroupArn": tgs[0],
                "ForwardConfig": {"TargetGroups": [{"TargetGroupArn": tgs[0], "Weight": 1}],
                                  "TargetGroupStickinessConfig": {"Enabled": False}}}
    return {"Type": "forward", "Order": 1, "ForwardConfig": {"TargetGroups": [
        {"TargetGroupArn": t, "Weight": w} for t, w in tgs]}}


def rule(arn, prio, conditions, *actions):
    return {"RuleArn": arn, "Priority": str(prio), "IsDefault": False, "Conditions": conditions,
            "Actions": list(actions)}


# The staging rebuild: a weighted rule for the host, one per colour, and a rule owned by another stack
# with the same host header that forwards elsewhere.
STAGING_RULES = [
    {"RuleArn": "arn:rule/default", "Priority": "default", "IsDefault": True, "Conditions": [], "Actions": []},
    rule("arn:rule/weighted", 1, [host("app.example.com")], fwd((TG_BLUE, 100), (TG_GREEN, 0))),
    rule("arn:rule/blue", 2, [host("app.example.com"), colour("blue")], fwd(TG_BLUE)),
    rule("arn:rule/green", 3, [host("app.example.com"), colour("green")], fwd(TG_GREEN)),
    rule("arn:rule/other", 110, [host("app.example.com")], fwd(TG_OTHER)),
]


def cond_host(*names):
    return {"host_header": [{"values": list(names)}], "http_header": [], "path_pattern": [], "query_string": [],
            "http_request_method": [], "source_ip": []}


def cond_colour(c):
    return {"host_header": [], "http_header": [{"http_header_name": "Colour", "values": [c]}], "path_pattern": [],
            "query_string": [], "http_request_method": [], "source_ip": []}


def unprioritised(conditions, actions, unknown=None):
    return V({"listener_arn": "arn:listener/1", "condition": conditions, "action": actions},
             {"priority": True, "arn": True, **(unknown or {})})


def test_listener_rule_without_priority_matches_conditions_and_forward_target():
    from terrafound.aws import l_listener_rule

    api = FakeApi({"describe_rules": STAGING_RULES})
    v = unprioritised([cond_host("App.Example.com"), cond_colour("blue")],
                      [{"type": "forward", "target_group_arn": TG_BLUE, "forward": [], "redirect": []}])
    got = l_listener_rule(api, v, "us-east-1", None, None)
    assert got.candidates == ["arn:rule/blue"] and not got.weak
    assert got.evidence == "listener ARN, conditions and actions (priority assigned by AWS)"


def test_listener_rule_without_priority_tells_rules_with_the_same_host_apart_by_their_targets():
    from terrafound.aws import l_listener_rule

    api = FakeApi({"describe_rules": STAGING_RULES})
    weighted = [{"type": "forward", "target_group_arn": None, "forward": [{
        "target_group": [{"arn": TG_GREEN, "weight": 0}, {"arn": TG_BLUE, "weight": 100}],
        "stickiness": [{"enabled": False, "duration": 1}]}]}]
    got = l_listener_rule(api, unprioritised([cond_host("app.example.com")], weighted), "us-east-1", None, None)
    assert got.candidates == ["arn:rule/weighted"]
    # Same host as the other stack's rule (priority 110), but it forwards somewhere else.
    single = [{"type": "forward", "target_group_arn": "arn:tg/mine", "forward": []}]
    got = l_listener_rule(api, unprioritised([cond_host("app.example.com")], single), "us-east-1", None, None)
    assert got.candidates == []


def test_listener_rule_without_priority_two_identical_rules_are_ambiguous():
    from terrafound.aws import l_listener_rule as lr

    twice = STAGING_RULES + [rule("arn:rule/blue2", 4, [colour("blue"), host("app.example.com")], fwd(TG_BLUE))]
    v = unprioritised([cond_host("app.example.com"), cond_colour("blue")],
                      [{"type": "forward", "target_group_arn": TG_BLUE, "forward": []}])
    got = lr(FakeApi({"describe_rules": twice}), v, "us-east-1", None, None)
    assert got.candidates == ["arn:rule/blue", "arn:rule/blue2"]


def test_listener_rule_without_priority_waits_for_target_groups_and_conditions():
    from terrafound.aws import l_listener_rule

    api = FakeApi({"describe_rules": STAGING_RULES})
    act = [{"type": "forward", "target_group_arn": None, "forward": []}]
    v = unprioritised([cond_host("app.example.com")], act, {"action": [{"target_group_arn": True}]})
    assert l_listener_rule(api, v, "us-east-1", None, None) == []
    v = unprioritised([cond_host(None)], [{"type": "forward", "target_group_arn": TG_BLUE}],
                      {"condition": [{"host_header": [{"values": [True]}]}]})
    assert l_listener_rule(api, v, "us-east-1", None, None) == []
    assert api.calls == []


def test_listener_rule_without_priority_compares_other_condition_kinds():
    from terrafound.aws import l_listener_rule

    live = [rule("arn:rule/q", 5, [{"Field": "path-pattern", "Values": ["/api/*"]},
                                   {"Field": "query-string", "QueryStringConfig": {"Values": [{"Key": "v", "Value": "2"}]}}],
                 {"Type": "fixed-response", "Order": 1})]
    api = FakeApi({"describe_rules": live})
    conds = [{"path_pattern": [{"values": ["/api/*"]}]}, {"query_string": [{"key": "v", "value": "2"}]}]
    got = l_listener_rule(api, unprioritised(conds, [{"type": "fixed-response"}]), "us-east-1", None, None)
    assert got.candidates == ["arn:rule/q"]
    got = l_listener_rule(api, unprioritised(conds, [{"type": "redirect"}]), "us-east-1", None, None)
    assert got.candidates == []


def test_network_interface_private_ip_is_strong():
    from terrafound.aws import l_network_interface

    api = FakeApi({"describe_network_interfaces": [{"NetworkInterfaceId": "eni-1"}]})
    got = l_network_interface(api, V({"subnet_id": "subnet-1", "private_ips": ["10.0.1.10"]}), "us-east-1", None, None)
    assert got.candidates == ["eni-1"] and not got.weak
    assert api.calls == [("describe_network_interfaces", {"Filters": [
        {"Name": "subnet-id", "Values": ["subnet-1"]},
        {"Name": "addresses.private-ip-address", "Values": ["10.0.1.10"]}]})]


def test_network_interface_private_ip_held_by_an_aws_managed_interface_is_not_a_match():
    from terrafound.aws import l_network_interface

    api = FakeApi({"describe_network_interfaces": [{"NetworkInterfaceId": "eni-elb", "RequesterManaged": True}]})
    got = l_network_interface(api, V({"subnet_id": "subnet-1", "private_ip": "10.0.1.10"}), "us-east-1", None, None)
    assert got.candidates == []


def test_network_interface_description_and_tags_are_weak():
    from terrafound.aws import l_network_interface

    api = FakeApi({"describe_network_interfaces": [
        {"NetworkInterfaceId": "eni-1", "RequesterManaged": False},
        {"NetworkInterfaceId": "eni-2", "RequesterManaged": True},
    ]})
    after = {"subnet_id": "subnet-1", "description": "nat", "tags": {"Name": "nat"}}
    got = l_network_interface(api, V(after, {"private_ip": True, "private_ips": True}), "us-east-1", None, None)
    assert got.candidates == ["eni-1"] and got.weak
    assert "description 'nat' and tags Name=nat" in got.evidence
    assert {"Name": "description", "Values": ["nat"]} in api.calls[0][1]["Filters"]


def test_network_interface_needs_more_than_a_subnet():
    from terrafound.aws import l_network_interface

    api = FakeApi({"describe_network_interfaces": [{"NetworkInterfaceId": "eni-1"}]})
    for after, unknown in (({"subnet_id": "subnet-1"}, {"private_ip": True}),
                           ({"private_ips": ["10.0.1.10"]}, {"subnet_id": True})):
        assert l_network_interface(api, V(after, unknown), "us-east-1", None, None) == []
    assert api.calls == []


def keys(*items):
    return [{"UserName": "ci", "AccessKeyId": k, "Status": s} for k, s in items]


def test_access_key_single_key_is_weak():
    from terrafound.aws import l_access_key
    from terrafound.resolve import NEEDS_CONFIRMATION

    api = FakeApi({"list_access_keys": keys(("AKIA1", "Active"))})
    got = l_access_key(api, V({"user": "ci", "status": "Active"}), "us-east-1", None, None)
    assert got.candidates == ["AKIA1"] and got.weak
    assert api.calls == [("list_access_keys", {"UserName": "ci"})]
    r = one(pending("aws_iam_access_key.ci", "aws_iam_access_key", {"user": "ci"}), aws=FakeAws(got))
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, ["AKIA1"])


def test_access_key_narrows_by_status_and_two_keys_are_ambiguous():
    from terrafound.aws import l_access_key

    api = FakeApi({"list_access_keys": keys(("AKIA1", "Active"), ("AKIA2", "Inactive"))})
    got = l_access_key(api, V({"user": "ci", "status": "Active"}), "us-east-1", None, None)
    assert got.candidates == ["AKIA1"] and got.weak and "status Active" in got.evidence
    api = FakeApi({"list_access_keys": keys(("AKIA1", "Active"), ("AKIA2", "Active"))})
    r = one(pending("aws_iam_access_key.ci", "aws_iam_access_key", {"user": "ci"}),
            aws=FakeAws(l_access_key(api, V({"user": "ci", "status": "Active"}), "us-east-1", None, None)))
    assert (r.status, r.candidates) == (AMBIGUOUS, ["AKIA1", "AKIA2"])


def test_access_key_needs_a_known_user():
    from terrafound.aws import l_access_key

    api = FakeApi({"list_access_keys": keys(("AKIA1", "Active"))})
    assert l_access_key(api, V({"status": "Active"}, {"user": True}), "us-east-1", None, None) == []
    assert api.calls == []
    gone = FakeApi({"list_access_keys": client_error("NoSuchEntity", "ListAccessKeys")})
    assert l_access_key(gone, V({"user": "ci", "status": "Active"}), "us-east-1", None, None) == []


def named(*queries, unprocessed=()):
    """FakeApi holding named queries given as (id, name, database, query string)."""
    qs = [{"NamedQueryId": i, "Name": n, "Database": d, "QueryString": s, "WorkGroup": "primary"}
          for i, n, d, s in queries]

    def batch_get_named_query(NamedQueryIds):
        return {"NamedQueries": [q for q in qs if q["NamedQueryId"] in NamedQueryIds],
                "UnprocessedNamedQueryIds": [{"NamedQueryId": u} for u in unprocessed]}

    return FakeApi({"list_named_queries": [q["NamedQueryId"] for q in qs] + list(unprocessed)},
                   batch_get_named_query=batch_get_named_query)


Q_AFTER = {"name": "daily", "database": "logs", "workgroup": "primary", "query": "SELECT 1", "description": None}


def nq(api, after=Q_AFTER, unknown=None):
    from terrafound.aws import l_athena_named_query

    return l_athena_named_query(api, V(after, unknown), "us-east-1", None, None)


def test_named_query_with_the_same_query_string_is_strong():
    api = named(("q1", "daily", "logs", "SELECT 1"), ("q2", "daily", "logs", "SELECT 2"),
                ("q3", "daily", "other", "SELECT 1"))
    got = nq(api)
    assert got.candidates == ["q1"] and not got.weak
    assert ("list_named_queries", {"WorkGroup": "primary"}) in api.calls


def test_identical_named_queries_are_ambiguous():
    got = nq(named(("q1", "daily", "logs", "SELECT 1"), ("q2", "daily", "logs", "SELECT 1")))
    assert got.candidates == ["q1", "q2"] and not got.weak


def test_named_query_without_the_query_string_is_weak():
    api = named(("q1", "daily", "logs", "SELECT 1"))
    got = nq(api, {**Q_AFTER, "query": None}, {"query": True})
    assert got.candidates == ["q1"] and got.weak and "not known yet" in got.evidence
    got = nq(api, {**Q_AFTER, "query": "SELECT 42"})
    assert got.candidates == ["q1"] and got.weak and "differs" in got.evidence


def test_named_query_needs_name_database_and_workgroup():
    api = named(("q1", "daily", "logs", "SELECT 1"))
    assert nq(api, {**Q_AFTER, "workgroup": None}, {"workgroup": True}) == []
    assert nq(api, {**Q_AFTER, "name": None}, {"name": True}) == []
    assert api.calls == []


def test_named_query_unprocessed_ids_are_an_error():
    got = nq(named(("q1", "daily", "logs", "SELECT 1"), unprocessed=("q9",)))
    assert got.candidates == [] and "unprocessed" in got.error


# Lookups below run through the real Aws class against fake botocore clients.

class FakeClient:
    """A botocore client stand-in. Each keyword is an operation: a function of the call's arguments."""

    def __init__(self, **ops):
        self.ops, self.calls = ops, []

    def __getattr__(self, name):
        if name not in self.ops:
            raise AttributeError(name)

        def call(**kw):
            self.calls.append((name, kw))
            return self.ops[name](**kw)

        return call

    def can_paginate(self, op):
        return False


class NoMoreClients:
    def client(self, service, region_name=None):
        from botocore.exceptions import UnknownServiceError

        raise UnknownServiceError(service_name=service, known_service_names="")


def fake_aws(clients):
    from terrafound.aws import Aws

    a = Aws.__new__(Aws)
    a.session, a.default_region = NoMoreClients(), "us-east-1"
    a._clients, a._cache = dict(clients), {}
    a._account, a._partition = "111122223333", "aws"
    return a


def place(a, type_, after, unknown=None, region="us-east-1"):
    p = Pending(address=f"{type_}.x", addr=parse(f"{type_}.x"), type=type_,
                provider="registry.terraform.io/hashicorp/aws", after=after, after_unknown=unknown or {}, config=None,
                region=region)
    return resolve([p], PlanIndex(raw={}), {}, ("111122223333", "aws"), aws=a)[0]


def vpc_origins(*pages):
    """list_vpc_origins over `pages` of (Id, Name, OriginEndpointArn[, AccountId]), paged with Marker."""
    def op(Marker=None):
        i = int(Marker or 0)
        items = [dict(zip(("Id", "Name", "OriginEndpointArn", "AccountId"), x)) for x in pages[i]]
        nxt = {"NextMarker": str(i + 1)} if i + 1 < len(pages) else {}
        return {"VpcOriginList": {"Items": items, **nxt}}
    return FakeClient(list_vpc_origins=op)


ALB = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/app/web/abc"
SHARED_ALB = "arn:aws:elasticloadbalancing:eu-west-1:444455556666:loadbalancer/app/web/def"


def vo_after(name="web", arn=ALB):
    return {"vpc_origin_endpoint_config": [{"name": name, "arn": arn, "http_port": 80, "https_port": 443}]}


def test_vpc_origin_resolves_on_name_and_endpoint_in_us_east_1():
    from terrafound.resolve import NEEDS_CONFIRMATION

    cf = vpc_origins([("vo_other", "api", ALB)],
                     [("vo_shared", "web", ALB, "444455556666"), ("vo_web", "web", ALB, "111122223333")])
    a = fake_aws({("cloudfront", "us-east-1"): cf})
    r = place(a, "aws_cloudfront_vpc_origin", vo_after(), region="eu-west-1")
    assert (r.status, r.id, r.note) == (RESOLVED, "vo_web", "matched on name and origin endpoint ARN")
    assert [c[1] for c in cf.calls] == [{}, {"Marker": "1"}]
    # Before the load balancer is imported its ARN is unknown, and the name alone needs confirmation.
    r = place(a, "aws_cloudfront_vpc_origin", vo_after(arn=None),
              {"vpc_origin_endpoint_config": [{"arn": True}]}, region="eu-west-1")
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, ["vo_web"])


def test_vpc_origin_with_another_endpoint_or_name_is_not_matched():
    from terrafound.resolve import UNRESOLVED

    a = fake_aws({("cloudfront", "us-east-1"): vpc_origins([("vo_web", "web", SHARED_ALB)])})
    assert place(a, "aws_cloudfront_vpc_origin", vo_after()).status == UNRESOLVED
    assert place(a, "aws_cloudfront_vpc_origin", vo_after(name="api", arn=SHARED_ALB)).status == UNRESOLVED


def test_vpc_origin_duplicates_are_ambiguous():
    a = fake_aws({("cloudfront", "us-east-1"): vpc_origins([("vo_1", "web", ALB), ("vo_2", "web", ALB)])})
    r = place(a, "aws_cloudfront_vpc_origin", vo_after())
    assert (r.status, r.candidates) == (AMBIGUOUS, ["vo_1", "vo_2"])


def test_lookup_without_the_operation_reports_an_old_botocore():
    a = fake_aws({("cloudfront", "us-east-1"): FakeClient()})
    r = place(a, "aws_cloudfront_vpc_origin", vo_after())
    assert r.status == LOOKUP_ERROR
    assert "has no cloudfront list_vpc_origins; upgrade boto3 and botocore" in r.note
    # A service the installed botocore doesn't know at all.
    r = place(fake_aws({}), "aws_vpclattice_resource_gateway", {"name": "gw"})
    assert r.status == LOOKUP_ERROR and "has no vpc-lattice list_resource_gateways" in r.note


def waf(key, *pages):
    """A WAF list operation over `pages` of (Name, Id). Like WAF, the last page still has a NextMarker."""
    def op(Scope, Limit, NextMarker=None):
        i = int(NextMarker or 0)
        items = [{"Name": n, "Id": x} for n, x in (pages[i] if i < len(pages) else [])]
        return {key: items, "NextMarker": str(i + 1)}
    return op


def test_waf_ip_set_resolves_on_name_and_scope_in_the_provider_region():
    c = FakeClient(list_ip_sets=waf("IPSets", [("office", "1111")], [("vpn", "2222")]))
    a = fake_aws({("wafv2", "eu-west-1"): c})
    r = place(a, "aws_wafv2_ip_set", {"name": "vpn", "scope": "REGIONAL"}, region="eu-west-1")
    assert (r.status, r.id, r.note) == (RESOLVED, "2222/vpn/REGIONAL", "matched on name and scope")
    assert [kw.get("NextMarker") for _, kw in c.calls] == [None, "1", "2"]
    assert all(kw["Scope"] == "REGIONAL" for _, kw in c.calls)


def test_waf_cloudfront_scope_is_listed_in_us_east_1():
    c = FakeClient(list_web_acls=waf("WebACLs", [("edge", "3333"), ("other", "4444")]))
    a = fake_aws({("wafv2", "us-east-1"): c})
    r = place(a, "aws_wafv2_web_acl", {"name": "edge", "scope": "CLOUDFRONT"}, region="eu-west-1")
    assert (r.status, r.id) == (RESOLVED, "3333/edge/CLOUDFRONT")
    assert c.calls[0][1]["Scope"] == "CLOUDFRONT"


def test_waf_non_match_and_duplicates():
    from terrafound.resolve import UNRESOLVED

    a = fake_aws({("wafv2", "us-east-1"): FakeClient(list_ip_sets=waf("IPSets", [("a", "1"), ("a", "2")]))})
    assert place(a, "aws_wafv2_ip_set", {"name": "b", "scope": "REGIONAL"}).status == UNRESOLVED
    r = place(a, "aws_wafv2_ip_set", {"name": "a", "scope": "REGIONAL"})
    assert (r.status, r.candidates) == (AMBIGUOUS, ["1/a/REGIONAL", "2/a/REGIONAL"])
    assert place(a, "aws_wafv2_ip_set", {"name": "a"}, {"scope": True}).status == UNRESOLVED


def ram(*shares):
    def op(**kw):
        return {"resourceShares": [
            {"resourceShareArn": f"arn:aws:ram:us-east-1:111122223333:resource-share/{arn}", "name": name,
             "status": "ACTIVE", "tags": [{"key": k, "value": val} for k, val in tags.items()]}
            for arn, name, tags in shares if name == kw["name"]]}
    return FakeClient(get_resource_shares=op)


def share(x):
    return f"arn:aws:ram:us-east-1:111122223333:resource-share/{x}"


def test_ram_share_name_alone_needs_confirmation():
    from terrafound.resolve import NEEDS_CONFIRMATION

    c = ram(("s1", "vpc-origins", {}))
    r = place(fake_aws({("ram", "us-east-1"): c}), "aws_ram_resource_share", {"name": "vpc-origins"})
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, [share("s1")])
    assert "share names aren't unique" in r.note
    assert c.calls[0][1] == {"resourceOwner": "SELF", "name": "vpc-origins", "resourceShareStatus": "ACTIVE"}


def test_ram_share_tags_resolve_and_narrow_duplicates():
    c = ram(("s1", "vpc-origins", {"team": "edge"}), ("s2", "vpc-origins", {"team": "data"}))
    a = fake_aws({("ram", "us-east-1"): c})
    r = place(a, "aws_ram_resource_share", {"name": "vpc-origins", "tags": {"team": "edge"}})
    assert (r.status, r.id, r.note) == (RESOLVED, share("s1"), "matched on share name and tags team=edge")
    r = place(a, "aws_ram_resource_share", {"name": "vpc-origins", "tags_all": {"team": "edge"}})
    assert (r.status, r.candidates) == (AMBIGUOUS, [share("s1"), share("s2")])


def lattice(op, *items):
    return FakeClient(**{op: lambda **kw: {"items": [dict(x) for x in items]}})


def rcfg(id_, name, account="111122223333"):
    return {"id": id_, "name": name, "arn": f"arn:aws:vpc-lattice:us-east-1:{account}:resourceconfiguration/{id_}"}


def test_lattice_resource_configuration_resolves_on_name():
    from terrafound.resolve import UNRESOLVED

    c = lattice("list_resource_configurations", rcfg("rcfg-shared", "db", "444455556666"), rcfg("rcfg-1", "db"),
                rcfg("rcfg-2", "cache"))
    a = fake_aws({("vpc-lattice", "us-east-1"): c})
    r = place(a, "aws_vpclattice_resource_configuration", {"name": "db"})
    assert (r.status, r.id, r.note) == (RESOLVED, "rcfg-1", "matched on name")
    assert place(a, "aws_vpclattice_resource_configuration", {"name": "queue"}).status == UNRESOLVED


def test_lattice_resource_gateway_checks_the_vpc_when_known():
    from terrafound.resolve import UNRESOLVED

    c = lattice("list_resource_gateways", {"id": "rgw-1", "name": "gw", "vpcIdentifier": "vpc-1",
                                           "arn": "arn:aws:vpc-lattice:us-east-1:111122223333:resourcegateway/rgw-1"})
    a = fake_aws({("vpc-lattice", "us-east-1"): c})
    r = place(a, "aws_vpclattice_resource_gateway", {"name": "gw", "vpc_id": "vpc-1"})
    assert (r.status, r.id, r.note) == (RESOLVED, "rgw-1", "matched on name and VPC ID")
    assert place(a, "aws_vpclattice_resource_gateway", {"name": "gw", "vpc_id": "vpc-2"}).status == UNRESOLVED
    r = place(a, "aws_vpclattice_resource_gateway", {"name": "gw"}, {"vpc_id": True})
    assert (r.status, r.id, r.note) == (RESOLVED, "rgw-1", "matched on name")


def namespaces(*nss, zones):
    sd = FakeClient(list_namespaces=lambda **kw: {"Namespaces": [
        {"Id": i, "Name": n, "Type": "DNS_PRIVATE", "ResourceOwner": owner,
         "Properties": {"DnsProperties": {"HostedZoneId": z}}} for i, n, z, owner in nss]})
    r53 = FakeClient(get_hosted_zone=lambda Id: {"VPCs": [{"VPCId": x, "VPCRegion": "us-east-1"} for x in zones[Id]]})
    return sd, r53


def test_private_dns_namespace_is_the_one_whose_zone_has_the_vpc():
    from terrafound.resolve import UNRESOLVED

    sd, r53 = namespaces(("ns-a", "internal.example.com", "Z1", "111122223333"),
                         ("ns-b", "internal.example.com", "Z2", "111122223333"),
                         ("ns-c", "internal.example.com", "Z3", "444455556666"),
                         zones={"Z1": ["vpc-1"], "Z2": ["vpc-2"], "Z3": ["vpc-1"]})
    a = fake_aws({("servicediscovery", "us-east-1"): sd, ("route53", "us-east-1"): r53})
    r = place(a, "aws_service_discovery_private_dns_namespace", {"name": "internal.example.com", "vpc": "vpc-1"})
    assert (r.status, r.id) == (RESOLVED, "ns-a:vpc-1")
    assert sd.calls[0][1]["Filters"] == [{"Name": "TYPE", "Values": ["DNS_PRIVATE"], "Condition": "EQ"}]
    assert place(a, "aws_service_discovery_private_dns_namespace",
                 {"name": "internal.example.com", "vpc": "vpc-3"}).status == UNRESOLVED
    r = place(a, "aws_service_discovery_private_dns_namespace", {"name": "internal.example.com"}, {"vpc": True})
    assert (r.status, r.note) == (UNRESOLVED, "waiting on unknown values: vpc")
