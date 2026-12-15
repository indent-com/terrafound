from types import SimpleNamespace

from botocore.exceptions import ClientError

from terrafound.addr import parse
from terrafound.aws import Aws, l_iam_policy_prefix, l_s3_bucket_prefix
from terrafound.plan import Pending, PlanIndex
from terrafound.resolve import AMBIGUOUS, LOOKUP_ERROR, NEEDS_CONFIRMATION, RESOLVED, UNRESOLVED, resolve
from terrafound.rules import V

HEX = "0123456789abcdef0123456789"  # 26 characters, like the suffix Terraform generates
ARN = "arn:aws:iam::111122223333:policy/"


class FakeAws:
    """The real `Aws.lookup` dispatch over fake S3 and IAM calls."""

    lookup = Aws.lookup
    default_region = "us-east-1"

    def __init__(self, buckets=(), bucket_tags=None, locations=None, policies=(), policy_tags=None,
                 new_api=True, tagging_error=None, pages=None, tags=None):
        self.pages, self.tags = pages or {}, tags or {}  # op -> fn(kw) -> list; ARN or name -> tags
        self.buckets, self.bucket_tags, self.locations = list(buckets), bucket_tags or {}, locations or {}
        self.policies, self.policy_tags = list(policies), policy_tags or {}
        self.tagging_error = tagging_error
        self.calls = []
        members = {"MaxBuckets": None, "Prefix": None, "BucketRegion": None} if new_api else None
        shape = SimpleNamespace(members=members) if members else None
        self.meta = SimpleNamespace(service_model=SimpleNamespace(
            operation_model=lambda op: SimpleNamespace(input_shape=shape)))

    def client(self, service, region=None):
        return self

    def identity(self):
        return "111122223333", "aws"

    def paginate(self, service, region, op, key, **kw):
        self.calls.append((op, kw))
        if op == "list_buckets":
            return [b for b in self.buckets if b["Name"].startswith(kw.get("Prefix", ""))]
        if op == "list_policies":
            return [x for x in self.policies if x["Path"].startswith(kw["PathPrefix"])]
        if op == "list_policy_tags":
            return [{"Key": k, "Value": val} for k, val in self.policy_tags.get(kw["PolicyArn"], {}).items()]
        if op == "list_role_tags":
            return _tag_list(self.tags.get(kw["RoleName"], {}))
        if op in self.pages:
            return self.pages[op](kw)
        raise AssertionError(op)

    def list_tags_for_resource(self, ResourceName):
        self.calls.append(("list_tags_for_resource", ResourceName))
        return {"TagList": _tag_list(self.tags.get(ResourceName, {}))}

    def describe_tags(self, ResourceArns):
        self.calls.append(("describe_tags", ResourceArns))
        return {"TagDescriptions": [{"ResourceArn": a, "Tags": _tag_list(self.tags.get(a, {}))} for a in ResourceArns]}

    def get_bucket_location(self, Bucket):
        self.calls.append(("get_bucket_location", Bucket))
        return {"LocationConstraint": self.locations.get(Bucket)}

    def get_bucket_tagging(self, Bucket):
        if self.tagging_error:
            raise ClientError({"Error": {"Code": self.tagging_error, "Message": "denied"}}, "GetBucketTagging")
        if Bucket not in self.bucket_tags:
            raise ClientError({"Error": {"Code": "NoSuchTagSet", "Message": "no tags"}}, "GetBucketTagging")
        return {"TagSet": [{"Key": k, "Value": val} for k, val in self.bucket_tags[Bucket].items()]}


def _tag_list(tags):
    return [{"Key": k, "Value": val} for k, val in tags.items()]


def bucket(name, region="us-east-1"):
    return {"Name": name, "BucketRegion": region}


def policy(name, path="/"):
    return {"PolicyName": name, "Path": path, "Arn": f"{ARN.rstrip('/')}{path}{name}"}


def pending(type_, after, unknown):
    address = f"{type_}.this"
    return Pending(address=address, addr=parse(address), type=type_, provider="registry.terraform.io/hashicorp/aws",
                   after=after, after_unknown=unknown, config=None, region="us-east-1")


def prefixed_bucket(**after):
    return pending("aws_s3_bucket", {"bucket_prefix": "logs-", **after}, {"bucket": True, "id": True, "arn": True})


def prefixed_policy(**after):
    return pending("aws_iam_policy", {"name_prefix": "app-", "path": "/", **after},
                   {"name": True, "id": True, "arn": True})


def one(p, aws):
    return resolve([p], PlanIndex(raw={}), {}, ("111122223333", "aws"), aws=aws)[0]


TAGS = {"env": "prod", "Name": "logs"}


def test_bucket_prefix_with_matching_tags_resolves():
    aws = FakeAws([bucket("logs-" + HEX), bucket("logs-archive")], bucket_tags={"logs-" + HEX: {**TAGS, "extra": "x"}})
    r = one(prefixed_bucket(tags=TAGS, tags_all=TAGS), aws)
    assert (r.status, r.id) == (RESOLVED, "logs-" + HEX)
    assert r.note == "matched on bucket_prefix logs- and tags Name=logs, env=prod"
    assert ("list_buckets", {"Prefix": "logs-", "MaxBuckets": 10000}) in aws.calls


def test_bucket_prefix_alone_is_weak():
    r = one(prefixed_bucket(), FakeAws([bucket("logs-" + HEX)]))
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, ["logs-" + HEX])
    assert r.note == "matched on bucket_prefix logs- only (no known tags)"


def test_bucket_whose_tags_differ_is_weak():
    aws = FakeAws([bucket("logs-" + HEX)], bucket_tags={"logs-" + HEX: {"env": "staging", "Name": "logs"}})
    r = one(prefixed_bucket(tags_all=TAGS), aws)
    assert r.status == NEEDS_CONFIRMATION
    assert r.note == "matched on bucket_prefix logs- only (its tags differ from the configured tags)"


def test_bucket_tag_match_with_unknown_tag_values_is_weak():
    p = prefixed_bucket(tags={"env": "prod"})
    p.after_unknown["tags"] = {"owner": True}
    p.after_unknown["tags_all"] = True
    r = one(p, FakeAws([bucket("logs-" + HEX)], bucket_tags={"logs-" + HEX: {"env": "prod", "owner": "x"}}))
    assert r.status == NEEDS_CONFIRMATION and "(some tag values unknown)" in r.note


def test_two_bucket_prefix_matches_are_ambiguous():
    other = "logs-" + HEX[::-1]
    aws = FakeAws([bucket("logs-" + HEX), bucket(other)], bucket_tags={"logs-" + HEX: TAGS, other: TAGS})
    r = one(prefixed_bucket(tags_all=TAGS), aws)
    assert r.status == AMBIGUOUS and r.candidates == sorted(["logs-" + HEX, other])
    assert one(prefixed_bucket(), FakeAws([bucket("logs-" + HEX), bucket(other)])).status == AMBIGUOUS


def test_tags_pick_between_two_bucket_prefix_matches():
    other = "logs-" + HEX[::-1]
    aws = FakeAws([bucket("logs-" + HEX), bucket(other)], bucket_tags={"logs-" + HEX: TAGS})
    r = one(prefixed_bucket(tags=TAGS, tags_all=TAGS), aws)
    assert (r.status, r.id) == (RESOLVED, "logs-" + HEX)


def test_near_miss_bucket_names_dont_match():
    names = ["logs-" + HEX[:-1], "logs-" + HEX + "0", "logs-" + HEX.upper(), "logs-" + HEX[:-1] + "g",
             "app-logs-" + HEX, "logs" + HEX]
    aws = FakeAws([bucket(n) for n in names] + [bucket("logs-" + HEX, "eu-west-1")])
    r = one(prefixed_bucket(), aws)
    assert r.status == UNRESOLVED


def test_old_botocore_lists_every_bucket_and_asks_for_its_region():
    # botocore 1.34 has no Prefix parameter on ListBuckets and no BucketRegion in its result.
    here, eu, west = "logs-" + HEX, "logs-" + HEX[::-1], "logs-" + HEX[1:] + "0"
    buckets = [{"Name": n} for n in (here, eu, west, "unrelated")]
    aws = FakeAws(buckets, locations={here: None, eu: "EU", west: "us-west-2"}, new_api=False)
    r = one(prefixed_bucket(), aws)
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, [here])
    assert ("list_buckets", {}) in aws.calls
    assert ("get_bucket_location", "unrelated") not in aws.calls


def test_account_regional_bucket_namespace_adds_the_suffix():
    regional = f"logs-{HEX}-111122223333-us-east-1-an"
    r = one(prefixed_bucket(bucket_namespace="account-regional"), FakeAws([bucket("logs-" + HEX), bucket(regional)]))
    assert r.candidates == [regional]


def test_named_bucket_is_left_to_the_rule():
    aws = FakeAws([bucket("logs-" + HEX)])
    r = one(pending("aws_s3_bucket", {"bucket": "logs"}, {"bucket_prefix": True}), aws)
    assert (r.status, r.id, r.source) == (RESOLVED, "logs", "rule")
    assert l_s3_bucket_prefix(aws, V({"bucket": "logs", "bucket_prefix": "logs-"}), "us-east-1", None, None) == []
    assert aws.calls == []


def test_bucket_tagging_errors_are_reported():
    r = one(prefixed_bucket(tags=TAGS), FakeAws([bucket("logs-" + HEX)], tagging_error="InternalError"))
    assert r.status == LOOKUP_ERROR and "InternalError on GetBucketTagging" in r.note


def test_bucket_whose_tags_are_denied_stays_a_prefix_only_candidate():
    # An SCP or bucket policy can deny GetBucketTagging on one bucket; that bucket counts as untagged.
    r = one(prefixed_bucket(tags=TAGS), FakeAws([bucket("logs-" + HEX)], tagging_error="AccessDenied"))
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, ["logs-" + HEX])
    assert r.note == "matched on bucket_prefix logs- only (its tags differ from the configured tags)"


def test_bucket_whose_location_is_denied_or_gone_is_skipped():
    here, denied, gone = "logs-" + HEX, "logs-" + HEX[::-1], "logs-" + HEX[1:] + "0"
    aws = FakeAws([{"Name": n} for n in (here, denied, gone)], new_api=False)
    errors = {denied: "AccessDenied", gone: "NoSuchBucket"}

    def location(Bucket):
        if Bucket in errors:
            raise ClientError({"Error": {"Code": errors[Bucket], "Message": "x"}}, "GetBucketLocation")
        return {"LocationConstraint": None}

    aws.get_bucket_location = location
    r = one(prefixed_bucket(), aws)
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, [here])


def test_default_tags_alone_narrow_but_stay_weak():
    # tags_all holds only the provider's default_tags, which another stack with this prefix also carries.
    aws = FakeAws([bucket("logs-" + HEX), bucket("logs-" + HEX[::-1])], bucket_tags={"logs-" + HEX: TAGS})
    r = one(prefixed_bucket(tags_all=TAGS), aws)
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, ["logs-" + HEX])
    assert r.note == ("matched on bucket_prefix logs- and default tags Name=logs, env=prod only "
                      "(the resource sets no tags of its own)")
    aws = FakeAws(policies=[policy("app-" + HEX)], policy_tags={ARN + "app-" + HEX: TAGS})
    assert one(prefixed_policy(tags_all=TAGS), aws).status == NEEDS_CONFIRMATION


def test_policy_prefix_with_matching_tags_resolves_to_its_arn():
    aws = FakeAws(policies=[policy("app-" + HEX), policy("app-reader")], policy_tags={ARN + "app-" + HEX: TAGS})
    r = one(prefixed_policy(tags={"Name": "logs"}, tags_all=TAGS), aws)
    assert (r.status, r.id) == (RESOLVED, ARN + "app-" + HEX)
    assert r.note == "matched on name_prefix app- and tags Name=logs, env=prod"
    assert ("list_policies", {"Scope": "Local", "PathPrefix": "/"}) in aws.calls


def test_policy_prefix_alone_is_weak():
    r = one(prefixed_policy(), FakeAws(policies=[policy("app-" + HEX)]))
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, [ARN + "app-" + HEX])
    assert r.note == "matched on name_prefix app- only (no known tags)"


def test_two_policy_prefix_matches_are_ambiguous():
    r = one(prefixed_policy(), FakeAws(policies=[policy("app-" + HEX), policy("app-" + HEX[::-1])]))
    assert r.status == AMBIGUOUS and len(r.candidates) == 2


def test_near_miss_policy_names_and_paths_dont_match():
    aws = FakeAws(policies=[policy("app-" + HEX[:-1]), policy("app-" + HEX + "a"), policy("app-" + HEX, "/team/")])
    assert one(prefixed_policy(), aws).status == UNRESOLVED
    r = one(prefixed_policy(path="/team/"), aws)
    assert r.candidates == [ARN + "team/app-" + HEX]
    assert "name_prefix app- and path /team/" in r.note


def test_named_policy_is_left_to_the_rule():
    aws = FakeAws(policies=[policy("app-" + HEX)])
    r = one(pending("aws_iam_policy", {"name": "app", "path": "/"}, {"name_prefix": True}), aws)
    assert (r.status, r.id, r.source) == (RESOLVED, ARN + "app", "rule")
    assert l_iam_policy_prefix(aws, V({"name": "app", "name_prefix": "app-"}), "us-east-1", None, None) == []
    assert l_iam_policy_prefix(aws, V({"name_prefix": "app-"}, {"path": True}), "us-east-1", None, None) == []
    assert aws.calls == []


# Names from the staging rebuild that found these gaps: v5 of the provider made the suffix from a
# timestamp and a counter, which is still 26 hex digits.
OLD = "20210621085413793200000003"
SN = "arn:aws:rds:us-east-1:111122223333:subgrp:"


def subnet_group(name, subnets=("subnet-a", "subnet-b")):
    return {"DBSubnetGroupName": name, "DBSubnetGroupArn": SN + name,
            "Subnets": [{"SubnetIdentifier": s} for s in subnets]}


def lister(items):
    return lambda kw: list(items)


def prefixed(type_, prefix, **after):
    return pending(type_, {"name_prefix": prefix, **after}, {"name": True, "id": True, "arn": True})


def test_db_subnet_group_prefix_with_tags_resolves_to_its_name():
    mine, other = "staging-core-" + OLD, "staging-core-" + HEX
    aws = FakeAws(pages={"describe_db_subnet_groups": lister([subnet_group(mine), subnet_group(other),
                                                              subnet_group("staging-core-db")])},
                  tags={SN + mine: TAGS, SN + other: {"env": "dev"}})
    r = one(prefixed("aws_db_subnet_group", "staging-core-", tags=TAGS, tags_all=TAGS), aws)
    assert (r.status, r.id) == (RESOLVED, mine)
    assert r.note == "matched on name_prefix staging-core- and tags Name=logs, env=prod"


def test_db_subnet_group_subnets_narrow_but_dont_make_it_strong():
    mine, other = "staging-core-" + OLD, "staging-core-" + HEX
    groups = [subnet_group(mine), subnet_group(other, ("subnet-c",))]
    aws = FakeAws(pages={"describe_db_subnet_groups": lister(groups)})
    r = one(prefixed("aws_db_subnet_group", "staging-core-", subnet_ids=["subnet-b", "subnet-a"]), aws)
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, [mine])
    assert r.note == "matched on name_prefix staging-core- and subnet IDs only (no known tags)"
    # Subnets that match no group are skipped rather than ruling every group out.
    r = one(prefixed("aws_db_subnet_group", "staging-core-", subnet_ids=["subnet-z"]), aws)
    assert r.status == AMBIGUOUS and r.candidates == sorted([mine, other])


def test_iam_role_prefix():
    roles = [{"RoleName": "staging-core-webserver-" + OLD, "Path": "/"},
             {"RoleName": "staging-core-webserver-" + HEX, "Path": "/"},
             {"RoleName": "staging-core-webserver-" + OLD, "Path": "/svc/"},
             {"RoleName": "staging-core-webserver", "Path": "/"}]
    aws = FakeAws(pages={"list_roles": lambda kw: [x for x in roles if x["Path"].startswith(kw["PathPrefix"])]},
                  tags={"staging-core-webserver-" + OLD: TAGS})
    r = one(prefixed("aws_iam_role", "staging-core-webserver-", path="/", tags=TAGS), aws)
    assert (r.status, r.id) == (RESOLVED, "staging-core-webserver-" + OLD)
    r = one(prefixed("aws_iam_role", "staging-core-webserver-", path="/svc/"), aws)
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, ["staging-core-webserver-" + OLD])
    assert r.note == "matched on name_prefix staging-core-webserver- and path /svc/ only (no known tags)"


def test_named_role_is_left_to_the_rule():
    aws = FakeAws()
    r = one(pending("aws_iam_role", {"name": "web"}, {"name_prefix": True}), aws)
    assert (r.status, r.id, r.source) == (RESOLVED, "web", "rule")
    assert aws.calls == []


def lt(name, id_, tags=None):
    return {"LaunchTemplateName": name, "LaunchTemplateId": id_, "Tags": _tag_list(tags or {})}


def test_launch_template_prefix_resolves_to_its_id():
    prefix = "staging-blue-core-webserver-"
    lts = [lt(prefix + OLD, "lt-0blue", TAGS), lt(prefix + HEX, "lt-0old"), lt(prefix + "x", "lt-0x", TAGS)]
    aws = FakeAws(pages={"describe_launch_templates": lister(lts)})
    r = one(prefixed("aws_launch_template", prefix, tags=TAGS), aws)
    assert (r.status, r.id) == (RESOLVED, "lt-0blue")
    assert ("describe_launch_templates", {"Filters": [{"Name": "launch-template-name", "Values": [prefix + "*"]}]}) \
        in aws.calls


def test_launch_template_name_is_unique_in_a_region():
    aws = FakeAws(pages={"describe_launch_templates": lambda kw: [lt("web", "lt-0web")]
                         if kw.get("LaunchTemplateNames") == ["web"] else []})
    r = one(pending("aws_launch_template", {"name": "web"}, {"id": True, "name_prefix": True}), aws)
    assert (r.status, r.id, r.note) == (RESOLVED, "lt-0web", "matched on launch template name")


def test_missing_launch_template_falls_back_to_tags():
    def missing(kw):
        raise ClientError({"Error": {"Code": "InvalidLaunchTemplateName.NotFoundException", "Message": "x"}},
                          "DescribeLaunchTemplates")

    aws = FakeAws(pages={"describe_launch_templates": missing})
    aws.by_tags = lambda type_, v, region: ["lt-0tagged"]
    r = one(pending("aws_launch_template", {"name": "web", "tags_all": TAGS}, {"id": True}), aws)
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, ["lt-0tagged"])


def asg(name, lt_id="lt-0blue", tags=None):
    return {"AutoScalingGroupName": name, "LaunchTemplate": {"LaunchTemplateId": lt_id},
            "Tags": [{"Key": k, "Value": val, "PropagateAtLaunch": True} for k, val in (tags or {}).items()]}


def test_asg_prefix_matches_on_its_tag_blocks():
    prefix = "staging-blue-core-webserver-"
    groups = [asg(prefix + OLD, tags={"Colour": "blue", "env": "staging"}),
              asg(prefix + HEX, tags={"Colour": "green", "env": "staging"})]
    aws = FakeAws(pages={"describe_auto_scaling_groups": lister(groups)})
    tag = [{"key": "Colour", "value": "blue", "propagate_at_launch": True},
           {"key": "env", "value": "staging", "propagate_at_launch": True}]
    r = one(prefixed("aws_autoscaling_group", prefix, tag=tag), aws)
    assert (r.status, r.id) == (RESOLVED, prefix + OLD)
    assert r.note == "matched on name_prefix staging-blue-core-webserver- and tags Colour=blue, env=staging"
    # A tag whose value is unknown leaves the match weak.
    p = prefixed("aws_autoscaling_group", prefix, tag=[tag[0], {"key": "env", "value": None}])
    p.after_unknown["tag"] = [{}, {"value": True}]
    r = one(p, aws)
    assert r.status == NEEDS_CONFIRMATION and r.candidates == [prefix + OLD]


def test_asg_launch_template_narrows():
    prefix = "staging-blue-core-webserver-"
    groups = [asg(prefix + OLD, "lt-0blue"), asg(prefix + HEX, "lt-0green")]
    aws = FakeAws(pages={"describe_auto_scaling_groups": lister(groups)})
    r = one(prefixed("aws_autoscaling_group", prefix, launch_template=[{"id": "lt-0green", "version": "$Latest"}]), aws)
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, [prefix + HEX])
    assert r.note == f"matched on name_prefix {prefix} and launch template lt-0green only (no known tags)"


TG = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/"


def tg(name, port=80, protocol="HTTP", vpc="vpc-1"):
    return {"TargetGroupName": name, "TargetGroupArn": f"{TG}{name}/{abs(hash((name, port))) % 10**8}",
            "Port": port, "Protocol": protocol, "VpcId": vpc, "TargetType": "instance"}


def test_target_group_prefix_narrows_on_vpc_port_and_protocol():
    mine = tg("http-" + OLD)
    groups = [mine, tg("http-" + HEX, port=8080), tg("http-" + HEX[::-1], vpc="vpc-2"),
              tg("https-" + OLD, 443, "HTTPS"), tg("http-app")]
    aws = FakeAws(pages={"describe_target_groups": lister(groups)})
    r = one(prefixed("aws_lb_target_group", "http-", port=80, protocol="HTTP", vpc_id="vpc-1"), aws)
    assert (r.status, r.candidates) == (NEEDS_CONFIRMATION, [mine["TargetGroupArn"]])
    assert r.note == "matched on name_prefix http-, VPC ID, port 80 and protocol HTTP only (no known tags)"


def test_target_group_prefix_with_tags_resolves():
    blue, green = tg("http-" + OLD), tg("http-" + HEX)
    aws = FakeAws(pages={"describe_target_groups": lister([blue, green])},
                  tags={blue["TargetGroupArn"]: {**TAGS, "Colour": "blue"}, green["TargetGroupArn"]: TAGS})
    r = one(prefixed("aws_lb_target_group", "http-", port=80, tags={"Colour": "blue"},
                     tags_all={**TAGS, "Colour": "blue"}), aws)
    assert (r.status, r.id) == (RESOLVED, blue["TargetGroupArn"])
    # The default tags alone fit both.
    r = one(prefixed("aws_lb_target_group", "http-", port=80, tags_all=TAGS), aws)
    assert r.status == AMBIGUOUS and len(r.candidates) == 2


def test_target_group_that_differs_in_a_forcenew_argument_is_not_a_candidate():
    aws = FakeAws(pages={"describe_target_groups": lister([tg("http-" + OLD, port=8080)])})
    aws.by_tags = lambda type_, v, region: []
    r = one(prefixed("aws_lb_target_group", "http-", port=80), aws)
    assert r.status == UNRESOLVED
