import pytest

from terrafound.rules import RULES, STATE_ID_NOT_IMPORTABLE, Ctx, rule_id

CTX = Ctx(account_id="111122223333", partition="aws", region="us-east-1")


@pytest.mark.parametrize(
    "type_,values,want",
    [
        ("aws_iam_role", {"name": "app"}, "app"),
        ("aws_iam_role_policy", {"role": "app", "name": "inline"}, "app:inline"),
        ("aws_iam_role_policy_attachment", {"role": "app", "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
         "app/arn:aws:iam::aws:policy/ReadOnlyAccess"),
        ("aws_iam_policy", {"name": "read", "path": "/"}, "arn:aws:iam::111122223333:policy/read"),
        ("aws_iam_policy", {"name": "read", "path": "/team/"}, "arn:aws:iam::111122223333:policy/team/read"),
        ("aws_iam_policy", {"arn": "arn:aws:iam::1:policy/x", "name": "read"}, "arn:aws:iam::1:policy/x"),
        ("aws_iam_openid_connect_provider", {"url": "https://token.actions.githubusercontent.com"},
         "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"),
        ("aws_sns_topic", {"name": "alerts"}, "arn:aws:sns:us-east-1:111122223333:alerts"),
        ("aws_s3_bucket", {"bucket": "logs"}, "logs"),
        ("aws_s3_bucket_versioning", {"bucket": "logs"}, "logs"),
        ("aws_s3_bucket_versioning", {"bucket": "logs", "expected_bucket_owner": "111122223333"}, "logs,111122223333"),
        ("aws_s3_bucket_acl", {"bucket": "logs", "acl": "private"}, "logs,private"),
        ("aws_s3_object", {"bucket": "b", "key": "k/v.txt"}, "b/k/v.txt"),
        ("aws_cloudwatch_event_rule", {"name": "r"}, "r"),
        ("aws_cloudwatch_event_rule", {"name": "r", "event_bus_name": "default"}, "r"),
        ("aws_cloudwatch_event_rule", {"name": "r", "event_bus_name": "bus"}, "bus/r"),
        ("aws_cloudwatch_event_target", {"rule": "r", "target_id": "t"}, "default/r/t"),
        ("aws_route53_record", {"zone_id": "Z1", "name": "a.example.com", "type": "A"}, "Z1_a.example.com_A"),
        ("aws_route53_record", {"zone_id": "Z1", "name": "a", "type": "A", "set_identifier": "w"}, "Z1_a_A_w"),
        ("aws_route", {"route_table_id": "rtb-1", "destination_cidr_block": "0.0.0.0/0"}, "rtb-1_0.0.0.0/0"),
        ("aws_route_table_association", {"route_table_id": "rtb-1", "subnet_id": "subnet-1"}, "subnet-1/rtb-1"),
        ("aws_security_group_rule",
         {"security_group_id": "sg-1", "type": "ingress", "protocol": "tcp", "from_port": 443, "to_port": 443,
          "cidr_blocks": ["10.0.0.0/8", "192.168.0.0/16"]},
         "sg-1_ingress_tcp_443_443_10.0.0.0/8_192.168.0.0/16"),
        ("aws_security_group_rule",
         {"security_group_id": "sg-1", "type": "egress", "protocol": "-1", "from_port": 0, "to_port": 0, "self": True},
         "sg-1_egress_-1_0_0_self"),
        ("aws_lambda_permission", {"function_name": "fn", "statement_id": "s"}, "fn/s"),
        ("aws_lambda_permission", {"function_name": "fn", "statement_id": "s", "qualifier": "live"}, "fn:live/s"),
        ("aws_secretsmanager_secret_version", {"secret_id": "arn:s", "version_id": "v1"}, "arn:s|v1"),
        ("aws_budgets_budget", {"name": "monthly"}, "111122223333:monthly"),
        ("aws_eks_node_group", {"cluster_name": "c", "node_group_name": "ng"}, "c:ng"),
        ("aws_sqs_queue", {"url": "https://sqs.us-east-1.amazonaws.com/1/q"}, "https://sqs.us-east-1.amazonaws.com/1/q"),
        ("aws_iam_account_password_policy", {}, "iam-account-password-policy"),
        ("aws_autoscaling_policy", {"autoscaling_group_name": "web-20210705232622897600000006",
                                    "name": "Maintain CPU at 50%"},
         "web-20210705232622897600000006/Maintain CPU at 50%"),
        ("aws_ecs_cluster_capacity_providers", {"cluster_name": "main"}, "main"),
        ("aws_ecs_capacity_provider", {"name": "asg"}, "arn:aws:ecs:us-east-1:111122223333:capacity-provider/asg"),
        ("aws_ecs_capacity_provider", {"name": "asg", "region": "eu-west-1"},
         "arn:aws:ecs:eu-west-1:111122223333:capacity-provider/asg"),
        ("aws_ecs_capacity_provider", {"name": "asg", "arn": "arn:aws:ecs:us-west-2:1:capacity-provider/asg"},
         "arn:aws:ecs:us-west-2:1:capacity-provider/asg"),
        ("aws_ecs_account_setting_default", {"name": "awsvpcTrunking", "value": "enabled"}, "awsvpcTrunking"),
        ("aws_autoscaling_group", {"name": "web"}, "web"),
        ("aws_ec2_instance_state", {"instance_id": "i-0abc", "state": "running"}, "i-0abc"),
        ("aws_lb_listener_certificate",
         {"listener_arn": "arn:aws:elasticloadbalancing:us-east-1:1:listener/app/lb/1/2",
          "certificate_arn": "arn:aws:acm:us-east-1:1:certificate/c"},
         "arn:aws:elasticloadbalancing:us-east-1:1:listener/app/lb/1/2_arn:aws:acm:us-east-1:1:certificate/c"),
        ("aws_route53_vpc_association_authorization", {"zone_id": "Z1", "vpc_id": "vpc-1"}, "Z1:vpc-1"),
        ("aws_ram_principal_association", {"resource_share_arn": "arn:aws:ram:us-east-1:1:resource-share/s",
                                           "principal": "222233334444"},
         "arn:aws:ram:us-east-1:1:resource-share/s,222233334444"),
        ("aws_ram_resource_association", {"resource_share_arn": "arn:aws:ram:us-east-1:1:resource-share/s",
                                          "resource_arn": "arn:aws:ec2:us-east-1:1:subnet/subnet-1"},
         "arn:aws:ram:us-east-1:1:resource-share/s,arn:aws:ec2:us-east-1:1:subnet/subnet-1"),
        ("aws_athena_workgroup", {"name": "analytics"}, "analytics"),
        ("aws_athena_database", {"name": "logs"}, "logs"),
        ("aws_glue_catalog_database", {"name": "logs"}, "111122223333:logs"),
        ("aws_glue_catalog_database", {"name": "logs", "catalog_id": "444455556666"}, "444455556666:logs"),
        ("aws_glue_catalog_table", {"database_name": "logs", "name": "flows"}, "111122223333:logs:flows"),
        ("aws_ses_domain_dkim", {"domain": "mail.example.com"}, "mail.example.com"),
        ("aws_sesv2_email_identity", {"email_identity": "example.com"}, "example.com"),
        ("aws_sesv2_email_identity_mail_from_attributes", {"email_identity": "example.com"}, "example.com"),
        ("tailscale_service", {"name": "svc:db", "ports": ["tcp:5432"]}, "svc:db"),
        ("tailscale_logstream_configuration", {"log_type": "network", "destination_type": "s3"}, "network"),
        ("aws_ecs_service", {"cluster": "main", "name": "web"}, "main/web"),
        ("aws_ecs_service", {"cluster": "arn:aws:ecs:us-east-1:111122223333:cluster/main", "name": "web"}, "main/web"),
        ("aws_ecs_task_definition", {"id": "app", "arn": "arn:aws:ecs:us-east-1:111122223333:task-definition/app:3"},
         "arn:aws:ecs:us-east-1:111122223333:task-definition/app:3"),
    ],
)
def test_rule(type_, values, want):
    assert rule_id(type_, values, None, CTX) == want


@pytest.mark.parametrize(
    "type_,values,unknown",
    [
        ("aws_iam_role", {"name": None}, {"name": True}),
        ("aws_iam_role", {"name": ""}, None),
        ("aws_iam_role_policy", {"role": "app"}, {"name": True}),
        ("aws_route_table_association", {"subnet_id": "subnet-1"}, {"route_table_id": True}),
        ("aws_security_group_rule", {"security_group_id": "sg-1", "type": "ingress", "protocol": "tcp",
                                     "from_port": 443, "to_port": 443}, None),
        ("aws_sqs_queue", {"name": "q"}, {"url": True}),
        # The group's name comes from name_prefix, so it's known once the group is imported.
        ("aws_autoscaling_policy", {"name": "Maintain CPU at 50%"}, {"autoscaling_group_name": True}),
        # The importer splits the ID on "/".
        ("aws_autoscaling_policy", {"autoscaling_group_name": "web", "name": "scale/out"}, None),
        # A name_prefix leaves the name unknown.
        ("aws_autoscaling_group", {"name_prefix": "web-"}, {"name": True}),
        # The share is not imported yet.
        ("aws_ram_principal_association", {"principal": "222233334444"}, {"resource_share_arn": True}),
        ("aws_glue_catalog_table", {"name": "flows"}, {"database_name": True}),
        ("aws_ecs_service", {"name": "web"}, {"cluster": True}),
        ("aws_ecs_task_definition", {"family": "app"}, {"arn": True}),
    ],
)
def test_rule_needs_known_values(type_, values, unknown):
    assert rule_id(type_, values, unknown, CTX) is None


def test_account_rules_need_an_account():
    assert rule_id("aws_iam_policy", {"name": "read"}, None, Ctx(account_id=None)) is None
    assert rule_id("aws_sns_topic", {"name": "t"}, None, Ctx(account_id="1", region=None)) is None
    assert rule_id("aws_ecs_capacity_provider", {"name": "asg"}, None, Ctx(account_id="1", region=None)) is None
    assert rule_id("aws_glue_catalog_database", {"name": "logs"}, None, Ctx(account_id=None)) is None


def test_glue_catalog_id_unknown_in_the_plan_means_the_account():
    assert rule_id("aws_glue_catalog_database", {"name": "logs", "catalog_id": None}, {"catalog_id": True},
                   CTX) == "111122223333:logs"


def test_unknown_type():
    assert rule_id("google_storage_bucket", {"name": "b"}, None, CTX) is None


def test_every_rule_is_callable_with_empty_values():
    for type_ in RULES:
        rule_id(type_, {}, None, CTX)


def test_synthetic_id_types_have_rules_where_possible():
    for t in ("aws_iam_role_policy_attachment", "aws_security_group_rule", "aws_route", "aws_route_table_association",
              "aws_lambda_permission", "aws_cloudwatch_event_target", "aws_s3_bucket_acl",
              "aws_secretsmanager_secret_version", "aws_wafv2_ip_set", "aws_wafv2_web_acl",
              "aws_service_discovery_private_dns_namespace", "aws_ecs_task_definition"):
        assert t in STATE_ID_NOT_IMPORTABLE
        assert t in RULES


def test_import_ids_from_old_state_that_a_plan_cant_give():
    waf = {"id": "a1b2", "name": "office", "scope": "REGIONAL"}
    assert rule_id("aws_wafv2_ip_set", waf, None, CTX) == "a1b2/office/REGIONAL"
    assert rule_id("aws_wafv2_web_acl", waf, {"id": True}, CTX) is None
    ns = {"id": "ns-1", "vpc": "vpc-1", "name": "internal.example.com"}
    assert rule_id("aws_service_discovery_private_dns_namespace", ns, None, CTX) == "ns-1:vpc-1"


def test_secret_ids_are_redacted():
    from terrafound.resolve import Resolution
    from terrafound.rules import shown_id

    assert shown_id("random_password", "hunter2") == "<redacted, 7 characters>"
    assert shown_id("aws_vpc", "vpc-1") == "vpc-1"
    r = Resolution("random_password.a", "random_password", "resolved", "hunter2", "ids:x")
    assert "hunter2" not in str(r.to_json())


def test_tailscale_external_id_is_unrecoverable():
    from terrafound.addr import parse
    from terrafound.plan import Pending, PlanIndex
    from terrafound.resolve import UNRECOVERABLE_S, resolve

    p = Pending("tailscale_aws_external_id.logs", parse("tailscale_aws_external_id.logs"), "tailscale_aws_external_id",
                "registry.terraform.io/tailscale/tailscale", {}, {}, None, None)
    r = resolve([p], PlanIndex(raw={}), {}, ("111122223333", "aws"))[0]
    assert r.status == UNRECOVERABLE_S
