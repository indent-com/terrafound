"""Import IDs derivable from a resource's own known attribute values.

Each rule takes a `V` (attribute view) and a `Ctx` and returns the import ID, or None when
the attributes it needs are not known yet. Rules work on planned config values (`after`) and
on full attribute sets from an old state file alike.
"""

from __future__ import annotations

import string
from dataclasses import dataclass
from typing import Callable


@dataclass
class Ctx:
    account_id: str | None
    partition: str = "aws"
    region: str | None = None


class V:
    def __init__(self, values: dict, unknown: dict | None = None):
        self.values = values or {}
        self.unknown = unknown or {}

    def __getitem__(self, k: str) -> object:
        if self.unknown.get(k) is True:
            return None
        v = self.values.get(k)
        if v in ("", [], {}):
            return None
        return v

    def get(self, k: str, default: object = None) -> object:
        v = self[k]
        return default if v is None else v


Rule = Callable[[V, Ctx], "str | None"]


def attr(name: str) -> Rule:
    return lambda v, c: _s(v[name])


def fmt(template: str) -> Rule:
    fields = [f for _, f, _, _ in string.Formatter().parse(template) if f]

    def rule(v: V, c: Ctx) -> str | None:
        vals = {}
        for f in fields:
            if f in ("account_id", "partition", "region"):
                x = getattr(c, f) if v[f] is None else v[f]
            else:
                x = v[f]
            if x is None:
                return None
            vals[f] = x
        return template.format(**vals)

    return rule


def _s(x: object) -> str | None:
    return x if isinstance(x, str) and x else None


def first(*rules: Rule) -> Rule:
    def rule(v: V, c: Ctx) -> str | None:
        for r in rules:
            x = r(v, c)
            if x:
                return x
        return None

    return rule


def iam_policy_arn(v: V, c: Ctx) -> str | None:
    if v["arn"]:
        return v["arn"]
    name, path = v["name"], v.get("path", "/")
    if not name or not c.account_id:
        return None
    return f"arn:{c.partition}:iam::{c.account_id}:policy{path}{name}"


def oidc_provider_arn(v: V, c: Ctx) -> str | None:
    if v["arn"]:
        return v["arn"]
    url = v["url"]
    if not url or not c.account_id:
        return None
    host = url.removeprefix("https://")
    return f"arn:{c.partition}:iam::{c.account_id}:oidc-provider/{host}"


def sns_topic_arn(v: V, c: Ctx) -> str | None:
    if v["arn"]:
        return v["arn"]
    name = v["name"]
    if not name or not c.account_id or not c.region:
        return None
    return f"arn:{c.partition}:sns:{c.region}:{c.account_id}:{name}"


def event_rule_id(v: V, c: Ctx) -> str | None:
    name = v["name"]
    if not name:
        return None
    bus = v["event_bus_name"]
    return name if not bus or bus == "default" else f"{bus}/{name}"


def event_target_id(v: V, c: Ctx) -> str | None:
    rule, tid = v["rule"], v["target_id"]
    if not rule or not tid:
        return None
    bus = v["event_bus_name"] or "default"
    return f"{bus}/{rule}/{tid}"


def s3_bucket_sub(v: V, c: Ctx) -> str | None:
    b = v["bucket"]
    if not b:
        return None
    owner = v["expected_bucket_owner"]
    return f"{b},{owner}" if owner else b


def s3_bucket_acl(v: V, c: Ctx) -> str | None:
    b = v["bucket"]
    if not b:
        return None
    parts = [b]
    if v["expected_bucket_owner"]:
        parts.append(v["expected_bucket_owner"])
    if v["acl"]:
        parts.append(v["acl"])
    return ",".join(parts)


def route53_record(v: V, c: Ctx) -> str | None:
    zone, name, typ = v["zone_id"], v["name"], v["type"]
    if not zone or not name or not typ:
        return None
    rid = f"{zone}_{name}_{typ}"
    if v["set_identifier"]:
        rid += f"_{v['set_identifier']}"
    return rid


def sg_rule(v: V, c: Ctx) -> str | None:
    sg, typ, proto = v["security_group_id"], v["type"], v["protocol"]
    frm, to = v.values.get("from_port"), v.values.get("to_port")
    if not sg or not typ or proto is None or frm is None or to is None:
        return None
    sources = []
    for k in ("cidr_blocks", "ipv6_cidr_blocks", "prefix_list_ids"):
        sources += list(v.values.get(k) or [])
    if v["source_security_group_id"]:
        sources.append(v["source_security_group_id"])
    if v.values.get("self"):
        sources.append("self")
    if not sources:
        return None
    return f"{sg}_{typ}_{proto}_{frm}_{to}_" + "_".join(sources)


def route_id(v: V, c: Ctx) -> str | None:
    rt = v["route_table_id"]
    dest = v["destination_cidr_block"] or v["destination_ipv6_cidr_block"] or v["destination_prefix_list_id"]
    return f"{rt}_{dest}" if rt and dest else None


def rta_id(v: V, c: Ctx) -> str | None:
    rt = v["route_table_id"]
    target = v["subnet_id"] or v["gateway_id"]
    return f"{target}/{rt}" if rt and target else None


def lambda_permission(v: V, c: Ctx) -> str | None:
    fn, sid = v["function_name"], v["statement_id"]
    if not fn or not sid:
        return None
    q = v["qualifier"]
    return f"{fn}:{q}/{sid}" if q else f"{fn}/{sid}"


def secret_version(v: V, c: Ctx) -> str | None:
    sid, ver = v["secret_id"], v["version_id"]
    return f"{sid}|{ver}" if sid and ver else None


def autoscaling_policy(v: V, c: Ctx) -> str | None:
    # The importer splits on "/" (v5 into two parts at the first one, v6 into exactly two), so a name
    # that holds one can't be imported either way.
    asg, name = v["autoscaling_group_name"], v["name"]
    if not isinstance(asg, str) or not isinstance(name, str) or "/" in asg or "/" in name:
        return None
    return f"{asg}/{name}"


def glue_catalog_database(v: V, c: Ctx) -> str | None:
    # catalog_id defaults to the account ID; the plan has it unknown when the config omits it.
    catalog, name = v["catalog_id"] or c.account_id, v["name"]
    return f"{catalog}:{name}" if catalog and name else None


def glue_catalog_table(v: V, c: Ctx) -> str | None:
    catalog, db, name = v["catalog_id"] or c.account_id, v["database_name"], v["name"]
    return f"{catalog}:{db}:{name}" if catalog and db and name else None


def ecs_service(v: V, c: Ctx) -> str | None:
    # The importer splits `cluster-name/service-name` on "/", so a cluster ARN has to become its name.
    cluster, name = v["cluster"], v["name"]
    if not isinstance(cluster, str) or not name:
        return None
    return f"{cluster.rsplit('/', 1)[-1] if cluster.startswith('arn:') else cluster}/{name}"


def budgets(v: V, c: Ctx) -> str | None:
    name = v["name"]
    acct = v["account_id"] or c.account_id
    return f"{acct}:{name}" if name and acct else None


RULES: dict[str, Rule] = {
    # IAM
    "aws_iam_role": attr("name"),
    "aws_iam_user": attr("name"),
    "aws_iam_group": attr("name"),
    "aws_iam_instance_profile": attr("name"),
    "aws_iam_policy": iam_policy_arn,
    "aws_iam_role_policy": fmt("{role}:{name}"),
    "aws_iam_user_policy": fmt("{user}:{name}"),
    "aws_iam_group_policy": fmt("{group}:{name}"),
    "aws_iam_role_policy_attachment": fmt("{role}/{policy_arn}"),
    "aws_iam_user_policy_attachment": fmt("{user}/{policy_arn}"),
    "aws_iam_group_policy_attachment": fmt("{group}/{policy_arn}"),
    "aws_iam_openid_connect_provider": oidc_provider_arn,
    "aws_iam_service_linked_role": attr("arn"),
    "aws_iam_user_group_membership": None,  # type: ignore[dict-item]
    "aws_iam_account_alias": attr("account_alias"),
    "aws_iam_account_password_policy": lambda v, c: "iam-account-password-policy",
    # S3
    "aws_s3_bucket": attr("bucket"),
    "aws_s3_bucket_policy": attr("bucket"),
    "aws_s3_bucket_versioning": s3_bucket_sub,
    "aws_s3_bucket_server_side_encryption_configuration": s3_bucket_sub,
    "aws_s3_bucket_public_access_block": attr("bucket"),
    "aws_s3_bucket_ownership_controls": attr("bucket"),
    "aws_s3_bucket_lifecycle_configuration": s3_bucket_sub,
    "aws_s3_bucket_logging": s3_bucket_sub,
    "aws_s3_bucket_cors_configuration": s3_bucket_sub,
    "aws_s3_bucket_website_configuration": s3_bucket_sub,
    "aws_s3_bucket_accelerate_configuration": s3_bucket_sub,
    "aws_s3_bucket_request_payment_configuration": s3_bucket_sub,
    "aws_s3_bucket_object_lock_configuration": s3_bucket_sub,
    "aws_s3_bucket_replication_configuration": attr("bucket"),
    "aws_s3_bucket_notification": attr("bucket"),
    "aws_s3_bucket_acl": s3_bucket_acl,
    "aws_s3_bucket_intelligent_tiering_configuration": fmt("{bucket}:{name}"),
    "aws_s3_bucket_metric": fmt("{bucket}:{name}"),
    "aws_s3_bucket_analytics_configuration": fmt("{bucket}:{name}"),
    "aws_s3_bucket_inventory": fmt("{bucket}:{name}"),
    "aws_s3_object": fmt("{bucket}/{key}"),
    "aws_s3_account_public_access_block": lambda v, c: v["account_id"] or c.account_id,
    # Messaging, logs, params, secrets
    "aws_sqs_queue": attr("url"),
    "aws_sns_topic": sns_topic_arn,
    "aws_sns_topic_policy": lambda v, c: v["arn"],
    "aws_cloudwatch_log_group": attr("name"),
    "aws_cloudwatch_log_subscription_filter": fmt("{log_group_name}|{name}"),
    "aws_cloudwatch_log_metric_filter": fmt("{log_group_name}:{name}"),
    "aws_cloudwatch_metric_alarm": attr("alarm_name"),
    "aws_cloudwatch_composite_alarm": attr("alarm_name"),
    "aws_cloudwatch_dashboard": attr("dashboard_name"),
    "aws_cloudwatch_event_rule": event_rule_id,
    "aws_cloudwatch_event_target": event_target_id,
    "aws_cloudwatch_event_bus": attr("name"),
    "aws_ssm_parameter": attr("name"),
    "aws_secretsmanager_secret_version": secret_version,
    "aws_secretsmanager_secret_policy": attr("secret_arn"),
    "aws_kms_alias": attr("name"),
    # Compute / containers
    "aws_ecr_repository": attr("name"),
    "aws_ecr_lifecycle_policy": attr("repository"),
    "aws_ecr_repository_policy": attr("repository"),
    "aws_eks_cluster": attr("name"),
    "aws_eks_node_group": fmt("{cluster_name}:{node_group_name}"),
    "aws_eks_addon": fmt("{cluster_name}:{addon_name}"),
    "aws_eks_access_entry": fmt("{cluster_name}:{principal_arn}"),
    "aws_eks_access_policy_association": fmt("{cluster_name}#{principal_arn}#{policy_arn}"),
    "aws_eks_fargate_profile": fmt("{cluster_name}:{fargate_profile_name}"),
    "aws_ecs_cluster": attr("name"),
    "aws_autoscaling_policy": autoscaling_policy,
    "aws_ecs_cluster_capacity_providers": attr("cluster_name"),
    "aws_ecs_capacity_provider": first(attr("arn"),
                                       fmt("arn:{partition}:ecs:{region}:{account_id}:capacity-provider/{name}")),
    "aws_ecs_account_setting_default": attr("name"),
    "aws_autoscaling_group": attr("name"),
    "aws_ec2_instance_state": attr("instance_id"),
    "aws_ecs_service": ecs_service,
    # Known in old state files only; a plan leaves it unknown, so the AWS lookup picks the revision.
    "aws_ecs_task_definition": attr("arn"),
    "aws_lambda_function": attr("function_name"),
    "aws_lambda_permission": lambda_permission,
    "aws_lambda_alias": fmt("{function_name}/{name}"),
    "aws_launch_template": attr("id"),
    # Networking with deterministic IDs
    "aws_route53_record": route53_record,
    "aws_route": route_id,
    "aws_route_table_association": rta_id,
    "aws_security_group_rule": sg_rule,
    "aws_main_route_table_association": None,  # type: ignore[dict-item]
    "aws_route53_vpc_association_authorization": fmt("{zone_id}:{vpc_id}"),
    "aws_lb_listener_certificate": fmt("{listener_arn}_{certificate_arn}"),
    # RAM
    "aws_ram_principal_association": fmt("{resource_share_arn},{principal}"),
    "aws_ram_resource_association": fmt("{resource_share_arn},{resource_arn}"),
    # Databases / caches
    "aws_db_subnet_group": attr("name"),
    "aws_db_parameter_group": attr("name"),
    "aws_db_option_group": attr("name"),
    "aws_db_instance": attr("identifier"),
    "aws_rds_cluster": attr("cluster_identifier"),
    "aws_rds_cluster_instance": attr("identifier"),
    "aws_rds_cluster_parameter_group": attr("name"),
    "aws_elasticache_subnet_group": attr("name"),
    "aws_elasticache_parameter_group": attr("name"),
    "aws_elasticache_replication_group": attr("replication_group_id"),
    "aws_elasticache_cluster": attr("cluster_id"),
    "aws_elasticache_serverless_cache": attr("name"),
    "aws_dynamodb_table": attr("name"),
    "aws_athena_workgroup": attr("name"),
    "aws_athena_database": attr("name"),
    "aws_glue_catalog_database": glue_catalog_database,
    "aws_glue_catalog_table": glue_catalog_table,
    # SES
    "aws_ses_domain_dkim": attr("domain"),
    "aws_sesv2_email_identity": attr("email_identity"),
    "aws_sesv2_email_identity_mail_from_attributes": attr("email_identity"),
    # CloudFront
    "aws_cloudfront_function": attr("name"),
    # The state `id` of these is only part of the import ID. It's known in an old state file, not in a plan.
    "aws_wafv2_ip_set": fmt("{id}/{name}/{scope}"),
    "aws_wafv2_web_acl": fmt("{id}/{name}/{scope}"),
    "aws_service_discovery_private_dns_namespace": fmt("{id}:{vpc}"),
    # Misc
    "aws_backup_vault": attr("name"),
    "aws_accessanalyzer_analyzer": attr("analyzer_name"),
    "aws_ce_cost_allocation_tag": attr("tag_key"),
    "aws_budgets_budget": budgets,
    "aws_cloudtrail": attr("name"),
    "aws_sfn_state_machine": attr("arn"),
    "aws_api_gateway_rest_api": attr("id"),
    # Datadog: the import ID for these is the metric name
    "datadog_logs_metric": attr("name"),
    "datadog_spans_metric": attr("name"),
    "datadog_metric_metadata": attr("metric"),
    # Tailscale: a service's name (`svc:...`) is its ID; a logstream configuration's ID is its log type
    "tailscale_service": attr("name"),
    "tailscale_logstream_configuration": attr("log_type"),
}
RULES = {k: v for k, v in RULES.items() if v is not None}

# Types whose state `id` (what `Refreshing state... [id=...]` prints) is NOT a valid import ID.
# For these, log-harvested IDs are ignored and the rule above is used instead.
STATE_ID_NOT_IMPORTABLE = {
    "aws_iam_role_policy_attachment",
    "aws_iam_user_policy_attachment",
    "aws_iam_group_policy_attachment",
    "aws_iam_policy_attachment",
    "aws_security_group_rule",
    "aws_route",
    "aws_route_table_association",
    "aws_lambda_permission",
    "aws_cloudwatch_log_subscription_filter",
    "aws_cloudwatch_event_target",
    "aws_backup_selection",
    "aws_eks_pod_identity_association",
    "aws_acm_certificate_validation",
    "aws_s3_bucket_acl",
    "aws_secretsmanager_secret_version",
    "aws_autoscaling_policy",  # the state ID is the policy name; the import ID is <asg name>/<policy name>
    "aws_wafv2_ip_set",
    "aws_wafv2_web_acl",
    "aws_service_discovery_private_dns_namespace",
    "aws_ecs_service",  # state id is the service ARN; import takes cluster-name/service-name
    "aws_ecs_task_definition",  # the state ID is the family; the import ID is a revision ARN
    "random_password",
    "random_string",
    "tls_private_key",
    "null_resource",
    "terraform_data",
    "time_sleep",
    "vercel_project_domain",
    "vercel_project_environment_variable",
}

# Resources with no remote object. Planning to create them is harmless.
NO_REMOTE_OBJECT_SAFE = {
    "aws_acm_certificate_validation",
    "time_sleep",
    "null_resource",  # flagged separately when it has provisioners
}

# Local-only resources whose value can be recovered from consumers (see secrets.py).
RECOVERABLE_LOCAL = {"random_password", "random_string", "random_id", "random_uuid", "random_integer", "random_pet"}

# Types whose import ID is the secret value itself.
SECRET_ID_TYPES = {"random_password", "random_string"}


def shown_id(type_: str, rid: str | None) -> str | None:
    """The import ID as it may appear in logs, reports and command lines."""
    if rid is None or type_ not in SECRET_ID_TYPES:
        return rid
    return f"<redacted, {len(rid)} characters>"


# Resources that cannot be imported at all, so applying creates a new one. Most are local-only;
# tailscale_aws_external_id is minted by the Tailscale API, which has no way to read one back.
UNRECOVERABLE = {"tls_private_key", "tls_self_signed_cert", "tls_cert_request", "tls_locally_signed_cert",
                 "tailscale_aws_external_id"}


def rule_id(type_: str, values: dict, unknown: dict | None, ctx: Ctx) -> str | None:
    r = RULES.get(type_)
    if not r:
        return None
    try:
        return r(V(values, unknown), ctx)
    except (KeyError, TypeError):
        return None
