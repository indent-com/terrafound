"""Arguments that exist only in Terraform state and never reach the cloud API.

`import` can't read them back, so it leaves the provider default (usually null), and the next
plan shows an in-place update that changes nothing real. Setting them in state to the configured
value is exactly what a first apply would do, without the noise in the review.
"""

from __future__ import annotations

from .plan import Pending
from .tf import Terraform, state_instances

STATE_ONLY: dict[str, list[str]] = {
    "aws_s3_bucket": ["force_destroy"],
    "aws_iam_role": ["force_detach_policies"],
    "aws_iam_user": ["force_destroy"],
    "aws_iam_group_membership": [],
    "aws_secretsmanager_secret": ["recovery_window_in_days", "force_overwrite_replica_secret"],
    "aws_kms_key": ["deletion_window_in_days", "bypass_policy_lockout_safety_check"],
    "aws_kms_replica_key": ["deletion_window_in_days", "bypass_policy_lockout_safety_check"],
    "aws_rds_cluster": ["skip_final_snapshot", "final_snapshot_identifier", "apply_immediately",
                        "allow_major_version_upgrade", "delete_automated_backups"],
    "aws_rds_cluster_instance": ["apply_immediately"],
    "aws_db_instance": ["skip_final_snapshot", "final_snapshot_identifier", "apply_immediately",
                        "allow_major_version_upgrade", "delete_automated_backups"],
    "aws_elasticache_replication_group": ["apply_immediately", "final_snapshot_identifier"],
    "aws_elasticache_cluster": ["apply_immediately", "final_snapshot_identifier"],
    "aws_ecr_repository": ["force_delete"],
    "aws_cloudwatch_log_group": ["skip_destroy"],
    "aws_ssm_parameter": ["overwrite"],
    "aws_sqs_queue": [],
    "aws_eks_cluster": ["access_config.bootstrap_cluster_creator_admin_permissions"],
    "aws_eks_addon": ["resolve_conflicts_on_create", "resolve_conflicts_on_update", "preserve"],
    "aws_acm_certificate": ["early_renewal_duration"],
    "aws_cloudfront_distribution": ["retain_on_delete", "wait_for_deployment"],
    "aws_cloudfront_function": ["publish"],
    "aws_instance": ["user_data_replace_on_change"],
    "aws_lambda_function": ["publish", "skip_destroy", "replace_security_groups_on_destroy"],
    "aws_backup_vault": ["force_destroy"],
    "aws_route53_zone": ["force_destroy"],
    "aws_vpc_endpoint": ["auto_accept"],
    "aws_ecs_service": ["wait_for_steady_state", "force_new_deployment"],
    "aws_eip": ["associate_with_private_ip"],
    "aws_nat_gateway": [],
    "aws_security_group": ["revoke_rules_on_delete"],
    "aws_iam_policy_attachment": [],
}
STATE_ONLY = {k: v for k, v in STATE_ONLY.items() if v}
COMMON = ["timeouts"]


def _patch_nested(attrs: dict, p: Pending, block: str, key: str) -> int:
    """`block.key` for a nested block, which state and plans hold as a list of objects."""
    have, want = attrs.get(block), p.after.get(block)
    unknown = p.after_unknown.get(block)
    if not isinstance(have, list) or not isinstance(want, list) or len(have) != len(want) or unknown is True:
        return 0
    n = 0
    for i, (h, w) in enumerate(zip(have, want)):
        u = unknown[i] if isinstance(unknown, list) and i < len(unknown) else {}
        if isinstance(h, dict) and isinstance(w, dict) and key in w and not (isinstance(u, dict) and u.get(key)) \
                and h.get(key) != w[key]:
            h[key] = w[key]
            n += 1
    return n


def _tags_only_differ_in_state(attrs: dict, p: Pending) -> bool:
    """Import splits live tags into `tags` minus the provider's default_tags. When the config repeats
    a default tag key in `tags`, the plan shows an update to `tags` that sends nothing to the API.
    That is only true when the live `tags_all` already equals the planned one."""
    want, planned_all = p.after.get("tags"), p.after.get("tags_all")
    if p.after_unknown.get("tags") or p.after_unknown.get("tags_all"):
        return False
    return (isinstance(want, dict) and isinstance(planned_all, dict) and attrs.get("tags_all") == planned_all
            and (attrs.get("tags") or {}) != want)


# Arguments that import writes in a different form from the config (an ARN where the config passes a
# name, or the reverse). The provider keeps whichever form state has, so a forced-new one plans a replace
# of an object that didn't change. Both forms name the same object, so state takes the config's.
SAME_OBJECT: dict[str, list[str]] = {
    "aws_ecs_service": ["cluster", "task_definition"],
}


def same_object(have: object, want: object) -> bool:
    """True when `have` and `want` differ only in form: one is an ARN whose resource part ends in
    `/<the other>` (`...:cluster/main` and `main`, `...:task-definition/app:7` and `app:7`)."""
    if not isinstance(have, str) or not isinstance(want, str) or not have or not want or have == want:
        return False
    for arn, short in ((have, want), (want, have)):
        if arn.startswith("arn:") and not short.startswith("arn:") and arn.split(":", 5)[-1].endswith("/" + short):
            return True
    return False


# Listener rules whose forward action the provider can hold as `target_group_arn` or as a `forward`
# block. Import writes both (flattenForwardActionBoth). A refresh keeps the form state has, and with a
# non-empty `forward` in state it writes only `forward`, so a config that sets `target_group_arn` plans
# `target_group_arn: "" -> <arn>` on every run. An empty `forward` in state makes refresh write
# `target_group_arn` instead.
FORWARD_FORM = {"aws_lb_listener_rule", "aws_alb_listener_rule"}


def _unknown_in(u: object) -> bool:
    return u is True or (isinstance(u, dict) and any(map(_unknown_in, u.values()))) or (
        isinstance(u, list) and any(map(_unknown_in, u)))


def _forward_as_target_group_arn(attrs: dict, p: Pending) -> int:
    """Empty `forward` in state for each action the config writes as `target_group_arn` alone, when the
    live forward is what that config creates: that one target group, at the default weight, with
    stickiness off. Returns how many actions changed."""
    have, want = attrs.get("action"), p.after.get("action")
    unknown = p.after_unknown.get("action")
    if not isinstance(have, list) or not isinstance(want, list) or len(have) != len(want) or unknown is True:
        return 0
    n = 0
    for i, (h, w) in enumerate(zip(have, want)):
        u = unknown[i] if isinstance(unknown, list) and i < len(unknown) and isinstance(unknown[i], dict) else {}
        if not isinstance(h, dict) or not isinstance(w, dict) or w.get("type") != "forward" or h.get("type") != "forward":
            continue
        arn = w.get("target_group_arn")
        if not isinstance(arn, str) or not arn or w.get("forward") or _unknown_in(u):
            continue
        fwd = h.get("forward")
        if not isinstance(fwd, list) or len(fwd) != 1 or not isinstance(fwd[0], dict) or h.get("target_group_arn") != arn:
            continue
        tgs, sticky = fwd[0].get("target_group") or [], fwd[0].get("stickiness") or []
        if len(tgs) != 1 or tgs[0].get("arn") != arn or tgs[0].get("weight") not in (1, None):
            continue
        if any(isinstance(x, dict) and x.get("enabled") for x in sticky):
            continue
        h["forward"] = []
        n += 1
    return n


def respell(tf: Terraform, pendings: dict[str, Pending], addresses: set[str]) -> int:
    """Write SAME_OBJECT arguments in the config's form, in `attributes` and in `identity`. The provider
    recomputes identity from the attributes on refresh, so changing only one fails the next plan with
    "Unexpected Identity Change"."""
    st = tf.read_state()
    if not st:
        return 0
    insts = state_instances(st)
    changed = 0
    for a in addresses:
        p = pendings.get(a)
        if not p or a not in insts or (p.type not in SAME_OBJECT and p.type not in FORWARD_FORM):
            continue
        inst = insts[a][1]
        attrs = inst.setdefault("attributes", {})
        if p.type in FORWARD_FORM:
            n = _forward_as_target_group_arn(attrs, p)
            if n:
                tf.state_edits.setdefault(a, set()).add("action.forward")
                changed += n
            continue
        ident = inst.get("identity")
        for k in SAME_OBJECT[p.type]:
            want = p.after.get(k)
            if p.after_unknown.get(k) is True or not same_object(attrs.get(k), want):
                continue
            if isinstance(ident, dict) and ident.get(k) == attrs.get(k):
                ident[k] = want
            attrs[k] = want
            tf.state_edits.setdefault(a, set()).add(k)
            changed += 1
    if changed:
        tf.write_state(st)
    return changed


def patch(tf: Terraform, pendings: dict[str, Pending], addresses: set[str]) -> int:
    st = tf.read_state()
    if not st:
        return 0
    insts = state_instances(st)
    changed = 0
    for a in addresses:
        p = pendings.get(a)
        if not p or a not in insts:
            continue
        attrs = insts[a][1].setdefault("attributes", {})
        for k in STATE_ONLY.get(p.type, []) + COMMON:
            if "." in k:
                n = _patch_nested(attrs, p, *k.split(".", 1))
                if n:
                    tf.state_edits.setdefault(a, set()).add(k)
                changed += n
                continue
            if k in p.after and not p.after_unknown.get(k) and attrs.get(k) != p.after[k]:
                attrs[k] = p.after[k]
                tf.state_edits.setdefault(a, set()).add(k)
                changed += 1
        if _tags_only_differ_in_state(attrs, p):
            attrs["tags"] = p.after["tags"]
            tf.state_edits.setdefault(a, set()).add("tags")
            changed += 1
    if changed:
        tf.write_state(st)
    return changed + respell(tf, pendings, addresses)
