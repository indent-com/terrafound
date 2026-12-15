from terrafound.addr import parse as P
from terrafound.plan import Pending
from terrafound.stateonly import respell, same_object

CLUSTER_ARN = "arn:aws:ecs:us-east-1:111122223333:cluster/main"
TD_ARN = "arn:aws:ecs:us-east-1:111122223333:task-definition/web:7"


class FakeTf:
    def __init__(self, resources: list[dict]):
        self.state = {"version": 4, "serial": 1, "resources": resources}
        self.state_edits: dict[str, set[str]] = {}
        self.written = None

    def read_state(self) -> dict:
        return self.state

    def write_state(self, state: dict) -> None:
        self.written = state


def service(attrs: dict, identity: dict | None = None) -> FakeTf:
    inst = {"attributes": attrs} | ({"identity": identity} if identity else {})
    return FakeTf([{"mode": "managed", "type": "aws_ecs_service", "name": "web", "instances": [inst]}])


def pending(after: dict, unknown: dict | None = None) -> Pending:
    return Pending("aws_ecs_service.web", P("aws_ecs_service.web"), "aws_ecs_service",
                   "registry.terraform.io/hashicorp/aws", after, unknown or {}, None, None)


def test_same_object():
    assert same_object(CLUSTER_ARN, "main") and same_object("main", CLUSTER_ARN)
    assert same_object("web:7", TD_ARN)
    assert not same_object("web:6", TD_ARN)
    assert not same_object(CLUSTER_ARN, "other")
    assert not same_object("main", "main") and not same_object(None, "main")
    assert not same_object(CLUSTER_ARN, "arn:aws:ecs:us-east-1:111122223333:cluster/other")


def test_import_artifacts_take_the_config_form_in_attributes_and_identity():
    # What import writes: the cluster ARN (and in identity), and family:revision.
    tf = service({"name": "web", "cluster": CLUSTER_ARN, "task_definition": "web:7"},
                 {"cluster": CLUSTER_ARN, "name": "web", "region": "us-east-1"})
    p = pending({"name": "web", "cluster": "main", "task_definition": TD_ARN})
    assert respell(tf, {p.address: p}, {p.address}) == 2
    inst = tf.written["resources"][0]["instances"][0]
    assert inst["attributes"]["cluster"] == "main" and inst["attributes"]["task_definition"] == TD_ARN
    assert inst["identity"] == {"cluster": "main", "name": "web", "region": "us-east-1"}
    assert tf.state_edits == {p.address: {"cluster", "task_definition"}}


def test_real_changes_and_unknown_values_are_left_alone():
    tf = service({"name": "web", "cluster": CLUSTER_ARN, "task_definition": "web:6"})
    p = pending({"name": "web", "cluster": None, "task_definition": TD_ARN}, {"cluster": True})
    assert respell(tf, {p.address: p}, {p.address}) == 0
    assert tf.written is None


def test_resume_respells_a_replace_but_sets_no_state_only_argument():
    from terrafound.cli import _patch_from_plan

    tf = service({"name": "web", "cluster": CLUSTER_ARN, "wait_for_steady_state": False},
                 {"cluster": CLUSTER_ARN, "name": "web"})
    plan = {"resource_changes": [{
        "address": "aws_ecs_service.web", "mode": "managed", "type": "aws_ecs_service",
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"actions": ["delete", "create"], "after": {"name": "web", "cluster": "main",
                                                              "wait_for_steady_state": True}, "after_unknown": {}}}]}
    assert _patch_from_plan(tf, plan) == 1
    attrs = tf.written["resources"][0]["instances"][0]["attributes"]
    assert attrs["cluster"] == "main" and attrs["wait_for_steady_state"] is False


TG = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/http-20210705232622897600000006/abc"
RULE = "aws_lb_listener_rule.blue"


def imported_rule(tg=TG, weight=1, enabled=False, target_group_arn=TG) -> FakeTf:
    # What provider 5.100 writes on import for a single-target forward action.
    action = {"type": "forward", "order": 1, "target_group_arn": target_group_arn, "redirect": [],
              "forward": [{"target_group": [{"arn": tg, "weight": weight}],
                           "stickiness": [{"enabled": enabled, "duration": 0}]}]}
    return FakeTf([{"mode": "managed", "type": "aws_lb_listener_rule", "name": "blue",
                    "instances": [{"attributes": {"arn": "arn:rule/blue", "action": [action]}}]}])


def rule_pending(action: dict, unknown: dict | None = None) -> Pending:
    return Pending(RULE, P(RULE), "aws_lb_listener_rule", "registry.terraform.io/hashicorp/aws",
                   {"action": [action]}, {"action": [unknown or {}]}, None, None)


def test_single_target_forward_is_written_as_target_group_arn():
    tf = imported_rule()
    p = rule_pending({"type": "forward", "target_group_arn": TG, "forward": []})
    assert respell(tf, {p.address: p}, {p.address}) == 1
    action = tf.written["resources"][0]["instances"][0]["attributes"]["action"][0]
    assert action["forward"] == [] and action["target_group_arn"] == TG
    assert tf.state_edits == {RULE: {"action.forward"}}


def test_forward_is_kept_when_the_config_or_live_rule_needs_it():
    action = {"type": "forward", "target_group_arn": TG, "forward": []}
    cases = [
        (imported_rule(), {"type": "forward", "target_group_arn": None, "forward": [
            {"target_group": [{"arn": TG, "weight": 1}], "stickiness": []}]}),  # the config uses forward
        (imported_rule(enabled=True), action),  # target_group_arn can't express stickiness
        (imported_rule(weight=0), action),
        (imported_rule(tg="arn:other", target_group_arn="arn:other"), action),  # a real change
    ]
    for tf, want in cases:
        p = rule_pending(want)
        assert respell(tf, {p.address: p}, {p.address}) == 0
        assert tf.written is None


def test_unknown_target_group_is_left_alone():
    tf = imported_rule()
    p = rule_pending({"type": "forward", "target_group_arn": None, "forward": []}, {"target_group_arn": True})
    assert respell(tf, {p.address: p}, {p.address}) == 0
