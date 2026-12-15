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
