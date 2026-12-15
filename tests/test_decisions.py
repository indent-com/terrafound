from terrafound.decisions import collect, plan_blocked
from terrafound.tf import parse_json_stream


def rc(address, type_, actions, before=None, after=None, unknown=None):
    return {"address": address, "mode": "managed", "type": type_, "name": address.split(".")[-1].split("[")[0],
            "change": {"actions": actions, "before": before, "after": after or {}, "after_unknown": unknown or {}}}


def cfg(address, type_, expressions=None):
    return {"address": address, "mode": "managed", "type": type_, "name": address.split(".")[-1],
            "expressions": expressions or {}}


def ref(*refs):
    return {"references": list(refs)}


def plan(changes, resources, variables=None):
    return {"resource_changes": changes, "variables": variables or {},
            "configuration": {"root_module": {"resources": resources}}}


def by_kind(ds, kind):
    return {d.address: d for d in ds if d.kind == kind}


def test_unrecoverable_local_lists_replaced_consumers():
    p = plan(
        [rc("tls_private_key.k", "tls_private_key", ["create"]),
         rc("aws_instance.web", "aws_instance", ["delete", "create"], {"user_data": "old"}, {"user_data": "new"})],
        [cfg("tls_private_key.k", "tls_private_key"),
         cfg("aws_instance.web", "aws_instance", {"user_data": ref("tls_private_key.k.public_key_openssh", "tls_private_key.k")})],
    )
    d = by_kind(collect(p, {}, {}, {}), "unrecoverable_local")["tls_private_key.k"]
    assert d.open
    assert d.affected == [{"address": "aws_instance.web", "action": "replace"}]
    assert "`aws_instance.web` is replaced" in d.consequence


def password_plan(source_expr, extra_changes=(), extra_cfg=()):
    return plan(
        [rc("aws_db_instance.db", "aws_db_instance", ["update"], {"password": None}, {"password": "x"}), *extra_changes],
        [cfg("aws_db_instance.db", "aws_db_instance", {"password": source_expr}), *extra_cfg],
    )


def rotation(p, local, variables):
    return by_kind(collect(p, local, variables, {}), "credential_rotation")["aws_db_instance.db"]


def test_password_from_recovered_random_is_safe():
    d = rotation(password_plan(ref("random_password.db.result", "random_password.db")),
                 {"random_password.db": ("pw", "recovered")}, {})
    assert d.detail["classification"] == "safe"
    assert not d.open


def test_password_from_unrecovered_random_rotates():
    p = password_plan(ref("random_password.db.result", "random_password.db"),
                      [rc("random_password.db", "random_password", ["create"])], [cfg("random_password.db", "random_password")])
    ds = collect(p, {"random_password.db": (None, "no consumer")}, {}, {})
    d = by_kind(ds, "credential_rotation")["aws_db_instance.db"]
    assert d.detail["classification"] == "rotates" and d.open
    unrec = by_kind(ds, "unrecovered_value")["random_password.db"]
    assert unrec.affected == [{"address": "aws_db_instance.db", "action": "update"}]


def test_password_from_unrecovered_variable_rotates():
    d = rotation(password_plan(ref("var.db_password")), {}, {"db_password": {"recovered": False}})
    assert d.detail["classification"] == "rotates"


def test_password_from_recovered_variable_is_safe():
    d = rotation(password_plan(ref("var.db_password")), {}, {"db_password": {"recovered": True, "from": []}})
    assert d.detail["classification"] == "safe"


def test_password_from_user_variable_is_unknown_and_open():
    d = rotation(password_plan(ref("var.db_password")), {}, {})
    assert d.detail["classification"] == "unknown" and d.open


def test_non_secret_update_is_not_a_rotation():
    p = plan([rc("aws_s3_bucket.b", "aws_s3_bucket", ["update"], {"force_destroy": None}, {"force_destroy": False})],
             [cfg("aws_s3_bucket.b", "aws_s3_bucket")])
    assert not by_kind(collect(p, {}, {}, {}), "credential_rotation")


def test_unrecovered_variable_lists_consumers_and_placeholder():
    p = plan(
        [rc("aws_ssm_parameter.p", "aws_ssm_parameter", ["update"], {"name": "/a"}, {"name": "/TFNDVAR00env"}),
         rc("module.app.aws_iam_role.r", "aws_iam_role", ["update"], {"name": "a"}, {"name": "b"})],
        [cfg("aws_ssm_parameter.p", "aws_ssm_parameter", {"name": ref("var.env")})],
    )
    p["configuration"]["root_module"]["module_calls"] = {
        "app": {"expressions": {"name": ref("var.env")},
                "module": {"resources": [cfg("aws_iam_role.r", "aws_iam_role", {"name": ref("var.name")})]}}}
    d = by_kind(collect(p, {}, {"env": {"recovered": False}}, {"env": "TFNDVAR00env"}), "unrecovered_value")["var.env"]
    assert d.open
    assert d.detail["placeholder"] == "TFNDVAR00env"
    assert {x["address"] for x in d.affected} == {"aws_ssm_parameter.p", "module.app.aws_iam_role.r"}


def test_plan_blocked_from_json_diagnostic():
    stream = (
        '{"type":"diagnostic","diagnostic":{"severity":"error","summary":"Invalid for_each argument",'
        '"detail":"The \\"for_each\\" set includes values derived from resource attributes...",'
        '"range":{"filename":"main.tf","start":{"line":42}},'
        '"snippet":{"context":"resource \\"aws_ssm_parameter\\" \\"per_vpc\\"",'
        '"values":[{"traversal":"aws_vpc.main.id","statement":"is a string, known only after apply"}]}}}\n'
        '{"type":"diagnostic","diagnostic":{"severity":"error","summary":"Unsupported argument","detail":"x"}}\n'
    )
    ds = plan_blocked(parse_json_stream(stream))
    assert len(ds) == 1
    d = ds[0]
    assert (d.kind, d.address, d.open) == ("plan_blocked", "aws_ssm_parameter.per_vpc", True)
    assert d.detail["depends_on"] == ["aws_vpc.main"]
    assert d.detail["file"] == "main.tf:42"


def test_replace_and_destroy_are_decisions():
    p = plan(
        [dict(rc("aws_eks_cluster.main", "aws_eks_cluster", ["delete", "create"], {}, {}),
              change={"actions": ["delete", "create"], "before": {}, "after": {}, "after_unknown": {},
                      "replace_paths": [["access_config", 0, "bootstrap_cluster_creator_admin_permissions"]]}),
         rc("aws_s3_bucket.old", "aws_s3_bucket", ["delete"], {}, None)],
        [cfg("aws_eks_cluster.main", "aws_eks_cluster")],
    )
    ds = collect(p, {}, {}, {})
    rep = by_kind(ds, "replace")["aws_eks_cluster.main"]
    assert rep.open and rep.detail["replace_paths"] == ["access_config.0.bootstrap_cluster_creator_admin_permissions"]
    assert by_kind(ds, "destroy")["aws_s3_bucket.old"].open


def test_eks_bootstrap_flag_is_set_in_state():
    from terrafound.addr import parse as P
    from terrafound.plan import Pending
    from terrafound.stateonly import _patch_nested

    attrs = {"access_config": [{"authentication_mode": "API", "bootstrap_cluster_creator_admin_permissions": None}]}
    p = Pending("aws_eks_cluster.main", P("aws_eks_cluster.main"), "aws_eks_cluster", "", {
        "access_config": [{"authentication_mode": "API", "bootstrap_cluster_creator_admin_permissions": False}]},
        {"access_config": [{}]}, None, None)
    assert _patch_nested(attrs, p, "access_config", "bootstrap_cluster_creator_admin_permissions") == 1
    assert attrs["access_config"][0]["bootstrap_cluster_creator_admin_permissions"] is False


def test_replace_caused_by_an_unimported_dependency_says_so():
    p = plan(
        [dict(rc("module.network.aws_nat_gateway.nat[0]", "aws_nat_gateway", ["delete", "create"], {}, {}),
              change={"actions": ["delete", "create"], "before": {}, "after": {}, "after_unknown": {},
                      "replace_paths": [["allocation_id"]]}),
         rc("module.network.aws_eip.nat[0]", "aws_eip", ["create"])],
        [],
    )
    p["configuration"]["root_module"]["module_calls"] = {"network": {"module": {"resources": [
        cfg("aws_nat_gateway.nat", "aws_nat_gateway", {"allocation_id": ref("aws_eip.nat[0].id", "aws_eip.nat[0]", "aws_eip.nat")}),
        cfg("aws_eip.nat", "aws_eip"),
    ]}}}
    d = by_kind(collect(p, {}, {}, {}), "replace")["module.network.aws_nat_gateway.nat[0]"]
    assert "`module.network.aws_eip.nat[0]`, not imported yet" in d.consequence
    assert "ignore_changes" not in " ".join(d.options)


def test_safe_wording_says_what_was_and_wasnt_checked():
    d = rotation(password_plan(ref("random_password.db.result", "random_password.db")),
                 {"random_password.db": ("pw", "recovered from aws_ssm_parameter.db.value")}, {})
    assert "recovered from aws_ssm_parameter.db.value" in d.consequence
    assert "can't confirm they match" in d.consequence


def test_outputs_are_compared_with_the_old_state():
    from terrafound.decisions import outputs

    final = {"output_changes": {
        "same": {"after": "a", "after_unknown": False, "after_sensitive": False},
        "moved": {"after": "new", "after_unknown": False, "after_sensitive": False},
        "secret": {"after": "s2", "after_unknown": False, "after_sensitive": True},
        "later": {"after": None, "after_unknown": True, "after_sensitive": False},
        "blank": {"after": "", "after_unknown": False, "after_sensitive": False},
    }}
    old = {"same": {"value": "a", "sensitive": False}, "moved": {"value": "old", "sensitive": False},
           "secret": {"value": "s1", "sensitive": True}, "gone": {"value": 1, "sensitive": False}}
    rows, ds = outputs(final, old)
    assert {r["name"]: r["status"] for r in rows} == {
        "same": "known", "moved": "differs from old state", "secret": "differs from old state",
        "later": "unknown until apply", "blank": "empty", "gone": "removed"}
    by = {d.address: d for d in ds}
    assert set(by) == {"output.moved", "output.secret", "output.gone"}
    assert "`old`" in by["output.moved"].consequence
    assert "s1" not in by["output.secret"].consequence and "s2" not in by["output.secret"].consequence


def test_old_outputs_from_state_and_plan_json(tmp_path):
    import json

    from terrafound.harvest import old_outputs

    (tmp_path / "a.tfstate").write_text(json.dumps({"version": 4, "resources": [], "outputs": {"x": {"value": 1}}}))
    (tmp_path / "b.json").write_text(json.dumps({"prior_state": {"values": {"outputs": {
        "y": {"value": "v", "sensitive": True}}}}}))
    (tmp_path / "c.log").write_text("aws_vpc.main: Refreshing state... [id=vpc-1]\n")
    assert old_outputs([tmp_path / "a.tfstate", tmp_path / "b.json", tmp_path / "c.log"]) == {
        "x": {"value": 1, "sensitive": False}, "y": {"value": "v", "sensitive": True}}
