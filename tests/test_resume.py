import json

from terrafound.cli import _patch_from_plan, _remember_local_values
from terrafound.tf import Terraform


def tf_with_state(tmp_path, resources):
    tf = Terraform(root=tmp_path, workdir=tmp_path / "out", binary="python3")
    tf.state_path.write_text(json.dumps({"version": 4, "serial": 1, "lineage": "x", "resources": resources}))
    return tf


def res(type_, name, attrs):
    return {"mode": "managed", "type": type_, "name": name, "instances": [{"attributes": attrs}]}


def test_recovered_values_are_remembered_across_runs(tmp_path):
    tf = tf_with_state(tmp_path, [res("random_password", "db", {"result": "S3cretPw"}), res("random_id", "k", {"b64_url": "y"})])
    first = _remember_local_values(tf, tf.workdir, {"random_password.db": ("S3cretPw", "recovered from aws_ssm_parameter.db.value")},
                                   {"random_password.db": "S3cretPw", "random_id.k": "y"},
                                   {"random_password.db": "consumer-probe", "random_id.k": "ids:ids.txt:1"})
    assert first["random_id.k"][1] == "from ids:ids.txt:1"
    again = _remember_local_values(tf, tf.workdir, {}, {}, {})
    assert again["random_password.db"][0] and "earlier run" in again["random_password.db"][1]
    assert again["random_id.k"][0]
    assert "S3cretPw" not in (tf.workdir / "local_values.json").read_text()


def test_final_plan_patch_covers_every_update(tmp_path):
    tf = tf_with_state(tmp_path, [res("aws_instance", "bastion", {"user_data_replace_on_change": None,
                                                                  "tags": {"Name": "b"},
                                                                  "tags_all": {"Name": "b", "env": "prod"}})])
    plan = {"resource_changes": [{
        "address": "aws_instance.bastion", "mode": "managed", "type": "aws_instance",
        "change": {"actions": ["update"],
                   "after": {"user_data_replace_on_change": True, "tags": {"Name": "b", "env": "prod"},
                             "tags_all": {"Name": "b", "env": "prod"}},
                   "after_unknown": {}}}]}
    assert _patch_from_plan(tf, plan) == 2
    attrs = tf.read_state()["resources"][0]["instances"][0]["attributes"]
    assert attrs["user_data_replace_on_change"] is True and attrs["tags"] == {"Name": "b", "env": "prod"}
    assert tf.state_edits["aws_instance.bastion"] == {"user_data_replace_on_change", "tags"}


def test_records_in_the_old_address_format_still_match(tmp_path):
    tf = Terraform(root=tmp_path, workdir=tmp_path / "out", binary="python3")
    tf.state_path.write_text(json.dumps({"version": 4, "serial": 1, "lineage": "x", "resources": [
        {"mode": "managed", "type": "random_id", "name": "k", "instances": [{"index_key": "café", "attributes": {}}]}]}))
    (tf.workdir / "local_values.json").write_text(json.dumps({'random_id.k["caf\\u00e9"]': "from ids:ids.txt:1"}))
    got = _remember_local_values(tf, tf.workdir, {}, {}, {})
    assert got['random_id.k["café"]'][0]
