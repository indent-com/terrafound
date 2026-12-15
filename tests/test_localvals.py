import base64
import urllib.parse

from terrafound.addr import parse
from terrafound.localvals import _sentinel, _to_import_id, scan
from terrafound.plan import Pending


def pending(address, type_, after):
    return Pending(address=address, addr=parse(address), type=type_, provider="registry.terraform.io/hashicorp/random",
                   after=after, after_unknown={}, config=None, region=None)


def change(address, before, after, type_="aws_ssm_parameter"):
    return {"address": address, "type": type_, "change": {"actions": ["update"], "before": before, "after": after}}


def test_scan_reads_value_at_sentinel_position():
    plan = {"resource_changes": [
        change("aws_ssm_parameter.api",
               {"value": "https://svc:REAL%21pw@api.internal/v1"},
               {"value": "https://svc:SENTINEL@api.internal/v1"}),
    ]}
    assert scan(plan, {"pw": "SENTINEL"}) == {"pw": {"REAL%21pw": {"aws_ssm_parameter.api.value"}}}


def test_scan_nested_paths_and_multiple_consumers():
    plan = {"resource_changes": [
        change("aws_ecs_task_definition.app",
               {"env": [{"name": "A", "value": "x"}, {"name": "KEY", "value": "live-key"}]},
               {"env": [{"name": "A", "value": "x"}, {"name": "KEY", "value": "SENT"}]}),
        change("aws_ssm_parameter.k", {"value": "live-key"}, {"value": "SENT"}),
    ]}
    assert scan(plan, {"k": "SENT"}) == {
        "k": {"live-key": {"aws_ecs_task_definition.app.env.1.value", "aws_ssm_parameter.k.value"}}
    }


def test_scan_skips_mismatched_prefix_random_resources_and_creates():
    plan = {"resource_changes": [
        change("aws_ssm_parameter.a", {"value": "other:live"}, {"value": "prefix:SENT"}),
        change("random_password.p", {"result": "live"}, {"result": "SENT"}, type_="random_password"),
        {"address": "aws_ssm_parameter.new", "type": "aws_ssm_parameter",
         "change": {"actions": ["create"], "before": None, "after": {"value": "SENT"}}},
    ]}
    assert scan(plan, {"k": "SENT"}) == {}


def test_scan_ignores_sentinel_appearing_twice():
    plan = {"resource_changes": [change("aws_ssm_parameter.a", {"value": "a-b"}, {"value": "SENT-SENT"})]}
    assert scan(plan, {"k": "SENT"}) == {}


def test_password_sentinel_and_urlencoded_value():
    p = pending("random_password.api", "random_password", {"length": 24})
    pr = _sentinel(p, 0)
    assert len(pr.sentinel) == 24 and pr.sentinel.startswith("TFND000")
    live = "ab!c#d%e-f_gh12345678901"
    assert _to_import_id(pr, "raw", live) == live
    assert _to_import_id(pr, "raw", urllib.parse.quote(live, safe="")) == live
    assert _to_import_id(pr, "raw", "too-short") is None


def test_short_password_has_no_sentinel():
    assert _sentinel(pending("random_password.p", "random_password", {"length": 8}), 0) is None


def test_random_id_forms_round_trip():
    p = pending("random_id.seal", "random_id", {"byte_length": 32})
    pr = _sentinel(p, 3)
    assert set(pr.forms) == {"b64_url", "b64_std", "hex", "dec"}
    raw = bytes(range(200, 232))
    want = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    assert _to_import_id(pr, "b64_url", want) == want
    assert _to_import_id(pr, "b64_std", base64.b64encode(raw).decode()) == want
    assert _to_import_id(pr, "hex", raw.hex()) == want
    assert _to_import_id(pr, "dec", str(int.from_bytes(raw, "big"))) == want


def test_random_id_sentinel_forms_decode_to_sentinel():
    pr = _sentinel(pending("random_id.seal", "random_id", {"byte_length": 16}), 1)
    for form, s in pr.forms.items():
        assert _to_import_id(pr, form, s) == pr.sentinel


def test_random_id_rejects_wrong_length_and_garbage():
    pr = _sentinel(pending("random_id.seal", "random_id", {"byte_length": 32}), 0)
    assert _to_import_id(pr, "hex", "abcd") is None
    assert _to_import_id(pr, "hex", "zz" * 32) is None
    assert _to_import_id(pr, "b64_std", "!!!") is None
    assert _to_import_id(pr, "dec", str(2 ** 300)) is None


def test_is_sentinel_recognizes_every_probe_form():
    from terrafound.localvals import is_sentinel

    pw = _sentinel(pending("random_password.a", "random_password", {"length": 24}), 2)
    rid = _sentinel(pending("random_id.b", "random_id", {"byte_length": 16}), 3)
    uid = _sentinel(pending("random_uuid.c", "random_uuid", {}), 4)
    assert is_sentinel("random_password", {"result": pw.sentinel})
    assert is_sentinel("random_id", {"b64_url": rid.sentinel, "id": rid.sentinel})
    assert is_sentinel("random_uuid", {"result": uid.sentinel, "id": uid.sentinel})
    assert not is_sentinel("random_password", {"result": "hunter2hunter2hunter2"})
    assert not is_sentinel("random_id", {"b64_url": base64.urlsafe_b64encode(b"x" * 16).decode().rstrip("=")})
    assert not is_sentinel("aws_ssm_parameter", {"value": "TFND"})


def test_leftover_sentinels_are_dropped(tmp_path):
    import json

    from terrafound.localvals import drop_leftover_sentinels
    from terrafound.tf import Terraform

    tf = Terraform(root=tmp_path, workdir=tmp_path / "out", binary="python3")
    pw = _sentinel(pending("random_password.a", "random_password", {"length": 24}), 0)
    state = {"version": 4, "serial": 1, "lineage": "x", "resources": [
        {"mode": "managed", "type": "random_password", "name": "a", "instances": [{"attributes": {"result": pw.sentinel}}]},
        {"mode": "managed", "type": "random_password", "name": "b", "instances": [{"attributes": {"result": "realvalue"}}]},
    ]}
    tf.state_path.write_text(json.dumps(state))
    assert drop_leftover_sentinels(tf) == {"random_password.a"}
    assert tf.state_addresses() == {"random_password.b"}


def test_short_random_id_probes_are_unique():
    probes = [_sentinel(pending(f"random_id.k{i}", "random_id", {"byte_length": 6}), i) for i in range(300)]
    forms = [pr.forms[f] for pr in probes for f in ("b64_url", "hex", "dec")]
    assert len(set(forms)) == len(forms)
    for pr in probes[:3]:
        for form, s in pr.forms.items():
            assert _to_import_id(pr, form, s) == pr.sentinel


def test_random_id_below_six_bytes_has_no_probe():
    assert _sentinel(pending("random_id.k", "random_id", {"byte_length": 5}), 0) is None
def test_set_element_is_matched_by_its_other_values_not_its_position():
    before = {"env": [{"name": "A", "value": "x"}, {"name": "KEY", "value": "live-key"}]}
    after = {"env": [{"name": "KEY", "value": "SENT"}, {"name": "A", "value": "x"}]}
    plan = {"resource_changes": [change("aws_ecs_task_definition.app", before, after)]}
    assert scan(plan, {"k": "SENT"}) == {"k": {"live-key": {"aws_ecs_task_definition.app.env.0.value"}}}


def test_single_changed_string_in_a_set_is_recovered():
    plan = {"resource_changes": [change("aws_x.a", {"args": ["--a", "--pw=live"]}, {"args": ["--pw=SENT", "--a"]})]}
    assert scan(plan, {"k": "SENT"}) == {"k": {"live": {"aws_x.a.args.0"}}}


def test_two_changed_elements_that_cant_be_told_apart_are_reported():
    plan = {"resource_changes": [change("aws_x.a", {"args": ["one", "two"]}, {"args": ["S1", "S2"]})]}
    unaligned = {}
    assert scan(plan, {"a": "S1", "b": "S2"}, unaligned) == {}
    assert unaligned == {"a": {"aws_x.a.args.0"}, "b": {"aws_x.a.args.1"}}


def test_several_probed_strings_pair_up_by_their_surrounding_text():
    plan = {"resource_changes": [change("aws_cf.d", {"aliases": ["example.com", "www.example.com"]},
                                        {"aliases": ["SENT", "www.SENT"]})]}
    assert scan(plan, {"k": "SENT"}) == {"k": {"example.com": {"aws_cf.d.aliases.0", "aws_cf.d.aliases.1"}}}


def test_drift_in_a_sibling_value_doesnt_block_pairing():
    plan = {"resource_changes": [change("aws_x.a", {"c": [{"image": "v1", "env": "live"}]},
                                        {"c": [{"image": "v2", "env": "SENT"}]})]}
    assert scan(plan, {"k": "SENT"}) == {"k": {"live": {"aws_x.a.c.0.env"}}}


def test_a_new_element_never_takes_an_existing_elements_value():
    plan = {"resource_changes": [change("aws_x.a", {"r": [{"name": "A", "v": "1"}]},
                                        {"r": [{"name": "A", "v": "S1"}, {"name": "B", "v": "S2"}]})]}
    unaligned = {}
    assert scan(plan, {"a": "S1", "b": "S2"}, unaligned) == {"a": {"1": {"aws_x.a.r.0.v"}}}
    assert unaligned == {"b": {"aws_x.a.r.1.v"}}

    plan = {"resource_changes": [change("aws_x.a", {"args": ["--a=1"]}, {"args": ["--a=S1", "--a=S2"]})]}
    unaligned = {}
    assert scan(plan, {"a": "S1", "b": "S2"}, unaligned) == {}
    assert unaligned == {"a": {"aws_x.a.args.0"}, "b": {"aws_x.a.args.1"}}


def test_drift_fallback_is_off_when_an_element_is_added():
    plan = {"resource_changes": [change("aws_x.a", {"r": [{"name": "A", "v": "1"}]},
                                        {"r": [{"name": "A2", "v": "x"}, {"name": "B", "v": "S2"}]})]}
    unaligned = {}
    assert scan(plan, {"b": "S2"}, unaligned) == {}
    assert unaligned == {"b": {"aws_x.a.r.1.v"}}
