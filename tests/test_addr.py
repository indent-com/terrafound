import pytest

from terrafound import addr as A


def test_plain_resource():
    a = A.parse("aws_vpc.main")
    assert (a.modules, a.mode, a.type, a.name, a.key) == ((), "managed", "aws_vpc", "main", None)
    assert a.config_key == "aws_vpc.main"
    assert str(a) == "aws_vpc.main"


def test_data_source():
    a = A.parse("data.aws_iam_policy_document.assume")
    assert a.mode == "data"
    assert a.type == "aws_iam_policy_document"
    assert a.config_key == "data.aws_iam_policy_document.assume"
    assert str(a) == "data.aws_iam_policy_document.assume"


@pytest.mark.parametrize("s,key", [("aws_subnet.private[0]", 0), ('aws_subnet.private["a"]', "a")])
def test_instance_keys(s, key):
    a = A.parse(s)
    assert a.key == key
    assert a.config_key == "aws_subnet.private"
    assert str(a) == s


def test_nested_modules_with_keys():
    s = 'module.net["a.b"].module.x[0].aws_subnet.private["us-west-2a"]'
    a = A.parse(s)
    assert [(m.name, m.key) for m in a.modules] == [("net", "a.b"), ("x", 0)]
    assert a.key == "us-west-2a"
    assert a.module_path == 'module.net["a.b"].module.x[0]'
    assert a.module_config_key == "module.net.module.x"
    assert a.config_key == "module.net.module.x.aws_subnet.private"
    assert str(a) == s


def test_escaped_quote_in_key():
    s = r'aws_ssm_parameter.p["a\"b]"]'
    a = A.parse(s)
    assert a.key == 'a"b]'
    assert str(a) == s


def test_sibling_keeps_modules():
    a = A.parse('module.app["x"].aws_iam_role.this')
    assert str(a.sibling("aws_iam_policy", "read")) == 'module.app["x"].aws_iam_policy.read'


@pytest.mark.parametrize("s", ["", "aws_vpc", "aws_vpc.main extra", "aws_vpc.main[", "module.x", "aws_vpc.main[abc]"])
def test_invalid(s):
    assert A.try_parse(s) is None


@pytest.mark.parametrize("key,printed", [
    ("café", '"café"'),
    ("日本", '"日本"'),
    ("a${x}", '"a$${x}"'),
    ("100%{y}", '"100%%{y}"'),
    ("tab\there", '"tab\\there"'),
    ('q"uote', '"q\\"uote"'),
    ("\x01", '"\\u0001"'),
])
def test_keys_render_like_terraform(key, printed):
    s = f"terraform_data.k[{printed}]"
    a = A.parse(s)
    assert a.key == key
    assert str(a) == s


def test_state_addresses_match_terraform_for_non_ascii_keys():
    from terrafound.tf import state_instances

    st = {"resources": [{"mode": "managed", "type": "terraform_data", "name": "k",
                         "instances": [{"index_key": "café"}, {"index_key": "a${x}"}]}]}
    assert set(state_instances(st)) == {'terraform_data.k["café"]', 'terraform_data.k["a$${x}"]'}
