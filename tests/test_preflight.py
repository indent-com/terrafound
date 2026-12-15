from terrafound.preflight import check

MAIN = '''terraform {
  cloud {
    organization = "acme"
    workspaces {
      tags = ["app"]
    }
  }
}

provider "aws" {
  alias = "prod"
  assume_role {
    role_arn = "arn:aws:iam::111122223333:role/deploy"
  }
}

module "vpc" {
  source  = "app.terraform.io/acme/vpc/aws"
  version = "1.2.0"
}

module "local" {
  source = "./modules/app"
}

data "terraform_remote_state" "net" {
  backend = "remote"
  config = {
    organization = "acme"
  }
}

data "tls_certificate" "tfc" {
  url = "https://app.terraform.io"
}

data "tfe_outputs" "net" {
  workspace = "net"
}

resource "aws_s3_bucket" "b" {
  bucket = "logs-${terraform.workspace}"
}

# data "tls_certificate" "commented" { url = "https://app.terraform.io" }
'''


def kinds(found):
    return sorted((b.kind, b.file, b.line, b.fatal) for b in found)


def test_finds_each_blocker_with_its_line(tmp_path):
    (tmp_path / "main.tf").write_text(MAIN)
    (tmp_path / "modules" / "app").mkdir(parents=True)
    (tmp_path / "modules" / "app" / "main.tf").write_text('resource "aws_ssm_parameter" "p" {\n  name = terraform.workspace\n}\n')
    assert kinds(check(tmp_path)) == [
        ("hcp_call", "main.tf", 33, True),
        ("lookup_scope", "main.tf", 10, False),
        ("registry_module", "main.tf", 17, True),
        ("remote_state_hcp", "main.tf", 26, True),
        ("tfe_usage", "main.tf", 37, True),
        ("workspace_name", "main.tf", 42, False),
        ("workspace_name", "modules/app/main.tf", 2, False),
        ("workspace_selector", "main.tf", 4, False),
    ]


def test_workspace_flag_clears_workspace_items(tmp_path):
    (tmp_path / "main.tf").write_text(MAIN)
    (tmp_path / ".terraform.lock.hcl").write_text("")
    assert not {b.kind for b in check(tmp_path, workspace="prod")} & {"workspace_name", "workspace_selector"}


def test_clean_config_has_no_findings(tmp_path):
    (tmp_path / "main.tf").write_text('provider "aws" {\n  region = "us-east-1"\n}\nresource "aws_vpc" "m" {\n  cidr_block = "10.0.0.0/16"\n}\n')
    (tmp_path / ".terraform.lock.hcl").write_text("")
    (tmp_path / "terrafound_override.tf").write_text('terraform {\n  backend "local" {}\n}\n')
    assert check(tmp_path) == []


def test_hcp_host_in_a_policy_condition_is_not_a_call(tmp_path):
    (tmp_path / "main.tf").write_text('''data "aws_iam_policy_document" "trust" {
  statement {
    condition {
      test     = "StringEquals"
      variable = "app.terraform.io:aud"
      values   = ["aws.workload.identity"]
    }
  }
}
''')
    (tmp_path / ".terraform.lock.hcl").write_text("")
    assert check(tmp_path) == []


def test_overridden_block_is_not_reported(tmp_path):
    (tmp_path / "main.tf").write_text('data "tls_certificate" "tfc" {\n  url = "https://app.terraform.io"\n}\n')
    (tmp_path / ".terraform.lock.hcl").write_text("")
    assert [b.kind for b in check(tmp_path)] == ["hcp_call"]
    (tmp_path / "fix_override.tf").write_text('data "tls_certificate" "tfc" {\n  url     = null\n  content = "x"\n}\n')
    assert check(tmp_path) == []


def test_variable_decls_read_types_and_lines(tmp_path):
    from terrafound.preflight import variable_decls

    (tmp_path / "variables.tf").write_text(
        'variable "env" {\n  type = string\n}\n\n'
        'variable "sizes" {\n  type    = list(\n    number\n  )\n}\n'
        'variable "any" {}\n'
        '# variable "commented" { type = bool }\n'
        'variable "flags" {\n  type = map(bool)\n  default = {}\n}\n')
    got = variable_decls(tmp_path)
    assert got["env"] == ("string", "variables.tf", 1)
    assert got["any"] == (None, "variables.tf", 10)
    assert got["flags"] == ("map(bool)", "variables.tf", 12)
    assert got["sizes"][0].startswith("list(")
    assert "commented" not in got


def test_override_files_apply_last_and_only_replace_what_they_set(tmp_path):
    from terrafound.preflight import variable_decls

    (tmp_path / "a_override.tf").write_text('variable "n" {\n  description = "x"\n}\nvariable "m" {\n  type = number\n}\n')
    (tmp_path / "variables.tf").write_text('variable "n" {\n  type = number\n}\nvariable "m" {\n  type = string\n}\n')
    got = variable_decls(tmp_path)
    assert got["n"] == ("number", "variables.tf", 1)
    assert got["m"] == ("number", "variables.tf", 4)
