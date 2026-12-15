# terrafound

terrafound rebuilds your Terraform Cloud (HCP Terraform) state from your code and your AWS
account, so you can move it to your own S3 bucket.

If you can't reach your workspaces, your resources still exist and your `.tf` files still describe
them. The state file only maps resource addresses to real object IDs. terrafound finds those IDs
and imports them into a new state file. It writes a report listing every change the next plan
still shows. It works the same for any lost state, and with OpenTofu.

```sh
uvx terrafound rebuild ./infra/prod --var-file prod.tfvars
```

If your runs went through CI (CLI-driven workspaces stream plan output into your CI logs) or you
have an old state file, pass them with `--from`. They give exact IDs:

```sh
uvx terrafound rebuild ./infra/prod --var-file prod.tfvars --from ci-logs/*.txt --from old.tfstate
```

terrafound currently focuses on AWS. For other providers, it uses CI logs, old state files and a
few lookups.

## How it works

1. Plans your config against an empty state so every resource shows up as a create, with `count`,
   `for_each`, and modules expanded.
2. Looks up an import ID for each address in this order:
   - Your own list, passed via `--ids`.
   - Prior output passed via `--from`. `Refreshing state... [id=...]` lines in old CI logs give
     exact IDs; old state files and plan JSON work as well.
   - Rules for about 110 resource types whose ID can be derived directly from config (such as a
     bucket name, a role name, or `role/policy_arn`).
   - Read-only AWS API calls, like finding a subnet by VPC and CIDR or a KMS key by alias. A few
     Datadog and Vercel resource types are also covered.
3. Imports the IDs it found. It writes them as `import {}` blocks and generates a single plan.
   The saved plan holds each imported object as Terraform read it, and terrafound copies those
   into the new state file. The plan is never applied.
4. Plans again. Importing parent resources unlocks child IDs (a subnet needs its VPC ID first).
   This repeats until a pass finds nothing new.
5. Recovers values that only exist in state. A `random_password` has no cloud object behind it,
   and importing the wrong value rotates every secret derived from it. terrafound imports a
   marker value and runs a plan, which makes SSM parameters or secrets using that password show
   up as updates. Where the planned string contains the marker, the live string contains the
   actual password. Missing required variables work the same way, which usually recovers HCP
   Terraform workspace variables.
6. Runs a final plan and writes `report.md` and `report.json`.

State is written to `terrafound-out/<dir>/terraform.tfstate`. While running, terrafound drops a
temporary `terrafound_override.tf` into your root module to point the backend at that file, and
deletes it on exit.

## Safety

- Only needs read access to your cloud account. Plans, imports, and API lookups are read-only.
- Never runs `apply`.
- Does not edit your `.tf` files.
- `terrafound push` refuses to overwrite an existing S3 object.
- The new state file and `recovered.tfvars.json` contain secrets. Treat them like your old state.

## Move the state to S3

```sh
terrafound push terrafound-out/prod/terraform.tfstate s3://my-tf-state/prod/terraform.tfstate
```

This prints a backend block:

```hcl
terraform {
  backend "s3" {
    bucket       = "my-tf-state"
    key          = "prod/terraform.tfstate"
    region       = "us-west-2"
    encrypt      = true
    use_lockfile = true
  }
}
```

Replace your `cloud {}` or `backend "remote"` block with that output. Run
`terraform init -reconfigure` and `terraform plan`, and only apply once the plan matches the
report.

## Use it with an agent

`skills/terrafound/SKILL.md` is a skill for agents that support `SKILL.md` files (Claude Code,
Codex, Cursor, and Indent). Copy the folder into your agent's skills directory. terrafound
resolves most resources on its own; the agent works through the remainder of the report. It picks
between candidates when multiple objects match, looks up IDs for resource types terrafound
doesn't know about, and explains what each leftover plan change means.

## Options

```
terrafound rebuild DIR
  --tf terraform|tofu     binary to run (default terraform)
  --var-file F / --var k=v
  --from FILE             logs, old state files, or plan JSON to harvest IDs from (repeatable)
  --ids FILE              manual `address id` lines or a JSON object (highest priority)
  --profile P --region R  AWS profile and default region for lookups and for terraform
  --dry-run               resolve one round and write imports.tf without importing
  --workspace NAME        workspace name, for configs that use terraform.workspace
  --import-only           write state with `terraform import`, one resource at a time (slower);
                          random_password/random_string still go through a plan to keep them off argv
  --out DIR               output directory (default ./terrafound-out/<dir>)

terrafound harvest FILE...   print address -> ID pairs found in logs/state/plans
terrafound push STATE s3://bucket/key [--force] [--kms-key-id K]
```

Run `rebuild` again with the same `--out` directory to resume from the state already written
there.

## Limits

- Your config has to be able to plan. A `count` or `for_each` that depends on computed values
  from another resource will fail against an empty state. Pass those IDs with `--ids`, or
  hardcode the keys for the run.
- `tls_private_key` cannot be imported. Terraform will create a new key.
- Anything that calls HCP Terraform during a plan (private registry modules,
  `terraform_remote_state` with the `remote` backend, `tfe_*`, a `tls_certificate` on
  app.terraform.io for OIDC) fails while it is down. terrafound reports these before it starts,
  with the file and line, so you can replace them with a temporary override file.
- AWS does not return write-only arguments such as RDS `master_password` or ElastiCache
  `auth_token`. The plan will show them as updates, and applying those updates rotates the
  credential.
- AWS lookups cover the common types. For other providers, terrafound uses rules and old logs,
  and the agent skill covers what is left.

## Development

```sh
uv venv && uv pip install -e '.[test]'
tests/e2e/run.sh terraform   # apply a fixture against moto, delete the state, rebuild, compare
tests/e2e/run.sh tofu
```

Apache-2.0.
