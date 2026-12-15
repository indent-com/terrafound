---
name: terrafound
description: Rebuild lost or unreachable Terraform/OpenTofu state from the configuration and the live cloud account, then move it to an S3 backend. Use when state is gone, corrupted, or stuck in an unavailable backend (for example HCP Terraform/Terraform Cloud is down), or when adopting existing infrastructure into code that already describes it.
---

# Rebuilding Terraform state with terrafound

`terrafound` does the mechanical work: it plans the configuration against an empty local state,
finds an import ID for every resource, imports them without changing infrastructure, and repeats
until nothing new resolves. Your job is the part it can't do alone: supplying inputs, settling
ambiguous matches, and judging whether the final plan is safe.

## Rules

- Use **read-only** cloud credentials for everything. terrafound only needs Describe/List/Get, and
  `terraform plan`/`import` only read. Nothing in this workflow needs write access to the cloud.
- **Never run `terraform apply`** on the rebuilt configuration yourself, and never run it with the
  user's write credentials as part of this workflow. The human applies, after reading the final plan.
- Never pick an ID by guessing. Each ID you supply must come from evidence you can cite: a log line,
  an API response that matches the config on name, tags, or parent ID, or the user.
- Never edit the user's `.tf` files to make the plan clean. Report drift; don't hide it.
- State contains secrets (random_password results, DB passwords). Keep the output directory private
  and delete scratch copies when done.

## Workflow

1. **Collect inputs.**
   - Root module directories (where the user ran `terraform plan`) and workspace variables. HCP
     Terraform workspace variables are not in the repo; ask for them or for a `.tfvars` file.
     Sensitive provider credentials (Datadog keys, etc.) go in env vars, never in chat.
   - Any old evidence: CI logs from plan/apply runs (GitHub Actions, GitLab, Atlantis, Spacelift),
     old `.tfstate` files or backups, `terraform show -json` output of old plans. Every
     `Refreshing state... [id=...]` line is a free, exact match. Ask for these first; they beat every
     other source.

2. **Run it.**

   ```sh
   uvx terrafound rebuild path/to/root --tf terraform \
     --var-file prod.tfvars --from ci-logs/*.txt --from old.tfstate \
     --profile readonly --region us-west-2
   ```

   Use `--tf tofu` for OpenTofu. Run `--dry-run` first if you want to see the resolutions and the
   generated `imports.tf` without importing anything. Add `--import-only` to have only
   `terraform import` write state (slower). terrafound never runs `apply` in either mode.
   `terraform import` evaluates the whole configuration, so some configs fail under `--import-only`
   (for example a `for_each` over a resource that isn't in state yet); the report names the file and
   line. Use the default mode for those. Exit code 5 means every import failed.

3. **Read `terrafound-out/<dir>/report.md`** (and `report.json` for structure). Exit code 4 means
   the report has open items under **Needs a decision** (`decisions` in `report.json`). Each one
   says what applying as-is would do, which resources it affects, and the options. Work through
   every one with the user before cut-over. Never choose an option that rotates a credential or
   replaces a resource without the user's explicit approval.
   - `plan_blocked`: the config doesn't plan against empty state (`for_each`/`count` keys depend on
     another resource). Pass that resource's IDs with `--ids`; terrafound imports them first.
   - `unrecoverable_local`, `unrecovered_value`: applying generates a new value; the item lists
     what uses it.
   - `credential_rotation`: an update to a password-type argument. `rotates` and `unknown` need
     the user. `safe` ones are listed under "Checked": the value was recovered, but the live
     credential itself can't be read, so mention them to the user too.
   - `output_change`: a root output will differ from the old state (pass the old state with `--from`
     to get this check), or is gone. Other workspaces may read it; find the cause before cut-over.

   Then work the other sections:
   - **Not imported, `ambiguous`**: terrafound found several matching objects and lists them.
     Describe each candidate (`aws ... describe-*`) and compare with the planned values in the
     report: tags, parent IDs, creation time, the Terraform user agent in CloudTrail. Write the
     winner to `ids.txt` as `address id`.
   - **Not imported, `unresolved`** with "waiting on unknown values": usually resolves on the next
     round once its parent is imported. If it persists, the parent itself is unresolved; fix that first.
   - **Not imported, `unresolved`** with "no rule or lookup matched": find the object yourself.
     Check the provider docs' Import section for the ID format, look it up with the CLI, and add it to
     `ids.txt`. If the object truly doesn't exist, it was never created or was deleted; tell the user.
   - **`import_failed`**: the ID didn't exist or had the wrong format; the message says which.
   - **Would be replaced**: stop. Replacing means destroy and recreate. Find out why (usually a
     wrong match or a create-only argument that differs) and fix the match.
   - **Updates in place**: usually write-only arguments AWS can't read back (`master_password`,
     `force_destroy`, `auth_token`), or real drift. List each to the user with your read of whether
     applying is harmless. Password-type updates will **rotate a live credential**; flag those loudly.
   - **Local-only values**: random_password/random_id that weren't recovered will be regenerated on
     apply, which rotates whatever consumes them. Look for the value elsewhere (Secrets Manager,
     SSM, Kubernetes secrets, a password manager) and pass it as `random_password.x <value>` in
     `ids.txt`. tls_private_key can never be imported; tell the user the key will be regenerated.

4. **Rerun** with `--ids ids.txt`. terrafound resumes from the state it already wrote. Repeat until
   the report shows 0 to create (or only items the user accepts), 0 replace, 0 destroy.

5. **Cut over** (with the user's go-ahead, since it writes to their bucket):
   - `terrafound push terrafound-out/<dir>/terraform.tfstate s3://bucket/path/terraform.tfstate`
     refuses to overwrite an existing object and prints the backend block.
   - Replace the `cloud {}` / `backend "remote"` block with that `backend "s3"` block
     (`use_lockfile = true` gives native S3 locking without DynamoDB).
   - `terraform init -reconfigure`, then `terraform plan`. It must match the report. Hand the plan to
     the user to review and apply.

## Fixing blocked items

Exit code 6 means the report has a **Blocked** section: problems in the configuration, each with
its file and line. Items marked "stops the run" stopped terrafound early (before `init`, or before planning for variables). Fix each one,
usually with a temporary `zz_terrafound_fix_override.tf` in the root module that you delete after the
rebuild (never point a `backend` at anything from it), then run `rebuild` again.

- `registry_module`: point `source` at the module's git repository with the same version
  (`git::https://...?ref=v1.2.0`). Ask the user for the repository if you can't find it.
- `remote_state_hcp`: rebuild the workspace it reads first, then override this data source with
  `backend = "local"` and `config = { path = "<that rebuild's terraform.tfstate>" }`.
- `tfe_usage`: replace the values with constants the user confirms.
- `hcp_call`: replace the value. For an OIDC provider's `tls_certificate`, override the provider's
  `thumbprint_list` with the live value from `aws iam get-open-id-connect-provider`.
- `workspace_name` / `workspace_selector`: pass `--workspace NAME`; ask the user which workspace
  this directory was deployed as.
- `lookup_scope`: lookups ran in one account. Check the IDs found for resources on that provider,
  or rebuild with `--profile` for its account.
- `missing_variable`: a required variable terrafound can't probe (it only probes strings, and only
  when the variable's validation accepts the probe). Ask the user for the value and pass it with
  `--var`.
- Missing variables that were probed but not recovered: list them to the user. Names built from
  them will be wrong until they supply the values.

## Multiple workspaces

Rebuild each root module separately with its own `--out`. If one reads another through
`terraform_remote_state`, rebuild and push the producer first, then point the consumer's
`terraform_remote_state` at the new S3 key before rebuilding it.

## Helpers

- `terrafound harvest FILE...` prints the address → ID pairs it can read from logs, state or plan
  JSON. Useful to check what old evidence covers before running a rebuild.
