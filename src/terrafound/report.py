"""Final verification plan and the human/agent-readable report."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .decisions import Decision
from .resolve import Resolution


def _changed_paths(ch: dict) -> list[str]:
    before, after, unknown = ch.get("before") or {}, ch.get("after") or {}, ch.get("after_unknown") or {}
    keys = set(before) | set(after) | {k for k, v in unknown.items() if v}
    return sorted(k for k in keys if k != "tags_all" and (before.get(k) != after.get(k) or unknown.get(k) is True))


def summarize(plan: dict) -> dict:
    out: dict[str, list] = {"create": [], "update": [], "replace": [], "delete": [], "import": []}
    for rc in plan.get("resource_changes", []):
        if rc.get("mode") != "managed":
            continue
        ch = rc.get("change") or {}
        a = ch.get("actions", [])
        entry = {"address": rc["address"], "type": rc["type"]}
        if ch.get("importing"):
            out["import"].append(entry | {"id": ch["importing"].get("id")})
        if a == ["create"]:
            out["create"].append(entry)
        elif a == ["update"]:
            out["update"].append(entry | {"changes": _changed_paths(ch)})
        elif sorted(a) == ["create", "delete"]:
            out["replace"].append(entry | {"because": ch.get("replace_paths") or rc.get("action_reason")})
        elif a == ["delete"]:
            out["delete"].append(entry)
    return out


def write(out_dir: Path, summary: dict, resolutions: dict[str, Resolution], local: dict, imported: dict[str, str],
          sources: dict[str, str], tf_bin: str, variables: dict | None = None,
          decisions: list[Decision] | None = None, state_edits: dict[str, set[str]] | None = None,
          blocked: list | None = None, state_path: Path | None = None, notes: list[str] | None = None,
          outputs: list[dict] | None = None) -> Path:
    by_addr = resolutions
    decisions = decisions or []
    report = {
        "state": str(state_path or out_dir / "terraform.tfstate"),
        "blocked": [b.to_json() for b in blocked or []],
        "notes": notes or [],
        "outputs": outputs or [],
        "decisions": [d.to_json() for d in decisions],
        "imported": len(imported),
        "imported_by_source": dict(Counter(sources.get(a, "?").split(":")[0] for a in imported)),
        "final_plan": {k: len(v) for k, v in summary.items()},
        "create": [e | {"resolution": by_addr[e["address"]].to_json() if e["address"] in by_addr else None} for e in summary["create"]],
        "update": summary["update"],
        "replace": summary["replace"],
        "delete": summary["delete"],
        "variables": variables or {},
        "local_values": {a: {"recovered": bool(v[0]), "note": v[1]} for a, v in local.items()},
        "resolutions": [r.to_json() for _, r in sorted(resolutions.items())],
        "state_edits": {a: sorted(v) for a, v in sorted((state_edits or {}).items())},
    }
    (out_dir / "report.json").write_text(json.dumps(report, indent=2))

    fp = report["final_plan"]
    lines = [
        "# terrafound report",
        "",
        f"State written to `{report['state']}`.",
        "",
        f"- **Imported:** {len(imported)} resources ({', '.join(f'{k}: {v}' for k, v in sorted(report['imported_by_source'].items()))})",
        f"- **Final plan:** {fp['create']} to create, {fp['update']} to update, {fp['replace']} to replace, {fp['delete']} to destroy",
        "",
    ]
    if blocked:
        lines += ["## Blocked", "",
                  "Fix these first, usually with a temporary `*_override.tf` in the root module that you remove "
                  "afterwards." + (" terrafound stopped early because of the items marked **stops the run**."
                                   if any(b.fatal for b in blocked) else ""), ""]
        for b in blocked:
            where = f"{b.file}:{b.line}" if b.line else b.file
            lines.append(f"- `{where}` ({b.kind.replace('_', ' ')}{', **stops the run**' if b.fatal else ''}): "
                         f"{b.message} Fix: {b.fix}")
        lines.append("")
    open_ = [d for d in decisions if d.open]
    if any(d.kind == "unrecovered_value" and d.address.startswith("var.") for d in open_):
        lines += ["> **The final plan uses placeholder values for missing variables and can't be applied.** "
                  "See the decisions below.", ""]
    if open_:
        lines += ["## Needs a decision", "",
                  f"{len(open_)} item{'s' if len(open_) != 1 else ''} below would change or break something if you "
                  "applied as-is. Resolve each one before using this state.", ""]
        for d in open_:
            lines.append(f"### `{d.address}` ({d.kind.replace('_', ' ')})")
            lines += ["", d.consequence, ""]
            changed = [x for x in d.affected if x["action"] != "no change"]
            if changed:
                lines.append("Affected: " + ", ".join(f"`{x['address']}` ({x['action']})" for x in changed[:20])
                             + (f" and {len(changed) - 20} more" if len(changed) > 20 else ""))
                lines.append("")
            if d.detail.get("error"):
                lines += [f"Error: {d.detail['error']} at `{d.detail.get('file')}`", ""]
            if d.options:
                lines.append("Options:")
                lines += [f"{i}. {o}" for i, o in enumerate(d.options, 1)]
                lines.append("")
    safe = [d for d in decisions if not d.open]
    if safe:
        lines += ["## Checked", "",
                  "These updates send values terrafound recovered, so applying should leave the live credential as it "
                  "is. Each line says where the value came from and what couldn't be checked.", ""]
        lines += [f"- `{d.address}`: {d.consequence}" for d in safe]
        lines.append("")
    if fp["replace"] or fp["delete"]:
        lines += ["> **Do not apply.** The plan replaces or destroys real resources. Fix the items below first.", ""]
    if summary["replace"]:
        lines += ["## Would be replaced", ""]
        for e in summary["replace"]:
            lines.append(f"- `{e['address']}` because of `{e['because']}`")
        lines.append("")
    if summary["create"]:
        lines += ["## Not imported (plan would create these)", "", "| Address | Status | Detail |", "|---|---|---|"]
        for e in report["create"]:
            r = e["resolution"] or {}
            detail = r.get("note", "")
            if r.get("candidates"):
                detail += " Candidates: " + ", ".join(f"`{c}`" for c in r["candidates"][:5])
            lines.append(f"| `{e['address']}` | {r.get('status', 'unresolved')} | {detail} |")
        lines.append("")
    if summary["update"]:
        lines += ["## Imported, but the plan updates them in place", "",
                  "Usually write-only arguments AWS can't read back (passwords, `force_destroy`) or real drift. Review each.", ""]
        for e in summary["update"]:
            lines.append(f"- `{e['address']}`: {', '.join(f'`{c}`' for c in e['changes'][:8])}")
        lines.append("")
    if local:
        lines += ["## Local-only values (random_*, tls_*)", ""]
        for a, (rid, note) in sorted(local.items()):
            lines.append(f"- `{a}`: {'recovered' if rid else '**not recovered**'}. {note}")
        lines.append("")
    if variables:
        lines += ["## Variables with no value", "",
                  "These had no value (HCP Terraform workspace variables don't survive the workspace). Recovered values are in `recovered.tfvars.json`, which contains secrets.", ""]
        for name, v in sorted(variables.items()):
            if v.get("recovered"):
                lines.append(f"- `{name}`: recovered from {', '.join(f'`{w}`' for w in v['from'][:3])}")
            else:
                lines.append(f"- `{name}`: **not recovered**. {v.get('note', '')}. Pass it with `--var` or `--var-file`.")
        lines.append("")
    looked_up = [(a, r) for a, r in sorted(resolutions.items()) if a in imported and r.source.startswith("lookup:")]
    if looked_up:
        lines += ["## Found by lookup", "", "| Address | ID | Matched on |", "|---|---|---|"]
        lines += [f"| `{a}` | `{imported[a]}` | {r.note.removeprefix('matched on ') or r.source} |" for a, r in looked_up]
        lines.append("")
    if state_edits:
        lines += ["## Set in state by terrafound", "",
                  "`import` can't read these arguments back, or reads them in another form, so terrafound set them in "
                  "state to the configured value. They exist only in state, name the same object in another form (an "
                  "ARN for a name), or, for `tags`, the live `tags_all` already matched, so nothing in the cloud "
                  "changes.", ""]
        lines += [f"- `{a}`: {', '.join(f'`{k}`' for k in sorted(v))}" for a, v in sorted(state_edits.items())]
        lines.append("")
    if outputs:
        lines += ["## Outputs", "",
                  "The rebuilt state holds no output values until the first apply, so workspaces that read this state "
                  "through `terraform_remote_state` see none until then. After cut-over, "
                  f"`{tf_bin} apply -refresh-only` writes them without changing infrastructure.", ""]
        lines += [f"- `{o['name']}`: {o['status']}{' (sensitive)' if o.get('sensitive') else ''}" for o in outputs]
        lines.append("")
    if notes:
        lines += ["## Notes", ""] + [f"- {n}" for n in notes] + [""]
    lines += [
        "## Next steps",
        "",
        "1. Fix anything above with `--ids ids.txt` (lines of `address id`) and run `terrafound rebuild` again; it picks up where it left off.",
        "2. Upload the state: `terrafound push <state> s3://bucket/key`.",
        f"3. Replace the `cloud {{}}` block with `backend \"s3\" {{ bucket = ..., key = ..., region = ..., use_lockfile = true }}`, run `{tf_bin} init -reconfigure`, then `{tf_bin} plan` and confirm it matches this report before any apply.",
    ]
    md = out_dir / "report.md"
    md.write_text("\n".join(lines) + "\n")
    return md
