"""Problems terrafound can predict from the configuration before the first plan.

Each finding names the file and line and suggests a fix; the agent applies it (usually with a
temporary `*_override.tf`). `fatal` findings stop the run early (before `init`, or before the first
plan for variables that need a value), because `init` or the plan would fail or hang on them; the
rest are reported and make `rebuild` exit non-zero.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .hcl_locals import block_body, strip_comments

EXIT_BLOCKED = 6
HCP_HOST = "app.terraform.io"
OWN_FILES = {"terrafound_override.tf", "terrafound_imports.tf", "terrafound_outputs_override.tf"}

_BLOCK = re.compile(r'(?m)^[ \t]*(resource|data|provider|module|terraform)\b[ \t]*((?:"[^"]*"[ \t]*)*)\{')
_LABELS = re.compile(r'"([^"]*)"')
# A request to HCP: a URL or a bare hostname argument. Strings such as the OIDC condition key
# "app.terraform.io:sub" in a policy document name the host without calling it.
_HCP_REQUEST = re.compile(r'https?://app\.terraform\.io\b|"app\.terraform\.io/?"')


@dataclass
class Blocked:
    kind: str
    file: str
    line: int
    message: str
    fix: str
    fatal: bool

    def to_json(self) -> dict:
        return {"kind": self.kind, "file": self.file, "line": self.line, "message": self.message, "fix": self.fix,
                "fatal": self.fatal}


FIXES = {
    "registry_module": "Point `source` at the module's git repository (`git::https://...?ref=<version>`) in a temporary "
                       "`*_override.tf`, and remove it after the rebuild.",
    "remote_state_hcp": "Rebuild the workspace it reads first, then in a temporary `*_override.tf` set this data source "
                        "to `backend = \"local\"` (or `\"s3\"`) pointing at that rebuilt state.",
    "tfe_usage": "Replace the `tfe_*` values with constants in a temporary `*_override.tf`.",
    "hcp_call": "Replace the value in a temporary `*_override.tf`. For an OIDC thumbprint, pin `thumbprint_list` to "
                "the value from `aws iam get-open-id-connect-provider`.",
    "workspace_name": "Pass `--workspace NAME` with the HCP Terraform workspace's name; otherwise "
                      "`terraform.workspace` evaluates to \"default\".",
    "workspace_selector": "Pass `--workspace NAME` with the name of the workspace this rebuild is for.",
    "lookup_scope": "terrafound's AWS lookups use one session (`--profile`). Check IDs found for resources on this "
                    "provider, or rebuild with `--profile` for that account.",
}


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _module_dirs(root: Path) -> list[Path]:
    """The root and every local-path module it calls, recursively."""
    seen: list[Path] = []
    stack = [root.resolve()]
    while stack:
        d = stack.pop()
        if d in seen or not d.is_dir():
            continue
        seen.append(d)
        for f in d.glob("*.tf"):
            text = strip_comments(f.read_text(errors="replace"))
            for m in re.finditer(r'(?m)^[ \t]*source[ \t]*=[ \t]*"(\.\.?/[^"]*)"', text):
                stack.append((d / m.group(1)).resolve())
    return seen


def _is_override(f: Path) -> bool:
    return f.name == "override.tf" or f.name.endswith("_override.tf")


_VARIABLE = re.compile(r'(?m)^[ \t]*variable[ \t]+"([^"]+)"[ \t]*\{')


def variable_decls(root: Path) -> dict[str, tuple[str | None, str, int]]:
    """Root module variables: name -> (type expression or None, file, line). Like Terraform, override
    files (`override.tf`, `*_override.tf`) apply after the others and only replace what they set."""
    out: dict[str, tuple[str | None, str, int]] = {}
    files = sorted(root.glob("*.tf"), key=lambda f: (_is_override(f), f.name))
    for f in files:
        text = strip_comments(f.read_text(errors="replace"))
        for m in _VARIABLE.finditer(text):
            body, _ = block_body(text, m.end() - 1)
            t = re.search(r"(?m)^[ \t]*type[ \t]*=[ \t]*(.+?)[ \t]*$", body)
            typ = re.sub(r"\s+", "", t.group(1)) if t else None
            name = m.group(1)
            if _is_override(f) and name in out:
                prev = out[name]
                out[name] = (typ or prev[0], prev[1], prev[2])
            else:
                out[name] = (typ, f.name, _line(text, m.start()))
    return out


def _is_override(f: Path) -> bool:
    return f.name == "override.tf" or f.name.endswith("_override.tf")


def missing_variable(name: str, decl: tuple[str | None, str, int] | None, why: str) -> Blocked:
    t, file, line = decl or (None, "?", 0)
    return Blocked("missing_variable", file, line, f"`var.{name}`{f' (type `{t}`)' if t else ''} has no value, and {why}.",
                   f"Pass it with `--var {name}=...` or `--var-file`; ask the user for the value the workspace used.",
                   True)


def check(root: Path, workspace: str | None = None) -> list[Blocked]:
    out: list[Blocked] = []
    root = root.resolve()
    for d in _module_dirs(root):
        files = [f for f in sorted(d.glob("*.tf")) if f.name not in OWN_FILES]
        overridden = set()
        for f in filter(_is_override, files):
            for m in _BLOCK.finditer(strip_comments(f.read_text(errors="replace"))):
                if m.group(1) in ("data", "module", "provider"):
                    overridden.add((m.group(1), *_LABELS.findall(m.group(2))))
        for f in files:
            rel = str(f.relative_to(root)) if f.is_relative_to(root) else str(f)
            text = strip_comments(f.read_text(errors="replace"))
            out += _check_file(rel, text, workspace, set() if _is_override(f) else overridden)
    return out


def _check_file(rel: str, text: str, workspace: str | None, overridden: set = frozenset()) -> list[Blocked]:
    out: list[Blocked] = []

    def add(kind: str, pos: int, message: str, fatal: bool) -> None:
        out.append(Blocked(kind, rel, _line(text, pos), message, FIXES[kind], fatal))

    for m in _BLOCK.finditer(text):
        kind, labels = m.group(1), _LABELS.findall(m.group(2))
        body, _ = block_body(text, m.end() - 1)
        name = ".".join(labels)
        if (kind, *labels) in overridden:
            continue
        if kind == "module":
            src = re.search(r'(?m)^[ \t]*source[ \t]*=[ \t]*"([^"]*)"', body)
            if src and src.group(1).startswith(HCP_HOST + "/"):
                add("registry_module", m.start(), f'module "{labels[0]}" comes from the HCP Terraform private '
                    f"registry (`{src.group(1)}`), so `init` can't download it.", True)
        elif kind == "data" and labels[:1] == ["terraform_remote_state"]:
            be = re.search(r'(?m)^[ \t]*backend[ \t]*=[ \t]*"(remote|cloud)"', body)
            if be:
                add("remote_state_hcp", m.start(), f"`data.{name}` reads state through the `{be.group(1)}` backend, "
                    "which needs HCP Terraform.", True)
        elif kind in ("data", "resource") and labels and labels[0].startswith("tfe_"):
            add("tfe_usage", m.start(), f"`{'data.' if kind == 'data' else ''}{name}` uses the HCP Terraform API.", True)
        elif kind == "provider" and labels[:1] == ["tfe"]:
            add("tfe_usage", m.start(), 'provider "tfe" uses the HCP Terraform API.', True)
        if kind in ("data", "provider") and _HCP_REQUEST.search(body) and not (
                kind == "data" and labels[:1] == ["terraform_remote_state"]) and labels[:1] != ["tfe"]:
            add("hcp_call", m.start(), f"`{'data.' if kind == 'data' else 'provider '}{name}` calls {HCP_HOST}, which "
                "is unreachable; the plan would hang and then fail.", True)
        if kind == "provider" and labels[:1] == ["aws"]:
            what = [k for k in ("assume_role", "assume_role_with_web_identity", "profile", "allowed_account_ids")
                    if re.search(rf"(?m)^[ \t]*{k}\b", body)]
            if what:
                alias = re.search(r'(?m)^[ \t]*alias[ \t]*=[ \t]*"([^"]*)"', body)
                who = f"aws.{alias.group(1)}" if alias else "aws"
                add("lookup_scope", m.start(), f"provider `{who}` sets {', '.join(f'`{w}`' for w in what)}, which "
                    "terrafound's lookups don't follow.", False)
        if kind == "terraform" and not workspace:
            ws = re.search(r"\bworkspaces[ \t]*\{[^}]*?\b(tags|prefix)[ \t]*=", body, re.S)
            if ws:
                add("workspace_selector", m.end() + ws.start(), f"The backend selects workspaces by "
                    f"`{ws.group(1)}`, so this configuration serves several workspaces.", False)
    if not workspace:
        for m in re.finditer(r"\bterraform\.workspace\b", text):
            add("workspace_name", m.start(), "`terraform.workspace` is used here.", False)
            break
    return out
