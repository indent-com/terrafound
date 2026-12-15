"""Thin wrapper around the terraform / tofu binary.

terrafound never runs `apply`. It only uses `init`, `plan`, `show`, `import` and `state`.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from . import log
from .addr import quote_key

OVERRIDE_FILE = "terrafound_override.tf"
IMPORTS_FILE = "terrafound_imports.tf"
OUTPUTS_OVERRIDE_FILE = "terrafound_outputs_override.tf"
LOCKFILE = ".terraform.lock.hcl"


MARKER = "# Written by terrafound;"


def _ours(path: Path) -> bool:
    """Only files terrafound wrote start with MARKER; never delete or overwrite anything else."""
    try:
        return path.read_text().startswith(MARKER)
    except OSError:
        return False


class TerraformError(RuntimeError):
    def __init__(self, msg: str, diagnostics: list[dict] | None = None, output: str = ""):
        super().__init__(msg)
        self.diagnostics = diagnostics or []
        self.output = output


@dataclass
class Diagnostic:
    severity: str
    summary: str
    detail: str
    address: str | None
    filename: str | None
    line: int | None
    context: str | None = None  # e.g. 'resource "aws_route_table_association" "private"'
    unknown_refs: list[str] = field(default_factory=list)  # traversals the diagnostic says are unknown
    code: str | None = None  # first line of the source snippet

    def __str__(self) -> str:
        where = f" ({self.address})" if self.address else ""
        return f"{self.severity}: {self.summary}{where}: {self.detail}".strip()


@dataclass
class Terraform:
    root: Path
    workdir: Path
    binary: str = "terraform"
    var_args: list[str] = field(default_factory=list)
    extra_env: dict[str, str] = field(default_factory=dict)
    parallelism: int = 20
    workspace: str | None = None
    root_outputs: list[str] = field(default_factory=list)
    # address -> attributes terrafound set in state itself, for the report
    state_edits: dict[str, set[str]] = field(default_factory=dict)
    import_only: bool = False

    def __post_init__(self) -> None:
        self.root = self.root.resolve()
        self.workdir = self.workdir.resolve()
        self.workdir.mkdir(parents=True, exist_ok=True)
        if not shutil.which(self.binary):
            raise SystemExit(f"terrafound: `{self.binary}` not found on PATH")
        self._root_state_files = self._root_tfstate_names()
        self.had_lockfile = (self.root / LOCKFILE).exists()

    @property
    def state_path(self) -> Path:
        if self.workspace:
            return self.workdir / "workspaces" / self.workspace / "terraform.tfstate"
        return self.workdir / "terraform.tfstate"

    @property
    def imports_path(self) -> Path:
        return self.root / IMPORTS_FILE

    @property
    def override_path(self) -> Path:
        return self.root / OVERRIDE_FILE

    def env(self) -> dict[str, str]:
        e = dict(os.environ)
        e["TF_DATA_DIR"] = str(self.workdir / "tf-data")
        e["TF_IN_AUTOMATION"] = "1"
        e["TF_INPUT"] = "0"
        e.pop("TF_WORKSPACE", None)
        if self.workspace:
            e["TF_WORKSPACE"] = self.workspace
        e.update(self.extra_env)
        return e

    def install_override(self) -> None:
        if self.override_path.exists() and not _ours(self.override_path):
            raise SystemExit(f"terrafound: refusing to overwrite {self.override_path}")
        self.override_path.write_text(
            MARKER + " removed when it exits. Points state at a local scratch file.\n"
            "terraform {\n"
            '  backend "local" {\n'
            f"    path          = {json.dumps(str(self.workdir / 'terraform.tfstate'))}\n"
            f"    workspace_dir = {json.dumps(str(self.workdir / 'workspaces'))}\n"
            "  }\n"
            "}\n"
        )

    def _root_tfstate_names(self) -> set[str]:
        return {p.name for p in self.root.glob("*.tfstate*")}

    def cleanup(self) -> None:
        for p in (self.override_path, self.imports_path, self.root / OUTPUTS_OVERRIDE_FILE):
            if p.exists() and _ours(p):
                p.unlink()
        # `init` writes a lock file into the root module. Don't leave one behind where there was none;
        # keep a copy in the output directory instead.
        lock = self.root / LOCKFILE
        if not self.had_lockfile and lock.exists():
            lock.replace(self.workdir / LOCKFILE)
        new = self._root_tfstate_names() - self._root_state_files
        if new:
            log.warn(f"state files appeared in {self.root} during the run and contain secrets; delete them and "
                     f"don't commit them: {', '.join(sorted(new))}")

    def run(self, args: list[str], check: bool = True, quiet: bool = False) -> subprocess.CompletedProcess:
        cmd = [self.binary, *args]
        log.debug("$ " + " ".join(cmd[:6]) + (" ..." if len(cmd) > 6 else ""))
        p = subprocess.run(cmd, cwd=self.root, env=self.env(), capture_output=True, text=True)
        if check and p.returncode != 0:
            raise TerraformError(f"{' '.join(cmd[:3])} failed:\n{p.stderr or p.stdout}", output=p.stderr + p.stdout)
        return p

    def init(self) -> None:
        self.install_override()
        log.info(f"{self.binary} init (local scratch backend in {self.workdir})")
        self.run(["init", "-input=false", "-reconfigure", "-no-color"])
        self.check_backend()

    def check_backend(self) -> None:
        """Refuse to go on unless init picked our local scratch backend. Another `*_override.tf` that
        sorts after ours can set a different backend, and then every write would go to the real state."""
        try:
            b = json.loads((self.workdir / "tf-data" / "terraform.tfstate").read_text()).get("backend") or {}
        except (OSError, ValueError):
            b = {}
        path = (b.get("config") or {}).get("path")
        if b.get("type") != "local" or not path or Path(path).resolve() != self.workdir / "terraform.tfstate":
            self.cleanup()
            raise SystemExit(
                f"terrafound: `{self.binary} init` configured backend {b.get('type') or '?'!r} "
                f"({path or 'no path'}) instead of the local scratch file {self.state_path}. Another override file "
                "probably sets a backend; move it aside and retry.")

    def plan(self, out: Path, targets: list[str] | None = None, refresh: bool = True) -> list[Diagnostic]:
        """Run `plan -json -out=...`. Returns warnings; raises TerraformError with diagnostics on failure."""
        args = ["plan", "-input=false", "-json", f"-out={out}", f"-parallelism={self.parallelism}", "-lock=false"]
        if not refresh:
            args.append("-refresh=false")
        args += self.var_args
        for t in targets or []:
            args.append(f"-target={t}")
        p = self.run(args, check=False)
        diags = parse_json_stream(p.stdout)
        errors = [d for d in diags if d.severity == "error"]
        if p.returncode != 0 or errors:
            raise TerraformError(
                "plan failed:\n" + "\n".join(str(d) for d in errors or diags) + ("\n" + p.stderr if p.stderr else ""),
                diagnostics=errors,
                output=p.stdout + p.stderr,
            )
        return [d for d in diags if d.severity == "warning"]

    def show(self, planfile: Path) -> dict:
        p = self.run(["show", "-json", str(planfile)])
        return json.loads(p.stdout)

    def plan_state(self, planfile: Path) -> dict | None:
        """The prior state stored in a saved plan. It includes the objects that the plan's
        `import {}` blocks read, exactly as `apply` would write them. None if the plan file
        can't be read (for example, an encrypted OpenTofu plan)."""
        try:
            with zipfile.ZipFile(planfile) as z:
                st = json.loads(z.read("tfstate"))
        except (OSError, KeyError, ValueError, zipfile.BadZipFile):
            return None
        return st if isinstance(st, dict) and st.get("version") == 4 else None

    def merge_instances(self, src: dict, addresses: set[str]) -> set[str]:
        """Copy the managed instances at `addresses` from state `src` into our state file."""
        st = self.read_state() or {
            "version": 4,
            "terraform_version": src.get("terraform_version", ""),
            "serial": 0,
            "lineage": str(uuid.uuid4()),
            "outputs": {},
            "resources": [],
        }
        wanted = {a: v for a, v in state_instances(src).items() if a in addresses}
        for r_src, inst in wanted.values():
            ident = (r_src.get("module"), r_src["mode"], r_src["type"], r_src["name"])
            r = next((x for x in st["resources"]
                      if (x.get("module"), x["mode"], x["type"], x["name"]) == ident), None)
            if r is None:
                r = {k: v for k, v in r_src.items() if k != "instances"} | {"instances": []}
                st["resources"].append(r)
            r["instances"] = [i for i in r["instances"] if i.get("index_key") != inst.get("index_key")] + [inst]
        if wanted:
            self.write_state(st)
        return set(wanted)

    def import_cli(self, address: str, import_id: str) -> tuple[bool, str]:
        # `import` evaluates root outputs, which can index into resources that aren't in state yet.
        # Outputs never affect what `import` writes, so blank them while it runs.
        out_override = self.root / OUTPUTS_OVERRIDE_FILE
        if self.root_outputs:
            out_override.write_text("# Written by terrafound; removed when it exits.\n" + "".join(
                f'output "{n}" {{\n  value = null\n}}\n' for n in self.root_outputs))
        try:
            p = self.run(
                ["import", "-input=false", "-no-color", "-lock=false", "-backup=-", *self.var_args, address, import_id], check=False
            )
        finally:
            if out_override.exists():
                out_override.unlink()
        return p.returncode == 0, (p.stderr or p.stdout).strip()

    def remove_instances(self, addresses: set[str]) -> None:
        """Drop instances from our scratch state file. Raises if any is still there afterwards."""
        st = self.read_state()
        if not st or not addresses:
            return
        keep = []
        for r in st.get("resources", []):
            prefix = (r["module"] + ".") if r.get("module") else ""
            if r.get("mode") == "managed":
                r["instances"] = [i for i in r.get("instances", [])
                                  if f"{prefix}{r['type']}.{r['name']}{render_index(i.get('index_key'))}" not in addresses]
            if r.get("instances"):
                keep.append(r)
        st["resources"] = keep
        self.write_state(st)
        left = addresses & self.state_addresses()
        if left:
            raise SystemExit(f"terrafound: couldn't remove {', '.join(sorted(left))} from {self.state_path}")

    def read_state(self) -> dict | None:
        if not self.state_path.exists():
            return None
        return json.loads(self.state_path.read_text())

    def write_state(self, state: dict) -> None:
        state["serial"] = int(state.get("serial", 0)) + 1
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2))
        tmp.replace(self.state_path)

    def state_addresses(self) -> set[str]:
        st = self.read_state()
        if not st:
            return set()
        return set(state_instances(st).keys())


def parse_json_stream(stdout: str) -> list[Diagnostic]:
    out = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("type") != "diagnostic":
            continue
        d = msg.get("diagnostic", {})
        rng = d.get("range") or {}
        snip = d.get("snippet") or {}
        out.append(
            Diagnostic(
                severity=d.get("severity", "error"),
                summary=d.get("summary", ""),
                detail=d.get("detail", ""),
                address=d.get("address"),
                filename=rng.get("filename"),
                line=(rng.get("start") or {}).get("line"),
                context=snip.get("context"),
                unknown_refs=[v["traversal"] for v in snip.get("values") or []
                              if "known only after apply" in v.get("statement", "") and v.get("traversal")],
                code=snip.get("code"),
            )
        )
    return out


def render_index(k: object) -> str:
    if k is None:
        return ""
    if isinstance(k, int):
        return f"[{k}]"
    return f"[{quote_key(k)}]"


def state_instances(state: dict) -> dict[str, tuple[dict, dict]]:
    """Map instance address -> (resource entry, instance entry) for managed resources."""
    out: dict[str, tuple[dict, dict]] = {}
    for r in state.get("resources", []):
        if r.get("mode") != "managed":
            continue
        prefix = (r["module"] + ".") if r.get("module") else ""
        for inst in r.get("instances", []):
            addr = f"{prefix}{r['type']}.{r['name']}{render_index(inst.get('index_key'))}"
            out[addr] = (r, inst)
    return out
