"""Index over `terraform show -json <planfile>` output."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from . import addr as A

_SKIP_REF_ROOTS = {"var", "local", "each", "count", "path", "terraform", "self"}


@dataclass
class Pending:
    address: str
    addr: A.Address
    type: str
    provider: str  # e.g. registry.terraform.io/hashicorp/aws
    after: dict
    after_unknown: dict
    config: dict | None
    region: str | None
    region_guess: str = ""  # why `region` is the default region rather than the provider's, if it is

    @property
    def provider_short(self) -> str:
        return self.provider.rsplit("/", 1)[-1]


@dataclass
class PlanIndex:
    raw: dict
    config_resources: dict[str, dict] = field(default_factory=dict)  # config_key -> config resource
    references: dict[str, set[str]] = field(default_factory=dict)  # config_key -> referenced config keys
    module_outputs: dict[str, set[str]] = field(default_factory=dict)  # "module.a.module.b" -> resource keys its outputs use
    var_refs: dict[str, set[str]] = field(default_factory=dict)  # root resource key or "module.x" -> root variables it uses
    changes: dict[str, dict] = field(default_factory=dict)  # address -> resource_change
    default_region: str | None = None
    locals_: dict[str, dict[str, set[str]]] = field(default_factory=dict)  # module prefix -> local -> refs

    @classmethod
    def load(cls, raw: dict, default_region: str | None = None,
             locals_: dict[str, dict[str, set[str]]] | None = None) -> "PlanIndex":
        idx = cls(raw=raw, default_region=default_region or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"),
                  locals_=locals_ or {})
        root = (raw.get("configuration") or {}).get("root_module") or {}
        idx._walk(root, "")
        for rc in raw.get("resource_changes", []):
            idx.changes[rc["address"]] = rc
        return idx

    def _walk(self, mod: dict, prefix: str) -> None:
        for r in mod.get("resources", []):
            key = prefix + r["address"]
            self.config_resources[key] = r
            refs: set[str] = set()
            _collect_refs(r.get("expressions") or {}, refs)
            for e in ("count_expression", "for_each_expression"):
                if r.get(e):
                    _collect_refs(r[e], refs)
            for d in r.get("depends_on") or []:
                refs.add(d)
            refs = self.through_locals(prefix, refs)
            self.references[key] = {_absolute(prefix, x) for x in refs if _normalize(x)}
            if not prefix:
                self.var_refs[key] = _var_names(refs)
        outs: set[str] = set()
        for o in (mod.get("outputs") or {}).values():
            refs = set()
            _collect_refs(o.get("expression") or {}, refs)
            refs = self.through_locals(prefix, refs)
            outs |= {_absolute(prefix, x) for x in refs if _normalize(x)}
        self.module_outputs[prefix.rstrip(".")] = outs
        for name, call in (mod.get("module_calls") or {}).items():
            if not prefix:
                refs = set()
                _collect_refs(call.get("expressions") or {}, refs)
                for e in ("count_expression", "for_each_expression"):
                    if call.get(e):
                        _collect_refs(call[e], refs)
                refs = self.through_locals(prefix, refs)
                self.var_refs[f"module.{name}"] = _var_names(refs)
            self._walk(call.get("module") or {}, f"{prefix}module.{name}.")

    def through_locals(self, prefix: str, refs: set[str]) -> set[str]:
        """`refs` plus everything the locals among them refer to, transitively."""
        table = self.locals_.get(prefix) or {}
        out, stack, seen = set(refs), [r for r in refs if r.startswith("local.")], set()
        while stack:
            name = stack.pop().split(".")[1].split("[")[0]
            if name in seen:
                continue
            seen.add(name)
            for r in table.get(name, ()):
                out.add(r)
                if r.startswith("local."):
                    stack.append(r)
        return out

    def pending(self, in_state: set[str]) -> list[Pending]:
        out = []
        for address, rc in self.changes.items():
            if rc.get("mode") != "managed":
                continue
            ch = rc.get("change") or {}
            if "create" not in ch.get("actions", []) or ch.get("importing"):
                continue
            if address in in_state:
                continue
            a = A.parse(address)
            cfg = self.config_resources.get(a.config_key)
            out.append(
                Pending(
                    address=address,
                    addr=a,
                    type=rc["type"],
                    provider=rc.get("provider_name", ""),
                    after=ch.get("after") or {},
                    after_unknown=ch.get("after_unknown") or {},
                    config=cfg,
                    region=self.region_for(cfg),
                    region_guess=self.region_guess(cfg) if rc.get("provider_name", "").endswith("/aws") else "",
                )
            )
        return out

    def region_for(self, cfg: dict | None) -> str | None:
        if not cfg:
            return self.default_region
        pcs = (self.raw.get("configuration") or {}).get("provider_config") or {}
        pc = pcs.get(cfg.get("provider_config_key", ""))
        if pc is None:
            return self.default_region
        expr = (pc.get("expressions") or {}).get("region")
        if not expr:
            return self.default_region
        if "constant_value" in expr:
            return expr["constant_value"]
        for ref in expr.get("references", []):
            if ref.startswith("var.") and not pc.get("module_address"):
                v = (self.raw.get("variables") or {}).get(ref[4:], {}).get("value")
                if isinstance(v, str):
                    return v
        return self.default_region

    def region_guess(self, cfg: dict | None) -> str:
        """Why region_for fell back to the default region, or "" if it read the provider's region
        (or the provider sets none, so it uses the same environment default terrafound does)."""
        if not cfg:
            return "no configuration found for this resource"
        pcs = (self.raw.get("configuration") or {}).get("provider_config") or {}
        pc = pcs.get(cfg.get("provider_config_key", ""))
        if pc is None:
            return f"no provider configuration `{cfg.get('provider_config_key', '')}` found"
        expr = (pc.get("expressions") or {}).get("region")
        if not expr or "constant_value" in expr:
            return ""
        for ref in expr.get("references", []):
            if ref.startswith("var.") and not pc.get("module_address"):
                if isinstance((self.raw.get("variables") or {}).get(ref[4:], {}).get("value"), str):
                    return ""
        refs = ", ".join(expr.get("references", [])) or "an expression"
        return f"the provider's region comes from {refs}, which terrafound can't evaluate"

    def closure(self, config_key: str) -> set[str]:
        """Config keys `config_key` depends on, transitively, looking through module outputs."""
        seen: set[str] = set()
        stack = [config_key]
        while stack:
            k = stack.pop()
            for r in self.references.get(k, set()) | self.module_outputs.get(k, set()):
                if r not in seen:
                    seen.add(r)
                    stack.append(r)
        return seen

    def config_imports(self) -> dict[str, str]:
        """Addresses the configuration's own `import {}` blocks import, with their IDs."""
        out = {}
        for address, rc in self.changes.items():
            imp = (rc.get("change") or {}).get("importing")
            if imp and imp.get("id"):
                out[address] = imp["id"]
        return out

    def var_consumers(self, name: str) -> set[str]:
        """Root resource keys and root module calls ("module.x") that use root variable `name`."""
        return {k for k, names in self.var_refs.items() if name in names}

    def consumers_of(self, config_key: str) -> set[str]:
        """Config keys of resources whose expressions reference `config_key`, following module outputs
        and module inputs one level each way."""
        direct = {k for k, refs in self.references.items() if config_key in refs}
        # through module outputs: a resource referencing module.x.<output> where module x's outputs use config_key
        for mod, outs in self.module_outputs.items():
            if config_key in outs and mod:
                direct |= {k for k, refs in self.references.items() if mod in refs}
        return direct


def _collect_refs(expr: object, out: set[str]) -> None:
    if isinstance(expr, dict):
        for k, v in expr.items():
            if k == "references" and isinstance(v, list):
                out.update(x for x in v if isinstance(x, str))
            else:
                _collect_refs(v, out)
    elif isinstance(expr, list):
        for v in expr:
            _collect_refs(v, out)


def _var_names(refs: set[str]) -> set[str]:
    return {r.split(".")[1].split("[")[0] for r in refs if r.startswith("var.")}


def _normalize(ref: str) -> str | None:
    parts = ref.split(".")
    if not parts or parts[0] in _SKIP_REF_ROOTS:
        return None
    if parts[0] == "data":
        return ".".join(parts[:3]) if len(parts) >= 3 else None
    if parts[0] == "module":
        return ".".join(parts[:2]) if len(parts) >= 2 else None
    if len(parts) < 2:
        return None
    return ".".join(parts[:2]).split("[")[0]


def _absolute(prefix: str, ref: str) -> str:
    n = _normalize(ref)
    assert n is not None
    return prefix + n.split("[")[0]


def known(values: dict, unknown: dict, key: str) -> object:
    """Value of `key` if it is known in the plan, else None."""
    if unknown.get(key) is True:
        return None
    return values.get(key)
