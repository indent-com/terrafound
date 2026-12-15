"""Recover address -> ID pairs from things people already have lying around:
CI/run logs, old state files, and `terraform show -json` plan files."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from . import addr as A
from .rules import STATE_ID_NOT_IMPORTABLE, Ctx, rule_id
from .tf import render_index

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# A resource instance address: optional module steps, optional data., type.name, optional key.
_ADDR = r'(?P<addr>(?:module\.[A-Za-z0-9_-]+(?:\[(?:\d+|"(?:[^"\\]|\\.)*")\])?\.)*(?:data\.)?[a-z0-9_]+\.[A-Za-z0-9_-]+(?:\[(?:\d+|"(?:[^"\\]|\\.)*")\])?)'
_LINE = re.compile(
    _ADDR
    + r": (?P<verb>Refreshing state\.\.\.|Creation complete after [^\[]*|Modifications complete after [^\[]*|"
    r"Import complete|Importing from ID|Preparing import\.\.\.|Read complete after [^\[]*|Destruction complete after [^\[]*|"
    r"Destroying\.\.\.|Still [a-z]+\.\.\.)\s*(?:\[id=(?P<id>[^\]\n]*)\])?"
)
_IMPORT_FROM = re.compile(_ADDR + r': (?:Importing from ID|Preparing import\.\.\.) \[id=(?P<id>[^\]\n]*)\]')
# `terraform import` prints: aws_vpc.main: Importing from ID "vpc-123"...
_IMPORT_QUOTED = re.compile(_ADDR + r': Importing from ID (?P<id>"(?:[^"\\]|\\.)*")\.\.\.')


@dataclass
class Harvested:
    address: str
    id: str
    source: str  # e.g. "log:ci-run-123.txt:812" or "state:old.tfstate"
    exact: bool  # True when the value is known to be a valid import ID


def parse_log(text: str, source: str) -> dict[str, Harvested]:
    """Latest ID per address from plan/apply output. Later lines win; destroys remove."""
    out: dict[str, Harvested] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = _ANSI.sub("", raw)
        for m in _IMPORT_QUOTED.finditer(line):
            address = m.group("addr")
            a = A.try_parse(address)
            if a is not None and a.mode == "managed":
                out[address] = Harvested(address, json.loads(m.group("id")), f"log:{source}:{n}", True)
        for m in _LINE.finditer(line):
            address, verb, rid = m.group("addr"), m.group("verb"), m.group("id")
            a = A.try_parse(address)
            if a is None or a.mode == "data":
                continue
            if verb.startswith("Destruction complete"):
                out.pop(address, None)
                continue
            if not rid:
                continue
            exact = verb.startswith(("Importing from ID", "Preparing import"))
            if not exact and a.type in STATE_ID_NOT_IMPORTABLE:
                continue
            out[address] = Harvested(address, rid, f"log:{source}:{n}", exact)
    return out


def parse_state(state: dict, source: str, ctx: Ctx) -> tuple[dict[str, Harvested], dict[str, dict]]:
    """IDs from an old state file. Returns (ids, attributes-by-address)."""
    ids: dict[str, Harvested] = {}
    attrs: dict[str, dict] = {}
    for r in state.get("resources", []):
        if r.get("mode") != "managed":
            continue
        prefix = (r["module"] + ".") if r.get("module") else ""
        for inst in r.get("instances", []):
            address = f"{prefix}{r['type']}.{r['name']}{render_index(inst.get('index_key'))}"
            a = inst.get("attributes") or {}
            attrs[address] = a
            rid = rule_id(r["type"], a, None, ctx)
            if not rid and r["type"] not in STATE_ID_NOT_IMPORTABLE:
                rid = a.get("id")
            if r["type"] in ("random_password", "random_string") and a.get("result"):
                rid = a["result"]
            if r["type"] == "random_id" and a.get("b64_url"):
                rid = a["b64_url"]
            if rid:
                ids[address] = Harvested(address, str(rid), f"state:{source}", True)
    return ids, attrs


def parse_plan_json(plan: dict, source: str, ctx: Ctx) -> dict[str, Harvested]:
    """A saved plan embeds the prior state: `terraform show -json old.tfplan`."""
    prior = (plan.get("prior_state") or {}).get("values") or {}
    out: dict[str, Harvested] = {}

    def walk(mod: dict) -> None:
        for r in mod.get("resources", []):
            if r.get("mode") != "managed":
                continue
            vals = r.get("values") or {}
            rid = rule_id(r["type"], vals, None, ctx)
            if not rid and r["type"] not in STATE_ID_NOT_IMPORTABLE:
                rid = vals.get("id")
            if rid:
                out[r["address"]] = Harvested(r["address"], str(rid), f"plan:{source}", True)
        for c in mod.get("child_modules", []):
            walk(c)

    walk(prior.get("root_module") or {})
    return out


def parse_overrides(path: Path) -> dict[str, Harvested]:
    """Manual `address = id` pairs. Accepts JSON {"addr": "id"} or lines of `addr<TAB or space>id`."""
    text = path.read_text()
    out: dict[str, Harvested] = {}
    try:
        data = json.loads(text)
        for k, v in data.items():
            out[k] = Harvested(k, str(v), f"ids:{path.name}", True)
        return out
    except json.JSONDecodeError:
        pass
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(_ADDR + r"\s*(?:=|\s)\s*(?P<id>.+)$", line)
        if not m:
            raise SystemExit(f"terrafound: can't parse {path}:{n}: {line!r}")
        rid = m.group("id").strip().strip('"')
        out[m.group("addr")] = Harvested(m.group("addr"), rid, f"ids:{path.name}:{n}", True)
    return out


def load_sources(paths: list[Path], ctx: Ctx) -> tuple[dict[str, Harvested], dict[str, dict]]:
    ids: dict[str, Harvested] = {}
    attrs: dict[str, dict] = {}
    for p in paths:
        text = p.read_text(errors="replace")
        stripped = text.lstrip()
        if stripped.startswith("{"):
            try:
                doc = json.loads(text)
            except json.JSONDecodeError:
                doc = None
            if isinstance(doc, dict) and "resources" in doc and "version" in doc:
                i, a = parse_state(doc, p.name, ctx)
                ids.update(i)
                attrs.update(a)
                continue
            if isinstance(doc, dict) and "prior_state" in doc:
                ids.update(parse_plan_json(doc, p.name, ctx))
                continue
        ids.update(parse_log(text, p.name))
    return ids, attrs


def old_outputs(paths: list[Path]) -> dict[str, dict]:
    """Root output values from old state files or `show -json` plan files: name -> {value, sensitive}.
    Later files win."""
    out: dict[str, dict] = {}
    for p in paths:
        text = p.read_text(errors="replace")
        if not text.lstrip().startswith("{"):
            continue
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(doc, dict):
            continue
        if "resources" in doc and "version" in doc:
            outs = doc.get("outputs") or {}
        else:
            outs = ((doc.get("prior_state") or {}).get("values") or {}).get("outputs") or {}
        for name, o in outs.items():
            if isinstance(o, dict) and "value" in o:
                out[name] = {"value": o["value"], "sensitive": bool(o.get("sensitive"))}
    return out
