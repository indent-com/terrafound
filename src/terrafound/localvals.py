"""Recover values of local-only resources (random_password, random_id, ...) from their consumers.

A random_password has no remote object, so its value has to come from wherever it was written:
an SSM parameter, a Secrets Manager secret, a connection string. We import each one with a
recognizable sentinel value, plan, and read the consumers' diffs: wherever the planned value
contains the sentinel, the live value has the real secret in the same position.

Only import plans (or `terraform import`), `state rm`, local state edits of the random_*
resources, and `plan` run here. Nothing is applied.
"""

from __future__ import annotations

import base64
import binascii
import urllib.parse
import uuid
from dataclasses import dataclass, field

from . import log
from .commit import commit
from .plan import Pending
from .tf import Terraform, TerraformError, state_instances

# Config inputs that `import` resets to defaults and that force replacement when they differ.
INPUT_ATTRS = {
    "random_password": ["length", "special", "upper", "lower", "numeric", "number", "min_lower", "min_upper",
                        "min_numeric", "min_special", "override_special", "keepers"],
    "random_string": ["length", "special", "upper", "lower", "numeric", "number", "min_lower", "min_upper",
                      "min_numeric", "min_special", "override_special", "keepers"],
    "random_id": ["byte_length", "keepers", "prefix"],
    "random_uuid": ["keepers"],
}


@dataclass
class Probe:
    p: Pending
    sentinel: str  # import id
    forms: dict[str, str] = field(default_factory=dict)  # form name -> string that appears in consumers
    found: dict[str, set[str]] = field(default_factory=dict)  # import id -> consumer addresses
    unaligned: set[str] = field(default_factory=set)  # list/set positions that couldn't be matched


def _sentinel(p: Pending, i: int) -> Probe | None:
    tag = f"TFND{i:03d}"
    if p.type in ("random_password", "random_string"):
        n = int(p.after.get("length") or 0)
        if n < len(tag) + 4:
            return None
        s = (tag + "Zq" * n)[:n]
        return Probe(p, s, {"raw": s})
    if p.type == "random_id":
        # The tag plus a two-byte probe number: unique for every probe at any byte_length >= 6.
        n = int(p.after.get("byte_length") or 0)
        if n < len(SENTINEL_TAG) + 2 or i >= 1 << 16:
            return None
        raw = (SENTINEL_TAG + i.to_bytes(2, "big") + bytes(range(97, 97 + 26)) * 4)[:n]
        b64u = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        return Probe(p, b64u, {
            "b64_url": b64u,
            "b64_std": base64.b64encode(raw).decode(),
            "hex": raw.hex(),
            "dec": str(int.from_bytes(raw, "big")),
        })
    if p.type == "random_uuid":
        s = str(uuid.UUID(int=0xF00D0000 + i))
        return Probe(p, s, {"raw": s})
    return None


SENTINEL_TAG = b"TFND"
_UUID_SENTINEL = "00000000-0000-0000-0000-0000f00d"


def is_sentinel(type_: str, attrs: dict) -> bool:
    """True if a random_* instance in state still holds a probe value."""
    if type_ in ("random_password", "random_string"):
        return str(attrs.get("result") or "").startswith(SENTINEL_TAG.decode())
    if type_ == "random_id":
        b64 = str(attrs.get("b64_url") or attrs.get("id") or "")
        try:
            return base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4)).startswith(SENTINEL_TAG)
        except (ValueError, binascii.Error):
            return False
    if type_ == "random_uuid":
        return str(attrs.get("result") or attrs.get("id") or "").startswith(_UUID_SENTINEL)
    return False


def drop_leftover_sentinels(tf: Terraform) -> set[str]:
    st = tf.read_state()
    if not st:
        return set()
    bad = {a for a, (r, i) in state_instances(st).items() if is_sentinel(r["type"], i.get("attributes") or {})}
    if bad:
        log.warn(f"removing probe values left in state by an interrupted run: {', '.join(sorted(bad))}")
        tf.remove_instances(bad)
    return bad


def _to_import_id(probe: Probe, form: str, value: str) -> str | None:
    if probe.p.type in ("random_password", "random_string", "random_uuid"):
        n = probe.p.after.get("length")
        for cand in (value, urllib.parse.unquote(value)):
            if n is None or len(cand) == n:
                return cand
        return None
    try:
        if form == "b64_url":
            raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        elif form == "b64_std":
            raw = base64.b64decode(value)
        elif form == "hex":
            raw = bytes.fromhex(value)
        elif form == "dec":
            raw = int(value).to_bytes(int(probe.p.after.get("byte_length") or 0), "big")
        else:
            return None
    except (ValueError, binascii.Error, OverflowError):
        return None
    if len(raw) != int(probe.p.after.get("byte_length") or 0):
        return None
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _leaves(x: object, path: tuple = ()):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from _leaves(v, path + (k,))
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from _leaves(v, path + (i,))
    else:
        yield path, x


def _at(x: object, path: tuple) -> object:
    for k in path:
        try:
            x = x[k]  # type: ignore[index]
        except (KeyError, IndexError, TypeError):
            return None
    return x


_UNALIGNED = object()


def _fits(live: object, leaf: str, needles: list[str]) -> bool:
    """Whether `live` can be the real value behind `leaf`: same text around the probe."""
    s = next((n for n in needles if n in leaf), None)
    if s is None or not isinstance(live, str):
        return False
    pre, _, suf = leaf.partition(s)
    return s not in suf and live.startswith(pre) and live.endswith(suf) and len(live) >= len(pre) + len(suf)


def _pair_elements(before: list, after: list, needles: list[str]) -> dict[int, int]:
    """Pair changed elements of `after` that contain probes with elements of `before`. Lists and
    sets look the same in plan JSON, and a set can reorder when a value changes, so position isn't
    trusted. A candidate must have changed (it isn't in `after`) and have the same text around
    every probe. Agreement on the other values narrows it further; when nothing agrees (a sibling
    value is drifting), the looser match is used only if the list gains or loses no elements, so a
    new element can't take an existing one's value. A pair is accepted only when it is the
    element's single candidate and no other element has that same single candidate; accepted pairs
    drop out of the other candidate lists until nothing changes."""
    changed = [j for j, b in enumerate(before) if b not in after]
    added = [k for k, a in enumerate(after) if a not in before]
    cands: dict[int, list[int]] = {}
    for k, elem in enumerate(after):
        leaves = list(_leaves(elem))
        probed = [(p, v) for p, v in leaves if isinstance(v, str) and any(n in v for n in needles)]
        if not probed:
            continue
        fixed = [(p, v) for p, v in leaves if (p, v) not in probed]
        c = [j for j in changed if all(_fits(_at(before[j], p), v, needles) for p, v in probed)]
        agree = [j for j in c if all(_at(before[j], p) == v for p, v in fixed)]
        cands[k] = agree or (c if len(changed) == len(added) else [])
    pairs: dict[int, int] = {}
    while True:
        claims: dict[int, int] = {}
        for k, c in cands.items():
            if k not in pairs and len(c) == 1:
                claims[c[0]] = claims.get(c[0], 0) + 1
        new = {k: c[0] for k, c in cands.items() if k not in pairs and len(c) == 1 and claims[c[0]] == 1}
        if not new:
            return pairs
        pairs.update(new)
        taken = set(pairs.values())
        cands = {k: (c if k in pairs else [j for j in c if j not in taken]) for k, c in cands.items()}


def _live_at(before: object, after: object, path: tuple, needles: list[str], cache: dict) -> object:
    for k in path:
        if isinstance(after, list):
            if not isinstance(before, list) or not isinstance(k, int):
                return None
            key = (id(before), id(after))
            if key not in cache:
                cache[key] = _pair_elements(before, after, needles)
            j = cache[key].get(k)
            if j is None:
                return _UNALIGNED
            before, after = before[j], after[k]
        else:
            before = before.get(k) if isinstance(before, dict) else None
            after = after.get(k) if isinstance(after, dict) else None
    return before


def scan(plan: dict, needles: dict, unaligned: dict | None = None) -> dict:
    """For each needle (key -> sentinel string), find resources already in state whose planned
    value contains the sentinel, and read the live value at the same position.
    Returns key -> {value: {where, ...}}. Places inside lists or sets where the matching live
    element can't be told apart are added to `unaligned` (key -> {where, ...}) instead."""
    out: dict = {}
    all_needles = list(needles.values())
    cache: dict = {}
    for rc in plan.get("resource_changes", []):
        ch = rc.get("change") or {}
        before, after = ch.get("before"), ch.get("after")
        if not isinstance(before, dict) or not isinstance(after, dict) or rc.get("type", "").startswith("random_"):
            continue
        for path, leaf in _leaves(after):
            if not isinstance(leaf, str):
                continue
            for key, s in needles.items():
                if s not in leaf:
                    continue
                live = _live_at(before, after, path, all_needles, cache)
                where = f"{rc['address']}.{'.'.join(map(str, path))}"
                if live is _UNALIGNED:
                    if unaligned is not None:
                        unaligned.setdefault(key, set()).add(where)
                    continue
                if not isinstance(live, str):
                    continue
                pre, _, suf = leaf.partition(s)
                if s in suf or not live.startswith(pre) or not live.endswith(suf) or len(live) < len(pre) + len(suf):
                    continue
                val = live[len(pre): len(live) - len(suf)]
                out.setdefault(key, {}).setdefault(val, set()).add(where)
    return out


def patch_inputs(tf: Terraform, p: Pending) -> None:
    """Set the random resource's config inputs in state to the configured values so the import
    doesn't plan a replacement. These attributes only exist in state."""
    st = tf.read_state()
    if not st:
        return
    inst = state_instances(st).get(p.address)
    if not inst:
        return
    attrs = inst[1].setdefault("attributes", {})
    for k in INPUT_ATTRS.get(p.type, []):
        if k in p.after and not p.after_unknown.get(k):
            if attrs.get(k) != p.after[k]:
                tf.state_edits.setdefault(p.address, set()).add(k)
            attrs[k] = p.after[k]
    if p.type in ("random_password", "random_string") and "numeric" in attrs:
        attrs["number"] = attrs["numeric"]
    tf.write_state(st)


def recover(tf: Terraform, locals_: list[Pending], harvested_ids: dict[str, str]) -> dict[str, tuple[str | None, str]]:
    """Returns address -> (import id or None, explanation)."""
    out: dict[str, tuple[str | None, str]] = {}
    probes: list[Probe] = []
    candidates: list[Probe] = []
    for i, p in enumerate(locals_):
        if p.address in harvested_ids:
            continue
        pr = _sentinel(p, i)
        if not pr:
            out[p.address] = (None, "too short to probe without ambiguity (or no probe form for this type); "
                                    "pass its value with --ids")
            continue
        candidates.append(pr)
    # Sentinel values must never stay in state, even if the probe is interrupted.
    try:
        res = commit(tf, {pr.p.address: pr.sentinel for pr in candidates})
        for pr in candidates:
            if pr.p.address not in res.imported:
                out[pr.p.address] = (None, f"sentinel import failed: {res.failed.get(pr.p.address, '')[:200]}")
                continue
            patch_inputs(tf, pr.p)
            probes.append(pr)

        if probes:
            planfile = tf.workdir / "probe.tfplan"
            try:
                tf.plan(planfile)
                plan = tf.show(planfile)
            except TerraformError as e:
                log.warn(f"probe plan failed: {e}")
                plan = {}
            needles = {(i, form): s for i, pr in enumerate(probes) for form, s in pr.forms.items()}
            unaligned: dict = {}
            for (i, form), hits in scan(plan, needles, unaligned).items():
                pr = probes[i]
                for val, where in hits.items():
                    rid = _to_import_id(pr, form, val)
                    if rid:
                        pr.found.setdefault(rid, set()).update(where)
            for (i, _), where in unaligned.items():
                probes[i].unaligned |= where
    finally:
        tf.remove_instances({pr.p.address for pr in candidates})
    final: dict[str, str] = {}
    why: dict[str, str] = {}
    for pr in probes:
        if len(pr.found) == 1:
            rid, where = next(iter(pr.found.items()))
            final[pr.p.address] = rid
            why[pr.p.address] = "recovered from " + ", ".join(sorted(where))
        elif len(pr.found) > 1:
            out[pr.p.address] = (None, f"consumers disagree on the value ({len(pr.found)} different values)")
        elif pr.unaligned:
            out[pr.p.address] = (None, "used inside a list or set where terrafound can't tell which live element "
                                       f"matches ({', '.join(sorted(pr.unaligned)[:3])}); find the value there and "
                                       "pass it with --ids")
        else:
            out[pr.p.address] = (None, "no readable consumer holds this value (write-only arguments such as RDS master_password can't be read back)")
    by_addr = {p.address: p for p in locals_}
    for address, rid in harvested_ids.items():
        if address in by_addr:
            final[address] = rid
            why[address] = "from harvested source"

    res = commit(tf, final)
    for address, rid in final.items():
        if address in res.imported:
            patch_inputs(tf, by_addr[address])
            out[address] = (rid, why[address])
        else:
            out[address] = (None, f"import failed: {res.failed.get(address, '')[:200]}")
    return out
