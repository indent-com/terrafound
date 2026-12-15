"""Turn each address that the plan wants to create into an import ID, or explain why not."""

from __future__ import annotations

from dataclasses import dataclass, field

from .harvest import Harvested
from .plan import Pending, PlanIndex
from .rules import NO_REMOTE_OBJECT_SAFE, shown_id, RECOVERABLE_LOCAL, UNRECOVERABLE, Ctx, rule_id

RESOLVED = "resolved"
AMBIGUOUS = "ambiguous"
UNRESOLVED = "unresolved"
NO_REMOTE = "no_remote_object"
UNRECOVERABLE_S = "unrecoverable"
LOCAL_VALUE = "local_value"
MISSING = "missing_remote"
FAILED = "import_failed"
LOOKUP_ERROR = "lookup_failed"
NEEDS_CONFIRMATION = "needs_confirmation"
DUPLICATE = "duplicate_id"


@dataclass
class Resolution:
    address: str
    type: str
    status: str
    id: str | None = None
    source: str = ""
    candidates: list[str] = field(default_factory=list)
    note: str = ""
    region_guess: str = ""  # set when lookups and rules used the default region
    scope: str = ""  # region; the same ID in two regions is two objects

    def to_json(self) -> dict:
        d = {"address": self.address, "type": self.type, "status": self.status}
        for k in ("id", "source", "note", "region_guess"):
            if getattr(self, k):
                d[k] = getattr(self, k)
        if self.id:
            d["id"] = shown_id(self.type, self.id)
        if self.candidates:
            d["candidates"] = [shown_id(self.type, c) for c in self.candidates]
        return d


def waiting_on(p: Pending) -> list[str]:
    return sorted(k for k, v in p.after_unknown.items() if v is True and k not in ("id", "arn", "tags_all"))


def scope_of(p: Pending) -> str:
    # Lookups run in one AWS session, so the region is what separates objects with the same ID.
    return p.region or ""


def resolve(
    pending: list[Pending],
    idx: PlanIndex,
    harvested: dict[str, Harvested],
    account: tuple[str, str] | None,
    aws=None,
    others=None,
    rejected: dict[str, set[str]] | None = None,
) -> list[Resolution]:
    rejected = rejected or {}
    out: list[Resolution] = []
    for p in pending:
        bad = rejected.get(p.address, set())
        ctx = Ctx(account_id=account[0] if account else None, partition=account[1] if account else "aws", region=p.region)
        h = harvested.get(p.address)
        if h and h.id not in bad:
            out.append(Resolution(p.address, p.type, RESOLVED, h.id, h.source))
            continue
        if p.type in NO_REMOTE_OBJECT_SAFE:
            out.append(Resolution(p.address, p.type, NO_REMOTE, note="no remote object; creating it only writes state"))
            continue
        if p.type in UNRECOVERABLE:
            out.append(Resolution(p.address, p.type, UNRECOVERABLE_S, note="cannot be imported; terraform will generate a new one"))
            continue
        if p.type in RECOVERABLE_LOCAL:
            out.append(Resolution(p.address, p.type, LOCAL_VALUE, note="value recovered from consumers in the probe step"))
            continue
        rid = rule_id(p.type, p.after, p.after_unknown, ctx)
        if rid and rid not in bad:
            out.append(Resolution(p.address, p.type, RESOLVED, rid, "rule"))
            continue
        lk = None
        src = ""
        if aws is not None and p.provider_short == "aws":
            lk, src = aws.lookup(p, idx), "aws"
        elif others is not None:
            lk, src = others.lookup(p.type, p.after, p.after_unknown), p.provider_short
        cands = [c for c in (lk.candidates if lk else []) if c not in bad]
        if lk and lk.error:
            out.append(Resolution(p.address, p.type, LOOKUP_ERROR, source=f"lookup:{src}", note=lk.error))
        elif len(cands) == 1 and lk.weak:
            out.append(Resolution(p.address, p.type, NEEDS_CONFIRMATION, candidates=cands, source=f"lookup:{src}",
                                  note=f"matched on {lk.evidence}"))
        elif len(cands) == 1:
            out.append(Resolution(p.address, p.type, RESOLVED, cands[0], f"lookup:{src}",
                                  note=f"matched on {lk.evidence}" if lk.evidence else ""))
        elif cands:
            out.append(Resolution(p.address, p.type, AMBIGUOUS, candidates=cands, source=f"lookup:{src}",
                                  note=f"{len(cands)} matching objects; pass the right one with --ids"
                                  + (f" (matched on {lk.evidence})" if lk.evidence else "")))
        else:
            w = waiting_on(p)
            note = f"waiting on unknown values: {', '.join(w)}" if w else "no rule or lookup matched"
            out.append(Resolution(p.address, p.type, UNRESOLVED, note=note))
    scope = {p.address: scope_of(p) for p in pending}
    for r in out:
        r.scope = scope[r.address]
    guessed = {p.address: p for p in pending if p.region_guess}
    for r in out:
        p = guessed.get(r.address)
        # Only resolutions that used the region: rules and lookups, not IDs from --ids or old files.
        used = r.source == "rule" or r.source.startswith("lookup:") or (r.status == UNRESOLVED and aws is not None)
        if p and used:
            r.region_guess = f"region {p.region} is a guess: {p.region_guess}"
    return out


def reject_duplicates(res: list[Resolution], imported: dict[str, str], scopes: dict[str, str]) -> None:
    """One object can't be managed at two addresses. If an ID resolves for more than one address of
    the same type in the same region (in this round, or already imported),
    none of them is imported. IDs you pass with --ids are trusted as given. `scopes` maps already
    imported addresses to their scope."""
    from . import addr as A

    taken: dict[tuple[str, str, str], list[str]] = {}
    for a, i in imported.items():
        pa = A.try_parse(a)
        if pa:
            taken.setdefault((pa.type, scopes.get(a, ""), i), []).append(a)
    groups: dict[tuple[str, str, str], list[Resolution]] = {}
    for r in res:
        if r.status == RESOLVED and r.id and not r.source.startswith("ids:"):
            groups.setdefault((r.type, r.scope, r.id), []).append(r)
    for key, rs in groups.items():
        others = taken.get(key, [])
        if len(rs) + len(others) < 2:
            continue
        for r in rs:
            rest = sorted({x.address for x in rs if x is not r} | set(others))
            r.status, r.candidates, r.id = DUPLICATE, [r.id], None
            r.note = (f"the same ID also resolved for {', '.join(rest)} in the same region; one object can't be "
                      "managed at two addresses. If they are different objects, pass the IDs with --ids")
