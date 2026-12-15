"""Parse Terraform resource instance addresses.

`module.net["a.b"].module.x[0].aws_subnet.private["us-west-2a"]` splits into module steps
and a resource step, each with an optional instance key.
"""

from __future__ import annotations

from dataclasses import dataclass


_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t", '"': '\\"', "\\": "\\\\"}


def quote_key(s: str) -> str:
    """Quote an instance key the way Terraform prints addresses: HCL string syntax, so printable
    non-ASCII stays as is and `${`/`%{` are escaped by doubling."""
    out = ['"']
    for i, ch in enumerate(s):
        nxt = s[i + 1] if i + 1 < len(s) else ""
        if ch in _ESCAPES:
            out.append(_ESCAPES[ch])
        elif ch in "$%" and nxt == "{":
            out.append(ch * 2)
        elif not ch.isprintable():
            out.append(f"\\u{ord(ch):04x}" if ord(ch) <= 0xFFFF else f"\\U{ord(ch):08x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def unquote_key(q: str) -> str:
    """Inverse of quote_key. Also accepts JSON-style escapes."""
    assert q[0] == q[-1] == '"', q
    s, out, i = q[1:-1], [], 0
    simple = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f"}
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            e = s[i + 1]
            if e in simple:
                out.append(simple[e])
                i += 2
                continue
            n = {"u": 4, "U": 8}.get(e)
            if n:
                out.append(chr(int(s[i + 2:i + 2 + n], 16)))
                i += 2 + n
                continue
        if ch in "$%" and s[i + 1:i + 3] == ch + "{":
            out.append(ch)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


@dataclass(frozen=True)
class Step:
    name: str
    key: object = None  # None, int or str

    def render(self) -> str:
        if self.key is None:
            return self.name
        if isinstance(self.key, int):
            return f"{self.name}[{self.key}]"
        return f"{self.name}[{quote_key(self.key)}]"


@dataclass(frozen=True)
class Address:
    modules: tuple[Step, ...]
    mode: str  # "managed" or "data"
    type: str
    name: str
    key: object = None

    @property
    def module_path(self) -> str:
        return ".".join(f"module.{m.render()}" for m in self.modules)

    @property
    def config_key(self) -> str:
        """Address with all instance keys removed, e.g. module.net.aws_subnet.private."""
        parts = [f"module.{m.name}" for m in self.modules]
        parts.append(("data." if self.mode == "data" else "") + f"{self.type}.{self.name}")
        return ".".join(parts)

    @property
    def module_config_key(self) -> str:
        return ".".join(f"module.{m.name}" for m in self.modules)

    def sibling(self, type_: str, name: str, key: object = None) -> "Address":
        return Address(self.modules, "managed", type_, name, key)

    def __str__(self) -> str:
        parts = [f"module.{m.render()}" for m in self.modules]
        res = Step(f"{self.type}.{self.name}", self.key).render()
        parts.append(("data." if self.mode == "data" else "") + res)
        return ".".join(parts)


def _read_key(s: str, i: int) -> tuple[object, int]:
    assert s[i] == "["
    i += 1
    if s[i] == '"':
        j = i + 1
        while True:
            if s[j] == "\\":
                j += 2
                continue
            if s[j] == '"':
                break
            j += 1
        key = unquote_key(s[i : j + 1])
        assert s[j + 1] == "]", s
        return key, j + 2
    j = s.index("]", i)
    return int(s[i:j]), j + 1


def _read_ident(s: str, i: int) -> tuple[str, int]:
    j = i
    while j < len(s) and (s[j].isalnum() or s[j] in "_-"):
        j += 1
    if j == i:
        raise ValueError(f"bad address {s!r} at {i}")
    return s[i:j], j


def parse(s: str) -> Address:
    i = 0
    modules: list[Step] = []
    mode = "managed"
    while True:
        ident, i = _read_ident(s, i)
        if ident == "module":
            assert s[i] == "."
            name, i = _read_ident(s, i + 1)
            key = None
            if i < len(s) and s[i] == "[":
                key, i = _read_key(s, i)
            modules.append(Step(name, key))
            assert s[i] == ".", s
            i += 1
            continue
        if ident == "data":
            mode = "data"
            assert s[i] == "."
            ident, i = _read_ident(s, i + 1)
        type_ = ident
        assert s[i] == ".", s
        name, i = _read_ident(s, i + 1)
        key = None
        if i < len(s) and s[i] == "[":
            key, i = _read_key(s, i)
        if i != len(s):
            raise ValueError(f"trailing characters in address {s!r}")
        return Address(tuple(modules), mode, type_, name, key)


def try_parse(s: str) -> Address | None:
    try:
        return parse(s)
    except (ValueError, AssertionError, IndexError):
        return None
