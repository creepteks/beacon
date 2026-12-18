"""Tolerant version parsing/comparison and range matching.

Stack components use many version schemes (semver, PEP 440, OpenSSL letters,
distro suffixes), so this is a deliberately loose comparator:

* a leading "v" and an epoch ("1:") are handled, build metadata ("+abc") dropped
* the string is tokenised into integers and words
* pre-release words (alpha, beta, rc, dev, ...) sort *before* the release
* other trailing words/numbers sort *after* (1.0.2k > 1.0.2, 1.2.3-4 > 1.2.3)
* trailing zeros are insignificant (1.2 == 1.2.0)
"""
from __future__ import annotations

import functools
import re

_PRE = {"dev": 0, "snapshot": 0, "nightly": 0, "canary": 0,
        "a": 1, "alpha": 1, "b": 2, "beta": 2, "m": 2, "milestone": 2,
        "pre": 3, "preview": 3, "c": 4, "rc": 4, "cr": 4}
_IGNORED = {"final", "release", "ga", "stable", "v"}
_TOKEN = re.compile(r"\d+|[a-z]+")


def parse(version: str) -> tuple[int, list]:
    """Return (epoch, tokens). Tokens are sortable tuples."""
    s = str(version or "").strip().lower()
    epoch = 0
    m = re.match(r"^(\d+):(.+)$", s)
    if m:
        epoch, s = int(m.group(1)), m.group(2)
    s = s.split("+", 1)[0]
    tokens = []
    for tok in _TOKEN.findall(s):
        if tok.isdigit():
            tokens.append((2, int(tok), ""))
        elif tok in _IGNORED:
            continue
        elif tok in _PRE:
            tokens.append((0, _PRE[tok], tok))
        else:
            tokens.append((1, 0, tok))
    return epoch, tokens


def compare(a: str, b: str) -> int:
    """Return -1, 0 or 1 like the classic cmp()."""
    ea, ta = parse(a)
    eb, tb = parse(b)
    if ea != eb:
        return -1 if ea < eb else 1
    for x, y in zip(ta, tb):
        if x != y:
            return -1 if x < y else 1
    if len(ta) == len(tb):
        return 0
    longer, sign = (ta, 1) if len(ta) > len(tb) else (tb, -1)
    for tok in longer[min(len(ta), len(tb)):]:
        if tok[0] == 0:          # pre-release marker: longer one is older
            return -sign
        if tok == (2, 0, ""):    # trailing zero: keep looking
            continue
        return sign
    return 0


def in_range(version: str, *, start_incl: str | None = None, start_excl: str | None = None,
             end_incl: str | None = None, end_excl: str | None = None) -> bool:
    """NVD-style range check (versionStartIncluding / ...EndExcluding)."""
    if start_incl and compare(version, start_incl) < 0:
        return False
    if start_excl and compare(version, start_excl) <= 0:
        return False
    if end_incl and compare(version, end_incl) > 0:
        return False
    if end_excl and compare(version, end_excl) >= 0:
        return False
    return True


_SPEC = re.compile(r"^\s*(<=|>=|<|>|==|=|!=)?\s*(\S+)\s*$")


def satisfies(version: str, spec: str) -> bool | None:
    """Evaluate a GitHub-advisory style range such as ">= 1.0, < 1.4.2".

    Returns None when the expression cannot be parsed (caller decides).
    """
    if not spec or not spec.strip():
        return None
    for part in spec.split(","):
        m = _SPEC.match(part)
        if not m:
            return None
        op, target = m.group(1) or "=", m.group(2)
        c = compare(version, target)
        ok = {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0,
              "=": c == 0, "==": c == 0, "!=": c != 0}[op]
        if not ok:
            return False
    return True


def osv_affected(version: str, events: list[dict]) -> bool:
    """Evaluate an OSV SEMVER/ECOSYSTEM range (list of single-key events)."""
    def key(ev):
        return next(iter(ev.items()))
    affected = False
    limit = None
    ordered = []
    for ev in events or []:
        if not ev:
            continue
        kind, val = key(ev)
        if kind == "limit":
            limit = val
        else:
            ordered.append((kind, val))

    def order(p, q):
        if p[1] == q[1]:
            return 0
        if p[1] == "0":
            return -1
        if q[1] == "0":
            return 1
        return compare(p[1], q[1])
    ordered.sort(key=functools.cmp_to_key(order))
    for kind, val in ordered:
        if kind == "introduced":
            if val == "0" or compare(version, val) >= 0:
                affected = True
        elif kind == "fixed":
            if val != "0" and compare(version, val) >= 0:
                affected = False
        elif kind == "last_affected":
            if compare(version, val) > 0:
                affected = False
    if limit and limit != "*" and compare(version, limit) >= 0:
        affected = False
    return affected


# ---------------------------------------------------------------- CPE helpers

def norm_product(name: str) -> str:
    return re.sub(r"[\s\-]+", "_", str(name or "").strip().lower())


def parse_cpe(value: str) -> dict | None:
    """Accept "vendor:product", "a:vendor:product" or a (partial) cpe:2.3 string."""
    s = str(value or "").strip().lower()
    if not s:
        return None
    if s.startswith("cpe:2.3:"):
        s = s[len("cpe:2.3:"):]
    elif s.startswith("cpe:/"):
        s = s[len("cpe:/"):]
    parts = s.split(":")
    if len(parts) >= 3 and parts[0] in ("a", "o", "h", "*"):
        part, vendor, product = parts[0], parts[1], parts[2]
        version = parts[3] if len(parts) > 3 else "*"
    elif len(parts) == 2:
        part, vendor, product, version = "a", parts[0], parts[1], "*"
    else:
        return None
    if not vendor or not product or not re.match(r"^[\w.\-*~%\\!+]+$", vendor + product):
        return None
    return {"part": part, "vendor": vendor, "product": product, "version": version}


def cpe_match_applies(match: dict, version: str, products: set[str], vendor: str | None = None) -> bool | None:
    """Evaluate one NVD cpeMatch entry.

    Returns None if the entry is about another product, otherwise True/False
    for "the given version is inside this vulnerable range".
    """
    cpe = parse_cpe(match.get("criteria", ""))
    if not cpe or cpe["product"] not in products:
        return None
    if vendor and cpe["vendor"] not in (vendor, "*"):
        return None
    if not match.get("vulnerable", True):
        return False
    bounds = {
        "start_incl": match.get("versionStartIncluding"),
        "start_excl": match.get("versionStartExcluding"),
        "end_incl": match.get("versionEndIncluding"),
        "end_excl": match.get("versionEndExcluding"),
    }
    if any(bounds.values()):
        return in_range(version, **bounds)
    if cpe["version"] in ("*", "-", ""):
        return True
    return compare(version, cpe["version"].replace("\\", "")) == 0
