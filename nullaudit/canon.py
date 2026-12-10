"""RFC 8785 (JCS) canonical JSON for the subset NullAudit uses.

Allowed values: dict (string keys), list, str, int (|n| <= 2**53 - 1), bool, None.
Floats are rejected on purpose: JCS relies on ECMAScript number formatting and
the design keeps every hashed value an integer or a string.
"""
from __future__ import annotations

import json

MAX_SAFE_INT = 2 ** 53 - 1


class CanonError(ValueError):
    pass


def _key(k: str) -> bytes:
    # JCS sorts member names by their UTF-16 code units.
    return k.encode("utf-16-be")


def _enc(value, out: list) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise CanonError("integer outside the I-JSON safe range; send it as a string")
        out.append(str(value))
    elif isinstance(value, float):
        raise CanonError("floats are not allowed in canonical entries")
    elif isinstance(value, str):
        # json.dumps(ensure_ascii=False) escapes exactly what ECMAScript JSON.stringify
        # escapes (quote, backslash, C0 controls with the short forms) and leaves the rest.
        out.append(json.dumps(value, ensure_ascii=False))
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _enc(item, out)
        out.append("]")
    elif isinstance(value, dict):
        out.append("{")
        first = True
        for k in sorted(value.keys(), key=lambda x: _key(_check_key(x))):
            if not first:
                out.append(",")
            first = False
            out.append(json.dumps(k, ensure_ascii=False))
            out.append(":")
            _enc(value[k], out)
        out.append("}")
    else:
        raise CanonError(f"unsupported type {type(value).__name__}")


def _check_key(k) -> str:
    if not isinstance(k, str):
        raise CanonError("object keys must be strings")
    return k


def canonicalize(value) -> str:
    out: list[str] = []
    _enc(value, out)
    return "".join(out)


def canonical_bytes(value) -> bytes:
    return canonicalize(value).encode("utf-8")


def is_canonical(text: str) -> bool:
    """True when text parses and re-serialises to exactly the same string."""
    try:
        parsed = json.loads(text, parse_float=_no_float, parse_constant=_no_float)
    except (ValueError, CanonError):
        return False
    try:
        return canonicalize(parsed) == text
    except CanonError:
        return False


def _no_float(_):
    raise CanonError("floats are not allowed")
