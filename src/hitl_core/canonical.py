"""Strict deterministic canonical JSON (no floats, no non-string keys) & encoding helpers."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any


class CanonicalJSONError(ValueError):
    """Raised when an object violates strict no-float canonical JSON rules."""


def _validate_canonical_value(val: Any, path: str = "$") -> None:
    if val is None or isinstance(val, (bool, str)):
        return
    if isinstance(val, int):
        # Safe IEEE-754 integer range so JS & Python agree byte-for-byte
        if val < -(2**53 - 1) or val > (2**53 - 1):
            raise CanonicalJSONError(f"Integer out of safe JS range at {path}: {val}")
        return
    if isinstance(val, float):
        raise CanonicalJSONError(f"Floats are forbidden in canonical HITL payloads at {path}: {val!r}")
    if isinstance(val, list):
        for idx, item in enumerate(val):
            _validate_canonical_value(item, f"{path}[{idx}]")
        return
    if isinstance(val, dict):
        for k, v in val.items():
            if not isinstance(k, str):
                raise CanonicalJSONError(f"Non-string dict key at {path}: {k!r}")
            _validate_canonical_value(v, f"{path}.{k}")
        return
    raise CanonicalJSONError(f"Unsupported type {type(val).__name__} at {path}")


def canonical_json(obj: Any) -> str:
    """Serialize obj deterministically (UTF-8, sorted keys, compact separators, zero floats)."""
    _validate_canonical_value(obj)
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_bytes(obj: Any) -> bytes:
    return canonical_json(obj).encode("utf-8")


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def require_strict_int(val: Any, name: str) -> int:
    """Reject booleans, floats, strings, and None where a strict integer is required."""
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{name}_MUST_BE_INT")
    return val


_CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def neutralize_csv_cell(val: Any) -> str:
    """Prevent spreadsheet formula injection (CSV/Excel DDE) in exported reports."""
    text = "" if val is None else str(val)
    stripped = text.lstrip(" ")
    if stripped and stripped[0] in _CSV_DANGEROUS_PREFIXES:
        return "'" + text
    return text
