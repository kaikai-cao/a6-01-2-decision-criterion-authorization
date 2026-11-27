"""Deterministic encoding and domain-separated SHA-256 commitments.

All commitments used by the reference model go through this module. The rules
are deliberately strict because a commitment is only reproducible if the
encoding is unambiguous:

* JSON with sorted keys and no whitespace (RFC 8785-like, but intentionally
  simpler and restricted to the types we actually use);
* no floating-point numbers at all (``allow_nan=False`` alone is not enough);
* set-like values are converted to sorted, de-duplicated lists at the call
  site (see :func:`canonical_set`), and :func:`canonical_bytes` also accepts
  real ``set`` / ``frozenset`` objects and normalises them;
* list order is preserved -- only sets are sorted, because ordered inputs
  (e.g. context entries) are semantically ordered;
* every hash is domain-separated with an ASCII label and a NUL separator.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable

__all__ = [
    "CanonicalizationError",
    "canonical_set",
    "canonical_bytes",
    "canonical_json",
    "domain_hash",
    "domain_hash_hex",
    "commit",
]


class CanonicalizationError(ValueError):
    """Raised when an object cannot be encoded deterministically."""


def canonical_set(values: Iterable[Any]) -> list[Any]:
    """Return a sorted, de-duplicated list suitable for a set-valued field."""
    items = list(values)
    seen: dict[str, Any] = {}
    for item in items:
        key = json.dumps(
            _normalize(item),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        seen.setdefault(key, _normalize(item))
    return [seen[key] for key in sorted(seen)]


def _normalize(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        raise CanonicalizationError(
            "floating point values are forbidden in canonical encodings"
        )
    if isinstance(value, bytes):
        # Prefix disambiguates a byte string from an ordinary hex-looking text.
        return "0x" + value.hex()
    if isinstance(value, (set, frozenset)):
        return canonical_set(value)
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, val in value.items():
            if not isinstance(key, str):
                # str() keeps the encoding total, but we reject collisions.
                skey = str(key)
                if skey in result:
                    raise CanonicalizationError("ambiguous canonical dict key")
            else:
                skey = key
            result[skey] = _normalize(val)
        return result
    if isinstance(value, (list, tuple)):
        return [_normalize(item) for item in value]
    raise CanonicalizationError(
        f"unsupported type in canonical encoding: {type(value).__name__}"
    )


def canonical_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON bytes for ``obj``."""
    normalized = _normalize(obj)
    try:
        text = json.dumps(
            normalized,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:  # pragma: no cover - guarded above
        raise CanonicalizationError(str(exc)) from exc
    return text.encode("utf-8")


def canonical_json(obj: Any) -> str:
    """Deterministic JSON text (same bytes as :func:`canonical_bytes`)."""
    return canonical_bytes(obj).decode("utf-8")


def domain_hash(domain: str, data: bytes) -> bytes:
    """SHA-256(domain || 0x00 || data); ``domain`` must be non-empty ASCII."""
    if not isinstance(domain, str) or not domain:
        raise ValueError("hash domain must be a non-empty string")
    try:
        label = domain.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("hash domain must be ASCII") from exc
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    return hashlib.sha256(label + b"\x00" + data).digest()


def domain_hash_hex(domain: str, data: bytes) -> str:
    return domain_hash(domain, data).hex()


def commit(obj: Any, domain: str) -> str:
    """Commit to a deterministically encoded object under ``domain``."""
    return domain_hash_hex(domain, canonical_bytes(obj))
