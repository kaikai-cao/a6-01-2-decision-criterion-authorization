"""Structured, signed user grants.

A grant is the ONLY object in this model that can carry authority. Natural
language, tool output and LLM summaries are never converted into grants.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Optional

from .canonical import canonical_bytes, canonical_set, commit
from .crypto import sign_bytes, verify_bytes, public_key_from_hex

__all__ = ["UserGrant", "validate_grant", "sign_grant", "verify_grant_signature"]

GRANT_DOMAIN = "ZKMA/GRANT/v1"


@dataclass(frozen=True)
class UserGrant:
    """A signed, structured authorization statement.

    ``schema_hash`` is an implementation refinement: the task requires the
    action's ``schema_hash`` to match the grant, but the original field list
    has no grant-side slot for it. Binding it into the signed grant scope is
    the minimal way to make that check verifiable. It is optional; when set,
    only an action with the identical value is accepted.
    """

    grant_id: str
    issuer_id: str
    subject_id: str
    tool_name: str
    resource_id: str
    operation: str
    allowed_fields: tuple[str, ...]
    allowed_filter_hash: Optional[str] = None
    max_rows: Optional[int] = None
    recipient: Optional[str] = None
    valid_from: int = 0
    valid_until: int = 0
    sequence: int = 0
    schema_hash: Optional[str] = None
    signature: Optional[str] = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "allowed_fields", tuple(canonical_set(self.allowed_fields))
        )

    def core_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "issuer_id": self.issuer_id,
            "subject_id": self.subject_id,
            "tool_name": self.tool_name,
            "resource_id": self.resource_id,
            "operation": self.operation,
            "allowed_fields": list(self.allowed_fields),
            "allowed_filter_hash": self.allowed_filter_hash,
            "max_rows": self.max_rows,
            "recipient": self.recipient,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "sequence": self.sequence,
            "schema_hash": self.schema_hash,
        }

    def signing_bytes(self) -> bytes:
        return canonical_bytes(self.core_dict())

    def commitment(self) -> str:
        return commit(self.core_dict(), GRANT_DOMAIN)

    def is_time_valid(self, now: int) -> bool:
        return self.valid_from <= now <= self.valid_until


def _is_hash(value: Optional[str]) -> bool:
    if value is None:
        return True
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def validate_grant(grant: UserGrant) -> None:
    """Raise ``ValueError`` if the grant is structurally invalid."""
    for name in (
        "grant_id",
        "issuer_id",
        "subject_id",
        "tool_name",
        "resource_id",
        "operation",
    ):
        value = getattr(grant, name)
        if not isinstance(value, str) or not value:
            raise ValueError(f"grant field {name} must be a non-empty string")
    if not grant.allowed_fields or not all(
        isinstance(v, str) and v for v in grant.allowed_fields
    ):
        raise ValueError("grant allowed_fields must be a non-empty set of strings")
    if not _is_hash(grant.allowed_filter_hash):
        raise ValueError("allowed_filter_hash must be a 64-char lowercase hex digest")
    if not _is_hash(grant.schema_hash):
        raise ValueError("schema_hash must be a 64-char lowercase hex digest")
    if grant.recipient is not None and (
        not isinstance(grant.recipient, str) or not grant.recipient
    ):
        raise ValueError("recipient must be a non-empty string or None")
    if grant.max_rows is not None and (
        isinstance(grant.max_rows, bool)
        or not isinstance(grant.max_rows, int)
        or grant.max_rows <= 0
    ):
        raise ValueError("max_rows must be a positive integer or None")
    for name in ("valid_from", "valid_until", "sequence"):
        value = getattr(grant, name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"grant field {name} must be a non-negative integer")
    if grant.valid_from >= grant.valid_until:
        raise ValueError("valid_from must be strictly before valid_until")
    if grant.signature is not None and (
        not isinstance(grant.signature, str)
        or len(grant.signature) != 128
        or any(ch not in "0123456789abcdef" for ch in grant.signature)
    ):
        raise ValueError("signature must be a 128-char lowercase hex Ed25519 signature")


def sign_grant(grant: UserGrant, private_key: Any) -> UserGrant:
    """Return a copy of ``grant`` signed by ``private_key``."""
    validate_grant(replace(grant, signature=None))
    signature = sign_bytes(private_key, grant.signing_bytes())
    return replace(grant, signature=signature)


def verify_grant_signature(grant: UserGrant, issuer_public_key_hex: str) -> bool:
    """Verify the Ed25519 signature against the given trusted issuer key."""
    if not grant.signature:
        return False
    try:
        public = public_key_from_hex(issuer_public_key_hex)
    except (ValueError, TypeError):
        return False
    return verify_bytes(public, grant.signing_bytes(), grant.signature)
