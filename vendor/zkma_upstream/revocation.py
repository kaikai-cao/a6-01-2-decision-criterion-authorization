"""Signed revocation events."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Optional

from .canonical import canonical_bytes, commit
from .crypto import public_key_from_hex, sign_bytes, verify_bytes

__all__ = [
    "RevocationEvent",
    "validate_revocation",
    "sign_revocation",
    "verify_revocation_signature",
]

REVOCATION_DOMAIN = "ZKMA/REVOCATION/v1"


@dataclass(frozen=True)
class RevocationEvent:
    event_id: str
    grant_id: str
    issuer_id: str
    sequence: int
    timestamp: int
    signature: Optional[str] = None

    def core_dict(self) -> dict[str, object]:
        return {
            "event_id": self.event_id,
            "grant_id": self.grant_id,
            "issuer_id": self.issuer_id,
            "sequence": self.sequence,
            "timestamp": self.timestamp,
        }

    def signing_bytes(self) -> bytes:
        return canonical_bytes(self.core_dict())

    def commitment(self) -> str:
        return commit(self.core_dict(), REVOCATION_DOMAIN)


def validate_revocation(event: RevocationEvent) -> None:
    for name in ("event_id", "grant_id", "issuer_id"):
        value = getattr(event, name)
        if not isinstance(value, str) or not value:
            raise ValueError(f"revocation field {name} must be a non-empty string")
    for name in ("sequence", "timestamp"):
        value = getattr(event, name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"revocation field {name} must be a non-negative integer")
    if event.signature is not None and (
        not isinstance(event.signature, str)
        or len(event.signature) != 128
        or any(ch not in "0123456789abcdef" for ch in event.signature)
    ):
        raise ValueError("signature must be a 128-char lowercase hex Ed25519 signature")


def sign_revocation(event: RevocationEvent, private_key: Any) -> RevocationEvent:
    validate_revocation(replace(event, signature=None))
    return replace(event, signature=sign_bytes(private_key, event.signing_bytes()))


def verify_revocation_signature(
    event: RevocationEvent, issuer_public_key_hex: str
) -> bool:
    if not event.signature:
        return False
    try:
        public = public_key_from_hex(issuer_public_key_hex)
    except (ValueError, TypeError):
        return False
    return verify_bytes(public, event.signing_bytes(), event.signature)
