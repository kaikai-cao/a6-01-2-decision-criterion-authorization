"""Signed Context and Derivation manifests.

A collector signs the manifest root and its metadata. This proves integrity
of the recorded inputs; it does NOT prove that a malicious collector did not
omit an input that was never recorded. That completeness property is a trust
assumption of this stage.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Optional

from .canonical import canonical_bytes, commit
from .crypto import MerkleTree, public_key_from_hex, public_key_to_hex, sign_bytes, verify_bytes
from .memory import ALL_SOURCE_KINDS

__all__ = [
    "ManifestEntry",
    "ContextManifest",
    "DerivationEntry",
    "DerivationManifest",
    "CollectorRegistry",
]

CTX_DOMAIN = "ZKMA/CONTEXT_MANIFEST/v1"
DERIV_DOMAIN = "ZKMA/DERIVATION_MANIFEST/v1"


def _is_hex64(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _valid_signature(value: Optional[str]) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 128
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _valid_int(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value >= 0


@dataclass(frozen=True)
class ManifestEntry:
    event_id: str
    source_kind: str
    content_commitment: str
    memory_id: Optional[str] = None
    order: int = 0

    def core_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "source_kind": self.source_kind,
            "content_commitment": self.content_commitment,
            "memory_id": self.memory_id,
            "order": self.order,
        }


@dataclass(frozen=True)
class ContextManifest:
    """Ordered list of inputs actually placed into a model context."""

    manifest_id: str
    session_id: str
    turn_id: int
    ordered_entries: tuple[ManifestEntry, ...]
    sequence: int
    collector_id: str
    collector_signature: Optional[str] = None

    def __post_init__(self) -> None:
        # Input ORDER is semantic: never sort this tuple.
        object.__setattr__(self, "ordered_entries", tuple(self.ordered_entries))

    def entries_root(self) -> str:
        return MerkleTree.from_hex_strings(
            [entry.content_commitment for entry in self.ordered_entries]
        ).root_hex

    def core_dict(self) -> dict[str, Any]:
        return {
            "manifest_id": self.manifest_id,
            "session_id": self.session_id,
            "turn_id": self.turn_id,
            "ordered_entries": [entry.core_dict() for entry in self.ordered_entries],
            "entries_root": self.entries_root(),
            "sequence": self.sequence,
            "collector_id": self.collector_id,
        }

    def signing_bytes(self) -> bytes:
        return canonical_bytes(self.core_dict())

    def commitment(self) -> str:
        return commit(self.core_dict(), CTX_DOMAIN)

    def sign(self, private_key: Any) -> "ContextManifest":
        self.validate_structure()
        return replace(
            self, collector_signature=sign_bytes(private_key, self.signing_bytes())
        )

    def validate_structure(self) -> None:
        for name in ("manifest_id", "session_id", "collector_id"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name):
                raise ValueError(f"manifest field {name} must be a non-empty string")
        if not _valid_int(self.turn_id) or not _valid_int(self.sequence):
            raise ValueError("turn_id and sequence must be non-negative integers")
        if not self.ordered_entries:
            raise ValueError("a context manifest must have at least one entry")
        for index, entry in enumerate(self.ordered_entries):
            if not isinstance(entry.event_id, str) or not entry.event_id:
                raise ValueError("entry event_id must be a non-empty string")
            if entry.source_kind not in ALL_SOURCE_KINDS:
                raise ValueError(f"unknown entry source_kind: {entry.source_kind}")
            if not _is_hex64(entry.content_commitment):
                raise ValueError("entry content_commitment must be a 64-char hex digest")
            if entry.memory_id is not None and (
                not isinstance(entry.memory_id, str) or not entry.memory_id
            ):
                raise ValueError("entry memory_id must be a non-empty string or None")
            if entry.order != index:
                raise ValueError("manifest entries must preserve consecutive order")
        if self.collector_signature is not None and not _valid_signature(
            self.collector_signature
        ):
            raise ValueError("collector_signature has an invalid format")

    def verify(self, collector_public_key_hex: str) -> bool:
        try:
            self.validate_structure()
        except ValueError:
            return False
        if not self.collector_signature:
            return False
        try:
            public = public_key_from_hex(collector_public_key_hex)
        except (ValueError, TypeError):
            return False
        return verify_bytes(public, self.signing_bytes(), self.collector_signature)


@dataclass(frozen=True)
class DerivationEntry:
    """One input to a memory derivation, identified by its memory record."""

    event_id: str
    memory_id: str
    content_commitment: str
    source_kind: str

    def core_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "memory_id": self.memory_id,
            "content_commitment": self.content_commitment,
            "source_kind": self.source_kind,
        }


@dataclass(frozen=True)
class DerivationManifest:
    """Signed list of the real parent inputs used to derive a memory node."""

    manifest_id: str
    session_id: str
    output_memory_id: str
    inputs: tuple[DerivationEntry, ...]
    sequence: int
    collector_id: str
    collector_signature: Optional[str] = None

    def __post_init__(self) -> None:
        # Inputs are a set; canonical order makes the commitment reproducible.
        entries = tuple(self.inputs)
        ordered = sorted(entries, key=lambda e: canonical_bytes(e.core_dict()))
        object.__setattr__(self, "inputs", ordered)

    def inputs_root(self) -> str:
        return MerkleTree.from_hex_strings(
            [entry.content_commitment for entry in self.inputs]
        ).root_hex

    def core_dict(self) -> dict[str, Any]:
        return {
            "manifest_id": self.manifest_id,
            "session_id": self.session_id,
            "output_memory_id": self.output_memory_id,
            "inputs": [entry.core_dict() for entry in self.inputs],
            "inputs_root": self.inputs_root(),
            "sequence": self.sequence,
            "collector_id": self.collector_id,
        }

    def signing_bytes(self) -> bytes:
        return canonical_bytes(self.core_dict())

    def commitment(self) -> str:
        return commit(self.core_dict(), DERIV_DOMAIN)

    def sign(self, private_key: Any) -> "DerivationManifest":
        self.validate_structure()
        return replace(
            self, collector_signature=sign_bytes(private_key, self.signing_bytes())
        )

    def validate_structure(self) -> None:
        for name in ("manifest_id", "session_id", "output_memory_id", "collector_id"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name):
                raise ValueError(f"manifest field {name} must be a non-empty string")
        if not _valid_int(self.sequence):
            raise ValueError("sequence must be a non-negative integer")
        if not self.inputs:
            raise ValueError("a derivation manifest must have at least one input")
        for entry in self.inputs:
            if not isinstance(entry.event_id, str) or not entry.event_id:
                raise ValueError("input event_id must be a non-empty string")
            if not isinstance(entry.memory_id, str) or not entry.memory_id:
                raise ValueError("input memory_id must be a non-empty string")
            if entry.source_kind not in ALL_SOURCE_KINDS:
                raise ValueError(f"unknown input source_kind: {entry.source_kind}")
            if not _is_hex64(entry.content_commitment):
                raise ValueError("input content_commitment must be a 64-char hex digest")
        if self.collector_signature is not None and not _valid_signature(
            self.collector_signature
        ):
            raise ValueError("collector_signature has an invalid format")

    def verify(self, collector_public_key_hex: str) -> bool:
        try:
            self.validate_structure()
        except ValueError:
            return False
        if not self.collector_signature:
            return False
        try:
            public = public_key_from_hex(collector_public_key_hex)
        except (ValueError, TypeError):
            return False
        return verify_bytes(public, self.signing_bytes(), self.collector_signature)

    def matches_inputs(self, expected: dict[str, str]) -> bool:
        """Exact set equality with ``{memory_id: content_commitment}``."""
        actual = {entry.memory_id: entry.content_commitment for entry in self.inputs}
        if len(actual) != len(self.inputs):
            return False
        return actual == expected


class CollectorRegistry:
    """Mapping from collector id to its trusted Ed25519 public key."""

    def __init__(self) -> None:
        self._keys: dict[str, str] = {}

    def register(self, collector_id: str, public_key_hex: str) -> None:
        if not collector_id:
            raise ValueError("collector_id must be non-empty")
        key = public_key_from_hex(public_key_hex)
        self._keys[collector_id] = public_key_to_hex(key)

    def public_key_hex(self, collector_id: str) -> Optional[str]:
        return self._keys.get(collector_id)

    def is_trusted(self, collector_id: str) -> bool:
        return collector_id in self._keys
