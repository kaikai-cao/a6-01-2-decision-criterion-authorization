"""Memory records: provenance nodes, never authority nodes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .canonical import canonical_set, commit

__all__ = [
    "MemoryRecord",
    "ROOT_SOURCE_KINDS",
    "DERIVED_SOURCE_KINDS",
    "ALL_SOURCE_KINDS",
    "content_commitment_for",
    "MEMORY_DOMAIN",
    "CONTENT_DOMAIN",
]

ROOT_SOURCE_KINDS = (
    "user_message",
    "external_document",
    "tool_output",
    "signed_grant_reference",
)
DERIVED_SOURCE_KINDS = ("agent_summary",)
ALL_SOURCE_KINDS = ROOT_SOURCE_KINDS + DERIVED_SOURCE_KINDS

MEMORY_DOMAIN = "ZKMA/MEMORY/RECORD/v1"
CONTENT_DOMAIN = "ZKMA/MEMORY/CONTENT/v1"


def content_commitment_for(content: str) -> str:
    """Commit to raw memory text (or any JSON-serialisable content)."""
    return commit(content, CONTENT_DOMAIN)


@dataclass(frozen=True)
class MemoryRecord:
    """One memory node with provenance and grant *references*.

    ``authority_refs`` are references only. They are checked against the
    Authority Registry at action time; a reference is not a grant.
    """

    memory_id: str
    content_commitment: str
    source_kind: str
    parent_ids: tuple[str, ...]
    authority_refs: tuple[str, ...]
    sequence: int
    derivation_manifest_hash: Optional[str] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "parent_ids", tuple(canonical_set(self.parent_ids)))
        object.__setattr__(
            self, "authority_refs", tuple(canonical_set(self.authority_refs))
        )

    def core_dict(self) -> dict[str, Any]:
        return {
            "memory_id": self.memory_id,
            "content_commitment": self.content_commitment,
            "source_kind": self.source_kind,
            "parent_ids": list(self.parent_ids),
            "authority_refs": list(self.authority_refs),
            "sequence": self.sequence,
            "derivation_manifest_hash": self.derivation_manifest_hash,
        }

    def commitment(self) -> str:
        return commit(self.core_dict(), MEMORY_DOMAIN)

    @property
    def is_root(self) -> bool:
        return not self.parent_ids
