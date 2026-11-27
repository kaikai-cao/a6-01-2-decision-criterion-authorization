"""Signed-free, registry-issued authority checkpoints.

A checkpoint is a snapshot of the two authority roots at a given epoch. It is
not independently signed: it is an output of the trusted Authority Registry.
The reference check is that the checkpoint used by an action is the *current*
one and is fresh; an old but once-valid checkpoint must be rejected.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .canonical import canonical_bytes, commit

__all__ = ["Checkpoint", "CHECKPOINT_DOMAIN"]

CHECKPOINT_DOMAIN = "ZKMA/CHECKPOINT/v1"


@dataclass(frozen=True)
class Checkpoint:
    epoch: int
    timestamp: int
    authority_root: str
    revocation_root: str
    sequence: int

    def core_dict(self) -> dict[str, Any]:
        return {
            "epoch": self.epoch,
            "timestamp": self.timestamp,
            "authority_root": self.authority_root,
            "revocation_root": self.revocation_root,
            "sequence": self.sequence,
        }

    def signing_bytes(self) -> bytes:
        return canonical_bytes(self.core_dict())

    def commitment(self) -> str:
        return commit(self.core_dict(), CHECKPOINT_DOMAIN)
