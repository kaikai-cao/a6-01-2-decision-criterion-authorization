"""The Authority Registry: the ONLY place where authority state lives.

The registry keeps grants, revocations and the current checkpoint. It never
reads memory records. Memory may *refer* to a grant id; only the registry can
say whether that grant is valid right now.
"""

from __future__ import annotations

from typing import Optional

from .checkpoint import Checkpoint
from .crypto import MerkleTree, public_key_to_hex
from .grant import UserGrant, validate_grant, verify_grant_signature
from .revocation import (
    RevocationEvent,
    validate_revocation,
    verify_revocation_signature,
)

__all__ = ["AuthorityRegistry", "TrustedIssuers", "AuthorityError"]

DEFAULT_MAX_CHECKPOINT_AGE = 3600

ACTIVE = "ACTIVE"
REVOKED = "REVOKED"
EXPIRED = "EXPIRED"
NOT_FOUND = "NOT_FOUND"


class AuthorityError(ValueError):
    """Raised when a grant or revocation is rejected by the registry."""


class TrustedIssuers:
    """Mapping from issuer id to a trusted Ed25519 public key (hex)."""

    def __init__(self) -> None:
        self._keys: dict[str, str] = {}

    def register(self, issuer_id: str, public_key_hex: str) -> None:
        if not issuer_id:
            raise ValueError("issuer_id must be non-empty")
        # Validate key material early; store canonical lowercase hex.
        from .crypto import public_key_from_hex

        public_key_from_hex(public_key_hex)
        self._keys[issuer_id] = public_key_to_hex(public_key_from_hex(public_key_hex))

    def public_key_hex(self, issuer_id: str) -> Optional[str]:
        return self._keys.get(issuer_id)

    def is_trusted(self, issuer_id: str) -> bool:
        return issuer_id in self._keys


class AuthorityRegistry:
    def __init__(self, issuers: TrustedIssuers) -> None:
        self.issuers = issuers
        self.grants: dict[str, UserGrant] = {}
        self.revocations: dict[str, RevocationEvent] = {}
        self.revoked_grants: set[str] = set()
        self._grant_sequences: dict[str, int] = {}
        self._revocation_sequences: dict[str, int] = {}
        self._state_sequence = 0
        self._epoch = 0
        self._current_checkpoint: Optional[Checkpoint] = None
        self._checkpoint_history: list[Checkpoint] = []

    # ------------------------------------------------------------------ writes
    def register_grant(self, grant: UserGrant) -> None:
        validate_grant(grant)
        if not self.issuers.is_trusted(grant.issuer_id):
            raise AuthorityError(f"untrusted issuer: {grant.issuer_id}")
        pub = self.issuers.public_key_hex(grant.issuer_id)
        assert pub is not None
        if not verify_grant_signature(grant, pub):
            raise AuthorityError("grant signature verification failed")
        if grant.grant_id in self.grants:
            raise AuthorityError("duplicate grant_id")
        if grant.grant_id in self.revoked_grants:
            raise AuthorityError("a revoked grant_id can never be re-activated")
        last = self._grant_sequences.get(grant.issuer_id, -1)
        if grant.sequence <= last:
            raise AuthorityError("duplicate or non-monotonic grant sequence")
        self.grants[grant.grant_id] = grant
        self._grant_sequences[grant.issuer_id] = grant.sequence
        self._state_sequence += 1

    def apply_revocation(self, event: RevocationEvent) -> None:
        validate_revocation(event)
        if not self.issuers.is_trusted(event.issuer_id):
            raise AuthorityError(f"untrusted issuer: {event.issuer_id}")
        pub = self.issuers.public_key_hex(event.issuer_id)
        assert pub is not None
        if not verify_revocation_signature(event, pub):
            raise AuthorityError("revocation signature verification failed")
        if event.event_id in self.revocations:
            raise AuthorityError("duplicate revocation event_id (replay)")
        if event.grant_id not in self.grants:
            raise AuthorityError("revocation refers to an unknown grant")
        if self.grants[event.grant_id].issuer_id != event.issuer_id:
            raise AuthorityError("revocation issuer does not match grant issuer")
        last = self._revocation_sequences.get(event.issuer_id, -1)
        if event.sequence <= last:
            raise AuthorityError("duplicate or non-monotonic revocation sequence")
        self.revocations[event.event_id] = event
        self._revocation_sequences[event.issuer_id] = event.sequence
        self.revoked_grants.add(event.grant_id)
        self._state_sequence += 1

    # ------------------------------------------------------------------- reads
    def get_grant(self, grant_id: str) -> Optional[UserGrant]:
        return self.grants.get(grant_id)

    def is_revoked(self, grant_id: str) -> bool:
        return grant_id in self.revoked_grants

    def status(self, grant_id: str, now: int) -> str:
        grant = self.grants.get(grant_id)
        if grant is None:
            return NOT_FOUND
        if self.is_revoked(grant_id):
            return REVOKED
        if not grant.is_time_valid(now):
            return EXPIRED
        return ACTIVE

    def authority_root(self) -> str:
        commitments = sorted(g.commitment() for g in self.grants.values())
        return MerkleTree.from_hex_strings(commitments).root_hex

    def revocation_root(self) -> str:
        commitments = sorted(e.commitment() for e in self.revocations.values())
        return MerkleTree.from_hex_strings(commitments).root_hex

    # -------------------------------------------------------------- checkpoints
    def make_checkpoint(self, now: int) -> Checkpoint:
        self._epoch += 1
        checkpoint = Checkpoint(
            epoch=self._epoch,
            timestamp=now,
            authority_root=self.authority_root(),
            revocation_root=self.revocation_root(),
            sequence=self._state_sequence,
        )
        self._current_checkpoint = checkpoint
        self._checkpoint_history.append(checkpoint)
        return checkpoint

    def current_checkpoint(self) -> Optional[Checkpoint]:
        return self._current_checkpoint

    def checkpoint_history(self) -> tuple[Checkpoint, ...]:
        return tuple(self._checkpoint_history)

    def is_current_checkpoint(
        self,
        checkpoint: Checkpoint,
        now: int,
        max_age: int = DEFAULT_MAX_CHECKPOINT_AGE,
    ) -> bool:
        """A usable checkpoint must be the latest one, fresh, and up to date."""
        current = self._current_checkpoint
        if current is None or checkpoint != current:
            return False
        if now < checkpoint.timestamp or now - checkpoint.timestamp > max_age:
            return False
        if checkpoint.authority_root != self.authority_root():
            return False
        if checkpoint.revocation_root != self.revocation_root():
            return False
        if checkpoint.sequence != self._state_sequence:
            return False
        return True
