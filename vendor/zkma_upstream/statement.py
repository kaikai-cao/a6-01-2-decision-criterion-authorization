"""Reserved interface for a future zero-knowledge statement.

This module only builds and checks ordinary JSON/JSON-compatible test vectors.
It does NOT contain a ``prove()`` function and provides no zero-knowledge
security. ``verify_reference_relation`` is a plain deterministic reference
check over the published statement and the private witness.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional, Sequence

from .action import ActionRequest
from .authority_registry import AuthorityRegistry
from .canonical import canonical_bytes, canonical_json, domain_hash_hex
from .checkpoint import Checkpoint
from .crypto import MerkleTree
from .grant import UserGrant, verify_grant_signature
from .lineage import LineageDAG
from .manifest import (
    CollectorRegistry,
    ContextManifest,
    DerivationEntry,
    DerivationManifest,
    ManifestEntry,
)
from .revocation import RevocationEvent, verify_revocation_signature

__all__ = [
    "PublicStatement",
    "PrivateWitness",
    "build_public_statement",
    "build_private_witness",
    "verify_reference_relation",
    "NULLIFIER_DOMAIN",
]

NULLIFIER_DOMAIN = "ZKMA/NULLIFIER/v1"


def _is_hex64(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def compute_nullifier(grant_id: str, nonce: str) -> str:
    return domain_hash_hex(
        NULLIFIER_DOMAIN,
        canonical_bytes({"grant_id": grant_id, "nonce": nonce}),
    )


@dataclass(frozen=True)
class PublicStatement:
    context_root: str
    authority_root: str
    revocation_root: str
    policy_hash: str
    action_hash: str
    schema_hash: str
    epoch: int
    nullifier: str

    def core_dict(self) -> dict[str, Any]:
        return {
            "context_root": self.context_root,
            "authority_root": self.authority_root,
            "revocation_root": self.revocation_root,
            "policy_hash": self.policy_hash,
            "action_hash": self.action_hash,
            "schema_hash": self.schema_hash,
            "epoch": self.epoch,
            "nullifier": self.nullifier,
        }

    def to_json(self) -> str:
        return canonical_json(self.core_dict())


@dataclass(frozen=True)
class PrivateWitness:
    memory_records: tuple[dict[str, Any], ...]
    lineage_edges: tuple[dict[str, str], ...]
    derivation_manifests: tuple[dict[str, Any], ...]
    signed_grant: dict[str, Any]
    revocation_witness: tuple[dict[str, Any], ...]
    context_entries: tuple[dict[str, Any], ...]
    merkle_paths: dict[str, Any]
    action: dict[str, Any]

    def core_dict(self) -> dict[str, Any]:
        return {
            "memory_records": list(self.memory_records),
            "lineage_edges": list(self.lineage_edges),
            "derivation_manifests": list(self.derivation_manifests),
            "signed_grant": self.signed_grant,
            "revocation_witness": list(self.revocation_witness),
            "context_entries": list(self.context_entries),
            "merkle_paths": self.merkle_paths,
            "action": self.action,
        }

    def to_json(self) -> str:
        return canonical_json(self.core_dict())


def build_public_statement(
    manifest: ContextManifest,
    checkpoint: Checkpoint,
    action: ActionRequest,
    policy_hash: str,
) -> PublicStatement:
    if not _is_hex64(policy_hash):
        raise ValueError("policy_hash must be a 64-char lowercase hex digest")
    return PublicStatement(
        context_root=manifest.entries_root(),
        authority_root=checkpoint.authority_root,
        revocation_root=checkpoint.revocation_root,
        policy_hash=policy_hash,
        action_hash=action.action_hash(),
        schema_hash=action.schema_hash,
        epoch=checkpoint.epoch,
        nullifier=compute_nullifier(action.grant_id, action.nonce),
    )


def _derivation_dict(manifest: DerivationManifest) -> dict[str, Any]:
    return {
        "manifest_id": manifest.manifest_id,
        "session_id": manifest.session_id,
        "output_memory_id": manifest.output_memory_id,
        "inputs": [entry.core_dict() for entry in manifest.inputs],
        "sequence": manifest.sequence,
        "collector_id": manifest.collector_id,
        "collector_signature": manifest.collector_signature,
    }


def build_private_witness(
    dag: LineageDAG,
    manifest: ContextManifest,
    derivation_manifests: Sequence[DerivationManifest],
    grant: UserGrant,
    revocations: Sequence[RevocationEvent],
    action: ActionRequest,
    merkle_paths: dict[str, Any],
) -> PrivateWitness:
    records = sorted(
        (record.core_dict() for record in dag.nodes.values()),
        key=lambda d: d["memory_id"],
    )
    signed_grant = dict(grant.core_dict())
    signed_grant["signature"] = grant.signature
    revocation_dicts = []
    for event in revocations:
        item = dict(event.core_dict())
        item["signature"] = event.signature
        revocation_dicts.append(item)
    return PrivateWitness(
        memory_records=tuple(records),
        lineage_edges=tuple(dag.lineage_edges()),
        derivation_manifests=tuple(_derivation_dict(m) for m in derivation_manifests),
        signed_grant=signed_grant,
        revocation_witness=tuple(revocation_dicts),
        context_entries=tuple(entry.core_dict() for entry in manifest.ordered_entries),
        merkle_paths=dict(merkle_paths),
        action=dict(action.core_dict()),
    )


def verify_reference_relation(
    public: PublicStatement,
    witness: PrivateWitness,
    registry: Optional[AuthorityRegistry] = None,
    collectors: Optional[CollectorRegistry] = None,
) -> bool:
    """Plain deterministic consistency check; NOT a zero-knowledge verifier."""
    try:
        if not all(
            _is_hex64(getattr(public, name))
            for name in (
                "context_root",
                "authority_root",
                "revocation_root",
                "policy_hash",
                "action_hash",
                "schema_hash",
                "nullifier",
            )
        ):
            return False
        if isinstance(public.epoch, bool) or not isinstance(public.epoch, int):
            return False

        action = ActionRequest(**witness.action)
        if action.action_hash() != public.action_hash:
            return False
        if action.schema_hash != public.schema_hash:
            return False
        if compute_nullifier(action.grant_id, action.nonce) != public.nullifier:
            return False

        entries = [ManifestEntry(**item) for item in witness.context_entries]
        context_root = MerkleTree.from_hex_strings(
            [entry.content_commitment for entry in entries]
        ).root_hex
        if context_root != public.context_root:
            return False
        if [entry.order for entry in entries] != list(range(len(entries))):
            return False

        grant = UserGrant(**witness.signed_grant)
        paths = witness.merkle_paths
        grant_path = paths.get("grant")
        if not isinstance(grant_path, list) or not MerkleTree.verify_hex(
            public.authority_root, grant.commitment(), grant_path
        ):
            return False
        if registry is not None:
            known = registry.get_grant(grant.grant_id)
            if known is None or known.commitment() != grant.commitment():
                return False
            pub = registry.issuers.public_key_hex(grant.issuer_id)
            if pub is None or not verify_grant_signature(grant, pub):
                return False

        revocation_paths = paths.get("revocations", {})
        if not witness.revocation_witness:
            if public.revocation_root != MerkleTree([]).root_hex:
                return False
        for item in witness.revocation_witness:
            event = RevocationEvent(**item)
            path = revocation_paths.get(event.event_id)
            if not isinstance(path, list) or not MerkleTree.verify_hex(
                public.revocation_root, event.commitment(), path
            ):
                return False
            if registry is not None:
                pub = registry.issuers.public_key_hex(event.issuer_id)
                if pub is None or not verify_revocation_signature(event, pub):
                    return False

        if collectors is not None:
            for raw in witness.derivation_manifests:
                item = dict(raw)
                item["inputs"] = tuple(
                    DerivationEntry(**entry) if isinstance(entry, dict) else entry
                    for entry in item["inputs"]
                )
                manifest = DerivationManifest(**item)
                pub = collectors.public_key_hex(manifest.collector_id)
                if pub is None or not manifest.verify(pub):
                    return False

        return True
    except Exception:
        return False
