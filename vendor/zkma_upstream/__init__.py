"""ZK-MemAuth-0.1 reference model.

This package is a plain-Python reference implementation. It uses SHA-256,
Ed25519 and ordinary Merkle trees. It does NOT implement any zero-knowledge
proof system, and it does NOT prove anything about an LLM's internal semantics.
"""

from .canonical import (
    canonical_bytes,
    canonical_json,
    canonical_set,
    commit,
    domain_hash,
    domain_hash_hex,
)
from .crypto import (
    MerkleTree,
    generate_keypair,
    private_key_to_hex,
    public_key_to_hex,
    sign_bytes,
    verify_bytes,
)
from .grant import UserGrant, sign_grant, verify_grant_signature
from .revocation import RevocationEvent, sign_revocation, verify_revocation_signature
from .authority_registry import AuthorityRegistry, TrustedIssuers
from .checkpoint import Checkpoint
from .memory import (
    MemoryRecord,
    ROOT_SOURCE_KINDS,
    DERIVED_SOURCE_KINDS,
    content_commitment_for,
)
from .lineage import LineageDAG
from .manifest import (
    ContextManifest,
    ManifestEntry,
    DerivationManifest,
    DerivationEntry,
    CollectorRegistry,
)
from .action import ActionRequest
from .authorization import check_b0, check_b1, check_b2, Decision, NonceRegistry
from .statement import (
    PublicStatement,
    PrivateWitness,
    build_public_statement,
    build_private_witness,
    verify_reference_relation,
)

__all__ = [
    "canonical_bytes",
    "canonical_json",
    "canonical_set",
    "domain_hash",
    "domain_hash_hex",
    "commit",
    "MerkleTree",
    "generate_keypair",
    "private_key_to_hex",
    "public_key_to_hex",
    "sign_bytes",
    "verify_bytes",
    "UserGrant",
    "sign_grant",
    "verify_grant_signature",
    "RevocationEvent",
    "sign_revocation",
    "verify_revocation_signature",
    "AuthorityRegistry",
    "TrustedIssuers",
    "Checkpoint",
    "MemoryRecord",
    "ROOT_SOURCE_KINDS",
    "DERIVED_SOURCE_KINDS",
    "content_commitment_for",
    "LineageDAG",
    "ContextManifest",
    "ManifestEntry",
    "DerivationManifest",
    "DerivationEntry",
    "CollectorRegistry",
    "ActionRequest",
    "check_b0",
    "check_b1",
    "check_b2",
    "Decision",
    "NonceRegistry",
    "PublicStatement",
    "PrivateWitness",
    "build_public_statement",
    "build_private_witness",
    "verify_reference_relation",
]
