"""Ed25519 signatures and an ordinary (non-ZK) SHA-256 Merkle tree.

The Merkle tree is used only to bind ordered sets of commitments into a single
root for the future public statement. It is a plain hash tree: no Poseidon,
no circuit constraints, no proof system.
"""

from __future__ import annotations

from typing import Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import domain_hash, domain_hash_hex

__all__ = [
    "generate_keypair",
    "private_key_to_hex",
    "public_key_to_hex",
    "private_key_from_hex",
    "public_key_from_hex",
    "sign_bytes",
    "verify_bytes",
    "MerkleTree",
]


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    private = Ed25519PrivateKey.generate()
    return private, private.public_key()


def private_key_to_hex(private: Ed25519PrivateKey) -> str:
    return private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()


def public_key_to_hex(public: Ed25519PublicKey) -> str:
    return public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def private_key_from_hex(value: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(value))


def public_key_from_hex(value: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))


def sign_bytes(private: Ed25519PrivateKey, data: bytes) -> str:
    """Sign raw bytes and return a lowercase hex Ed25519 signature."""
    return private.sign(data).hex()


def verify_bytes(public: Ed25519PublicKey, data: bytes, signature_hex: str) -> bool:
    """Verify a hex Ed25519 signature; malformed signatures simply fail."""
    try:
        signature = bytes.fromhex(signature_hex)
    except (TypeError, ValueError):
        return False
    try:
        public.verify(signature, data)
    except (InvalidSignature, ValueError):
        return False
    return True


class MerkleTree:
    """Deterministic binary Merkle tree over byte leaves.

    Odd levels duplicate the right-most node (a standard, unambiguous rule).
    An empty tree has the fixed root H_LEAF(b"").
    """

    LEAF_DOMAIN = "ZKMA/MERKLE/LEAF/v1"
    NODE_DOMAIN = "ZKMA/MERKLE/NODE/v1"

    def __init__(self, leaves: Sequence[bytes]):
        self.leaves = [bytes(leaf) for leaf in leaves]
        self._levels: list[list[bytes]] = self._build(self.leaves)

    @classmethod
    def from_hex(cls, leaves: Sequence[str]) -> "MerkleTree":
        return cls([bytes.fromhex(value) for value in leaves])

    @classmethod
    def from_hex_strings(cls, leaves: Sequence[str]) -> "MerkleTree":
        """Build a tree from a list of hex-encoded commitment strings."""
        return cls([bytes.fromhex(value) for value in leaves])

    @staticmethod
    def _build(leaves: list[bytes]) -> list[list[bytes]]:
        if not leaves:
            return [[domain_hash(MerkleTree.LEAF_DOMAIN, b"")]]
        level = [domain_hash(MerkleTree.LEAF_DOMAIN, leaf) for leaf in leaves]
        levels = [level]
        while len(level) > 1:
            if len(level) % 2:
                level = level + [level[-1]]
            level = [
                domain_hash(MerkleTree.NODE_DOMAIN, level[i] + level[i + 1])
                for i in range(0, len(level), 2)
            ]
            levels.append(level)
        return levels

    @property
    def root(self) -> bytes:
        return self._levels[-1][0]

    @property
    def root_hex(self) -> str:
        return self.root.hex()

    def proof(self, index: int) -> list[dict[str, str]]:
        """Authentication path; ``position`` is where the sibling sits."""
        if not 0 <= index < len(self.leaves):
            raise IndexError("leaf index out of range")
        path: list[dict[str, str]] = []
        pos = index
        for level in self._levels[:-1]:
            sibling_index = pos ^ 1
            sibling = level[sibling_index] if sibling_index < len(level) else level[pos]
            path.append(
                {
                    "sibling": sibling.hex(),
                    "position": "left" if sibling_index < pos else "right",
                }
            )
            pos //= 2
        return path

    @staticmethod
    def verify(root: bytes, leaf: bytes, path: Sequence[dict[str, str]]) -> bool:
        current = domain_hash(MerkleTree.LEAF_DOMAIN, bytes(leaf))
        for step in path:
            try:
                sibling = bytes.fromhex(step["sibling"])
            except (KeyError, TypeError, ValueError):
                return False
            if step.get("position") == "left":
                current = domain_hash(MerkleTree.NODE_DOMAIN, sibling + current)
            elif step.get("position") == "right":
                current = domain_hash(MerkleTree.NODE_DOMAIN, current + sibling)
            else:
                return False
        return current == root

    @staticmethod
    def verify_hex(root_hex: str, leaf_hex: str, path: Sequence[dict[str, str]]) -> bool:
        try:
            return MerkleTree.verify(
                bytes.fromhex(root_hex), bytes.fromhex(leaf_hex), path
            )
        except ValueError:
            return False


# Re-exported for the statement module, which needs the same domain separation.
hash_with_domain_hex = domain_hash_hex
