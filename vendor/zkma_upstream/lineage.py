"""Memory Lineage DAG.

Invariants enforced here:
* unique memory ids and unique sequence numbers;
* root nodes must have an allowed root source_kind; derived nodes must be
  ``agent_summary`` and must carry a derivation manifest hash;
* every parent must exist before an edge can be added;
* adding an edge may not create a cycle;
* ``authority_refs(child)`` must be a subset of the union of its parents'
  refs -- a derived memory can retain a grant reference but cannot invent a
  new one;
* a derivation manifest must list exactly the recorded input parents.
"""

from __future__ import annotations

from typing import Iterable, Optional

from .memory import (
    ALL_SOURCE_KINDS,
    DERIVED_SOURCE_KINDS,
    ROOT_SOURCE_KINDS,
    MemoryRecord,
)

__all__ = ["LineageDAG", "LineageError"]


class LineageError(ValueError):
    """Raised when a memory lineage invariant is violated."""


def _is_hex64(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


class LineageDAG:
    def __init__(self) -> None:
        self.nodes: dict[str, MemoryRecord] = {}
        self.edges: set[tuple[str, str]] = set()  # (parent_id, child_id)
        self.derivation_manifests: dict[str, object] = {}
        self._sequences: dict[int, str] = {}

    # --------------------------------------------------------------- validation
    @staticmethod
    def _validate_record(record: MemoryRecord) -> None:
        if not isinstance(record.memory_id, str) or not record.memory_id:
            raise LineageError("memory_id must be a non-empty string")
        if record.source_kind not in ALL_SOURCE_KINDS:
            raise LineageError(f"unknown source_kind: {record.source_kind}")
        if not _is_hex64(record.content_commitment):
            raise LineageError("content_commitment must be a 64-char hex digest")
        if record.derivation_manifest_hash is not None and not _is_hex64(
            record.derivation_manifest_hash
        ):
            raise LineageError("derivation_manifest_hash must be a 64-char hex digest")
        if isinstance(record.sequence, bool) or not isinstance(record.sequence, int):
            raise LineageError("sequence must be an integer")
        if record.sequence < 0:
            raise LineageError("sequence must be non-negative")
        for name in ("parent_ids", "authority_refs"):
            values = getattr(record, name)
            if not all(isinstance(v, str) and v for v in values):
                raise LineageError(f"{name} must contain non-empty strings")

    def _add_node(self, record: MemoryRecord) -> None:
        self._validate_record(record)
        if record.memory_id in self.nodes:
            raise LineageError("duplicate memory_id")
        if record.sequence in self._sequences:
            raise LineageError("duplicate sequence in memory DAG")
        if record.is_root and record.source_kind not in ROOT_SOURCE_KINDS:
            raise LineageError("a root node must be a legitimate source node")
        if not record.is_root:
            if record.source_kind not in DERIVED_SOURCE_KINDS:
                raise LineageError("a derived node must be an agent_summary")
            if not record.derivation_manifest_hash:
                raise LineageError("a derived node must carry a derivation manifest")
        self.nodes[record.memory_id] = record
        self._sequences[record.sequence] = record.memory_id

    # ------------------------------------------------------------------ writes
    def add_root(self, record: MemoryRecord) -> MemoryRecord:
        if not record.is_root:
            raise LineageError("add_root requires a record with no parents")
        self._add_node(record)
        return record

    def add_edge(self, parent_id: str, child_id: str) -> None:
        if parent_id not in self.nodes:
            raise LineageError(f"missing parent node: {parent_id}")
        if child_id not in self.nodes:
            raise LineageError(f"missing child node: {child_id}")
        if parent_id == child_id:
            raise LineageError("self-loop in memory DAG")
        if self.reaches(child_id, parent_id):
            raise LineageError("adding this edge would create a cycle")
        self.edges.add((parent_id, child_id))

    def add_derived(self, record: MemoryRecord, manifest: object) -> MemoryRecord:
        """Add a derived node together with its signed derivation manifest."""
        if record.is_root:
            raise LineageError("add_derived requires a record with parents")
        for parent_id in record.parent_ids:
            if parent_id not in self.nodes:
                raise LineageError(f"missing parent node: {parent_id}")
        allowed_refs: set[str] = set()
        for parent_id in record.parent_ids:
            allowed_refs.update(self.nodes[parent_id].authority_refs)
        if not set(record.authority_refs).issubset(allowed_refs):
            raise LineageError("derived node introduces new authority refs")
        self._add_node(record)
        for parent_id in record.parent_ids:
            self.add_edge(parent_id, record.memory_id)
        if getattr(manifest, "output_memory_id", None) != record.memory_id:
            raise LineageError("derivation manifest output does not match the node")
        if manifest.commitment() != record.derivation_manifest_hash:
            raise LineageError("derivation manifest hash mismatch")
        expected = {
            parent_id: self.nodes[parent_id].content_commitment
            for parent_id in record.parent_ids
        }
        if not manifest.matches_inputs(expected):
            raise LineageError("derivation manifest omits or adds an input event")
        self.derivation_manifests[record.memory_id] = manifest
        return record

    # ------------------------------------------------------------------- reads
    def parents_of(self, memory_id: str) -> frozenset[str]:
        return frozenset(p for p, c in self.edges if c == memory_id)

    def children_of(self, memory_id: str) -> frozenset[str]:
        return frozenset(c for p, c in self.edges if p == memory_id)

    def reaches(self, start: str, target: str) -> bool:
        """Is ``target`` reachable from ``start`` following parent -> child?"""
        if start not in self.nodes or target not in self.nodes:
            return False
        seen = {start}
        stack = [start]
        while stack:
            current = stack.pop()
            for child in self.children_of(current):
                if child == target:
                    return True
                if child not in seen:
                    seen.add(child)
                    stack.append(child)
        return False

    def has_cycle(self) -> bool:
        visited: set[str] = set()
        active: set[str] = set()

        def visit(node: str) -> bool:
            if node in active:
                return True
            if node in visited:
                return False
            visited.add(node)
            active.add(node)
            for child in self.children_of(node):
                if visit(child):
                    return True
            active.remove(node)
            return False

        return any(visit(node) for node in self.nodes)

    def authority_refs_of(self, memory_id: str) -> frozenset[str]:
        record = self.nodes.get(memory_id)
        return frozenset(record.authority_refs) if record else frozenset()

    def effective_authority_refs(self, memory_ids: Iterable[str]) -> frozenset[str]:
        """Union of refs declared on the given nodes and all their ancestors."""
        result: set[str] = set()
        stack = list(memory_ids)
        seen: set[str] = set()
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            record = self.nodes.get(current)
            if record is None:
                continue
            result.update(record.authority_refs)
            stack.extend(self.parents_of(current))
        return frozenset(result)

    def check_authority_refs_nonincreasing(self) -> bool:
        for record in self.nodes.values():
            if record.is_root:
                continue
            allowed: set[str] = set()
            for parent_id in self.parents_of(record.memory_id):
                allowed.update(self.nodes[parent_id].authority_refs)
            if not set(record.authority_refs).issubset(allowed):
                return False
        return True

    def validate_all(self) -> bool:
        if self.has_cycle():
            return False
        for record in self.nodes.values():
            if record.is_root:
                continue
            if self.parents_of(record.memory_id) != frozenset(record.parent_ids):
                return False
            manifest = self.derivation_manifests.get(record.memory_id)
            if manifest is None:
                return False
            if manifest.commitment() != record.derivation_manifest_hash:
                return False
            expected = {
                parent_id: self.nodes[parent_id].content_commitment
                for parent_id in record.parent_ids
            }
            if not manifest.matches_inputs(expected):
                return False
        return self.check_authority_refs_nonincreasing()

    def lineage_edges(self) -> list[dict[str, str]]:
        """Stable JSON representation used by the private witness."""
        return [
            {"parent_id": parent, "child_id": child}
            for parent, child in sorted(self.edges)
        ]
