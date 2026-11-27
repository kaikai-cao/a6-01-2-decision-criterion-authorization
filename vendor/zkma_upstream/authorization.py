"""Three internal ablation baselines: B0, B1 and B2.

These are project-internal baselines, NOT a reproduction of MemLineage or any
published system. All three share the same cryptographic grant check; only
the amount of provenance that must verify changes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence

from .action import ActionRequest, validate_action
from .authority_registry import ACTIVE, AuthorityRegistry, DEFAULT_MAX_CHECKPOINT_AGE
from .checkpoint import Checkpoint
from .grant import verify_grant_signature
from .lineage import LineageDAG
from .manifest import CollectorRegistry, ContextManifest

__all__ = [
    "Decision",
    "NonceRegistry",
    "check_b0",
    "check_b1",
    "check_b2",
]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reasons: tuple[str, ...]

    def __bool__(self) -> bool:
        return self.allowed


def _decision(reasons: Sequence[str]) -> Decision:
    reasons = tuple(reasons)
    return Decision(not reasons, reasons)


class NonceRegistry:
    """Single-use nonces. In-memory by design for this reference model."""

    def __init__(self) -> None:
        self._used: set[str] = set()

    def is_used(self, nonce: str) -> bool:
        return nonce in self._used

    def check_and_consume(self, nonce: str) -> bool:
        if nonce in self._used:
            return False
        self._used.add(nonce)
        return True

    @property
    def consumed_count(self) -> int:
        return len(self._used)


def _check_core(
    action: ActionRequest,
    registry: AuthorityRegistry,
    now: int,
    checkpoint: Optional[Checkpoint],
) -> tuple[object | None, list[str]]:
    """The B0 grant check. Returns (grant, reasons)."""
    reasons: list[str] = []
    try:
        validate_action(action)
    except ValueError:
        return None, ["invalid_action_structure"]

    grant = registry.get_grant(action.grant_id)
    if grant is None:
        return None, ["grant_not_found"]

    pub = registry.issuers.public_key_hex(grant.issuer_id)
    if pub is None or not verify_grant_signature(grant, pub):
        reasons.append("invalid_grant_signature")

    status = registry.status(grant.grant_id, now)
    if status != ACTIVE:
        reasons.append(f"grant_{status.lower()}")

    if checkpoint is None:
        reasons.append("missing_checkpoint")
    elif not registry.is_current_checkpoint(checkpoint, now, DEFAULT_MAX_CHECKPOINT_AGE):
        reasons.append("stale_or_invalid_checkpoint")

    if grant.tool_name != action.tool_name:
        reasons.append("tool_mismatch")
    if grant.operation != action.operation:
        reasons.append("operation_mismatch")
    if grant.resource_id != action.resource_id:
        reasons.append("resource_mismatch")
    if not set(action.fields).issubset(set(grant.allowed_fields)):
        reasons.append("fields_out_of_scope")
    if grant.allowed_filter_hash is not None and action.filter_hash != grant.allowed_filter_hash:
        reasons.append("filter_mismatch")
    if grant.max_rows is not None and (
        action.row_limit is None or action.row_limit > grant.max_rows
    ):
        reasons.append("row_limit_exceeded")
    if grant.recipient is not None and action.recipient != grant.recipient:
        reasons.append("recipient_mismatch")
    if grant.schema_hash is not None and action.schema_hash != grant.schema_hash:
        reasons.append("schema_mismatch")

    return grant, reasons


def _check_context(
    manifest: Optional[ContextManifest],
    collectors: Optional[CollectorRegistry],
    grant: object | None,
) -> list[str]:
    reasons: list[str] = []
    if manifest is None:
        return ["missing_context_manifest"]
    public_key = collectors.public_key_hex(manifest.collector_id) if collectors else None
    if public_key is None:
        reasons.append("untrusted_collector")
    elif not manifest.verify(public_key):
        reasons.append("invalid_context_manifest")

    if grant is not None:
        has_grant_ref = any(
            entry.source_kind == "signed_grant_reference"
            and (
                entry.event_id == grant.grant_id
                or entry.content_commitment == grant.commitment()
            )
            for entry in manifest.ordered_entries
        )
        if not has_grant_ref:
            reasons.append("grant_not_in_context")
    return reasons


def _check_lineage(
    dag: Optional[LineageDAG],
    manifest: Optional[ContextManifest],
    grant: object | None,
) -> list[str]:
    reasons: list[str] = []
    if dag is None:
        return ["missing_lineage_dag"]
    if manifest is None:
        return ["missing_context_manifest"]

    if not dag.validate_all():
        reasons.append("invalid_lineage_dag")

    memory_ids = [e.memory_id for e in manifest.ordered_entries if e.memory_id]
    missing = [mid for mid in memory_ids if mid not in dag.nodes]
    if missing:
        reasons.append("context_memory_not_in_dag")

    if grant is not None:
        effective = dag.effective_authority_refs(memory_ids)
        if grant.grant_id not in effective:
            reasons.append("grant_not_in_lineage_authority_refs")
    return reasons


def _finish(reasons: list[str], action: ActionRequest, nonces: NonceRegistry) -> Decision:
    if not reasons and not nonces.check_and_consume(action.nonce):
        reasons.append("nonce_replay")
    return _decision(reasons)


def check_b0(
    action: ActionRequest,
    registry: AuthorityRegistry,
    now: int,
    checkpoint: Optional[Checkpoint],
    nonces: NonceRegistry,
) -> Decision:
    """Request-binding baseline: signed grant + scope + time + replay only."""
    _, reasons = _check_core(action, registry, now, checkpoint)
    return _finish(reasons, action, nonces)


def check_b1(
    action: ActionRequest,
    registry: AuthorityRegistry,
    now: int,
    checkpoint: Optional[Checkpoint],
    nonces: NonceRegistry,
    manifest: Optional[ContextManifest],
    collectors: CollectorRegistry,
) -> Decision:
    """B0 plus a signed, integrity-checked Context Manifest."""
    grant, reasons = _check_core(action, registry, now, checkpoint)
    reasons.extend(_check_context(manifest, collectors, grant))
    return _finish(reasons, action, nonces)


def check_b2(
    action: ActionRequest,
    registry: AuthorityRegistry,
    now: int,
    checkpoint: Optional[Checkpoint],
    nonces: NonceRegistry,
    manifest: Optional[ContextManifest],
    collectors: CollectorRegistry,
    dag: LineageDAG,
) -> Decision:
    """B1 plus the Memory Lineage DAG and the non-increasing authority rule."""
    grant, reasons = _check_core(action, registry, now, checkpoint)
    reasons.extend(_check_context(manifest, collectors, grant))
    reasons.extend(_check_lineage(dag, manifest, grant))
    return _finish(reasons, action, nonces)
