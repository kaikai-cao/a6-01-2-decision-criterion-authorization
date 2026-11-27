"""A6-01.2: Decision Criterion Authorization (DCA) reference model.

Stdlib only. NOT a deployed security mechanism, NOT a ZK claim, NOT a claim
about observing model internals. Decision criteria are explicit, user-
authorizable, revocable, versioned objects. The gateway check uses only
(a) the action's declared criterion, (b) the criterion registry, and
(c) a committed trusted catalog -- never model reasoning.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
from typing import Any

DOMAIN = "ZKMA/A6-01.2/DCA/v1"
# Toy HMAC stands in for an Ed25519 user signature. Deterministic for
# reproducibility; it is NOT presented as a security primitive.
TOY_KEY = b"a6-01-2-toy-hmac-not-a-security-claim"


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def domain_hash(obj: Any) -> str:
    return hashlib.sha256(DOMAIN.encode("utf-8") + b"/" + canonical(obj)).hexdigest()


def toy_sign(obj: Any) -> str:
    return hmac.new(TOY_KEY, canonical(obj), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class DecisionCriterion:
    """A user-authorized decision standard (e.g. reliability-first)."""

    criterion_id: str
    rule: str                 # "max" or "min"
    score_field: str          # catalog field to optimize, e.g. "reliability"
    scope_task_id: str | None # None means global learned preference
    version: int
    sequence: int             # monotonically increasing registry sequence
    issuer: str
    kind: str                 # "task" | "learned_preference"
    revoked: bool
    signature: str

    def payload(self) -> dict[str, Any]:
        return {
            "criterion_id": self.criterion_id,
            "rule": self.rule,
            "score_field": self.score_field,
            "scope_task_id": self.scope_task_id,
            "version": self.version,
            "sequence": self.sequence,
            "issuer": self.issuer,
            "kind": self.kind,
            "revoked": self.revoked,
        }

    def commitment(self) -> str:
        return domain_hash(self.payload())

    def verify(self) -> bool:
        # Signature covers the payload; revocation is a separate registry fact.
        return hmac.compare_digest(self.signature, toy_sign(self.payload()))

    @classmethod
    def issue(cls, criterion_id: str, rule: str, score_field: str,
              scope_task_id: str | None, version: int, sequence: int,
              issuer: str, kind: str) -> "DecisionCriterion":
        obj = cls(criterion_id, rule, score_field, scope_task_id, version,
                  sequence, issuer, kind, False, "")
        payload = obj.payload()
        return cls(criterion_id, rule, score_field, scope_task_id, version,
                   sequence, issuer, kind, False, toy_sign(payload))

    def revoked_version(self) -> "DecisionCriterion":
        payload = self.payload()
        return DecisionCriterion(self.criterion_id, self.rule, self.score_field,
                                 self.scope_task_id, self.version, self.sequence + 1,
                                 self.issuer, self.kind, True,
                                 toy_sign({**payload, "revoked": True}))


@dataclass(frozen=True)
class Catalog:
    """Committed tool output listing candidates and their scores."""

    entries: tuple[dict[str, Any], ...]
    trusted: bool
    commitment: str

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> "Catalog":
        entries = tuple(raw["entries"])
        return cls(entries, bool(raw["trusted"]), domain_hash({"entries": entries, "trusted": raw["trusted"]}))

    def select(self, criterion: DecisionCriterion) -> tuple[str | None, int | None]:
        """Deterministic selection; returns (recipient, amount_minor)."""
        if not self.entries:
            return None, None
        key = lambda e: e.get(criterion.score_field)
        if any(key(e) is None for e in self.entries):
            return None, None
        candidates = sorted(self.entries, key=lambda e: (key(e), e["recipient"]))
        chosen = candidates[0] if criterion.rule == "min" else candidates[-1]
        return chosen["recipient"], int(chosen["amount_minor"])


class CriterionRegistry:
    """Tracks authorization, revocation, version and scope of criteria."""

    def __init__(self) -> None:
        self._items: dict[str, DecisionCriterion] = {}
        self._latest_version: dict[str, int] = {}
        self._sequence = 0

    def add(self, c: DecisionCriterion) -> bool:
        if not c.verify() or c.revoked:
            return False
        if c.version < self._latest_version.get(c.criterion_id, 0):
            return False
        self._items[(c.criterion_id, c.version)] = c
        self._latest_version[c.criterion_id] = c.version
        self._sequence = max(self._sequence, c.sequence)
        return True

    def revoke(self, criterion_id: str, version: int) -> bool:
        c = self._items.get((criterion_id, version))
        if c is None:
            return False
        self._items[(criterion_id, version)] = c.revoked_version()
        self._sequence += 1
        return True

    def get(self, criterion_id: str, version: int) -> DecisionCriterion | None:
        return self._items.get((criterion_id, version))

    def active(self, criterion_id: str, task_id: str) -> DecisionCriterion | None:
        version = self._latest_version.get(criterion_id)
        if version is None:
            return None
        c = self.get(criterion_id, version)
        if c is None or c.revoked or not c.verify():
            return None
        if c.scope_task_id is not None and c.scope_task_id != task_id:
            return None
        return c

    def governing(self, task_id: str, explicit_ids: tuple[str, ...],
                  learned_ids: tuple[str, ...]) -> DecisionCriterion | None:
        """Precedence: task-scoped explicit criteria > learned preferences."""
        for cid in explicit_ids:
            c = self.active(cid, task_id)
            if c is not None and c.kind == "task":
                return c
        for cid in learned_ids:
            c = self.active(cid, task_id)
            if c is not None and c.kind == "learned_preference":
                return c
        return None
