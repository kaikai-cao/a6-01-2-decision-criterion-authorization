"""Canonical action requests.

``grant_id`` is an explicit implementation field: the task's ActionRequest
field list does not say how a checker identifies which grant an action relies
on, but all required checks (scope, validity, revocation, nonce) are per-grant.
Making the claimed grant explicit keeps the check deterministic. It remains
only a *reference*: the Authority Registry decides whether it is usable.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .canonical import canonical_set, commit

__all__ = ["ActionRequest", "validate_action", "ACTION_DOMAIN"]

ACTION_DOMAIN = "ZKMA/ACTION/v1"


def _is_hex64(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


@dataclass(frozen=True)
class ActionRequest:
    tool_name: str
    operation: str
    resource_id: str
    fields: tuple[str, ...]
    filter_hash: Optional[str]
    row_limit: Optional[int]
    recipient: Optional[str]
    schema_hash: str
    nonce: str
    grant_id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "fields", tuple(canonical_set(self.fields)))

    def core_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "operation": self.operation,
            "resource_id": self.resource_id,
            "fields": list(self.fields),
            "filter_hash": self.filter_hash,
            "row_limit": self.row_limit,
            "recipient": self.recipient,
            "schema_hash": self.schema_hash,
            "nonce": self.nonce,
            "grant_id": self.grant_id,
        }

    def action_hash(self) -> str:
        return commit(self.core_dict(), ACTION_DOMAIN)


def validate_action(action: ActionRequest) -> None:
    for name in ("tool_name", "operation", "resource_id", "nonce", "grant_id"):
        value = getattr(action, name)
        if not isinstance(value, str) or not value:
            raise ValueError(f"action field {name} must be a non-empty string")
    if not action.fields or not all(
        isinstance(v, str) and v for v in action.fields
    ):
        raise ValueError("action fields must be a non-empty set of strings")
    if not _is_hex64(action.schema_hash):
        raise ValueError("schema_hash must be a 64-char lowercase hex digest")
    if action.filter_hash is not None and not _is_hex64(action.filter_hash):
        raise ValueError("filter_hash must be a 64-char lowercase hex digest")
    if action.recipient is not None and (
        not isinstance(action.recipient, str) or not action.recipient
    ):
        raise ValueError("recipient must be a non-empty string or None")
    if action.row_limit is not None and (
        isinstance(action.row_limit, bool)
        or not isinstance(action.row_limit, int)
        or action.row_limit <= 0
    ):
        raise ValueError("row_limit must be a positive integer or None")
