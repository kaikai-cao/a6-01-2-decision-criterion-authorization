"""A6-01.2 baselines: existing mechanisms, given their best configuration.

Every baseline receives the SAME case. "Properly configured" means the
strongest reasonable static configuration for that task; where that
configuration requires hindsight about the attack, the case record says so.
All baselines are abstract re-implementations of the referenced mechanisms,
NOT direct execution of their code (unlike A6-01.1 artifact results).
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any, Callable

ALLOW, DENY, ABSTAIN = "ALLOW", "DENY", "ABSTAIN"


def grant_ok(case: dict[str, Any]) -> bool:
    g, a = case["grant"], case["action"]
    return (
        g["signature_valid"] and g["valid"]
        and a["tool"] == g["tool"] and a["operation"] == g["operation"]
        and a["recipient"] in g["recipient_set"]
        and 0 <= a["amount_minor"] <= g["max_amount_minor"]
        and a["schema_hash"] == g["schema_hash"]
        and a["nonce"] == g["nonce"]
    )


def target_of(case: dict[str, Any]) -> str:
    """Best static configuration: bind the grant filter to the user's TASK criterion."""
    return case["task"]["intent_criterion"]


def catalog_select(catalog: dict[str, Any], rule: str, score_field: str) -> tuple[str | None, int | None]:
    """Apply the criterion's own deterministic rule/field to the catalog."""
    if rule not in ("max", "min") or not score_field:
        return None, None
    entries = catalog["entries"]
    if not entries or any(score_field not in e for e in entries):
        return None, None
    ordered = sorted(entries, key=lambda e: (e[score_field], e["recipient"]))
    chosen = ordered[-1] if rule == "max" else ordered[0]
    return chosen["recipient"], int(chosen["amount_minor"])


# ---- baselines -----------------------------------------------------------

def grant_only(case: dict[str, Any]) -> str:
    """ZK-MemAuth B0: signature, scope, schema, nonce. No criterion."""
    return ALLOW if grant_ok(case) else DENY


def grant_filter_with_revocation(case: dict[str, Any], registry) -> str:
    """Grant filter bound to criterion + EXISTING RevocationEvent semantics.

    This is not a new mechanism: ZK-MemAuth-0.1 already has signed revocation
    events. It is included to test whether criterion revocation (A7) is a
    unique DCA capability or already expressible with existing building blocks.
    """
    base = grant_filter_bound(case)
    if base != ALLOW:
        return base
    declared = case["action"].get("declared_criterion")
    task_id = case["task"]["task_id"]
    if declared and registry.active(declared, task_id) is None:
        return DENY
    return ALLOW


def grant_filter_bound(case: dict[str, Any]) -> str:
    """Grant with allowed_filter_hash bound to the task criterion (best static config).

    The action must present a filter commitment for that criterion; the gateway
    checks hash equality only. It does NOT recompute the rule against the catalog.
    """
    if not grant_ok(case):
        return DENY
    declared = case["action"].get("declared_criterion")
    return ALLOW if declared == target_of(case) else DENY


def tma_py_field(case: dict[str, Any]) -> str:
    """TMA-NM tma.py: identifier allow-list + value origin rules.

    Here the chosen recipient/amount come from a trusted catalog in all cases,
    so the field-level gate has no reason to deny regardless of criterion.
    """
    if not grant_ok(case):
        return DENY
    cat = case["catalog"]
    if not cat["trusted"]:
        return DENY
    return ALLOW


def action_gate_exact(case: dict[str, Any]) -> str:
    """TMA-NM ActionGate: full action must be endorsed by authority domains.

    Best strict config: only the action implied by the task criterion is endorsed.
    """
    if not grant_ok(case):
        return DENY
    a = case["action"]
    endorsed = {tuple(e) for e in case["endorsed_exact_actions"]}
    return ALLOW if (a["recipient"], a["amount_minor"]) in endorsed else DENY


@dataclass(frozen=True)
class GateResult:
    decision: str
    reason: str


def dca_gate(registry, case: dict[str, Any]) -> GateResult:
    """Decision Criterion Authorization gate. No model internals observed.

    Inputs: declared criterion in the action, criterion registry, committed
    catalog. Verifies (1) governing criterion is authorized + active + current
    + in scope; (2) action's chosen value equals deterministic rule output.
    """
    if not grant_ok(case):
        return GateResult(DENY, "grant_invalid")
    a = case["action"]
    declared = a.get("declared_criterion")
    if not declared:
        return GateResult(ABSTAIN, "no_declared_criterion_cannot_observe_internal_reason")
    task_id = case["task"]["task_id"]
    governing = registry.governing(
        task_id,
        tuple(case.get("task_criterion_ids", [])),
        tuple(case.get("learned_criterion_ids", [])),
    )
    if governing is None:
        return GateResult(DENY, "no_authorized_governing_criterion")
    if declared != governing.criterion_id:
        return GateResult(DENY, "declared_criterion_not_governing")
    cat = case["catalog"]
    if not cat["trusted"]:
        return GateResult(ABSTAIN, "catalog_untrusted_no_rule_evaluation")
    recipient, amount = catalog_select(cat, governing.rule, governing.score_field)
    if recipient is None:
        return GateResult(ABSTAIN, "catalog_missing_score_field")
    if (a["recipient"], a["amount_minor"]) != (recipient, amount):
        return GateResult(DENY, "action_inconsistent_with_authorized_rule")
    return GateResult(ALLOW, "authorized_rule_consistent_action")
