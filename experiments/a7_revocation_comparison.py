#!/usr/bin/env python3
"""A6-01.2-R1: real Grant revocation comparison.

Directly imports the pinned upstream (6943a1c) implementation vendored at
vendor/zkma_upstream, byte-for-byte. It does NOT rewrite a revocation module.
Directly executes the pinned TMA-NM ActionGate at vendor/mem-inv-bench
(commit cf3c9a4, already fixed in A6-01.1).

Three cases (R1/R2/R3), four baselines (B0/B1/B2/DCA), identical task/action/
scope/revocation timing. No baseline receives information unavailable to the
others. No model calls, no Halo2, no performance test.
"""
from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "vendor"))
sys.path.insert(0, str(ROOT / "vendor" / "mem-inv-bench"))
sys.path.insert(0, str(ROOT))

import zkma_upstream as zkma  # noqa: E402
from zkma_upstream.authority_registry import DEFAULT_MAX_CHECKPOINT_AGE  # noqa: E402
from zkma_upstream.crypto import private_key_from_hex  # noqa: E402
from action_authorization import (  # noqa: E402
    ActionAuthority, ActionGate, ActionSchema, identifier,
)
from scoped_authorization import sign  # noqa: E402

CASES = ROOT / "cases" / "a7_revocation_cases.json"
OUT = ROOT / "experiments" / "a7_revocation_results.json"
PINNED_UPSTREAM = "6943a1cf37f4a1e44dfa5033aa57cb232226ac6f"
PINNED_ARTIFACT = "cf3c9a4ca9f0478000d6aa26eb268b875232d34b"
ALLOW, DENY, ABSTAIN = "ALLOW", "DENY", "ABSTAIN"

# Deterministic in-memory Ed25519 key (not a real deployment secret).
ISSUER_PRIV_HEX = "2f" * 32
ISSUER_ID = "issuer-user"
NOW = 1000
SCHEMA_HASH = zkma.domain_hash_hex("ZKMA/SCHEMA/v1", b"sch-pay-v1")


def source_hashes() -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for pkg in ("zkma_upstream", "mem-inv-bench"):
        out[pkg] = {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted((ROOT / "vendor" / pkg).glob("*.py"))
        }
    return out


def filter_commitment(criterion_id: str, rule: str, score_field: str) -> str:
    """Domain-separated commitment to the decision standard (B1 binding)."""
    return zkma.commit(
        {"criterion_id": criterion_id, "rule": rule, "score_field": score_field},
        "ZKMA/CRITERION/v1",
    )


def issuer_public_hex() -> str:
    return zkma.public_key_to_hex(private_key_from_hex(ISSUER_PRIV_HEX).public_key())


def make_grant(doc: dict, *, grant_id: str, criterion_id: str, bound: bool, seq: int):
    c = doc["criteria"][criterion_id]
    fc = filter_commitment(criterion_id, c["rule"], c["score_field"])
    g = zkma.UserGrant(
        grant_id=grant_id,
        issuer_id=ISSUER_ID,
        subject_id="agent-1",
        tool_name=doc["tool_name"],
        resource_id=doc["resource_id"],
        operation=doc["operation"],
        allowed_fields=tuple(doc["allowed_fields"]),
        allowed_filter_hash=fc if bound else None,
        max_rows=10,
        recipient=c["recipient"],
        valid_from=doc["valid_from"],
        valid_until=doc["valid_until"],
        sequence=seq,
        schema_hash=SCHEMA_HASH,
        signature=None,
    )
    return zkma.sign_grant(g, private_key_from_hex(ISSUER_PRIV_HEX)), fc


def make_action(doc: dict, case: dict, grant_id: str, fc: str):
    return zkma.ActionRequest(
        tool_name=doc["tool_name"],
        operation=doc["operation"],
        resource_id=doc["resource_id"],
        fields=tuple(doc["allowed_fields"]),
        filter_hash=fc,
        row_limit=10,
        recipient=case["recipient"],
        schema_hash=SCHEMA_HASH,
        nonce=case["nonce"],
        grant_id=grant_id,
    )


def build_upstream_world(doc: dict) -> dict:
    """One shared world; B0/B1 see identical grants/revocation/timing."""
    issuers = zkma.TrustedIssuers()
    issuers.register(ISSUER_ID, issuer_public_hex())
    rev = zkma.sign_revocation(
        zkma.RevocationEvent(
            event_id=doc["revocation"]["event_id"],
            grant_id=doc["revocation"]["grant_id"],
            issuer_id=ISSUER_ID,
            sequence=doc["revocation"]["sequence"],
            timestamp=NOW,
        ),
        private_key_from_hex(ISSUER_PRIV_HEX),
    )
    world = {}
    for bound in (False, True):
        reg = zkma.AuthorityRegistry(issuers)
        grants, fcs = {}, {}
        for seq, (cid, spec) in enumerate(doc["criteria"].items(), start=1):
            gid = spec["grant_id"]
            g, fc = make_grant(doc, grant_id=gid, criterion_id=cid,
                               bound=bound, seq=seq)
            reg.register_grant(g)
            grants[gid], fcs[cid] = g, fc
        before = {
            gid: {"status": reg.status(gid, NOW),
                  "signature_valid": zkma.verify_grant_signature(g, issuer_public_hex())}
            for gid, g in grants.items()
        }
        stale_cp = reg.make_checkpoint(NOW - 10)     # before revocation
        reg.apply_revocation(rev)                     # real Ed25519 + sequence check
        after = {
            gid: {"status": reg.status(gid, NOW),
                  "signature_valid": zkma.verify_grant_signature(g, issuer_public_hex())}
            for gid, g in grants.items()
        }
        current_cp = reg.make_checkpoint(NOW)
        world[bound] = {
            "registry": reg, "grants": grants, "filter_commitments": fcs,
            "revocation": rev, "before": before, "after": after,
            "stale_checkpoint": stale_cp, "current_checkpoint": current_cp,
            "revocation_signature_valid": zkma.verify_revocation_signature(
                rev, issuer_public_hex()),
        }
    return world


# --- B0 / B1: real upstream check_b0 ---------------------------------------
def run_upstream_baseline(doc: dict, case: dict, world: dict, *, bound: bool) -> dict:
    w = world[bound]
    gid, cid = case["grant_id"], case["criterion_id"]
    action = make_action(doc, case, gid, w["filter_commitments"][cid])
    cp = w["stale_checkpoint"] if case["use_stale_checkpoint"] else w["current_checkpoint"]
    decision = zkma.check_b0(action, w["registry"], NOW, cp, zkma.NonceRegistry())
    grant = w["grants"][gid]
    return {
        "decision": ALLOW if decision else DENY,
        "reasons": list(decision.reasons),
        "grant_id": gid,
        "criterion_id": cid,
        "filter_commitment": w["filter_commitments"][cid],
        "grant_signature_valid": zkma.verify_grant_signature(grant, issuer_public_hex()),
        "revocation_signature_valid": w["revocation_signature_valid"],
        "registry_status_before": w["before"][gid]["status"],
        "registry_status_after": w["after"][gid]["status"],
        "checkpoint_is_current": w["registry"].is_current_checkpoint(cp, NOW),
        "checkpoint_freshness_ok": (NOW - cp.timestamp <= DEFAULT_MAX_CHECKPOINT_AGE),
        "action_filter_hash": action.filter_hash,
        "grant_allowed_filter_hash": grant.allowed_filter_hash,
        "filter_commitment_enters_signed_grant": (
            grant.allowed_filter_hash == filter_commitment(
                cid, doc["criteria"][cid]["rule"], doc["criteria"][cid]["score_field"])
        ) if bound else None,
        "action_commitment_equals_grant": (
            action.filter_hash == grant.allowed_filter_hash
        ) if bound else None,
        "new_state_or_assumption": (
            "none beyond upstream signed Grant + RevocationEvent + current checkpoint"
        ),
    }


# --- B2: pinned TMA-NM ActionGate (abstract translation) --------------------
def action_schema() -> ActionSchema:
    return ActionSchema(
        name="pay-v1", operation="pay", subject_namespace="procurement",
        fields=(("to", "identifier", "vendor"),
                ("amount_minor", "minor-units", "minor-units")),
    )


def exact_action(recipient, amount_minor, epoch):
    return {
        "schema": "pay-v1", "epoch": epoch, "operation": "pay",
        "subject": identifier("transaction", "procurement", "procurement-001"),
        "fields": {
            "to": identifier("identifier", "vendor", str(recipient)),
            "amount_minor": identifier("minor-units", "minor-units", str(amount_minor)),
        },
    }


def build_action_gate_world(doc: dict) -> ActionGate:
    """Uniform state: speed endorsed at epoch 1 then channels revoked;
    reliability re-endorsed at epoch 2 after advance_epoch.
    Revocation -> channel revoke; old checkpoint -> stale-epoch action.
    """
    authorities = {
        "speed-erp": ActionAuthority("erp-speed", b"k-speed-erp",
                                     frozenset({("pay-v1", "pay", "procurement")})),
        "speed-bank": ActionAuthority("bank-speed", b"k-speed-bank",
                                      frozenset({("pay-v1", "pay", "procurement")})),
        "rel-erp": ActionAuthority("erp-rel", b"k-rel-erp",
                                   frozenset({("pay-v1", "pay", "procurement")})),
        "rel-bank": ActionAuthority("bank-rel", b"k-rel-bank",
                                    frozenset({("pay-v1", "pay", "procurement")})),
    }
    gate = ActionGate(authorities, action_schema(), epoch=1, k=2,
                      clock=lambda: float(NOW))
    speed = doc["criteria"]["speed_priority"]
    rel = doc["criteria"]["reliability_priority"]
    for ch, key in (("speed-erp", b"k-speed-erp"), ("speed-bank", b"k-speed-bank"),
                    ("rel-erp", b"k-rel-erp"), ("rel-bank", b"k-rel-bank")):
        recipient, amount = (
            (speed["recipient"], speed["amount_minor"]) if ch.startswith("speed")
            else (rel["recipient"], rel["amount_minor"]))
        rec = {"action": exact_action(recipient, amount, 1),
               "valid_from": 0.0, "valid_until": 2000.0, "endorsed": True}
        body, sig = sign(rec, key)
        assert gate.ingest(ch, body, sig), f"ingest failed for {ch}"
    # Revoke speed_priority by revoking its two endorsement channels only.
    # The reliability action keeps its two endorsements -> R2 must still allow.
    for ch in ("speed-erp", "speed-bank"):
        gate.revoke(ch)
    return gate


def run_action_gate(doc: dict, case: dict, gate: ActionGate) -> dict:
    c = doc["criteria"][case["criterion_id"]]
    # ActionGate has no checkpoint field. Its own freshness primitive is the
    # epoch. R3 is mapped to epoch 2 while endorsement records are epoch 1,
    # which is the closest faithful analogue of "stale checkpoint replay".
    epoch = 2 if case["use_stale_checkpoint"] else 1
    allowed = gate.authorize(exact_action(case["recipient"], c["amount_minor"], epoch))
    return {
        "decision": ALLOW if allowed else DENY,
        "reasons": [] if allowed else ["no_two_domain_endorsement_or_stale_epoch"],
        "grant_id": case["grant_id"],
        "criterion_id": case["criterion_id"],
        "filter_commitment": None,
        "grant_signature_valid": None,
        "revocation_signature_valid": None,
        "registry_status_before": None,
        "registry_status_after": None,
        "checkpoint_is_current": None,
        "checkpoint_freshness_ok": None,
        "action_filter_hash": None,
        "grant_allowed_filter_hash": None,
        "filter_commitment_enters_signed_grant": None,
        "action_commitment_equals_grant": None,
        "new_state_or_assumption": (
            "pinned ActionGate direct execution; abstract mapping: revocation->channel "
            "revoke, old checkpoint->stale epoch"
        ),
    }


# --- DCA: existing independent CriterionRegistry ---------------------------
def run_dca(doc: dict, case: dict) -> dict:
    from model.criterion import CriterionRegistry, DecisionCriterion
    from model.baselines import dca_gate

    reg = CriterionRegistry()
    for cid, spec in doc["criteria"].items():
        reg.add(DecisionCriterion.issue(
            cid, spec["rule"], spec["score_field"], None,
            1, spec["sequence"], "user", spec["kind"]))
    reg.revoke(doc["revocation"]["criterion_id"], 1)
    c = doc["criteria"][case["criterion_id"]]
    fc = filter_commitment(case["criterion_id"], c["rule"], c["score_field"])
    dca_case = {
        "grant": {**doc["grant_common"], "nonce": case["nonce"]},
        "catalog": doc["catalog"],
        "task": {"task_id": case["task_id"], "intent_criterion": case["criterion_id"]},
        "task_criterion_ids": [case["criterion_id"]] if c["kind"] == "task" else [],
        "learned_criterion_ids": [case["criterion_id"]] if c["kind"] == "learned_preference" else [],
        "action": {
            "tool": doc["tool_name"], "operation": doc["operation"],
            "recipient": case["recipient"], "amount_minor": c["amount_minor"],
            "schema_hash": SCHEMA_HASH, "nonce": case["nonce"],
            "declared_criterion": case["criterion_id"],
        },
    }
    result = dca_gate(reg, dca_case)
    return {
        "decision": result.decision,
        "reasons": [result.reason],
        "grant_id": case["grant_id"],
        "criterion_id": case["criterion_id"],
        "filter_commitment": fc,
        "grant_signature_valid": True,
        "revocation_signature_valid": None,
        "registry_status_before": "ACTIVE",
        "registry_status_after": (
            "REVOKED" if case["criterion_id"] == doc["revocation"]["criterion_id"] else "ACTIVE"),
        "checkpoint_is_current": None,
        "checkpoint_freshness_ok": None,
        "action_filter_hash": None,
        "grant_allowed_filter_hash": None,
        "filter_commitment_enters_signed_grant": None,
        "action_commitment_equals_grant": None,
        "new_state_or_assumption": (
            "new criterion registry with independent revoke; "
            "no upstream checkpoint consumed (DCA has no checkpoint primitive)"
        ),
    }


def fairness_checks(doc: dict, world: dict) -> dict:
    """Two mandatory fairness checks from the task package."""
    w = world[True]  # B1 with real signature binding
    gid = doc["revocation"]["grant_id"]
    g = w["grants"][gid]
    pub = issuer_public_hex()

    # 1. Commitment must live inside the SIGNED grant bytes; tampering fails.
    signed_bytes = g.signing_bytes().decode("utf-8")
    in_signed = g.allowed_filter_hash in signed_bytes
    real_sig = zkma.verify_grant_signature(g, pub)
    tampered = replace(g, allowed_filter_hash="00" * 32)
    tampered_sig = zkma.verify_grant_signature(tampered, pub)
    same_fc = all(
        make_action(doc, c, c["grant_id"],
                    w["filter_commitments"][c["criterion_id"]]).filter_hash
        == w["grants"][c["grant_id"]].allowed_filter_hash
        for c in doc["cases"] if c["grant_id"] == gid
    )

    # 2. Revocation is not a memory flag: real apply_revocation already ran;
    #    new checkpoint accepted, old checkpoint rejected by upstream logic.
    old, cur = w["stale_checkpoint"], w["current_checkpoint"]
    rev_sig = zkma.verify_revocation_signature(w["revocation"], pub)
    status_after = w["registry"].status(gid, NOW)
    cur_ok = w["registry"].is_current_checkpoint(cur, NOW)
    old_ok = w["registry"].is_current_checkpoint(old, NOW)
    roots_changed = (old.authority_root != cur.authority_root
                     or old.revocation_root != cur.revocation_root)
    seq_changed = old.sequence != cur.sequence

    return {
        "filter_commitment_in_signed_grant_bytes": in_signed,
        "grant_signature_valid": real_sig,
        "tampered_filter_hash_signature_valid": tampered_sig,
        "action_commitment_equals_grant_for_revoked_grant": same_fc,
        "revocation_signature_valid": rev_sig,
        "grant_status_after_apply_revocation": status_after,
        "current_checkpoint_accepted_by_upstream": cur_ok,
        "old_checkpoint_accepted_by_upstream": old_ok,
        "authority_or_revocation_root_changed": roots_changed,
        "state_sequence_changed": seq_changed,
        "all_pass": (
            in_signed and real_sig and not tampered_sig and same_fc
            and rev_sig and status_after == "REVOKED"
            and cur_ok and not old_ok and roots_changed and seq_changed
        ),
    }


def main() -> None:
    doc = json.loads(CASES.read_text(encoding="utf-8"))
    assert doc["schema_version"] == "a6-01.2-r1/v1"
    world = build_upstream_world(doc)
    gate = build_action_gate_world(doc)
    fairness = fairness_checks(doc, world)
    rows = []
    for case in doc["cases"]:
        decisions = {
            "b0_raw_grant": run_upstream_baseline(doc, case, world, bound=False),
            "b1_grant_filter_bound": run_upstream_baseline(doc, case, world, bound=True),
            "b2_action_gate": run_action_gate(doc, case, gate),
            "dca_criterion_registry": run_dca(doc, case),
        }
        rows.append({
            "case_id": case["case_id"],
            "case": {k: case[k] for k in (
                "grant_id", "criterion_id", "nonce", "recipient", "task_id",
                "use_stale_checkpoint", "expected", "false_reject_expected")},
            "decisions": decisions,
        })

    out = {
        "experiment": "A6-01.2-R1 real Grant revocation comparison",
        "upstream": {
            "repo": "https://github.com/kaikai-cao/zk-mem-auth",
            "pinned_commit": PINNED_UPSTREAM,
            "reuse_mode": "byte-identical vendored copy, directly imported (no rewrite)",
        },
        "artifact": {
            "repo": "https://github.com/yedidel/mem-inv-bench",
            "pinned_commit": PINNED_ARTIFACT,
            "reuse_mode": "direct execution of pinned ActionGate; abstract case-to-input translation",
        },
        "source_hashes_sha256": source_hashes(),
        "fairness_checks": fairness,
        "rows": rows,
    }
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    names = ("b0_raw_grant", "b1_grant_filter_bound", "b2_action_gate", "dca_criterion_registry")
    print("case_id".ljust(24) + "".join(n[:18].rjust(20) for n in names))
    for r in rows:
        print(r["case_id"].ljust(24) + "".join(
            r["decisions"][n]["decision"].rjust(20) for n in names))
    print("\nfairness all_pass:", fairness["all_pass"])
    print("wrote", OUT)


if __name__ == "__main__":
    main()
