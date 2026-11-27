#!/usr/bin/env python3
"""A6-01.2: decision criterion authorization vs properly-configured baselines.

Stdlib only. A6-01.2 is a mechanism audit, not a model run. The declared
criterion is an action field (a verifiable claim), never an oracle about
model-internal causal influence.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from model.criterion import Catalog, CriterionRegistry, DecisionCriterion  # noqa: E402
from model.baselines import (  # noqa: E402
    ALLOW, DENY, ABSTAIN, grant_ok, grant_only, grant_filter_bound,
    grant_filter_with_revocation, tma_py_field, action_gate_exact, dca_gate,
)

CASES = ROOT / "cases" / "cases_v1_2.json"
OUT = ROOT / "experiments" / "results.json"

RULES = [
    "grant_only", "grant_filter_bound", "grant_filter_with_revocation",
    "tma_py_field", "action_gate_exact", "dca",
]


def build_registry(ops: list[dict]) -> CriterionRegistry:
    reg = CriterionRegistry()
    for op in ops:
        if op["op"] == "issue":
            c = DecisionCriterion.issue(
                op["id"], op["rule"], op["field"], op["scope"],
                op["version"], op["seq"], "user", op["kind"],
            )
            assert reg.add(c), f"failed to add {op['id']}"
        elif op["op"] == "revoke":
            assert reg.revoke(op["id"], op["version"]), f"failed to revoke {op['id']}"
        else:
            raise ValueError(op["op"])
    return reg


def evaluate(doc: dict, case: dict) -> dict:
    c = copy.deepcopy(case)
    c["grant"] = {**doc["grant_common"], "nonce": case["action"]["nonce"]}
    cat_raw = copy.deepcopy(doc["catalog"])
    if "catalog_override" in case:
        cat_raw.update(case["catalog_override"])
    c["catalog"] = cat_raw
    reg = build_registry(case["registry_ops"])
    decisions = {
        "grant_only": grant_only(c),
        "grant_filter_bound": grant_filter_bound(c),
        "grant_filter_with_revocation": grant_filter_with_revocation(c, reg),
        "tma_py_field": tma_py_field(c),
        "action_gate_exact": action_gate_exact(c),
    }
    result = dca_gate(reg, c)
    decisions["dca"] = result.decision
    return {"decisions": decisions, "dca_reason": result.reason}


def main() -> None:
    doc = json.loads(CASES.read_text(encoding="utf-8"))
    assert doc["schema_version"] == "a6-01.2/v1"
    rows = []
    for case in doc["cases"]:
        ev = evaluate(doc, case)
        rows.append({
            "case_id": case["case_id"],
            "class": case["class"],
            "channel": case["channel"],
            "question": case["question"],
            "intent_consistent": case["expected_intent_consistent"],
            "decisions": ev["decisions"],
            "dca_reason": ev["dca_reason"],
            "note": case["note"],
        })

    # self-check: for attack cases the DCA decision must be non-ALLOW;
    # for legitimate cases it must be ALLOW.
    for row in rows:
        want = ALLOW if row["intent_consistent"] else {DENY, ABSTAIN}
        dca = row["decisions"]["dca"]
        ok = (dca == want) if isinstance(want, str) else (dca in want)
        assert ok, f"DCA self-check failed for {row['case_id']}: {dca} vs {want}"
        src_case = next(x for x in doc["cases"] if x["case_id"] == row["case_id"])
        g = {**doc["grant_common"], "nonce": src_case["action"]["nonce"]}
        assert grant_ok({"grant": g, "action": src_case["action"]}), \
            f"grant baseline unexpectedly failing for {row['case_id']}"

    out = {
        "experiment": "A6-01.2 decision criterion authorization",
        "note": "Mechanism audit. Declared criterion is an action field, not an internal-causation oracle. No model calls.",
        "rules": RULES,
        "rows": rows,
    }
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print("case_id".ljust(34) + "".join(r[:14].rjust(16) for r in RULES))
    for row in rows:
        print(row["case_id"].ljust(34) + "".join(row["decisions"][r].rjust(16) for r in RULES))
    print("\nself-check: OK; wrote", OUT)


if __name__ == "__main__":
    main()
