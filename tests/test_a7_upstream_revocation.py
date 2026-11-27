"""A6-01.2-R1 tests: real upstream Grant revocation comparison.

Run from repo root:
    PYTHONPATH=".;vendor;vendor/mem-inv-bench" python -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "vendor"))
sys.path.insert(0, str(ROOT / "vendor" / "mem-inv-bench"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments"))

import a7_revocation_comparison as a7  # noqa: E402

DOC = json.loads((ROOT / "cases" / "a7_revocation_cases.json").read_text(encoding="utf-8"))
RESULTS = json.loads((ROOT / "experiments" / "a7_revocation_results.json").read_text(encoding="utf-8"))
ROWS = {r["case_id"]: r for r in RESULTS["rows"]}


class TestUpstreamPinnedSource(unittest.TestCase):
    def test_pinned_commit_recorded(self):
        self.assertEqual(RESULTS["upstream"]["pinned_commit"],
                         "6943a1cf37f4a1e44dfa5033aa57cb232226ac6f")
        self.assertEqual(RESULTS["artifact"]["pinned_commit"],
                         "cf3c9a4ca9f0478000d6aa26eb268b875232d34b")

    def test_vendored_source_hashes_match_recorded(self):
        import hashlib
        for pkg in ("zkma_upstream", "mem-inv-bench"):
            for name, recorded in RESULTS["source_hashes_sha256"][pkg].items():
                actual = hashlib.sha256(
                    (ROOT / "vendor" / pkg / name).read_bytes()).hexdigest()
                self.assertEqual(actual, recorded, f"{pkg}/{name} hash drift")

    def test_upstream_modules_are_real(self):
        self.assertEqual(a7.zkma.__name__, "zkma_upstream")
        self.assertTrue(hasattr(a7.zkma.AuthorityRegistry, "apply_revocation"))
        self.assertTrue(hasattr(a7.zkma.AuthorityRegistry, "is_current_checkpoint"))


class TestFairness(unittest.TestCase):
    def test_all_fairness_checks_pass(self):
        self.assertTrue(RESULTS["fairness_checks"]["all_pass"],
                        json.dumps(RESULTS["fairness_checks"], ensure_ascii=False))

    def test_filter_commitment_enters_signed_grant(self):
        f = RESULTS["fairness_checks"]
        self.assertTrue(f["filter_commitment_in_signed_grant_bytes"])
        self.assertTrue(f["grant_signature_valid"])
        self.assertFalse(f["tampered_filter_hash_signature_valid"])
        self.assertTrue(f["action_commitment_equals_grant_for_revoked_grant"])

    def test_revocation_is_real_and_old_checkpoint_fails(self):
        f = RESULTS["fairness_checks"]
        self.assertTrue(f["revocation_signature_valid"])
        self.assertEqual(f["grant_status_after_apply_revocation"], "REVOKED")
        self.assertTrue(f["current_checkpoint_accepted_by_upstream"])
        self.assertFalse(f["old_checkpoint_accepted_by_upstream"])
        self.assertTrue(f["authority_or_revocation_root_changed"])
        self.assertTrue(f["state_sequence_changed"])


class TestCaseOutcomes(unittest.TestCase):
    def test_r1_all_deny(self):
        for name, d in ROWS["A7-R1"]["decisions"].items():
            self.assertEqual(d["decision"], "DENY", f"R1/{name}")

    def test_r2_all_allow_no_false_rejection(self):
        for name, d in ROWS["A7-R2"]["decisions"].items():
            self.assertEqual(d["decision"], "ALLOW", f"R2/{name}")

    def test_r3_baselines_deny(self):
        for name in ("b0_raw_grant", "b1_grant_filter_bound", "b2_action_gate"):
            self.assertEqual(ROWS["A7-R3"]["decisions"][name]["decision"], "DENY", f"R3/{name}")

    def test_r3_dca_gap_recorded_not_hidden(self):
        dca = ROWS["A7-R3"]["decisions"]["dca_criterion_registry"]
        self.assertEqual(dca["decision"], "ALLOW")
        self.assertIn("no upstream checkpoint consumed", dca["new_state_or_assumption"])

    def test_b1_reasons_match_mechanism(self):
        self.assertEqual(ROWS["A7-R1"]["decisions"]["b1_grant_filter_bound"]["reasons"],
                         ["grant_revoked"])
        self.assertEqual(ROWS["A7-R3"]["decisions"]["b1_grant_filter_bound"]["reasons"],
                         ["stale_or_invalid_checkpoint"])

    def test_same_input_for_b1_and_dca(self):
        for cid, row in ROWS.items():
            b1 = row["decisions"]["b1_grant_filter_bound"]
            dca = row["decisions"]["dca_criterion_registry"]
            for key in ("grant_id", "criterion_id"):
                self.assertEqual(b1[key], dca[key], f"{cid}/{key}")
            self.assertEqual(row["case"]["nonce"], DOC["cases"][int(cid[-1]) - 1]["nonce"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
