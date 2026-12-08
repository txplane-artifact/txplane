"""Scope bookkeeping tests only; synthetic records are not execution evidence."""
import hashlib
from pathlib import Path
import sys
import unittest

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
from c1_scope import _function, _mask_rust, _materialization_symbol, source_audit, scope_ledger
from oracle import EvidenceError


class C1ScopeTests(unittest.TestCase):
    def test_source_anchors_hash_exact_bytes_and_cover_both_ingress_paths(self):
        root = BASE.parents[1]
        audit = source_audit(root)
        self.assertEqual({p["layout"] for p in audit["paths"]}, {"bind", "object"})
        self.assertEqual(len(audit["functions"]), 12)
        self.assertEqual(sum(r["role"] == "native-root-adapter" for r in audit["functions"]), 5)
        for row in audit["path_functions"]:
            body = (root / row["file"]).read_bytes()[row["byte_start"]:row["byte_end"]]
            self.assertEqual(hashlib.sha256(body).hexdigest(), row["sha256"])
        self.assertIn("not complete", audit["layout_branch_measure"])

    def test_literals_comments_and_generic_signature_do_not_truncate_anchor(self):
        text = 'fn actual<const X: bool>() { let s = r#"}"#; /* } /* { */ */ let c = \'}\'; }\nfn later() {}'
        start, end = _function(text, _mask_rust(text), "actual")
        self.assertEqual(text[start:end], text.split("\n")[0])
        with self.assertRaises(EvidenceError):
            _function("fn a() {} fn a() {}", "fn a() {} fn a() {}", "a")

    def test_frozen_host_validation_selects_typed_implementation(self):
        wrapper = "fn materialize_stage(request: &DecodedEffectStageRequest<'_>) {}"
        old = "fn materialize_suite4_stage(request: &Suite4EffectStageRequestV1<'_>) {}"
        current = "fn materialize_stage(\n request: &EffectStageRequestV1<'_>) {}"
        self.assertEqual(_materialization_symbol(_mask_rust(wrapper + old)), "materialize_suite4_stage")
        self.assertEqual(_materialization_symbol(_mask_rust("/* " + old + " */" + current)), "materialize_stage")
        for ambiguous in (wrapper, old + current):
            with self.subTest(source=ambiguous), self.assertRaises(EvidenceError):
                _materialization_symbol(_mask_rust(ambiguous))

    def test_raw_write_presence_does_not_become_independent_lineage_pass(self):
        records = {"sample": {"raw_sha256": "sealed", "oracle": {"status": "pass", "metrics": {}}}}
        raws = {"sample": {"case": {"id": "object.create"}, "execution": {"observations": {
            "effects": [{"objects": [{"writes": [{"grant": 1, "frame": 2}]}]}],
            "grant_snapshots": [{"frames": {"Ok": [{"parent": 0}, {"parent": 1}]},
                "records": {"Ok": [{"parent": 0}, {"parent": 1}, {"parent": 2}]}}],
            "vm": [{"write": {"tag": 9, "bytes": [1]}}]}}}}
        result = scope_ledger({}, records, raws)
        lineage = next(r for r in result["obligations"] if r["id"] == "C1-LINEAGE")
        self.assertFalse(result["full_c1"])
        self.assertFalse(lineage["oracle_checked"])
        self.assertEqual(lineage["status"], "PARTIAL")
        self.assertEqual(result["observations"]["write_provenance_rows"], 1)
        self.assertEqual(result["observations"]["frame_records"], 2)
        self.assertEqual(result["observations"]["grant_records"], 3)
        self.assertEqual(result["raw_availability"]["frames"], ["sample"])
        self.assertEqual(result["raw_availability"]["grants"], ["sample"])
        self.assertEqual(result["snapshot_read_errors"], {})
        self.assertTrue(lineage["missing"])
        with self.assertRaises(EvidenceError):
            scope_ledger({}, records, {})

    def snapshot_scope(self, frames, records):
        return scope_ledger({}, {"sample": {"oracle": {"status": "pass"}}},
            {"sample": {"execution": {"observations": {
                "grant_snapshots": [{"frames": frames, "records": records}]}}}})

    def test_ok_empty_snapshot_is_zero_records_without_read_error(self):
        result = self.snapshot_scope({"Ok": []}, {"Ok": []})
        self.assertEqual(result["observations"]["frame_records"], 0)
        self.assertEqual(result["observations"]["grant_records"], 0)
        self.assertEqual(result["raw_availability"]["frames"], [])
        self.assertEqual(result["raw_availability"]["grants"], [])
        self.assertEqual(result["snapshot_read_errors"], {})

    def test_snapshot_err_is_explicit_missing_evidence_never_record_credit(self):
        result = self.snapshot_scope({"Err": "frame history unreadable"}, {"Err": "grant snapshot unreadable"})
        self.assertEqual(result["observations"]["frame_records"], 0)
        self.assertEqual(result["observations"]["grant_records"], 0)
        self.assertEqual(result["raw_availability"]["frames"], [])
        self.assertEqual(result["raw_availability"]["grants"], [])
        self.assertEqual(result["snapshot_read_errors"]["sample"], [
            {"snapshot": 0, "field": "frames", "error": "frame history unreadable"},
            {"snapshot": 0, "field": "records", "error": "grant snapshot unreadable"}])

    def test_missing_or_malformed_result_is_not_treated_as_ok(self):
        for malformed in (None, [], [{"parent": 0}], {"Ok": {}}, {"Ok": [], "Err": "error"}):
            with self.subTest(result=malformed):
                result = self.snapshot_scope(malformed, malformed)
                self.assertEqual(result["observations"]["frame_records"], 0)
                self.assertEqual(result["observations"]["grant_records"], 0)
                self.assertEqual(result["raw_availability"]["frames"], [])
                self.assertEqual(result["raw_availability"]["grants"], [])
                self.assertEqual(len(result["snapshot_read_errors"]["sample"]), 2)

    def test_empty_scope_and_failed_oracle_never_receive_runtime_credit(self):
        self.assertEqual(scope_ledger({}, {}, {})["status"], "MISSING")
        records = {"x": {"oracle": {"status": "counterexample", "metrics": {
            "root_authority": {"rights": 3}, "physical": {"pc_tags": [101, 102, 103, 104, 105]}}}}}
        result = scope_ledger({}, records, {"x": {}})
        self.assertEqual(result["obligations"][0]["status"], "MISSING")
        self.assertEqual(result["obligations"][1]["status"], "MISSING")


if __name__ == "__main__":
    unittest.main()
