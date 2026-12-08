"""Synthetic negative examples for paired blocks; these tests are not considered as real objects or performance acceptance criteria."""
import csv
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("loop_pair_oracle", Path(__file__).parents[1] / "loop_pair_oracle.py")
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)


class LoopPairOracleTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.contract = {"transactions": [{"kind": "deploy", "status": "committed"}]}
        for variant in ("reference", "candidate"):
            self.write_csv(variant, "semantic", oracle.SEMANTIC_FIELDS, [["1", "deploy", "1", "200", "a" * 64]])
            self.write_csv(variant, "resources", oracle.RESOURCE_FIELDS, [["1", "deploy", "1", "200", "committed", "10", "0", "0", "0", "12", "0"]])
            (self.root / f"{variant}.exit").write_text("0\n")
            (self.root / f"{variant}.log").write_text(
                "diagnostic_semantics=true timing_valid=false\n"
                "TXPLANE_LOADGEN_RESULT status=PASS backend=TxPlaneRv32 configured_backend_count=1 "
                "fallback_count=0 source=single_backend_router transactions=1 committed=1\n")

    def write_csv(self, variant, kind, fields, rows):
        with (self.root / f"{variant}-{kind}.csv").open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(fields)
            writer.writerows(rows)

    def mutate(self, file, old, new):
        path = self.root / file
        path.write_text(path.read_text().replace(old, new))

    def test_accepts_pair_but_not_performance_claim(self):
        self.mutate("candidate-resources.csv", ",10,", ",999,")
        self.assertEqual(oracle.verify_pair(self.root, self.contract), {
            "transactions": 1, "semantic_equivalence": "partial", "timing_valid": False, "fallback_count": 0})

    def test_rejects_each_resource_difference(self):
        for index in range(6, len(oracle.RESOURCE_FIELDS)):
            with self.subTest(field=oracle.RESOURCE_FIELDS[index]):
                row = ["1", "deploy", "1", "200", "committed", "10", "0", "0", "0", "12", "0"]
                row[index] = "7"
                self.write_csv("candidate", "resources", oracle.RESOURCE_FIELDS, [row])
                with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)

    def test_rejects_changed_semantic_digest(self):
        self.mutate("candidate-semantic.csv", "a" * 64, "b" * 64)
        with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)

    def test_rejects_missing_or_duplicate_rows(self):
        path = self.root / "candidate-semantic.csv"
        lines = path.read_text().splitlines(keepends=True)
        for body in (lines[:1], lines + lines[1:]):
            path.write_text("".join(body))
            with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)

    def test_rejects_wrong_exit_and_missing_backend_marker(self):
        (self.root / "candidate.exit").write_text("1\n")
        with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)
        (self.root / "candidate.exit").write_text("0\n")
        self.mutate("candidate.log", "fallback_count=0", "fallback_count=1")
        with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)

    def test_rejected_case_requires_exact_reason_and_nonzero_exit(self):
        self.contract["transactions"][0] = {"kind": "invoke", "status": "rejected:ResourceExhausted"}
        for variant in ("reference", "candidate"):
            self.mutate(f"{variant}-semantic.csv", "deploy", "invoke")
            self.mutate(f"{variant}-resources.csv", "deploy", "invoke")
            self.mutate(f"{variant}-resources.csv", "committed", "rejected:ResourceExhausted")
            (self.root / f"{variant}.exit").write_text("1\n")
            (self.root / f"{variant}.log").write_text("diagnostic_semantics=true timing_valid=false\n")
        self.assertIsNone(oracle.verify_pair(self.root, self.contract)["fallback_count"])
        self.mutate("candidate-resources.csv", "ResourceExhausted", "OtherFailure")
        with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)

    def test_rejects_symlink_escape(self):
        path = self.root / "candidate.log"
        path.unlink()
        path.symlink_to(Path(__file__).resolve())
        with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)

    def test_cross_domain_requires_mechanism_and_guest_result(self):
        self.contract["guest"] = "cross-domain"
        self.contract["transactions"][0]["kind"] = "invoke"
        for variant in ("reference", "candidate"):
            self.mutate(f"{variant}-semantic.csv", "deploy", "invoke")
            self.mutate(f"{variant}-resources.csv", "deploy", "invoke")
        with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)
        for variant in ("reference", "candidate"):
            path = self.root / f"{variant}.log"
            path.write_text(path.read_text() + "kcalls=4 cross_domain_calls=1\n  t7_cross_domain_add_one argument=7 result=8\n")
        oracle.verify_pair(self.root, self.contract)
        self.mutate("candidate.log", "cross_domain_calls=1", "cross_domain_calls=0")
        with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)

    def test_reentry_requires_two_crossings_and_ordered_guest_trace(self):
        self.contract["guest"] = "reentry"
        self.contract["transactions"][0]["kind"] = "invoke"
        trace = "  reentry A start depth=1\n  reentry B bounce depth=1\n  reentry A start depth=0\n"
        for variant in ("reference", "candidate"):
            self.mutate(f"{variant}-semantic.csv", "deploy", "invoke")
            self.mutate(f"{variant}-resources.csv", "deploy", "invoke")
            path = self.root / f"{variant}.log"
            path.write_text(path.read_text() + "kcalls=6 cross_domain_calls=2\n" + trace)
        oracle.verify_pair(self.root, self.contract)
        path = self.root / "candidate.log"
        valid = path.read_text()
        for invalid in (valid.replace("cross_domain_calls=2", "cross_domain_calls=1"),
                        valid.replace(trace, ""),
                        valid.replace(trace, "\n".join(reversed(trace.splitlines())) + "\n"),
                        valid + "  reentry A start depth=0\n"):
            with self.subTest(log=invalid):
                path.write_text(invalid)
                with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)

    def test_loop_mix_requires_fixed_result_and_instruction_work(self):
        self.contract["guest"] = "loop-mix"
        self.contract["transactions"][0]["kind"] = "invoke"
        for variant in ("reference", "candidate"):
            self.mutate(f"{variant}-semantic.csv", "deploy", "invoke")
            self.write_csv(variant, "resources", oracle.RESOURCE_FIELDS,
                           [["1", "invoke", "1", "200", "committed", "10", "0", "0", "0", "12", "100000"]])
            path = self.root / f"{variant}.log"
            path.write_text(path.read_text() + "  loop_mix rounds=100000 result=2019345769\n")
        oracle.verify_pair(self.root, self.contract)
        self.mutate("candidate.log", "2019345769", "0")
        with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)
        self.mutate("candidate.log", "result=0", "result=2019345769")
        for variant in ("reference", "candidate"):
            self.mutate(f"{variant}-resources.csv", "100000", "99999")
        with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)


    def test_object_effects_requires_ledger_check_and_guest_call_evidence(self):
        self.contract["guest"] = "object-effects"
        self.contract["transactions"][0]["kind"] = "invoke"
        for variant in ("reference", "candidate"):
            self.mutate(f"{variant}-semantic.csv", "deploy", "invoke")
            self.write_csv(variant, "resources", oracle.RESOURCE_FIELDS,
                           [["1", "invoke", "1", "200", "committed", "10", "1", "1", "2", "12", "1000"]])
            path = self.root / f"{variant}.log"
            path.write_text(path.read_text() + "object_effects_checked=1 final_value=19\n"
                            "  object update grant=0 before=7 after=19\n"
                            "kcalls=3 cross_domain_calls=0\n")
        oracle.verify_pair(self.root, self.contract)
        path = self.root / "candidate.log"
        valid = path.read_text()
        for bad in (valid.replace("checked=1", "checked=0"),
                    valid.replace("final_value=19", "final_value=7"),
                    valid.replace("after=19", "after=7"),
                    valid.replace("kcalls=3", "kcalls=1"),
                    valid + "object_effects_checked=1 final_value=19\n"):
            path.write_text(bad)
            with self.assertRaises(ValueError):
                oracle.verify_pair(self.root, self.contract)
        path.write_text(valid)
        for variant in ("reference", "candidate"):
            self.mutate(f"{variant}-resources.csv", ",1000", ",0")
        with self.assertRaises(ValueError):
            oracle.verify_pair(self.root, self.contract)


    def test_object_bulk_requires_checksum_ledger_and_work(self):
        self.contract["guest"] = "object-bulk"
        self.contract["transactions"][0]["kind"] = "invoke"
        for variant in ("reference", "candidate"):
            self.mutate(f"{variant}-semantic.csv", "deploy", "invoke")
            self.write_csv(variant, "resources", oracle.RESOURCE_FIELDS,
                           [["1", "invoke", "1", "200", "committed", "10", "1", "1", "2", "12", "65536"]])
            path = self.root / f"{variant}.log"
            path.write_text(path.read_text() + "object_bulk_checked=1 objects_per_call=2 bytes=8192 rounds=4\n"
                            "  object bulk objects=2 bytes=8192 rounds=4 checksum=705265093\n"
                            "kcalls=4 cross_domain_calls=0\n")
        oracle.verify_pair(self.root, self.contract)
        path = self.root / "candidate.log"
        valid = path.read_text()
        for old, new in (("checksum=705265093", "checksum=0"), ("checked=1", "checked=0"),
                         ("objects_per_call=2", "objects_per_call=1"), ("bytes=8192", "bytes=4096"),
                         ("rounds=4", "rounds=1"), ("kcalls=4", "kcalls=3"),
                         ("object_bulk_checked=1 objects_per_call=2 bytes=8192 rounds=4\n", "")):
            with self.subTest(old=old):
                path.write_text(valid.replace(old, new))
                with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)
        for duplicate in ("kcalls=4 cross_domain_calls=0\n",
                          "object_bulk_checked=1 objects_per_call=2 bytes=8192 rounds=4\n",
                          "  object bulk objects=2 bytes=8192 rounds=4 checksum=705265093\n"):
            path.write_text(valid + duplicate)
            with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)
        path.write_text(valid)
        for variant in ("reference", "candidate"):
            self.mutate(f"{variant}-resources.csv", ",65536", ",65535")
        with self.assertRaises(ValueError): oracle.verify_pair(self.root, self.contract)


if __name__ == "__main__":
    unittest.main()
