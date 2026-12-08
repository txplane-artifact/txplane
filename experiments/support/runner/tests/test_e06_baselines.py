import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e06_baselines import BASELINES, validate_matrix, validate_pair


def row(status="Committed", gas=10):
    return {"payload_hex": "0102", "module": "m", "function": "f",
            "objects_before": {"version": 0}, "objects_after": {"version": 1},
            "gas_policy": {"price": 1, "asset": 1}, "receipt": {
                "status": "Committed" if status == "Committed" else "Rejected",
                "raw_status": status, "returned_hex": "aa", "failure": None if status == "Committed" else {"code": 7},
                "events": [], "changed_objects": [], "created_objects": [], "deleted_objects": [],
                "gas_consumed": gas, "canonical_receipt_hex": "00", "trace": []},
            "reset_digest": "reset"}


def full_cases():
    cases = {}
    for name in BASELINES:
        if name == "B-HOST-PATH":
            cases[name] = {"left": {"input_digest": "i", "operation": "sha", "output_digest": "o"},
                           "right": {"input_digest": "i", "operation": "sha", "output_digest": "o"}}
        else:
            cases[name] = {"left": {"input_digest": "i", "pre_state_digest": "s", "transactions": [row()]},
                           "right": {"input_digest": "i", "pre_state_digest": "s", "transactions": [row()]}}
    return cases


class BaselineTests(unittest.TestCase):
    def test_matrix_requires_all_and_marks_not_admitted(self):
        report = validate_matrix(full_cases())
        self.assertEqual(report["status"], "OBSERVED_NOT_ADMITTED")
        self.assertFalse(report["science_pass"])
        with self.assertRaises(ValueError):
            validate_matrix({})

    def test_host_path_is_partial_and_does_not_check_gas(self):
        result = validate_pair(full_cases()["B-HOST-PATH"]["left"], full_cases()["B-HOST-PATH"]["right"], "B-HOST-PATH")
        self.assertEqual(result["equivalence_scope"], "operation")
        self.assertFalse(result["gas_checked"])

    def test_full_pair_rejects_state_event_reset_or_policy_drift(self):
        case = full_cases()["B-DIRECT-COPY"]
        for mutate in (lambda r: r.update(objects_after={"version": 2}),
                       lambda r: r["receipt"].update(events=["event"]),
                       lambda r: r.update(reset_digest="different"),
                       lambda r: r.update(gas_policy={"price": 2, "asset": 1})):
            invalid = copy.deepcopy(case)
            mutate(invalid["right"]["transactions"][0])
            with self.assertRaises(ValueError):
                validate_pair(invalid["left"], invalid["right"], "B-DIRECT-COPY")


if __name__ == "__main__":
    unittest.main()
