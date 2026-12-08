from pathlib import Path
import sys
import unittest
from copy import deepcopy
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stage_stats import guest_failure_observation


class FailureObservationTests(unittest.TestCase):
    def fixture(self):
        return {"workload_observation": {"failure_observation": {
            "schema": "txplane.failure-observation.v1", "error": None,
            "discard_labels": [100, 200], "markers": [
                {"name": name, "at_ns": stamp, "pc": pc} for name, stamp, pc in
                (("user.panic", 1, 50), ("guest.discard.begin", 3, 100),
                 ("guest.discard.end", 8, 300), ("guest.effect_abort_hcall", 11, 400))]}}}

    def test_scoped_cost_and_old_or_oog_paths_not_fabricated(self):
        row = guest_failure_observation(self.fixture())
        self.assertEqual(row["event_write_epoch_discard_ns"], 5)
        self.assertEqual(row["panic_request_to_discard_ns"], 2)
        self.assertEqual(guest_failure_observation({})["status"], "NOT_OBSERVED")
        value = self.fixture()
        value["workload_observation"]["failure_observation"]["markers"] = [
            {"name": "vm.out_of_gas_terminal", "pc": 10, "at_ns": 15}]
        self.assertIsNone(guest_failure_observation(value)["event_write_epoch_discard_ns"])

    def test_incomplete_reordered_duplicate_and_wrong_pc_rejected(self):
        for edit in (lambda v: v["markers"].pop(2),
                     lambda v: v["markers"][2].update(at_ns=0),
                     lambda v: v["markers"].append(v["markers"][-1]),
                     lambda v: v["markers"][1].update(pc=200),
                     lambda v: v.update(error="overflow")):
            value = self.fixture(); edit(value["workload_observation"]["failure_observation"])
            with self.assertRaises(ValueError): guest_failure_observation(value)
