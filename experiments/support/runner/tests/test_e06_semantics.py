import csv
import tempfile
import unittest
from pathlib import Path

from e06_accounting import account
from e06_phase_replay import explain
from e06_publication import check_placement, export
from e06_paper_run import schedule


class Semantics(unittest.TestCase):
    def fixture(self):
        # A FUNCTION uses a Kernel helper and one Host service. It is called
        # twice by the same frame with the same service ID. A directory alone
        # would be insufficient to tell how many times the module ran.
        events = [
            (0, 0, 0, 0, 0, 0),
            (1, 2, 0, 20, 0, 0),
            (2, 5, 0, 0, 1, 0),
            (3, 3, 1, 20, 0, 0),
            (4, 4, 1, 2096, 0, 0),
            (5, 7, 3, 42, 1, 100),
            (8, 7, 0, 0, 0, 200),
            (10, 7, 3, 42, 0, 108),
            (12, 2, 0, 31, 0, 0),
            (19, 3, 0, 31, 0, 0),
            (20, 7, 0, 0, 0, 204),
            (22, 4, 1, 2096, 0, 0),
            (23, 7, 3, 42, 1, 100),
            (28, 7, 0, 0, 0, 204),
            (29, 1, 0, 0, 0, 0),
        ]
        meta = dict(points=[], unavailable=[], module_boundaries=True)
        row = dict(tx=7, sparse=dict(events=events, bound=True, truncated=False, module_directory=True))
        trace = explain(row, meta)
        dense = dict(
            id=7,
            terminal={"frames": [{"id": 0, "module": "caller", "function": "run"}]},
            vm={
                "windows": [
                    dict(
                        frame=0,
                        operation=2096,
                        operation_name=None,
                        costs=[dict(module=42, ns=95, family="module.function")],
                    ),
                    dict(
                        frame=0,
                        operation=2096,
                        operation_name=None,
                        costs=[dict(module=42, ns=13, family="module.function")],
                    ),
                ]
            },
        )
        return trace, dense

    def test_independent_module_self_excludes_helper_and_host_and_counts_exports(self):
        trace, dense = self.fixture()
        r = account(trace, dense)
        (m,) = r["modules"]
        self.assertEqual(
            (m["sparse_self_ns"], m["fine_pc_ns"], m["exported_entries"], m["fine_windows"]),
            (11, 108, 2, 2),
        )
        self.assertEqual(m["contract"], "caller")
        first, second = r["requests"]
        self.assertEqual(
            (first["phases_ns"]["module.function.42"], second["phases_ns"]["module.function.42"]), (6, 5)
        )
        self.assertEqual(sum(first["hcalls_ns"].values()), 7)
        self.assertEqual(sum(r["families_ns"].values()), r["kernel_ns"])
        self.assertEqual(r["kernel_ns"], r["residual_ns"] + 11)

    def test_deep_pc_must_confirm_same_module_in_same_requesting_frame(self):
        trace, dense = self.fixture()
        dense["vm"]["windows"][0]["frame"] = 1
        with self.assertRaisesRegex(ValueError, "differs across probes"):
            account(trace, dense)

    def test_missing_directory_is_not_evidence_of_zero_module_work(self):
        with self.assertRaisesRegex(ValueError, "directory"):
            explain(
                dict(tx=1, sparse=dict(bound=True, truncated=False, events=[(0, 0, 0, 0, 0, 0)])),
                dict(points=[], module_boundaries=True),
            )
        empty = explain(
            dict(tx=1, sparse=dict(bound=False, truncated=False, events=[], module_directory=False)),
            dict(points=[], unavailable=[], module_boundaries=True),
        )
        self.assertEqual(empty["vm_ns"], 0)
        self.assertFalse(empty["module_entries"])

    def test_missing_security_execution_and_non_kcall_fault_are_not_success_evidence(self):
        with self.assertRaisesRegex(ValueError, "eight CALLs"):
            check_placement("g3-mixed-1m", {"accounting": {"modules": []}})
        trace = explain(
            dict(
                tx=3,
                sparse=dict(
                    bound=True,
                    truncated=False,
                    module_directory=True,
                    events=[(0, 0, 0, 0, 0, 0), (2, 4, 6, 0xFFFFFFFF, 0, 0), (8, 1, 0, 0, 0, 0)],
                ),
            ),
            dict(points=[], unavailable=[], module_boundaries=True),
        )
        self.assertEqual(trace["kernel_parents_ns"], {"root-start": 2, "other-trap": 6})
        self.assertEqual(trace["requests"][0]["trap_cause"], 6)

    def test_schema_keeps_role_and_two_denominators(self):
        trace, dense = self.fixture()
        rows = [
            dict(
                production=dict(tx=7, service_ns=92, vm_ns=31),
                role="measure",
                ordinal=0,
                sparse=trace,
                accounting=account(trace, dense),
            )
        ]
        with tempfile.TemporaryDirectory() as tmp:
            export(tmp, {"user-sequence": rows})
            with (Path(tmp) / "modules.csv").open() as f:
                (row,) = csv.DictReader(f)
                self.assertEqual((row["role"], row["module_role"]), ("measure", "function"))
        order = schedule(9)
        self.assertEqual(order, schedule(9))
        self.assertGreater(len({tuple(r) for r in order}), 1)
        self.assertTrue(all(set(r) == set(order[0]) and len(r) == 7 for r in order))
