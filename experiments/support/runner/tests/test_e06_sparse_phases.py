import unittest
from e06_phase_replay import direct, explain


class Phases(unittest.TestCase):
    def test_inclusive_function_scopes_exclude_child_and_host_from_self(self):
        events = [
            (0, 0, 0, 0, 0, 0),
            (2, 6, 12, 20, 16, 1),  # Outer call.
            (3, 6, 24, 40, 28, 1),
            (5, 2, 0, 91, 0, 0),
            (7, 3, 0, 91, 0, 0),
            (8, 6, 44, 28, 0, 0),
            (11, 6, 32, 16, 0, 0),
            (13, 1, 0, 0, 0, 0),
        ]
        catalog = dict(points=[dict(pc=pc, name=name, kind="function") for pc, name in
                               ((20, "abi.check_call"), (40, "abi.entry_plan"))], unavailable=[])
        trace = explain(dict(tx=1, sparse=dict(bound=True, truncated=False, events=events)), catalog,
                        function_calls=True)
        self.assertEqual([(r["inclusive_ns"], r["exclusive_ns"], r["parent"]) for r in trace["function_calls"]],
                         [(9, 4, None), (5, 3, 0)])

    def test_control_sidecars_preserve_effects_and_returned_bytes(self):
        from e06_r07_profile import canonical

        def receipt(result, extra=()):
            return [
                {"receipt": {"gas": 11, "trace": [*extra, "txplane-suite4-result-v1;returned=" + result]}}
            ]

        clean = canonical(receipt("07"), "--control-sequence")
        extras = ("txplane-workload-observation-v1;detail", "txplane-loaded-artifacts-v1;detail")
        self.assertEqual(clean, canonical(receipt("07", extras), "--control-sequence"))
        self.assertNotEqual(clean, canonical(receipt("08", extras), "--control-sequence"))

    def test_borrow_end_returned_grant_and_nested_host(self):
        points = [
            dict(pc=100, name="return.settle", kind="function"),
            dict(pc=104, name="return.commit_refs", kind="cut"),
            dict(pc=200, name="restore.activate", kind="until-context", caller=[500, 600]),
        ]
        # A child runs RETURN, revokes a loan, calls Host, publishes a new grant,
        # then restores its parent and successfully commits CONTEXT.
        events = [
            (0, 0, 0, 0, 0, 0),
            (1, 2, 0, 20, 0, 0),
            (2, 5, 4, 1, 1, 0),
            (3, 3, 1, 20, 0, 0),
            (4, 2, 1, 2, 0, 0),
            (5, 4, 0, 2, 0, 0),
            (6, 3, 0, 2, 0, 0),
            (8, 6, 520, 100, 524, 1),
            (11, 2, 0, 30, 0, 0),
            (16, 3, 0, 30, 0, 0),
            (18, 6, 0, 104, 0, 0),
            (23, 6, 108, 524, 524, 0),
            (25, 6, 540, 200, 544, 1),
            (30, 2, 0, 20, 0, 0),
            (33, 5, 0, 0, 5, 0),
            (34, 3, 1, 20, 0, 0),
            (35, 1, 0, 0, 0, 0),
        ]
        f = explain(
            dict(tx=9, sparse=dict(events=events, bound=True, truncated=False)),
            dict(points=points, unavailable=[]),
        )
        self.assertEqual(f["comparison_ns"], dict(revocation=5, restore=5))
        self.assertEqual(f["frames"][-1]["source"], 4)
        self.assertEqual(f["revocation_resolved"], True)
        self.assertTrue(f["restore_resolved"])
        self.assertEqual(sum(f["buckets_ns"].values()), 35)
        self.assertEqual(
            sum(s["end_ns"] - s["start_ns"] for s in f["leaves"] if s["phase"] == "return.commit_refs"),
            5,
        )
        events.pop(10)
        f = explain(
            dict(tx=9, sparse=dict(events=events, bound=True, truncated=False)),
            dict(points=points, unavailable=[]),
        )
        self.assertFalse(f["revocation_resolved"])
        self.assertNotIn("revocation", f["comparison_ns"])

        # An aborted restoration has real elapsed work but no installed parent.
        incomplete = [event for event in events if event[1] != 5 or event[2] != 0]
        f = explain(
            dict(tx=9, sparse=dict(events=incomplete, bound=True, truncated=False)),
            dict(points=points, unavailable=[]),
        )
        self.assertFalse(f["restore_resolved"])

    def test_rejected_call_has_no_child_and_partial_work_is_visible(self):
        events = [(0, 0, 0, 0, 0, 0), (1, 4, 0, 1, 0, 0), (4, 6, 12, 20, 16, 1), (9, 1, 0, 0, 0, 0)]
        f = explain(
            dict(tx=1, sparse=dict(events=events, bound=True, truncated=False)),
            dict(points=[dict(pc=20, name="grant.stage", kind="function")], unavailable=[]),
        )
        self.assertEqual(f["frames"], [])
        self.assertEqual(f["comparison_ns"]["authorization"], 5)
        self.assertEqual(f["open_at_terminal"], 1)

    def test_invalid_clock_or_symbol_cannot_publish(self):
        with self.assertRaises(ValueError):
            direct(dict(tx=3, service_ns=10, costs=dict(execute_ns=11), vm_interval_ns=None))
        for bound, truncated in ((True, True), (False, False)):
            with self.assertRaises(ValueError):
                explain(dict(tx=3, sparse=dict(bound=bound, truncated=truncated, events=[[0] * 6])), {})
