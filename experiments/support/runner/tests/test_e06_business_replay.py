import unittest

from e06_business_review import frame_intervals, ordered_host_calls, matched_segments
from e06_panel import CASES, panel
from e06_user_calls import calls


class BusinessReplay(unittest.TestCase):
    def test_guest_call_is_suspended_while_child_frame_and_kernel_run(self):
        events = [
            (0, 0, 0, 0, 0, 0),
            (1, 5, 0, 0, 18, 0),
            (2, 3, 1, 20, 0, 0),
            (3, 8, 100, 200, 104, 1),
            (4, 8, 208, 300, 212, 1),
            (5, 2, 1, 1, 0, 0),
            (7, 5, 1, 0, 21, 0),
            (8, 3, 1, 20, 0, 0),
            (9, 8, 400, 800, 404, 1),
            (11, 8, 820, 404, 404, 0),
            (12, 2, 1, 2, 0, 0),
            (13, 5, 0, 0, 18, 0),
            (14, 3, 1, 20, 0, 0),
            (16, 8, 320, 212, 212, 0),
            (18, 8, 240, 104, 104, 0),
            (19, 1, 0, 0, 0, 0),
        ]
        rows, times, gaps = calls(events)
        self.assertEqual(
            [(r["frame"], r["inclusive_ns"], r["exclusive_ns"]) for r in rows],
            [(0, 6, 3), (0, 3, 3), (1, 2, 2)],
        )
        self.assertEqual(dict(times), {0: 8, 1: 4})
        self.assertEqual(dict(gaps), {0: 2, 1: 2})

    def test_measured_panel_uses_original_eight_invocation_cases(self):
        selected = [c for c in panel()["cases"]() if c["id"] in CASES]
        self.assertCountEqual([c["id"] for c in selected], CASES)
        self.assertEqual({c["batch"] for c in selected}, {"application", "shape"})
        self.assertEqual(panel()["CALLS"], 8)
        self.assertEqual(panel()["WARM_START"], 3)

    def test_frame_restoration_charges_each_sibling_once(self):
        events = []
        for timestamp, frame in ((1, 0), (5, 1), (12, 0), (15, 2), (18, 0)):
            events.extend([(timestamp, 5, frame, 0, 0, 0), (timestamp + 1, 3, 1, 0, 0, 0)])
        frames, gap = frame_intervals(
            events + [(24, 1, 0, 0, 0, 0)], {0: {"parent": None}, 1: {"parent": 0}, 2: {"parent": 0}}, 24
        )
        self.assertEqual([(f["inclusive_ns"], f["exclusive_ns"]) for f in frames], [(22, 12), (7, 7), (3, 3)])
        self.assertEqual(gap, 2)
        self.assertEqual(sum(f["exclusive_ns"] for f in frames) + gap, 24)

    def test_nested_host_calls_do_not_count_grandchild_twice(self):
        calls = [
            dict(function=str(i), start_ns=s, end_ns=e)
            for i, (s, e) in enumerate(((1, 11), (2, 8), (4, 6), (8, 10)))
        ]
        rows = ordered_host_calls(calls, [dict(start_ns=0, end_ns=12, phase="host", frame=0, request=3)])
        self.assertEqual([r["exclusive_ns"] for r in rows], [2, 4, 2, 2])
        with self.assertRaisesRegex(ValueError, "crossing"):
            ordered_host_calls(
                [dict(function="a", start_ns=0, end_ns=5), dict(function="b", start_ns=4, end_ns=7)], []
            )

    def test_equal_length_segments_from_different_views_do_not_match(self):
        row = dict(
            function="GuestMemory segment read",
            case="KIOSK",
            tx=8,
            step="buy",
            frame=0,
            request=1,
            argument=4096,
            bytes=8,
            operations=8,
            exclusive_ns=20,
            file="vm_state.rs",
            line=1,
        )
        with self.assertRaisesRegex(ValueError, "authority"):
            matched_segments(
                [row | dict(version="before", revision=3), row | dict(version="after", revision=4)]
            )


if __name__ == "__main__":
    unittest.main()
