import csv
import struct
import tempfile
import unittest
from pathlib import Path

from e06_accounting import account
from e06_boundaries import bind_calls, direct_calls, refine
from e06_phase_replay import explain
from e06_publication import check_placement, export


def words(*values):
    return struct.pack("<" + "I" * len(values), *values)


class BoundaryTests(unittest.TestCase):
    def test_direct_links_follow_the_loaded_pc_and_ignore_indirect_or_tail_jumps(self):
        # JAL +8; AUIPC t0,-1 / JALR ra,-8(t0); tail, indirect, wrong base.
        code = words(0x8000EF, 0xFFFFF297, 0xFF8280E7, 0x6F, 0x500E7, 0x297, 0x300E7)
        for base in (0x3000, 0xFC700000):
            self.assertEqual(
                list(direct_calls(code, base)), [(base, base + 8), (base + 8, base + 4 - 4096 - 8)]
            )
        self.assertEqual(list(direct_calls(words(0xFFDFF0EF), 32)), [(32, 28)])

    def test_shared_helper_needs_a_direct_caller_in_executable_image(self):
        # One exact call, one indirect call, and a RET at the shared helper.
        code = words(0xC000EF, 0x500E7, 0x8067, 0x8067)

        def points():
            return [dict(name="coin.request", pc=100, symbol="closure")]

        names = {"closure": (100, 12, "t"), "memcpy": (112, 4, "T")}
        p = points()
        m = bind_calls([(100, len(code), 1, code)], names.get, p)
        self.assertEqual(
            m["coin.buffer_copy"], dict(entry=112, caller="closure", sites=[100], returns=[112])
        )
        self.assertEqual(p[-1]["enclosing"], "coin.request")
        for flags, body in [(0, code), (1, code[:6]), (1, words(0xC000EF, 0x00010001, 0x8067, 0x8067))]:
            p = points()
            self.assertEqual(bind_calls([(100, len(body), flags, body)], names.get, p), {})
            self.assertEqual(len(p), 1)
        names["memset"] = names["memcpy"]
        self.assertEqual(bind_calls([(100, len(code), 1, code)], names.get, points()), {})

    def fixture(self):
        calls = {
            "trap.capture": dict(entry=1000, sites=[100], returns=[1008]),
            "trap.profile_admission": dict(entry=2000, sites=[200], returns=[2008]),
        }
        meta = dict(
            points=[dict(name=k, pc=v["entry"], kind="function") for k, v in calls.items()],
            unavailable=[],
            module_boundaries=True,
            boundary_calls=calls,
        )
        events = [
            (0, 0, 0, 0, 0, 0),
            (1, 2, 0, 20, 0, 0),
            (2, 5, 3, 0, 1, 0),
            (3, 3, 1, 20, 0, 0),
            (5, 2, 1, 1, 0, 0),
            (6, 4, 1, 1, 0, 0),
            (7, 3, 0, 1, 0, 0),
            (10, 6, 100, 1000, 104, 1),
            (14, 6, 1008, 104, 104, 0),
            (19, 6, 200, 2000, 204, 1),
            (22, 6, 2008, 204, 204, 0),
            (26, 1, 0, 0, 0, 0),
        ]
        return events, meta

    def test_shared_indirect_dispatch_uses_actual_handler_and_its_own_return(self):
        dispatch = "minikernel::softtrap::unified::handle_unified_trap"
        code = words(0x500E7, 0x8067, 0x8067, 0x8067)
        names = {dispatch: (100, 8, "t"), "call": (108, 4, "t"), "ret": (112, 4, "t")}
        points = [
            dict(name="trap.call_request", symbol="call", pc=108),
            dict(name="trap.return_request", symbol="ret", pc=112),
        ]
        calls = bind_calls([(100, len(code), 1, code)], names.get, points)
        self.assertEqual(calls["trap.call_request"]["indirect_sites"], [100])
        self.assertEqual(calls["trap.return_request"]["indirect_sites"], [100])
        calls.update(
            {
                "trap.profile_admission": dict(entry=200, sites=[120], returns=[208]),
                "trap.resume_kcall": dict(entry=240, sites=[160], returns=[]),
            }
        )
        for op, target, matched_handler in (
            (1, 108, True),
            (2, 112, True),
            (1, 112, False),
            (1, 116, False),
        ):
            request = dict(kcall=op, frame=0, trap_cause=1, at_ns=0)
            events = [
                (1, 6, 208, 124, 124, 0),
                (5, 6, 100, target, 104, 1),
                (7, 6, target, 104, 104, 0),
                (10, 6, 160, 240, 164, 1),
            ]
            leaves = [
                dict(
                    start_ns=a,
                    end_ns=b,
                    frame=0,
                    kcall=op,
                    phase="kernel.trap_orchestration",
                    request=0,
                    recognized=False,
                )
                for a, b in [(1, 5), (7, 10)]
            ]
            matched, _ = refine(leaves, events, [request], calls)
            expected = (
                {"trap.dispatch_builtin": 4, "trap.builtin_status_to_resume": 3}
                if matched_handler
                else {}
            )
            self.assertEqual(matched, expected)

    def replay(self, events, meta):
        return explain(
            dict(
                tx=1,
                sparse=dict(
                    events=events, truncated=False, bound=True, module_directory=True, scoped_calls=True
                ),
            ),
            meta,
        )

    def test_reconcile_same_request_without_changing_clocks_or_legacy_replay(self):
        ev, meta = self.fixture()
        new = self.replay(ev, meta)
        old = self.replay(ev, {k: v for k, v in meta.items() if k != "boundary_calls"})
        self.assertEqual(
            new["boundary_intervals_ns"], {"trap.entry_to_capture": 3, "trap.route_to_admission": 5}
        )
        self.assertEqual(old["residual_kernel_ns"], new["unclassified_before_boundaries_ns"])
        self.assertEqual(new["residual_kernel_ns"] + 8, old["residual_kernel_ns"])
        self.assertEqual(
            new["residual_kernel_ns"],
            sum(g["end_ns"] - g["start_ns"] for g in new["unclassified_intervals"]),
        )
        for field in ("buckets_ns", "comparison_ns", "frames", "entries", "requests"):
            self.assertEqual(new[field], old[field])
        self.assertNotIn("unclassified_intervals", old)

    def test_published_residual_can_be_reproduced_from_individual_gaps(self):
        ev, meta = self.fixture()
        trace = self.replay(ev, meta)
        row = dict(
            ordinal=0,
            role="measure",
            sparse=trace,
            production=dict(tx=1, service_ns=300, vm_ns=200),
            accounting=account(trace, dict(id=1, terminal=None, vm={"windows": []})),
        )
        with tempfile.TemporaryDirectory() as tmp:
            summary = export(tmp, {"any-workload": [row]})["any-workload"]
            with (Path(tmp) / "unclassified-intervals.csv").open() as f:
                gaps = list(csv.DictReader(f))
        self.assertEqual(
            sum(int(g["end_ns"]) - int(g["start_ns"]) for g in gaps), summary["sparse_unclassified_ns"]
        )
        self.assertEqual(
            summary["sparse_unclassified_before_boundaries_ns"] - summary["sparse_unclassified_ns"], 8
        )
        self.assertTrue(all(g["start_edge"] and g["end_edge"] for g in gaps))

    def test_coin_placement_uses_real_entries_even_if_the_wrapper_is_fully_resolved(self):
        ops = [("Split", 0x434F0104), ("Join", 0x434F0105)] * 8
        entries = [dict(phase="coin.request", kcall=k) for _, k in ops]
        row = dict(
            accounting=dict(requests=[dict(operation="Coin." + o) for o, _ in ops], modules=[]),
            sparse=dict(entries=entries),
        )
        check_placement("g4-split-use-merge-8", row)
        entries.pop()
        with self.assertRaisesRegex(ValueError, "Coin Split/Join"):
            check_placement("g4-split-use-merge-8", row)

    def test_rejection_wrong_return_pc_ambiguous_clock_and_interrupt_stay_unresolved(self):
        ev, meta = self.fixture()
        for changed in [
            ev[:8] + [(14, 6, 1004, 104, 104, 0)] + ev[9:],  # jump from another instruction in capture
            ev[:9] + [(19, 6, 204, 2000, 208, 1)] + ev[10:],  # different caller
            ev[:9] + [(14, 6, 40, 44, 44, 0)] + ev[9:],  # tied clock at boundary
            ev[:9] + [(15, 4, 6, 0xFFFFFFFF, 0, 0)] + ev[9:],  # fault supersedes KCALL
            ev[:9] + [(15, 2, 0, 30, 0, 0), (16, 3, 0, 30, 0, 0)] + ev[9:],
            ev[:9] + [(15, 2, 0, 30, 0, 0), (15, 3, 0, 30, 0, 0)] + ev[9:],
            ev[:9] + [(19, 1, 0, 0, 0, 0)],  # did not reach admission
        ]:
            with self.subTest(events=changed):
                self.assertNotIn(
                    "trap.route_to_admission", self.replay(changed, meta)["boundary_intervals_ns"]
                )
        fault = [(*e[:2], 6, *e[3:]) if e[1] == 4 else e for e in ev]
        self.assertEqual(self.replay(fault, meta)["boundary_intervals_ns"], {})
        trace = self.replay(ev, meta)
        leaf = dict(
            start_ns=14,
            end_ns=19,
            frame=4,
            kcall=1,
            phase="kernel.trap_orchestration",
            request=0,
            recognized=False,
        )
        self.assertEqual(refine([leaf], ev, trace["requests"], meta["boundary_calls"])[0], {})

    def test_shared_function_requires_matching_parent_source_and_link_register(self):
        _, meta = self.fixture()
        meta["points"] = [
            dict(pc=100, name="coin.request", kind="function"),
            dict(
                pc=200,
                name="coin.buffer_copy",
                kind="function",
                call_sites=[108],
                enclosing="coin.request",
            ),
        ]
        meta["boundary_calls"] = {}
        edges = [
            (0, 0, 0, 0, 0, 0),
            (1, 6, 108, 200, 112, 1),
            (2, 6, 208, 112, 112, 0),
            (3, 6, 48, 100, 52, 1),
            (5, 6, 104, 200, 108, 1),
            (6, 6, 208, 108, 108, 0),
            (7, 6, 108, 200, 112, 0),
            (8, 6, 108, 200, 208, 1),
            (9, 6, 108, 200, 112, 1),
            (14, 6, 208, 112, 112, 0),
            (16, 6, 116, 52, 52, 0),
            (17, 1, 0, 0, 0, 0),
        ]
        trace = self.replay(edges, meta)
        self.assertEqual(
            [(x["start_ns"], x["end_ns"]) for x in trace["leaves"] if x["phase"] == "coin.buffer_copy"],
            [(9, 14)],
        )
        with self.assertRaisesRegex(ValueError, "sparse driver"):
            explain(
                dict(
                    tx=1, sparse=dict(events=edges, bound=True, truncated=False, module_directory=True)
                ),
                meta,
            )
