"""Small fixtures for the native-pair schedule and the independent cost accounting."""

from collections import defaultdict
from unittest import TestCase, mock

from e06_domain_payment import ARMS, COIN, D1, D2, order
from e06_domain_payment_review import (
    group_targets,
    host_duplicates,
    payment_sites,
    stage_costs,
    trap_sites,
    warm_metrics,
)
from e06_panel import panel


class DomainPayment(TestCase):
    def test_ecall_site_uses_trap_source_pc_and_matching_view_revision(self):
        pc = {
            "vm": {
                "windows": [
                    {"kind": "host.user_ecall", "pc": 0x80},
                    {
                        "kind": "kernel.service",
                        "pc": 0x104,
                        "operation": 1,
                        "trap_cause": 1,
                        "view": 3,
                        "frame": 2,
                    },
                ]
            }
        }
        trace = {"requests": [{"at_ns": 35, "kcall": 1, "frame": 2, "trap_cause": 1}]}
        sparse = {
            "events": [[20, 2, 1, 1, 0, 0]],
            "host_calls": [
                {
                    "function": "CallGateConfig::validate_kernel_services",
                    "start_ns": 25,
                    "end_ns": 28,
                    "argument": 3,
                    "revision": 17,
                }
            ],
        }
        self.assertEqual(
            list(trap_sites(pc, trace, sparse)),
            [{"guest_ecall_pc": "0x104", "view": 3, "access_revision": 17}],
        )
        sparse["host_calls"][0]["argument"] = 4
        with self.assertRaisesRegex(ValueError, "executing USER view"):
            list(trap_sites(pc, trace, sparse))

    def test_pay_change_reads_two_different_coins_after_split(self):
        ops = [
            "Context.Environment",
            "Coin.Bind",
            "Coin.Amount",
            "Context.Environment",
            "Context.Transaction",
            "Coin.Split",
            "Coin.Amount",
            "Coin.Amount",
            "Coin.Transfer",
            "KCALL_EVENT",
            "KCALL_RETURN",
        ]
        row = {"imports": [{"id": 6}], "receipt": {"created_objects": [90091]}}
        sites = list(payment_sites(row, [{"operation": op} for op in ops]))
        self.assertEqual([s["ledger_object"] for s in sites[5:9]], [6, 90091, 6, 90091])
        self.assertEqual(sites[0]["contract_site"], "caller sender authentication")
        self.assertEqual(sites[3]["contract_site"], "context_with_valid_sender")
        with self.assertRaisesRegex(ValueError, "operation order"):
            list(payment_sites(row, [{"operation": op} for op in ops if op != "Coin.Bind"]))

    def test_native_entries_and_adjacent_balanced_blocks(self):
        cases = {c["id"]: c["batch"] for c in panel()["cases"]()}
        self.assertEqual([cases[c] for c in (D1, D2, COIN)], ["t6", "t6", "business"])
        sequence = order(7)
        self.assertEqual(len(sequence), 28)
        for block in range(7):
            run = [(c, a) for b, c, a in sequence if b == block]
            self.assertCountEqual(run, ARMS)
            for pair in (ARMS[:2], ARMS[2:]):
                self.assertEqual(abs(run.index(pair[0]) - run.index(pair[1])), 1)
            self.assertEqual(run.index(ARMS[0]) < run.index(ARMS[1]), not block % 2)
            self.assertEqual(run.index(ARMS[2]) < run.index(ARMS[3]), bool(block % 2))

    def test_group_export_needs_actual_relocated_internal_calls(self):
        rva = 0x234
        anchors = [(0x238, 0x800), (0x240, 0x300)]

        def edge(src, dest, parent):
            return {"source_pc": src, "function_pc": dest, "parent_pc": parent}

        member = [edge(0x8000, 0x1234, None), edge(0x1238, 0x1800, 0x1234), edge(0x1240, 0x1300, 0x1234)]
        other = [edge(0x8000, 0x3234, None), edge(0x3238, 0x3800, 0x3234)]
        self.assertEqual(group_targets(member + other, rva, anchors), member[:1])
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            group_targets(member + other + [edge(0x3240, 0x3300, 0x3234)], rva, anchors)
        with self.assertRaisesRegex(ValueError, "missing"):
            group_targets(member[:-1], rva, anchors)

    def test_shared_view_check_requires_same_revision_and_counts_installation(self):
        rows = []
        for i, (view, rev) in enumerate(((12, 3), (12, 4), (12, 4), (13, 4))):
            rows.append(
                {
                    "function": "CallGateConfig::validate_kernel_services",
                    "argument": view,
                    "revision": rev,
                    "line": 100 + i,
                    "frame": i,
                    "start_ns": i * 10,
                    "end_ns": i * 10 + 3,
                    "exclusive_ns": 2,
                    "inclusive_ns": 3,
                }
            )
        tables = defaultdict(list)
        host_duplicates({}, rows, [{"at_ns": 16}], tables)
        (r,) = tables["repeated-view-checks"]
        self.assertEqual(
            (r["view"], r["access_revision"], r["previous_site"], r["site"], r["context_installs_between"]),
            (12, 4, 101, 102, 1),
        )

    def test_shared_phase_is_charged_to_the_leaf_once(self):
        leaves = [
            {"phase": name, "comparison": c, "start_ns": s, "end_ns": e}
            for name, c, s, e in (
                ("grant.stage", "authorization", 1, 3),
                ("grant.borrow_ro", "authorization", 3, 7),
                ("guest.execute", None, 7, 12),
            )
        ]
        counted = stage_costs({"leaves": leaves, "vm_ns": 11})
        self.assertEqual(sum(n for (_, c), n in counted.items() if c == "authorization"), 6)
        with self.assertRaisesRegex(ValueError, "partition"):
            stage_costs({"leaves": leaves, "vm_ns": 14})

    def test_payment_uses_transaction_window_and_t6_uses_service_window(self):
        txs = [
            {
                "service_start_ns": i * 200 + 10,
                "service_end_ns": i * 200 + 90,
                "transaction_start_ns": i * 200,
                "transaction_end_ns": i * 200 + 100,
            }
            for i in range(9)
        ]
        clocks = [{"tx": i + 1, "service_ns": 78, "costs": {}, "vm_interval_ns": (3, 69)} for i in range(9)]
        stats = {
            "warm_tps": 5e9 / 880,
            "warm_transaction_tps": 5e9 / 900,
            "warm_ms": 0.00008,
            "warm_gas": 12,
            "warm_instructions": 7,
        }
        with mock.patch(
            "e06_domain_payment_review.panel", return_value={"sequence_statistics": lambda raw: stats}
        ):
            for workload, expected in (("business", 900), ("W-T6-SCAN", 880)):
                m = warm_metrics({"workload_id": workload, "transactions": txs}, clocks, list(range(4, 9)))
                self.assertEqual(
                    (m["window_ns"], m["tps"], m["service_ns"], m["vm_ns"]),
                    (expected, 5e9 / expected, 78, 66),
                )
