"""Independent business answers, exact retired reads and ordinary-panel routing."""
from copy import deepcopy
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import steady_workloads as work
from workload_protocol import kind, request_for


class SteadyWorkloadsTests(unittest.TestCase):
    def setUp(self):
        self.plan = work.plan({"warmup": 0, "repetitions": 3, "seeds": [0]})

    def test_frozen_growth_grid_preserves_two_default_inputs(self):
        cells = self.plan["cells"]
        self.assertEqual(len(cells), 74)
        self.assertEqual(len(self.plan["schedule"]), 222)
        self.assertEqual({c["args"][0] for c in cells if c["function"] == "portfolio_risk"}, {4, 8, 16})
        self.assertEqual({c["args"][0] for c in cells if c["function"] == "orderbook_quote"}, {16, 32, 64})
        self.assertEqual(kind(self.plan), "steady")
        for c in cells:
            if c["function"] == "rebalance_batch":
                self.assertEqual(bytes.fromhex(c["payload_hex"]), work.rebalance_payload(*c["args"]))
                continue
            self.assertEqual(c["payload_hex"], struct.pack("<" + "I" * len(c["args"]), *c["args"]).hex())
            self.assertEqual(c["transactions"], 8)

    def test_risk_sweep_is_fixed_grid_and_equal_read_controls(self):
        cells = [c for c in self.plan["cells"] if c["function"] == "portfolio_risk_sweep"]
        self.assertEqual(len(cells), 34)
        self.assertEqual({(c["args"][0], c["args"][1]) for c in cells}, set(work.SWEEP_POINTS))
        fixed = [c for c in cells if c["sweep"]["valuation_reads"] == 131072]
        self.assertEqual({c["sweep"]["assets"] for c in fixed}, {1, 2, 4, 8, 16, 32})
        for c in cells:
            shape = c["sweep"]
            self.assertEqual(shape["snapshot_writes"], 32768)
            self.assertEqual(shape["active_read_pages"], shape["assets"])
            self.assertLess(shape["valuation_reads"] + shape["snapshot_writes"], 900000)

    def test_sweep_business_matches_original_risk_and_independent_trough_search(self):
        for scenarios in (1, 4, 16, 32):
            self.assertEqual(work.expected_value("portfolio_risk_sweep", 16, scenarios, 7),
                             work.expected_value("portfolio_risk", scenarios, 7))
        for assets in (1, 4, 32):
            values = [sum((100 + ((7 ^ (a * 1024 + t)) % 1000)) * (a % 16 + 1)
                          for a in range(assets)) for t in range(1024)]
            exhaustive = max(values[i] - values[j] for j in range(1024) for i in range(j+1))
            self.assertEqual(work.expected_value("portfolio_risk_sweep", assets, 1, 7), exhaustive)

    def test_sweep_accesses_preserve_fixed_update_and_interleaved_asset_pages(self):
        for assets in (1, 2, 4, 8, 16, 32):
            rows = list(work.expected_accesses("portfolio_risk_sweep", assets, 2, 7))
            self.assertEqual(len(rows), 32768 + assets * 1024 * 2)
            self.assertTrue(all(store == 1 for _, _, store, _ in rows[:32768]))
            reads = rows[32768:]
            self.assertTrue(all(store == 0 and width == 4 for _, width, store, _ in reads))
            self.assertEqual({address // 4096 for address, _, _, _ in reads}, set(range(assets)))
            self.assertEqual([row[0] for row in reads[:assets+1]],
                             [a * 4096 for a in range(assets)] + [4])

    def test_rebalance_distinct_budget_and_rejection(self):
        cells=[c for c in self.plan['cells'] if c['function']=='rebalance_batch']
        self.assertEqual(len(cells),34)
        for c in cells:
            a,n,limit=c['args']; rows=work.rebalance_weights(a,n)
            self.assertEqual(len({tuple(r) for r in rows}),n)
            self.assertTrue(all(sum(r)==10000 and min(r)>0 for r in rows))
            self.assertLessEqual(a*n,256)
        packet=work.rebalance_payload(4,32)
        self.assertNotEqual(packet[16:144],packet[16+16*128:144+16*128])
        self.assertEqual(work.rebalance_answer(work.rebalance_payload(4,3,0)),0xffffffff)
        bad=bytearray(packet);struct.pack_into('<I',bad,16,0)
        with self.assertRaisesRegex(ValueError,'budget/weights'):work.rebalance_answer(bad)

    def test_rebalance_percent_drawdown_and_selection(self):
        prices=work.rebalance_prices();weights=work.rebalance_weights(4,3)
        risks=[]
        for row in weights:
            values=[sum(row[a]*prices[a][t] for a in range(4))//10000 for t in range(1024)]
            # Exhaustive earlier-peak/later-trough definition, independent of
            # the guest's running-peak algorithm and its packed result.
            risks.append(max((values[i]-values[j])*10000//values[i]
                             for j in range(1024) for i in range(j+1)))
        answer=work.rebalance_answer(work.rebalance_payload(4,3))
        self.assertEqual(answer>>16,risks.index(min(risks)))
        self.assertEqual(answer&65535,min(risks))
        self.assertTrue(all(row[0]==10000 and all(5000<=v<=15000 for v in row) for row in prices))

    def test_quote_business_model_matches_simple_sorted_fill(self):
        # Sorted levels, independent of the guest's fragmented allocation and links.
        for count in (1, 16, 32, 64):
            result = 0
            for q in range(count):
                remaining, total = 32768 + q * 257, 0
                for rank in range(4096):
                    take = min(remaining, 1 + rank % 32)
                    total += (10000 + rank) * take
                    remaining -= take
                    if not remaining:
                        break
                self.assertEqual(remaining, 0)
                result = (((result << 5) | (result >> 27)) & 0xffffffff) ^ total
            for seed in (0, 7, 4095):
                self.assertEqual(work.expected_value("orderbook_quote", count, seed), result)
        self.assertNotEqual(work.expected_value("orderbook_quote", 64, 7), 0)

    def test_portfolio_model_matches_peak_before_trough_definition(self):
        # Exhaustively enumerate troughs versus earlier prices for one scenario.
        seed = 7
        valuations = [sum((100 + ((seed ^ (a * 1024 + t)) % 1000)) * (a + 1)
                          for a in range(16)) for t in range(1024)]
        expected = max(valuations[i] - valuations[j] for j in range(1024) for i in range(j+1))
        self.assertEqual(work.expected_value("portfolio_risk", 1, seed), expected)

    def test_default_traces_fit_existing_observer_limit(self):
        for cell in self.plan["cells"][:2]:
            count = sum(1 for _ in work.expected_accesses(cell["function"], *cell["args"]))
            # Leave room for ordinary SDK and stack traffic; never relax the VM bound.
            self.assertLess(count, 900000)

    def test_private_snapshot_trace_rejects_missing_reordered_or_changed_reads(self):
        cell = deepcopy(self.plan["cells"][0])
        cell["args"] = [1, 7]
        start = 0x8000
        rows = [(1, 0x1000, start+a, w, s, v, start+a)
                for a, w, s, v in work.expected_accesses(cell["function"], *cell["args"])]
        manifest = {"memory_layout": {"buffer": {"rva": start, "size": 65536}}}
        sequence = {"member_artifact_ids": {"bench": 100}}
        def evidence(observed):
            raw = b"".join(struct.pack("<7I", *row) for row in observed)
            return {"schema": "txplane.user-execution.v1", "encoding": "zlib-le-u32x7-v1",
                    "error": None, "row_count": len(observed), "memory_zlib_hex": zlib.compress(raw).hex(),
                    "oog": None, "views": [{"id": 1, "epoch": 1,
                        "members": [{"artifact_id": 100, "image_base": 0}]}]}
        work.verify_accesses(cell, evidence(rows), sequence, manifest)
        changed = rows.copy()
        last = list(changed[-1]); last[5] ^= 1; changed[-1] = tuple(last)
        reordered = rows.copy(); reordered[-1], reordered[-2] = reordered[-2], reordered[-1]
        for bad in (rows[:-1], rows+[rows[-1]], changed, reordered):
            with self.assertRaisesRegex(ValueError, "retired accesses"):
                work.verify_accesses(cell, evidence(bad), sequence, manifest)

    def test_request_uses_existing_runner_without_imports_or_privileges(self):
        cell = self.plan["cells"][0]
        manifest = {"entries": {cell["id"]: {"entry_id": 0}},
                    "files": {name: {"sha256": "a"*64}
                              for name in ("artifacts/bench.bpa", "kernel.elf")}}
        with patch("workload_protocol.read", return_value=manifest):
            request = request_for(Path('/tmp/unit-only'), self.plan, cell, {"diagnostic": False}, 'unit')
        self.assertEqual(request["workload"], "sensitive")
        self.assertEqual(request["genesis"], "plain")
        self.assertEqual(request["object_bytes"], 0)
        self.assertIsNone(request["module_input"])
        self.assertEqual(len(request["steps"]), 8)
        self.assertTrue(all(s["access"] is None and s["expected"] == "Committed" for s in request["steps"]))


if __name__ == '__main__':
    unittest.main()
