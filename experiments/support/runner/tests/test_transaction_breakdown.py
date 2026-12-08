"""Regression tests for offline time accounting and protected CALL pairing."""
import importlib.util
import csv
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[4]
spec = importlib.util.spec_from_file_location("breakdown", ROOT / "scripts/diagnostics/txplane-breakdown.py")
breakdown = importlib.util.module_from_spec(spec)
spec.loader.exec_module(breakdown)


def window(frame, role, start, end, operation=None):
    return dict(frame=frame, kind=role, start_ns=start, end_ns=end,
                operation=1 if operation else None, operation_name=operation, trap_cause=None, costs=[])


class TransactionBreakdown(unittest.TestCase):
    def test_nested_calls_and_rejected_attempt(self):
        frames = {fid: {"parent": p} for fid, p in [(0, None), (1, 0), (2, 1)]}
        sequence = [(0, "guest.execute", None), (0, "host.user_ecall", "KCALL_CALL"),
                    (0, "kernel.service", "KCALL_CALL"), (0, "guest.execute", None),
                    (0, "host.user_ecall", "KCALL_CALL"), (0, "kernel.service", "KCALL_CALL"),
                    (1, "guest.execute", None), (1, "host.user_ecall", "KCALL_CALL"),
                    (1, "kernel.service", "KCALL_CALL"), (2, "guest.execute", None),
                    (1, "guest.execute", None), (0, "guest.execute", None)]
        windows = [window(fid, kind, n, n+1, op) for n, (fid,kind,op) in enumerate(sequence)]
        self.assertEqual(breakdown.call_latencies(windows, frames), [
            dict(parent=0, child=1, start_ns=4, end_ns=11),
            dict(parent=1, child=2, start_ns=7, end_ns=10)])
        incomplete = breakdown.call_latencies(windows[:-1], frames)
        self.assertIsNone(incomplete[0]["end_ns"])

    def test_gaps_and_fine_overcount_are_rejected(self):
        w = window(None, "kernel.entry", 1, 8)
        w["costs"] = [dict(family="kernel.entry", symbol=None, module=None, ns=7)]
        header = dict(detail="symbols", symbols=[])
        row = dict(service_ns=10, terminal=None, host_spans=[],
                   vm=dict(error=None, runs_ns=[[1,8]], windows=[w]))
        breakdown.checked(header, row)
        w["costs"][0]["ns"] = 8
        with self.assertRaisesRegex(ValueError, "fine costs"):
            breakdown.checked(header, row)
        w["start_ns"] = 2
        with self.assertRaisesRegex(ValueError, "missing execution interval"):
            breakdown.checked(header, row)

    def test_zero_length_clock_intervals_remain_valid(self):
        row = dict(service_ns=10, terminal=None, host_spans=[], vm=dict(error=None,
                   runs_ns=[[1,8]], windows=[window(None,"kernel.entry",1,8),
                                             window(None,"kernel.entry",8,8)]))
        breakdown.checked({"detail":"gates","symbols":[]}, row)

    def test_csv_combines_repeated_symbols_and_preserves_host_gate_time(self):
        symbol = dict(family="kernel.entry", symbol=2, module=None, ns=3)
        a = window(0, "kernel.entry", 0, 3)
        b = window(0, "kernel.entry", 3, 6)
        a["costs"] = [symbol]
        b["costs"] = [symbol]
        gate = window(0, "host.hcall", 6, 8, "HCALL_CONTEXT")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cost.csv"
            breakdown.export_csv(path, {"id": 7}, [a, b, gate], {2: "minikernel::entry"})
            with path.open() as source:
                rows = list(csv.DictReader(source))
        self.assertEqual([int(r["exclusive_ns"]) for r in rows], [6, 2])
        self.assertEqual(rows[0]["kernel_function"], "minikernel::entry")
        self.assertEqual(rows[1]["operation"], "HCALL_CONTEXT")


if __name__ == "__main__":
    unittest.main()
