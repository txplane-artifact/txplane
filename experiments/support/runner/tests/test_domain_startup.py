import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import domain_execution as execution
from process_budget import run


class DomainStartupTests(unittest.TestCase):
    def test_all_native_phases_share_fixed_launch(self):
        expected = ["taskset", "-c", "4", "setarch", "x86_64", "-R", "/build/driver",
                    "--domain-sequence", "/run/raw/0/request.json", "/run/raw/0/sequence.json"]
        self.assertEqual(execution.native_command(4, "/build", "/run/raw/0", execution.ADDRESS_CONTROL), expected)
        self.assertEqual(execution.native_command(4, "/build", "/run/raw/0"), expected[:3] + expected[6:])
        with self.assertRaises(ValueError):
            execution.native_command(4, "/build", "/run/raw/0", dict(execution.ADDRESS_CONTROL, launcher=[]))

    def test_raw_mapping_and_identity_mutations_fail_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            maps = "10000-11000 r--p 00000000 01:01 1 /old/build/driver\n11000-12000 r-xp 00001000 01:01 1 /old/build/driver\n"
            (path / "process.maps").write_text(maps)
            record = dict(schema=execution.ADDRESS_CONTROL["schema"], pid=123, driver="/old/build/driver",
                          start_ticks=9, personality=0x40000, load_bias=0x10000)
            for change in ({}, {"pid":124}, {"driver":"/other/driver"}, {"start_ticks":0},
                           {"personality":0}, {"load_bias":0x20000}, {"schema":"unknown"}):
                (path / "startup.json").write_text(json.dumps(dict(record, **change)))
                with patch.object(os, "readlink", side_effect=AssertionError("offline replay read procfs")):
                    if change:
                        with self.assertRaises(ValueError):
                            execution.verify_startup(path, "/old/build/driver", "123-999")
                    else:
                        self.assertEqual(execution.verify_startup(path, "/old/build/driver", "123-999"), 0x10000)
            (path / "startup.json").write_text(json.dumps(record))
            (path / "process.maps").write_text(maps.replace("r-xp", "r--p"))
            with self.assertRaises(ValueError):
                execution.verify_startup(path, "/old/build/driver", "123-999")

    def test_actual_fixed_child_and_relocated_replay(self):
        # A bounded Python fixture verifies exec/personality capture, not a VM transaction.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            binary = Path(sys.executable).resolve()
            seen = []
            def capture(child):
                seen.append(execution.capture_startup(child, binary, path))
            code, _, outcome = run(["setarch", "x86_64", "-R", str(binary), "-I", "-B", "-c",
                "import time;time.sleep(.15)"], cwd=path, timeout=3, on_start=capture)
            self.assertEqual((code, outcome), (0, "finished"))
            moved = path / "relocated"
            moved.mkdir()
            for name in ("startup.json", "process.maps"):
                (path / name).rename(moved / name)
            self.assertEqual(execution.verify_startup(moved, binary, str(seen[0]["pid"])+"-1"), seen[0]["load_bias"])

    def test_exec_can_be_visible_before_executable_mappings(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp)
            binary = Path(sys.executable).resolve()
            read_text = Path.read_text

            def capture(child):
                maps = Path(f"/proc/{child.pid}/maps")
                partial = iter(("", f"10000-11000 r--p 00000000 01:01 1 {binary}\n"))
                def read_during_exec(path, *args, **kwargs):
                    if path == maps:
                        record = next(partial, None)
                        if record is not None:
                            return record
                    return read_text(path, *args, **kwargs)

                with patch.object(Path, "read_text", read_during_exec):
                    evidence = execution.capture_startup(child, binary, sample)
                self.assertEqual(execution.verify_startup(sample, binary, f"{child.pid}-1"),
                                 evidence["load_bias"])

            code, _, outcome = run(["setarch", "x86_64", "-R", str(binary), "-IB", "-c",
                                    "import time;time.sleep(.15)"], cwd=sample, timeout=3, on_start=capture)
            self.assertEqual((code, outcome), (0, "finished"))


if __name__ == "__main__":
    unittest.main()
