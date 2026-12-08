"""Preflight regressions; synthetic inputs are not transport evidence."""
from copy import deepcopy
from contextlib import nullcontext
from pathlib import Path
import sys
import unittest
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from t6_scan import write_new
import stage_experiment as stage
import sensitive_workloads


class TransportPreflightTests(unittest.TestCase):
    def setUp(self):
        self.plan = sensitive_workloads.plan({"name": "e06-ipc-quick", "warmup": 0,
                                             "repetitions": 7, "seeds": [0]})
        self.manifest = {"ipc_ranges": {"receive": {"rva": 256, "size": 52}, "burn": {"rva": 512, "size": 44}}}

    def test_prepare_and_run_reject_before_capability_process_or_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary) / "build"
            write_new(bundle / "handoff/plan.json", self.plan)
            write_new(bundle / "handoff/manifest.json", self.manifest)
            output = Path(temporary) / "run"
            with patch.object(stage, "check_build", return_value={}), \
                    patch.object(stage, "check_comparison"), patch.object(stage, "check_tools"), \
                    patch.object(stage.performance_host, "exclusive", return_value=nullcontext()), \
                    patch.object(stage, "probe_capabilities") as probe:
                for launch in (lambda: stage.prepare(bundle, ["minimal"], "ipc-copy"),
                               lambda: stage.run(bundle, output, ["minimal"], "ipc-copy")):
                    with self.assertRaisesRegex(ValueError, "real IPC receiver"):
                        launch()
                    probe.assert_not_called()
                    self.assertFalse(output.exists())

    def test_copy_without_real_receiver_fails_before_execution(self):
        with self.assertRaisesRegex(ValueError, "real IPC receiver"):
            stage.check_transport_selection(stage.select(self.plan, ["minimal"]), self.manifest, "ipc-copy")

    def test_direct_copy_uses_kcall_input_without_requiring_ipc_cells(self):
        # Direct-copy is consumed by the Kernel at KCALL input, not only by a
        # cross-domain object receiver. Runtime attestation still checks it.
        stage.check_transport_selection(stage.select(self.plan, ["updates-1"]), {}, "direct-copy")

    def test_real_receiver_and_narrow_ipc_entry_denial_are_valid(self):
        for comparison in ("direct-copy", "ipc-copy"):
            stage.check_transport_selection(stage.select(self.plan, ["ipc-commit"]), self.manifest, comparison)
        stage.check_transport_selection(stage.select(self.plan, ["ipc-entry-reject"]), self.manifest, "ipc-copy")

    def test_wrong_target_and_missing_frozen_receiver_rejected(self):
        selected = stage.select(self.plan, ["ipc-commit"])
        wrong = deepcopy(selected)
        wrong["cells"][0]["function"] = "minimal"
        for plan, manifest in ((wrong, self.manifest), (selected, {})):
            with self.assertRaisesRegex(ValueError, "real IPC receiver"):
                stage.check_transport_selection(plan, manifest, "ipc-copy")

    def test_other_comparisons_do_not_require_ipc(self):
        stage.check_transport_selection(stage.select(self.plan, ["minimal"]), {}, "cold-rebuild")


if __name__ == "__main__":
    unittest.main()
