"""Frozen opt-in changes timing requests only; legacy jobs remain unchanged."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from execution_protocol import configuration
from stage_experiment import request_for, recorded_paths


class PartitionRequestTests(unittest.TestCase):
    def test_relocated_partition_symbols_preserve_recorded_namespace(self):
        request = {"kernel": "/copy/handoff/kernel.elf", "bpa": "/copy/handoff/a.bpa",
            "execution": {"configuration": {"e06_execution_partition": {
                "kernel_symbols": {"path": "/copy/kernel-symbols.elf", "sha256": "ab" * 32}}}}}
        original = deepcopy(request)
        mapped = recorded_paths(request, Path("/copy"), "/original")
        self.assertEqual(mapped["execution"]["configuration"]["e06_execution_partition"]["kernel_symbols"],
                         {"path": "/original/kernel-symbols.elf", "sha256": "ab" * 32})
        self.assertEqual(request, original)

    def test_opt_in_binds_symbols_only_to_timed_stage_arms(self):
        build = {"files": {"kernel-symbols.elf": "ab" * 32}}
        selected = {"cells": [{"id": "a", "execution_partition": "symbol-dispatch-v1"}]}
        for arm in ("off", "count", "trace", "reference-a", "cold-rebuild", "diagnostic"):
            request = {"execution": {"configuration": configuration(42, arm == "diagnostic")}}
            with patch("stage_experiment.shared.sequence_request", return_value=request):
                result = request_for(Path("/bundle"), build, selected,
                    {"identity": {"cell_id": "a"}, "probe": arm}, "pilot", 0, e06_clocks=True)
            binding = result["execution"]["configuration"].get("e06_execution_partition")
            if arm in ("trace", "reference-a", "cold-rebuild"):
                self.assertEqual(binding, {"kernel_symbols": {"path": "/bundle/kernel-symbols.elf", "sha256": "ab" * 32}})
            else:
                self.assertIsNone(binding)

    def test_diagnostic_derives_no_lifecycle_plan_without_mutating_selection(self):
        selected = {"cells": [{"id": "a", "lifecycle_cost_plan": {"explicit": True}}]}
        original = deepcopy(selected)
        with patch("stage_experiment.shared.sequence_request", return_value={"execution": {"configuration": {}}}) as make:
            request_for(None, None, selected, {"identity": {"cell_id": "a"}, "probe": "diagnostic"}, "pilot", 0)
        self.assertNotIn("lifecycle_cost_plan", make.call_args.args[2]["cells"][0])
        self.assertEqual(selected, original)

    def test_unknown_mode_and_missing_clocks_fail_before_capture(self):
        for mode, clocks in (("invented", True), ("symbol-dispatch-v1", False)):
            selected = {"cells": [{"id": "a", "execution_partition": mode}]}
            with patch("stage_experiment.shared.sequence_request", return_value={"execution": {"configuration": configuration()}}):
                with self.assertRaisesRegex(ValueError, "partition"):
                    request_for(Path("/bundle"), {"files": {}}, selected,
                        {"identity": {"cell_id": "a"}, "probe": "trace"}, "pilot", 0, e06_clocks=clocks)
