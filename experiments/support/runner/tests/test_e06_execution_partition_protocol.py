"""Timing partition configuration must bind symbols without fine diagnostics."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from execution_protocol import validate_common
from test_measurement import envelope
from test_e06_cost import clocked
from t6_scan import encoded, sha


def fixture():
    value = envelope()
    profile = value["configuration"]
    profile.update(cost_measurement="e06-clock-v1", host_stage_probe="coarse-v1",
                   e06_execution_partition={"kernel_symbols": {"path": "/frozen/kernel-symbols.elf", "sha256": "a" * 64}})
    value["execution_request"]["configuration"] = deepcopy(profile)
    value["cost_measurement"] = clocked("fixture")["cost_measurement"]
    value["cost_measurement"]["transactions"] = [{"transaction_id": row["receipt"]["transaction_id"], "thread_cpu_ns": 1}
                                                 for row in value["transactions"]]
    value["host_stages"] = {"schema": "txplane.host-stages.v1", "probe": "coarse-v1", "thread_id": "ThreadId(1)",
                            "background": "not-observed", "clock": "sequence-relative std::time::Instant nanoseconds",
                            "transactions": [{"transaction_id": row["receipt"]["transaction_id"],
                                               "service_start_ns": row["service_start_ns"], "service_end_ns": row["service_end_ns"],
                                               "error": None, "spans": [{"span_id": 0, "parent_span_id": None, "name": "chain.transaction",
                                                                         "start_ns": row["service_start_ns"], "end_ns": row["service_end_ns"]}]}
                                              for row in value["transactions"]]}
    for record in value["host_stages"]["transactions"]:
        start, end = record["service_start_ns"], record["service_end_ns"]
        record["spans"].extend([
            {"span_id": 1, "parent_span_id": 0, "name": "chain.vm_execute", "start_ns": start, "end_ns": end - 1},
            {"span_id": 2, "parent_span_id": 1, "name": "vm.run_to_exit", "start_ns": start, "end_ns": end - 1},
            {"span_id": 3, "parent_span_id": 0, "name": "chain.vm_cleanup", "start_ns": end - 1, "end_ns": end}])
    request = {"execution": deepcopy(value["execution_request"])}
    value["request_sha256"] = sha(encoded(request))
    return value, request


class ExecutionPartitionProtocolTests(unittest.TestCase):
    def test_timing_profile_binds_symbols_without_enabling_fine_diagnostics(self):
        value, request = fixture()
        validate_common(value, request=request)
        self.assertNotIn("e06_diagnostics", value["configuration"])
        self.assertEqual(value["configuration"]["user_execution_observer"], "disabled")

    def test_symbols_mode_and_identity_cannot_be_changed(self):
        mutations = [
            lambda c: c.pop("cost_measurement"),
            lambda c: c.update(host_stage_probe="count"),
            lambda c: c.pop("host_stage_probe"),
            lambda c: c["e06_execution_partition"]["kernel_symbols"].update(sha256="bad"),
            lambda c: c["e06_execution_partition"]["kernel_symbols"].update(path=""),
            lambda c: c["e06_execution_partition"].update(host_path="sha256-v1"),
            lambda c: c.update(e06_diagnostics={"kernel_symbols": {"path": "x", "sha256": "a" * 64}, "host_path": "sha256-v1"}),
        ]
        for mutate in mutations:
            value, request = fixture()
            mutate(request["execution"]["configuration"])
            value["configuration"] = deepcopy(request["execution"]["configuration"])
            value["execution_request"] = deepcopy(request["execution"])
            value["request_sha256"] = sha(encoded(request))
            with self.subTest(configuration=value["configuration"]), self.assertRaises(ValueError):
                validate_common(value, request=request)
        value, request = fixture()
        value["configuration"]["e06_execution_partition"]["kernel_symbols"]["sha256"] = "b" * 64
        with self.assertRaises(ValueError):
            validate_common(value, request=request)


if __name__ == "__main__":
    unittest.main()
