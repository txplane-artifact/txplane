"""Probe equivalence mutations use synthetic canonical bytes, never scientific evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from domain_statistics import probe_calibration, probe_equivalence, probe_semantics
from execution_protocol import execution_request
from t6_scan import encoded, sha
from test_domain_oracle import sequence, wire
from test_domain_statistics import policy


def sample(probe):
    raw, request, _ = sequence()
    request.update(probe=probe, sequence_id=probe,
                   execution=execution_request(probe, diagnostic=probe == "trace"))
    if probe == "count":
        request["execution"]["configuration"].update(
            domain_probe="count-v1", user_execution_observer="counted-control-transfers-and-views-v1")
    raw.update(sequence_id=probe, configuration=request["execution"]["configuration"],
               request_sha256=sha(encoded(request)))
    return raw, request


def cluster(probe, evidence):
    return dict(block_id=0, sequence_id=probe, process_instance_id=probe, run_id="unit-only",
                status="valid", probe=probe, input_sha256="b" * 64, artifact_sha256="c" * 64,
                observations=[dict(wall_ns=100)], semantic_digests=["same-business-result"],
                probe_semantics=evidence)


def probes():
    return {probe: [cluster(probe, probe_semantics(*sample(probe)))] for probe in ("off", "count", "trace")}


class DomainProbeGateTests(unittest.TestCase):
    def test_real_canonical_projection_ignores_only_probe_observations_and_physical_identity(self):
        baseline = probe_semantics(*sample("off"))
        raw, request = sample("trace")
        raw["instances"][0].update(instance_id="new-process-instance", factory_instance_id="other-factory")
        for tx in raw["transactions"]:
            tx["instance_id"] = "new-process-instance"
            tx["cpu_ns"] += 200
            tx["service_end_ns"] += 200
            tx["receipt"]["transaction_id"] += 100
            tx["receipt"]["trace"].append("physical-probe-output")
            tx["receipt"]["canonical_receipt_hex"] = wire(
                tx["receipt"], (90, 10, 10) if tx["role"] == "measure" else None).hex()
        self.assertEqual(baseline, probe_semantics(raw, request))
        report = probe_calibration(probes(), [0], policy())
        self.assertEqual(report["status"], "valid")
        self.assertEqual(report["semantic_equivalence"]["status"], "PASS")
        self.assertEqual(report["distributions"]["off"]["status"], "diagnostic")

    def test_gas_and_canonical_fee_difference_fail_despite_identical_business_digest(self):
        for gas, fee in ((11, (90, 11, 11)), (10, (90, 10, 11))):
            with self.subTest(gas=gas, fee=fee):
                arms = probes()
                raw, request = sample("count")
                receipt = raw["transactions"][1]["receipt"]
                receipt["gas_consumed"] = gas
                receipt["canonical_receipt_hex"] = wire(receipt, fee).hex()
                raw["instances"][0]["state_after"]["gas_balance"] -= fee[2] - 10
                arms["count"][0]["probe_semantics"] = probe_semantics(raw, request)
                report = probe_calibration(arms, [0], policy())
                self.assertEqual(report["status"], "invalid")
                self.assertEqual(report["semantic_equivalence"]["status"], "FAIL")
                self.assertIn("transactions", report["semantic_equivalence"]["failures"][0]["differing_components"])

    def test_prestate_budget_temperature_and_deployment_cannot_be_substituted(self):
        for changed in ("prestate", "budget", "temperature", "bpa", "driver", "gas-policy"):
            with self.subTest(changed=changed):
                arms = probes()
                raw, request = sample("trace")
                if changed == "prestate":
                    raw["instances"][0]["state_before"]["object_version"] += 1
                elif changed == "budget":
                    request["resource_limit"] += 1
                elif changed == "temperature":
                    request["temperature"] = "cold"
                elif changed == "bpa":
                    request["bpa_sha256"] = "e" * 64
                elif changed == "driver":
                    raw["driver_sha256"] = "e" * 64
                else:
                    request["execution"]["configuration"]["gas_price"] = 2
                raw["request_sha256"] = sha(encoded(request))
                arms["trace"][0]["probe_semantics"] = probe_semantics(raw, request)
                self.assertEqual(probe_equivalence(arms, [0])["status"], "FAIL")

    def test_all_transaction_phases_are_compared_not_just_measurements_or_final_state(self):
        arms = probes()
        for probe in arms:
            raw, request = sample(probe)
            request["warmup_transactions"] = 1
            raw["request_sha256"] = sha(encoded(request))
            warmup = deepcopy(raw["transactions"][1])
            warmup["role"] = "warmup"
            raw["transactions"].insert(1, warmup)
            if probe == "trace":
                # Same total gas and final state; different warmup/measure costs
                # still change the measured transaction's exact prestate.
                for tx, gas in zip(raw["transactions"][1:], (11, 9)):
                    tx["receipt"]["gas_consumed"] = gas
                    tx["receipt"]["canonical_receipt_hex"] = wire(tx["receipt"], (90, gas, gas)).hex()
            arms[probe][0]["probe_semantics"] = probe_semantics(raw, request)
        self.assertEqual(probe_equivalence(arms, [0])["status"], "FAIL")
        arms = probes()
        arms["count"][0]["probe_semantics"]["transactions"][0]["role"] = "warmup"
        self.assertEqual(probe_equivalence(arms, [0])["status"], "FAIL")

    def test_error_effect_and_return_mutations_are_not_hidden_by_business_digest(self):
        for field, value in (("status", "Rejected"), ("rejection_code", 13),
                             ("failure", {"kind": "UserPanic", "error_code": 99}),
                             ("changed_objects", []), ("events", []), ("returned_hex", "00")):
            with self.subTest(field=field):
                arms = probes()
                arms["trace"][0]["probe_semantics"]["transactions"][1]["receipt"][field] = value
                self.assertEqual(probe_equivalence(arms, [0])["status"], "FAIL")

    def test_canonical_bytes_and_request_hash_are_checked(self):
        raw, request = sample("off")
        raw["transactions"][1]["receipt"]["gas_consumed"] += 1
        with self.assertRaisesRegex(ValueError, "canonical receipt"):
            probe_semantics(raw, request)
        raw, request = sample("off")
        request["resource_limit"] += 1
        with self.assertRaisesRegex(ValueError, "request hash"):
            probe_semantics(raw, request)

    def test_missing_failed_or_reused_sequences_cannot_pass(self):
        for failure in ("missing", "business-failure", "infrastructure-failure"):
            arms = probes()
            if failure == "missing":
                arms["off"][0].pop("probe_semantics")
            else:
                arms["trace"][0].update(status=failure, failure="recorded failure")
            self.assertEqual(probe_equivalence(arms, [0])["status"], "FAIL")
        arms = probes()
        arms["trace"][0]["process_instance_id"] = "off"
        with self.assertRaisesRegex(ValueError, "reuse a process"):
            probe_equivalence(arms, [0])
        with self.assertRaisesRegex(ValueError, "missing planned"):
            probe_equivalence(probes(), [0, 1])


if __name__ == "__main__":
    unittest.main()
