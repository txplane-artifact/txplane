"""Capabilities cannot substitute for frozen applicability and executed proof."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e06_campaign
from e06_acceptance import _uncovered_report
from e06_cost import analyze, CONFIG, POLICY, BASELINES
from execution_protocol import capabilities
from execution_protocol import configuration
from lifecycle_cost import analyze as lifecycle
from lifecycle_protocol import make_plan
from t6_scan import encoded, read, sha, write_new
from test_execution_partition import partitioned


class AttributionReadinessTests(unittest.TestCase):
    def test_old_capability_reports_guest_activation_and_full_proof_blockers(self):
        self.assertTrue(callable(getattr(e06_campaign, "measurement_readiness", None)))
        result = e06_campaign.measurement_readiness({}, {"cells": [{"id": "a"}]}, {"a": {}})
        codes = {row["code"] for row in result["blockers"]}
        self.assertTrue({"DIRECT_GUEST_UNAVAILABLE", "DIRECT_ACTIVATION_UNAVAILABLE",
                         "FULL_ATTRIBUTION_PROOF_UNAVAILABLE", "MEASUREMENT_PILOT_UNAVAILABLE"} <= codes)
        self.assertEqual(result["status"], "BLOCKED_FOR_FORMAL_ATTRIBUTION")

    def test_bound_new_capability_and_explicit_plan_still_do_not_forge_full_proof(self):
        self.assertTrue(callable(getattr(e06_campaign, "measurement_readiness", None)))
        capability = capabilities("workload")
        digest = sha(encoded(capability))
        request = {"schema": "txplane.workload-sequence.request.v2", "diagnostic": False,
                   "steps": [{"role": "measure"}],
                   "execution": {"configuration": {"probe_policy": "workload-measurement",
                        "cost_measurement": "e06-clock-v1", "host_stage_probe": "trace",
                        "e06_execution_partition": {"kernel_symbols": {"path": "/frozen/kernel-symbols.elf", "sha256": "ab" * 32}}}}}
        request["lifecycle_cost_plan"] = make_plan(request["steps"])
        plan = {"cells": [{"id": "a", "execution_partition": "symbol-dispatch-v1",
                           "lifecycle_cost_plan": deepcopy(request["lifecycle_cost_plan"])}]}
        build = {"files": {"capabilities.json": digest, "kernel-symbols.elf": "ab" * 32}}
        result = e06_campaign.measurement_readiness(build, plan, {"a": request},
            capability=capability, capability_sha256=digest)
        codes = {row["code"] for row in result["blockers"]}
        self.assertEqual(codes, {"FULL_ATTRIBUTION_PROOF_UNAVAILABLE", "MEASUREMENT_PILOT_UNAVAILABLE"})
        self.assertEqual(result["cells"][0]["lifecycle_plan"], "FROZEN_REQUEST_MATCH")
        # Even a producer string claiming FULL has no proof verifier behind it.
        forged = {**capability, "capabilities": capability["capabilities"] + ["full-mechanism-proof"]}
        forged_digest = sha(encoded(forged))
        result = e06_campaign.measurement_readiness({"files": {"capabilities.json": forged_digest}},
            plan, {"a": request}, capability=forged, capability_sha256=forged_digest)
        self.assertIn("FULL_ATTRIBUTION_PROOF_UNAVAILABLE", {r["code"] for r in result["blockers"]})
        result = e06_campaign.measurement_readiness(build, plan, {"a": request},
            capability=capability, capability_sha256="f" * 64)
        self.assertIn("DIRECT_GUEST_UNAVAILABLE", {r["code"] for r in result["blockers"]})
        plan["cells"][0].pop("lifecycle_cost_plan")
        result = e06_campaign.measurement_readiness(build, plan, {"a": request},
            capability=capability, capability_sha256=digest)
        self.assertIn("LIFECYCLE_PLAN_UNBOUND", {r["code"] for r in result["blockers"]})

    def test_direct_guest_capability_without_timed_symbol_request_stays_blocked(self):
        capability = capabilities("workload")
        digest = sha(encoded(capability))
        build = {"files": {"capabilities.json": digest, "kernel-symbols.elf": "ab" * 32}}
        plan = {"cells": [{"id": "a", "execution_partition": "symbol-dispatch-v1"}]}
        config = {"cost_measurement": "e06-clock-v1", "host_stage_probe": "trace",
                  "e06_execution_partition": {"kernel_symbols": {"path": "/frozen/kernel-symbols.elf", "sha256": "ab" * 32}}}
        changes = [lambda c: c.pop("e06_execution_partition"),
                   lambda c: c.update(host_stage_probe="count"),
                   lambda c: c.update(cost_measurement="off"),
                   lambda c: c["e06_execution_partition"]["kernel_symbols"].update(sha256="cd" * 32)]
        for change in changes:
            altered = deepcopy(config)
            change(altered)
            result = e06_campaign.measurement_readiness(build, plan, {"a": {"execution": {"configuration": altered}}},
                capability=capability, capability_sha256=digest)
            self.assertIn("DIRECT_GUEST_NOT_REQUESTED", {r["code"] for r in result["blockers"]})

    def test_formal_preflight_adds_capability_blockers_but_engineering_retains_diagnostics(self):
        from formal_matrix import CONFIG as MATRIX_CONFIG
        from stage_matrix import IDENTITY
        from t6_scan import ROOT
        plan = {"schema": "txplane.sensitive.plan.v1", "cells": [{"id": "a"}],
                "schedule": [{"cell_id": "a", "seed": 1, "repetition": i} for i in range(7)]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_new(root / "source-files.json", {str(MATRIX_CONFIG.relative_to(ROOT)): sha(MATRIX_CONFIG.read_bytes())})
            write_new(root / "handoff/plan.json", plan)
            spec = {"schema": "txplane.e06-campaign-spec.v2", "admission_level": "formal",
                    "entries": [{"build": str(root), "comparison": "reference-aa"}]}
            build = {key: key for key in IDENTITY}
            build.update(source_dirty=False, source_commit="synthetic")
            with patch("stage_experiment.prepare"), patch("t6_build.check_build", return_value=build), \
                 patch("t6_experiment.host_environment", return_value={}), \
                 patch("e06_campaign.execution_budget", return_value={}), \
                 patch("t6_experiment.sequence_request", return_value={"steps": [{"role": "measure"}]}):
                result = e06_campaign.inspect(spec)
                self.assertTrue(any(r.get("code") == "FULL_ATTRIBUTION_PROOF_UNAVAILABLE" for r in result["blockers"]))
                spec["admission_level"] = "engineering"
                result = e06_campaign.inspect(spec)
                self.assertFalse(any(r.get("code") == "FULL_ATTRIBUTION_PROOF_UNAVAILABLE" for r in result["blockers"]))
                self.assertEqual(result["entries"][0]["measurement_readiness"]["status"], "BLOCKED_FOR_FORMAL_ATTRIBUTION")

    def test_preflight_checks_the_real_trace_request_builder_and_symbol_binding(self):
        from formal_matrix import CONFIG as MATRIX_CONFIG
        from stage_matrix import IDENTITY
        from t6_scan import ROOT
        request = {"schema": "txplane.workload-sequence.request.v2", "diagnostic": False,
                   "steps": [{"role": "measure"}], "execution": {"configuration": configuration(42, False)}}
        request["lifecycle_cost_plan"] = make_plan(request["steps"])
        plan = {"schema": "txplane.sensitive.plan.v1",
                "cells": [{"id": "a", "execution_partition": "symbol-dispatch-v1",
                           "lifecycle_cost_plan": deepcopy(request["lifecycle_cost_plan"])}],
                "schedule": [{"cell_id": "a", "seed": 1, "repetition": i} for i in range(7)]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capability = capabilities("workload")
            write_new(root / "capabilities.json", capability)
            write_new(root / "source-files.json", {str(MATRIX_CONFIG.relative_to(ROOT)): sha(MATRIX_CONFIG.read_bytes())})
            write_new(root / "handoff/plan.json", plan)
            spec = {"schema": "txplane.e06-campaign-spec.v2", "admission_level": "formal",
                    "entries": [{"build": str(root), "comparison": "probe-count"}]}
            build = {key: key for key in IDENTITY}
            build.update(source_dirty=False, source_commit="synthetic",
                         files={"capabilities.json": sha(encoded(capability)), "kernel-symbols.elf": "ab" * 32})
            with patch("stage_experiment.prepare"), patch("t6_build.check_build", return_value=build), \
                 patch("t6_experiment.host_environment", return_value={}), \
                 patch("e06_campaign.execution_budget", return_value={}), \
                 patch("t6_experiment.sequence_request", side_effect=lambda *args, **kwargs: deepcopy(request)):
                result = e06_campaign.inspect(spec)
            row = result["entries"][0]["measurement_readiness"]
            self.assertEqual(row["cells"][0]["direct_partition"], "FROZEN_REQUEST_MATCH")
            self.assertEqual(row["cells"][0]["lifecycle_plan"], "FROZEN_REQUEST_MATCH")
            self.assertEqual(row["request_probe"], "trace")
            self.assertEqual({r["code"] for r in row["blockers"]},
                             {"FULL_ATTRIBUTION_PROOF_UNAVAILABLE", "MEASUREMENT_PILOT_UNAVAILABLE"})

    def test_mechanism_coverage_does_not_mask_a_second_cell_without_that_site(self):
        samples = []
        for cell in ("with-auth", "without-auth"):
            for arm in ("off", "coarse-v1"):
                seq = partitioned(cell + arm)
                seq["cell_id"] = cell
                if cell == "without-auth":
                    record = seq["host_stages"]["transactions"][0]
                    record.pop("execution_partitions")
                    record["spans"][4]["name"] = "vm.copy_materialize"
                samples.append({"probe": arm, "sequence": seq})
        costs = analyze(samples, read(CONFIG / POLICY), read(CONFIG / BASELINES))
        self.assertIn("coverage_by_cell_arm", costs)
        auth = [r for r in costs["coverage_by_cell_arm"] if r["stage"] == "auth"]
        self.assertEqual({r["cell_id"]: r["status"] for r in auth},
                         {"with-auth": "PARTIAL", "without-auth": "NOT_OBSERVED"})
        self.assertEqual(next(r for r in auth if r["cell_id"] == "without-auth")["missing_sequences"], 1)

    def test_uncovered_uses_cell_arm_phase_missing_counts_instead_of_global_observation(self):
        samples = []
        for cell in ("a", "b"):
            seq = {"cell_id": cell, "process_instance_id": cell, "transactions": []}
            if cell == "a":
                seq["activation_observation"] = {"start_ns": 1, "end_ns": 5}
            samples.append({"probe": "trace", "sequence": seq})
        report = _uncovered_report({"coverage": []}, lifecycle(samples), {"rows": []},
                                  {"status": "COVERAGE_COMPLETE"}, {"status": "CAPACITY_SUFFICIENT"})
        activation = [r for r in report["items"] if r.get("kind") == "lifecycle" and r.get("name") == "activate"]
        self.assertEqual(len(activation), 1)
        self.assertEqual(activation[0].get("cell_id"), "b")
        self.assertEqual(activation[0].get("arm"), "trace")
        self.assertEqual(activation[0].get("missing_sequences"), 1)


if __name__ == "__main__":
    unittest.main()
