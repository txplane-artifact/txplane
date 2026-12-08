"""Invented deployment evidence tests; these values are not measurements."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e06_cost import analyze, CONFIG, POLICY, BASELINES, freeze_config
from e06_acceptance import _stage_tables, _uncovered_report
from t6_scan import encoded, read, sha, write_new, ROOT
from test_e06_cost import clocked


PATHS = ["chain.deploy_validate", "chain.deploy_normalize", "chain.deploy_publish"]
RUNNER = "chain/txplane-chain/src/chain/runner.rs"


def deployment(kind="single", members=1, probe="trace", process="timed"):
    value = clocked(process)
    tx = value["transactions"][0]
    tx.update(role="deploy", lifecycle_phase="deploy")
    tx["receipt"].update(native_instructions=0)
    source_files = {RUNNER: "a" * 64}
    build = {"driver_sha256": "b" * 64, "kernel_sha256": "c" * 64,
             "source_files_sha256": sha(encoded(source_files))}
    registry = {"schema": "txplane.e06-deployment-registry.v1", "scope": "deployment-only",
                **build, "runner_source_sha256": source_files[RUNNER], "paths": PATHS.copy()}
    frozen_input = {"kind": kind, "member_count": members, "artifact_sha256": "d" * 64}
    config = {"e06_path_proof": "deployment-v1", "host_stage_probe": probe,
              "cost_measurement": "e06-clock-v1"}
    request = {"sequence_id": process, "cell_id": value["cell_id"],
               "bpa_sha256": "d" * 64, "kernel_sha256": build["kernel_sha256"],
               "execution": {"configuration": config}, "e06_deployment_input": frozen_input,
               "e06_path_registry": registry}
    digest = sha(encoded(request))
    value.update(sequence_id=process, configuration=deepcopy(config), execution_request=deepcopy(request["execution"]),
                 driver_sha256=build["driver_sha256"], kernel_sha256=build["kernel_sha256"],
                 bpa_sha256="d" * 64, request_sha256=digest,
                 e06_path_registry=deepcopy(registry), e06_deployment_input=deepcopy(frozen_input))
    counts = [1, 1, 1] if kind == "single" else [2 + members, members, 1]
    spans = [(None, "chain.transaction", 0, 100), (0, "chain.deploy", 5, 95)]
    at = 10
    for name, count in zip(PATHS, counts):
        for _ in range(count):
            spans.append((1, name, at, at + 5))
            at += 5
    observation = value["host_stages"]
    observation["probe"] = probe
    record = observation["transactions"][0]
    record["spans"] = [dict(span_id=i, parent_span_id=p, name=n, start_ns=a, end_ns=b)
                       for i, (p, n, a, b) in enumerate(spans)]
    record["path_observation"] = {"schema": "txplane.e06-deployment-path.v1", **frozen_input,
                                  "complete": True, "published": True, "error": None}
    if probe == "count":
        observation["clock"] = "count-only; no stage clock"
        record.update(spans=[], failure_boundary=None,
                      counts=[{"name": name, "count": count} for name, count in
                              [("chain.transaction", 1), ("chain.deploy", 1), *zip(PATHS, counts)]])
    return value, {"build": build, "source_files": source_files, "requests": {digest: request}}


def paired(value):
    off = deepcopy(value)
    off["process_instance_id"] = "off-" + value["process_instance_id"]
    off.pop("e06_path_registry")
    off.pop("e06_deployment_input")
    off["configuration"].pop("e06_path_proof")
    off["execution_request"]["configuration"].pop("e06_path_proof")
    off["host_stages"]["transactions"][0].pop("path_observation")
    return [{"probe": "off", "sequence": off}, {"probe": "trace", "sequence": value}]


class DeploymentCompletenessTests(unittest.TestCase):
    def verify(self, value, binding=None):
        self.assertIsNotNone(importlib.util.find_spec("e06_completeness"), "deployment verifier is missing")
        from e06_completeness import validate_deployment
        return validate_deployment(value, binding=binding)

    def test_single_and_bpa_full_require_frozen_branch_counts(self):
        for kind, members, expected in (("single", 1, [1, 1, 1]), ("bpa", 2, [4, 2, 1])):
            value, binding = deployment(kind, members)
            result = self.verify(value, binding)
            row, = result["transactions"]
            self.assertEqual(row["status"], "FULL")
            self.assertEqual(row["expected_counts"], dict(zip(PATHS, expected)))
            self.assertEqual(row["observed_counts"], dict(zip(PATHS, expected)))
            self.assertEqual(row["transaction_id"], 1)
            self.assertEqual(result["scope"], "deployment-only")
            self.assertFalse(result["all_mechanisms_complete"])

    def test_trace_missing_extra_or_relabelled_stage_cannot_pass_full(self):
        for index in (2, 3, 4):
            value, binding = deployment()
            value["host_stages"]["transactions"][0]["spans"][index]["name"] = "chain.deploy_validate"
            if index == 2:
                value["host_stages"]["transactions"][0]["spans"].pop()
            result = self.verify(value, binding)
            self.assertEqual(result["transactions"][0]["status"], "PARTIAL")
            self.assertTrue(result["transactions"][0]["issues"])

    def test_zero_duration_stages_are_complete_without_nonzero_threshold(self):
        value, binding = deployment()
        for span in value["host_stages"]["transactions"][0]["spans"][2:]:
            span["end_ns"] = span["start_ns"]
        self.assertEqual(self.verify(value, binding)["transactions"][0]["status"], "FULL")

    def test_unbound_rejected_and_unclosed_paths_remain_partial(self):
        value, binding = deployment()
        self.assertEqual(self.verify(value)["transactions"][0]["status"], "PARTIAL")
        changes = [lambda v: v["transactions"][0]["receipt"].update(raw_status="Rejected(InvalidTransaction)"),
                   lambda v: v["host_stages"]["transactions"][0]["path_observation"].update(complete=False),
                   lambda v: v["host_stages"]["transactions"][0]["path_observation"].update(published=False),
                   lambda v: v["host_stages"]["transactions"][0]["path_observation"].update(error="early return")]
        for change in changes:
            altered = deepcopy(value)
            change(altered)
            self.assertEqual(self.verify(altered, binding)["transactions"][0]["status"], "PARTIAL")

    def test_count_is_observed_but_never_timed_full(self):
        value, binding = deployment("bpa", 2, "count")
        row, = self.verify(value, binding)["transactions"]
        self.assertEqual(row["status"], "COUNTED_COMPLETE")
        self.assertIsNone(row["exclusive_ns"])

    def test_malformed_and_unpaired_claims_are_rejected(self):
        changes = [lambda v: v.pop("e06_path_registry"),
                   lambda v: v.pop("e06_deployment_input"),
                   lambda v: v["configuration"].pop("e06_path_proof"),
                   lambda v: v["configuration"].update(e06_path_proof="full"),
                   lambda v: v["e06_path_registry"].update(scope="all-mechanisms"),
                   lambda v: v["e06_path_registry"].update(driver_sha256="e" * 64),
                   lambda v: v["e06_path_registry"].update(paths=PATHS[:2]),
                   lambda v: v["e06_path_registry"].update(full=True),
                   lambda v: v["host_stages"]["transactions"][0].pop("path_observation"),
                   lambda v: v["host_stages"]["transactions"][0]["path_observation"].update(complete=1),
                   lambda v: v["host_stages"]["transactions"][0]["path_observation"].update(published=1),
                   lambda v: v["host_stages"]["transactions"][0]["path_observation"].update(member_count=True),
                   lambda v: v["host_stages"]["transactions"][0]["path_observation"].update(member_count=0),
                   lambda v: v["host_stages"]["transactions"][0]["path_observation"].update(kind="unknown"),
                   lambda v: v["host_stages"]["transactions"][0]["path_observation"].update(artifact_sha256="e" * 64),
                   lambda v: v["transactions"][0].update(role="measure")]
        for number, change in enumerate(changes):
            value, binding = deployment()
            change(value)
            with self.subTest(change=number), self.assertRaises(ValueError):
                self.verify(value, binding)

    def test_external_binding_cannot_be_forged_by_matching_output_claims(self):
        changes = [lambda b: b["build"].update(driver_sha256="e" * 64),
                   lambda b: b["build"].update(kernel_sha256="e" * 64),
                   lambda b: b["build"].update(source_files_sha256="e" * 64),
                   lambda b: b["source_files"].update({RUNNER: "e" * 64}),
                   lambda b: b["requests"].clear(),
                   lambda b: next(iter(b["requests"].values()))["e06_deployment_input"].update(member_count=8)]
        for number, change in enumerate(changes):
            value, binding = deployment()
            change(binding)
            with self.subTest(change=number), self.assertRaises(ValueError):
                self.verify(value, binding)

    def test_request_identity_drift_cannot_reuse_another_sequences_proof(self):
        value, binding = deployment()
        value["sequence_id"] = "another-sequence"
        with self.assertRaises(ValueError):
            self.verify(value, binding)

    def test_symbol_diagnostic_cannot_be_promoted_by_deployment_verifier(self):
        value, binding = deployment()
        for config in (value["configuration"], value["execution_request"]["configuration"]):
            config["e06_execution_partition"] = {"kernel_symbols": {"path": "/frozen/kernel.elf", "sha256": "c" * 64},
                                                  "symbol_timing": "exclusive-diagnostic-v1"}
        value["execution_symbol_timing"] = {"schema": "txplane.execution-symbol-map.v1", "scope": "diagnostic-only",
            "kernel_sha256": "c" * 64, "symbols": [{"id": 0, "start": 4096, "end": 4100, "symbol": "kernel::one"}]}
        request = next(iter(binding["requests"].values()))
        request["execution"] = deepcopy(value["execution_request"])
        value["request_sha256"] = sha(encoded(request))
        binding["requests"] = {value["request_sha256"]: request}
        with self.assertRaisesRegex(ValueError, "diagnostic"):
            self.verify(value, binding)

    def test_invalid_request_digest_is_a_validation_failure(self):
        for digest in (None, True, [], {}, "bad"):
            value, binding = deployment()
            value["request_sha256"] = digest
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                self.verify(value, binding)

    def test_unparsed_bpa_rejection_remains_partial(self):
        value, binding = deployment("bpa", 2)
        value["transactions"][0]["receipt"]["raw_status"] = "Rejected(InvalidTransaction)"
        value["host_stages"]["transactions"][0]["path_observation"].update(
            kind="bpa", member_count=None, complete=False, published=False, error="BPA parse failed")
        self.assertEqual(self.verify(value, binding)["transactions"][0]["status"], "PARTIAL")

    def test_legacy_records_are_not_upgraded_and_off_cannot_carry_proof(self):
        self.assertIsNone(self.verify(clocked("legacy")))
        value, binding = deployment()
        value["configuration"]["host_stage_probe"] = None
        with self.assertRaises(ValueError):
            self.verify(value, binding)

    def test_role_coverage_keeps_full_deploy_local_and_preserves_wrapper_residual(self):
        value, binding = deployment()
        report = analyze(paired(value), read(CONFIG / POLICY), read(CONFIG / BASELINES),
                         comparison="probe-trace", proof_binding=binding)
        local = [r for r in report["coverage_by_role"] if r["role"] == "deploy" and r["arm"] == "trace"]
        full = [r for r in local if r["status"] == "FULL"]
        self.assertEqual({r["stage"] for r in full}, {"auth", "load", "host/commit"})
        self.assertTrue(all(r["transactions"][0]["transaction_id"] == 1 for r in full))
        self.assertNotIn("FULL", {r["status"] for r in report["coverage_by_cell_arm"]})
        self.assertFalse(report["checks"]["all_required_mechanisms_fully_attributed"])
        timed = next(r for r in report["rows"] if r["arm"] == "trace")
        self.assertEqual(timed["residual_ns"], 85)
        self.assertEqual(timed["residual_sources_ns"]["chain.deploy"], 75)
        uncovered = _uncovered_report(report, {"summary": {}}, {"rows": []},
                                      {"status": "COVERAGE_COMPLETE"}, {"status": "CAPACITY_SUFFICIENT"})
        self.assertTrue(uncovered["items"])

    def test_legacy_inputs_do_not_expand_unproven_transactions_into_new_proof_tables(self):
        samples = [{"probe": arm, "sequence": clocked(arm)} for arm in ("off", "coarse-v1")]
        report = analyze(samples, read(CONFIG / POLICY), read(CONFIG / BASELINES))
        self.assertEqual(report["coverage_by_role"], [])
        self.assertEqual(report["deployment_completeness"], [])

    def test_missing_proof_in_same_cell_and_arm_cannot_hide_behind_full_sequence(self):
        first, binding = deployment(process="first")
        second, _ = deployment(process="second")
        second.pop("e06_path_registry")
        second.pop("e06_deployment_input")
        second["configuration"].pop("e06_path_proof")
        second["execution_request"]["configuration"].pop("e06_path_proof")
        second["host_stages"]["transactions"][0].pop("path_observation")
        first["repetition"], second["repetition"] = 0, 1
        pairs = paired(first)
        other_off = deepcopy(second)
        other_off["process_instance_id"] = "off-second"
        pairs += [{"probe": "off", "sequence": other_off}, {"probe": "trace", "sequence": second}]
        report = analyze(pairs, read(CONFIG / POLICY), read(CONFIG / BASELINES),
                         comparison="probe-trace", proof_binding=binding)
        rows = [r for r in report["coverage_by_role"] if r["arm"] == "trace"]
        self.assertEqual(len(rows), 3)
        for row in rows:
            self.assertEqual(row["status"], "PARTIAL")
            self.assertEqual(row["expected_transactions"], 2)
            self.assertEqual(row["fully_observed_transactions"], 1)
            self.assertEqual({r["status"] for r in row["transactions"]}, {"FULL", "PARTIAL"})

    def test_acceptance_preserves_role_and_transaction_proof(self):
        value, binding = deployment()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            freeze_config(root)
            sources = binding["source_files"]
            sources.update({str((CONFIG / name).relative_to(ROOT)): sha((CONFIG / name).read_bytes())
                            for name in (POLICY, BASELINES)})
            binding["build"]["source_files_sha256"] = sha(encoded(sources))
            value["e06_path_registry"]["source_files_sha256"] = binding["build"]["source_files_sha256"]
            request = next(iter(binding["requests"].values()))
            request["e06_path_registry"] = deepcopy(value["e06_path_registry"])
            value["request_sha256"] = sha(encoded(request))
            write_new(root / "config/build/source-files.json", sources)
            write_new(root / "config/build/build.json", binding["build"])
            write_new(root / "raw/0001/request.json", request)
            write_new(root / "run.json", {"run_id": "synthetic-proof"})
            write_new(root / "config/selection.json", {"plan": {}, "comparison": "probe-trace"})
            _, costs, _, _ = _stage_tables(root, paired(value))
            full = [r for r in costs["coverage_by_role"] if r["status"] == "FULL"]
            self.assertEqual(len(full), 3)
            self.assertTrue(all(r["run_id"] == "synthetic-proof" for r in full))


if __name__ == "__main__":
    unittest.main()
