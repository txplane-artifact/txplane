"""E03 lifecycle integrity tests; no synthetic fixture is experiment evidence."""
import gzip
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from copy import deepcopy
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import domain_build
import domain_experiment as experiment
import domain_workloads as workload
from domain_optimization import optimization_validation


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(experiment.encoded(value))


class DomainExperimentTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.bundle = self.root / "cache/sealed-build"
        self.bundle.mkdir(parents=True)
        dump(self.bundle / "build.json", {"test_only": True})
        dump(self.bundle / "contract.json", experiment.read(workload.WORKLOAD / "contract.json"))
        dump(self.bundle / "plan.json", workload.plan("quick"))
        dump(self.bundle / "source-files.json", {"experiments/support/runner/" + p.name:workload.sha(p)
            for p in experiment.TOOLS.glob("*.py")})
        (self.bundle / "driver").write_bytes(b"test-only-not-executable")
        (self.bundle / "kernel.elf").write_bytes(b"test-only")
        dump(self.bundle / "packages.json", {domain_build.package_key(case):
             dict(path=f'artifacts/{domain_build.package_key(case)}.bpa', sha256="a" * 64)
             for case in workload.cases()})
        dump(self.bundle / "capabilities.json", {})
        self.run = self.root / "original-run-name"
        self.check = patch.object(domain_build, "check_build", return_value={})
        self.check.start()
        self.addCleanup(self.check.stop)
        self.topology = dict(schema="txplane.domain-cpu-lanes.v1", cpus=[0], workers=1,
            requested_workers=1, affinity=[0], topology=[], fallback_reason="synthetic single CPU",
            policy="one CPU per physical core and disjoint LLC; at most eight")
        topology = patch.object(experiment.domain_execution, "discover_topology", return_value=self.topology)
        topology.start()
        self.addCleanup(topology.stop)
        host = patch.object(experiment.performance_host, "topology", return_value={"test_only": True, "cpu": 0})
        host.start()
        self.addCleanup(host.stop)

    def prepare(self, cells=()):
        with patch.object(experiment, "probe_capabilities", return_value={}):
            experiment.prepare(self.bundle, self.run, "quick", cells=cells)

    def test_reference_and_tools_are_bound_to_sealed_plan(self):
        self.prepare()
        self.assertTrue((self.run / "config/build-reference.json").is_file())
        meta, bundle, selected, timeline = experiment.context(self.run)
        self.assertEqual(bundle, self.bundle)
        self.assertEqual(meta["build_origin"], str(self.bundle))
        self.assertEqual(selected, experiment.run_plan("quick")[0])
        self.assertEqual(len(timeline), len(experiment.schedule(selected)))

    def test_resealed_missing_case_cannot_claim_full_matrix(self):
        self.prepare()
        plan = experiment.read(self.run / "config/plan.json")
        plan["cases"].pop()
        dump(self.run / "config/plan.json", plan)
        dump(self.run / "config/schedule.json", experiment.schedule(plan))
        meta = experiment.read(self.run / "run.json")
        meta.update(plan_sha256=workload.sha(self.run / "config/plan.json"),
                    schedule_sha256=workload.sha(self.run / "config/schedule.json"))
        dump(self.run / "run.json", meta)
        with self.assertRaises(ValueError):
            experiment.context(self.run)

    def test_explicit_subset_is_valid_but_never_full_matrix(self):
        case = workload.cases()[0]
        self.prepare([case["id"]])
        meta, _, selected, _ = experiment.context(self.run)
        self.assertFalse(meta["full_matrix"])
        self.assertEqual(selected["cases"], [case])

    def test_runtime_protection_completes_the_catalog_without_promoting_a_subset(self):
        scoped = workload.plan("quick", "runtime-protection")
        rows = scoped["cases"]
        self.assertEqual(len(rows), 29)
        self.assertEqual(sum(c["kind"] == "fault" for c in rows), 23)
        self.assertEqual(sum(c["kind"] == "sharing" for c in rows), 6)
        self.assertTrue(all(c["expected"] == "reject" for c in rows))
        business = {c["id"] for c in workload.plan("quick", "business-material")["cases"]}
        boundary = {c["id"] for c in rows}
        self.assertFalse(business & boundary)
        self.assertEqual(business | boundary, {c["id"] for c in workload.cases()})
        self.assertIsNone(domain_build.guest_scope(scoped))
        self.assertEqual(workload.canonical_performance_cases(scoped), [])
        self.assertEqual(domain_build.source_pools(scoped),
                         {("full", "separate"): 3, ("full", "group"): 8, ("full", "static"): 3})
        for profile in ("perf", "paper"):
            with self.assertRaises(ValueError):
                workload.plan(profile, "runtime-protection")
        dump(self.bundle / "plan.json", scoped)
        self.prepare()
        meta, _, selected, timeline = experiment.context(self.run)
        self.assertFalse(meta["full_matrix"])
        self.assertEqual(selected, experiment.run_plan("quick", scoped["case_scope"])[0])
        self.assertEqual(len(timeline), 29)
        packages = experiment.read(self.bundle / "packages.json")
        for package in packages.values():
            package["input_type_definer"] = "e03_a"
        by_id = {c["id"]: c for c in rows}
        for item in timeline:
            case = by_id[item["case_id"]]
            request = experiment.request_for(self.bundle, packages, case, item, "boundary-test")
            self.assertEqual(request["input_type_definer"], "e03_a")
            self.assertEqual(request["command"], case["command"])
            self.assertEqual(request["probe"], "trace")
            self.assertTrue(request["recovery"])
        meta["full_matrix"] = True
        dump(self.run / "run.json", meta)
        with self.assertRaisesRegex(ValueError, "scoped build"):
            experiment.context(self.run)

    def test_business_scope_binds_artifacts_schedule_and_development_status(self):
        scoped = workload.plan("perf", "business")
        complete = workload.plan("perf")
        self.assertEqual(len(scoped["cases"]), 156)
        self.assertEqual(workload.canonical_performance_cases(scoped), workload.canonical_performance_cases(complete))
        self.assertNotEqual(domain_build.build_options(scoped), domain_build.build_options(complete))
        self.assertEqual({row["variant"] for row in scoped["cases"]}, {"group", "separate", "static"})
        self.assertEqual({row["variant"] for row in scoped["cases"] if row["kind"] == "sharing"}, {"group", "static"})
        with self.assertRaises(ValueError):
            workload.plan("paper", "business")
        dump(self.bundle / "plan.json", scoped)
        self.prepare()
        meta, _, selected, _ = experiment.context(self.run)
        self.assertFalse(meta["full_matrix"])
        self.assertEqual(selected, experiment.run_plan("quick", "business")[0])
        meta["full_matrix"] = True
        dump(self.run / "run.json", meta)
        with self.assertRaisesRegex(ValueError, "scoped build"):
            experiment.context(self.run)

    def test_material_checks_extend_the_same_business_guests_only_in_quick(self):
        base = workload.plan("quick", "business")
        combined = workload.plan("quick", "business-material")
        material = [case for case in combined["cases"] if case["kind"] == "material"]
        self.assertEqual([case["value"] for case in material], list(workload.MATERIAL_CASES))
        self.assertEqual([case for case in combined["cases"] if case["kind"] != "material"], base["cases"])
        self.assertEqual(domain_build.guest_scope(combined), domain_build.guest_scope(base))
        self.assertEqual(domain_build.source_pools(combined), domain_build.source_pools(base))
        self.assertEqual(len(experiment.schedule(combined)), len(experiment.schedule(base)) + 8)
        self.assertTrue(all(case["command"] == workload.command(depth=2) for case in material))
        for profile in ("perf", "paper"):
            with self.assertRaises(ValueError):
                workload.plan(profile, "business-material")

    def test_business_writer_is_the_only_definer_of_the_deployed_input(self):
        from domain_oracle import input_type
        request = {"input_type_definer": "e03_a"}
        deployed = 0x80000000
        value = dict(members={"e03_a": 100, "e03_b": 101}, input_type_binding=dict(
            defining_member="e03_a", defining_artifact=100, local_type_id=1, deployed_type_id=deployed,
            member_create_sets={"e03_a": [deployed], "e03_b": []}))
        self.assertEqual(input_type(value, request), deployed)
        self.assertEqual(input_type({}, {}), 1)
        value["input_type_binding"]["member_create_sets"]["e03_b"] = [deployed]
        with self.assertRaises(ValueError):
            input_type(value, request)
        value["input_type_binding"]["member_create_sets"]["e03_b"] = []
        value["input_type_binding"]["defining_artifact"] = 101
        with self.assertRaises(ValueError):
            input_type(value, request)

    def test_aliases_share_only_performance_and_keep_all_correctness_checks(self):
        selected = workload.plan("paper")
        timeline = experiment.schedule(selected)
        canonical = {c["id"] for c in workload.canonical_performance_cases(selected)}
        self.assertEqual(len(selected["performance_aliases"]), 126)
        self.assertEqual(len(canonical), 98)
        self.assertEqual(len(timeline), 2999)
        self.assertEqual({r["case_id"] for r in timeline if r["phase"] == "correctness"},
                         {c["id"] for c in selected["cases"]})
        self.assertEqual(len([r for r in timeline if r["phase"] == "stages"]), 126)
        performance = [r for r in timeline if r["phase"] == "performance"]
        self.assertEqual(len(performance), 98 * 20)
        self.assertEqual({(r["case_id"], r["block"]) for r in performance},
                         {(cell, block) for cell in canonical for block in range(20)})
        self.assertTrue(all(r["samples"] == 50 and r["probe"] == "off" for r in performance))

    def test_snapshot_cold_setup_is_scoped_and_counts_one_real_seed(self):
        case = next(c for c in workload.cases() if c["factor"] == "deployment" and c["temperature"] == "cold")
        packages = experiment.read(self.bundle / "packages.json")
        for phase in ("performance", "serial-reference", "setup-reference", "calibration", "stages", "correctness"):
            with self.subTest(phase=phase):
                item = dict(phase=phase, probe="trace" if phase == "correctness" else "off", warmup=0, samples=20)
                request = experiment.request_for(self.bundle, packages, case, item, "test:0")
                snapshot = phase in ("performance", "serial-reference")
                self.assertEqual(request["cold_setup"], "ledger-snapshot" if snapshot else "fresh-deploy")
                self.assertEqual(experiment.transaction_count(case, item),
                                 21 if snapshot else 60 if phase == "correctness" else 40)
        warm = dict(case, temperature="warm")
        item = dict(phase="performance", probe="off", warmup=2, samples=20)
        self.assertEqual(experiment.cold_setup(warm, item), "fresh-deploy")
        self.assertEqual(experiment.transaction_count(warm, item), 23)

    def test_parallel_batches_keep_reference_and_probe_barriers(self):
        selected = workload.plan("perf")
        timeline = experiment.schedule(selected)
        batches = experiment.execution_batches(timeline)
        self.assertEqual([index for _, indices in batches for index in indices], list(range(len(timeline))))
        for parallel, indices in batches:
            rows = [timeline[i] for i in indices]
            self.assertEqual(len({row["block"] for row in rows}), 1)
            self.assertTrue(all((row["phase"] in ("performance", "warmup-pilot")) == parallel for row in rows))
            if parallel:
                self.assertTrue(all(row["probe"] == "off" for row in rows))
        self.assertEqual(sum(r["phase"] == "serial-reference" for r in timeline), 98 * 3)
        self.assertEqual(sum(r["phase"] == "setup-reference" for r in timeline), 49 * 3)
        self.assertTrue(all(r["samples"] == 20 for r in timeline
                            if r["phase"] in ("performance", "serial-reference", "setup-reference")))

    def test_resealed_alias_to_different_deployment_is_rejected(self):
        self.prepare()
        selected = experiment.read(self.run / "config/plan.json")
        target = next(c for c in selected["cases"] if c["factor"] == "deployment" and c["variant"] == "group")
        other = next(c for c in selected["cases"] if c["factor"] == "deployment" and c["variant"] == "separate")
        selected["performance_aliases"][target["id"]] = other["id"]
        dump(self.run / "config/plan.json", selected)
        meta = experiment.read(self.run / "run.json")
        meta["plan_sha256"] = workload.sha(self.run / "config/plan.json")
        dump(self.run / "run.json", meta)
        with self.assertRaises(ValueError):
            experiment.context(self.run)

    def test_resealed_cpu_topology_does_not_bypass_isolation_validation(self):
        self.prepare()
        topology = deepcopy(self.topology)
        topology.update(cpus=[0, 1], affinity=[0, 1], workers=2, requested_workers=2)
        dump(self.run / "config/execution.json", topology)
        meta = experiment.read(self.run / "run.json")
        meta["execution_sha256"] = workload.sha(self.run / "config/execution.json")
        dump(self.run / "run.json", meta)
        with self.assertRaisesRegex(ValueError, "single CPU"):
            experiment.context(self.run)

    def test_missing_blocks_remain_invalid_statistics_instead_of_survivor_results(self):
        case = next(case for case in workload.cases() if case["factor"] == "deployment")
        self.prepare([case["id"]])
        result = experiment.collect(self.run)
        self.assertFalse(result["matrix_complete"])
        self.assertFalse(result["engineering_complete"])
        self.assertEqual(result["verified_sequences"], 0)
        self.assertEqual(len(result["failures"]), result["expected_sequences"])
        self.assertEqual(result["statistics"][case["id"]]["status"], "invalid")
        self.assertEqual(result["statistics"][case["id"]]["failure_attempts"], 1)

    def test_extra_frozen_tool_cannot_shadow_the_recorded_oracle(self):
        self.prepare()
        (self.run / "config/tools/unrecorded.py").write_text("raise RuntimeError('shadow')")
        with self.assertRaises(ValueError):
            experiment.context(self.run)

    def test_stage_probe_never_enters_performance_or_probe_calibration(self):
        selected = workload.plan("perf")
        timeline = experiment.schedule(selected)
        for item in timeline:
            if item["phase"] == "stages":
                self.assertEqual((item["probe"], item["samples"], item["warmup"]), ("off", 1, 0))
        cases = {case["id"]:case for case in selected["cases"]}
        stages = next(item for item in timeline if item["phase"] == "stages")
        case = cases[stages["case_id"]]
        package = {f'{case["variant"]}-{case["size"]}':dict(path="artifacts/test.bpa", sha256="a" * 64)}
        request = experiment.request_for(self.bundle, package, case, stages, "test:0")
        self.assertEqual(request["execution"]["configuration"]["host_stage_probe"], "coarse-v1")
        for phase in ("performance", "calibration"):
            item = dict(stages, phase=phase)
            request = experiment.request_for(self.bundle, package, case, item, "test:0")
            self.assertNotIn("host_stage_probe", request["execution"]["configuration"])

    def warmup_rows(self, cases, transient=0):
        return [dict(case_id=case, block=block, sequence_id=f"{case}:{block}", process_instance_id=f"process:{case}:{block}",
                     wall_ns=[200] * transient + [100] * (64 - transient))
                for case in cases for block in range(3)]

    def test_warmup_uses_all_cells_blocks_and_global_candidate_without_filtering(self):
        rows = self.warmup_rows(["first"], 16) + self.warmup_rows(["second"], 32)
        proof = experiment.warmup_convergence(rows, ["first", "second"])
        self.assertEqual(proof["status"], "converged")
        self.assertEqual(proof["warmup_transactions"], 32)
        self.assertEqual(sum(len(block["wall_ns"]) for block in proof["blocks"]), 6 * 64)
        self.assertEqual(experiment.warmup_convergence(proof["blocks"], ["first", "second"]), proof)
        with self.assertRaises(ValueError):
            experiment.warmup_convergence(rows[:-1], ["first", "second"])
        with self.assertRaises(ValueError):
            experiment.warmup_convergence(rows + rows[:1], ["first", "second"])

    def test_warmup_warns_on_nonmonotonic_global_value_and_retains_samples(self):
        rows = self.warmup_rows(["first"], 8) + self.warmup_rows(["second"])
        for row in rows[3:]:
            row["wall_ns"][8:16] = [300] * 8
        proof = experiment.warmup_convergence(rows, ["first", "second"])
        self.assertEqual(proof["status"], "warning")
        self.assertFalse(proof["converged"])
        self.assertEqual(proof["warmup_transactions"], 8)
        self.assertFalse(proof["fallback_used"])
        self.assertEqual(len(proof["warnings"]), 3)
        self.assertTrue(all(w["relative_deviation"] == 2 for w in proof["warnings"]))
        self.assertEqual([b["wall_ns"] for b in proof["blocks"]], [r["wall_ns"] for r in rows])
        self.assertEqual(experiment.warmup_convergence(proof["blocks"], ["first", "second"]), proof)

    def test_warmup_without_any_passing_candidate_uses_fixed_fallback(self):
        never = self.warmup_rows(["never"])
        for row in never:
            row["wall_ns"] = [300] * 40 + [100] * 24
        proof = experiment.warmup_convergence(never, ["never"])
        self.assertEqual(proof["status"], "warning")
        self.assertEqual(proof["warmup_transactions"], 32)
        self.assertTrue(proof["fallback_used"])
        self.assertFalse(proof["converged"])
        self.assertTrue(all(b["earliest_passing_candidate"] is None for b in proof["blocks"]))
        self.assertEqual(experiment.warmup_convergence(proof["blocks"], ["never"]), proof)

    def test_warmup_ten_percent_boundary_and_invalid_evidence(self):
        for value, expected in ((110, "converged"), (111, "warning")):
            rows = self.warmup_rows(["anchor"], 16) + self.warmup_rows(["jitter"])
            rows[-1]["wall_ns"][16:24] = [value] * 8
            with self.subTest(value=value):
                proof = experiment.warmup_convergence(rows, ["anchor", "jitter"])
                self.assertEqual(proof["status"], expected)
                self.assertEqual(proof["warmup_transactions"], 16)
        for invalid in (0, -1, True, None, float("inf")):
            rows = self.warmup_rows(["invalid"])
            rows[0]["wall_ns"][0] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                experiment.warmup_convergence(rows, ["invalid"])

    def test_warmup_pilot_is_independent_and_absent_from_paper_schedule(self):
        selected = workload.plan("perf")
        pilots = [item for item in experiment.schedule(selected) if item["phase"] == "warmup-pilot"]
        cells = {c["id"] for c in workload.canonical_performance_cases(selected) if c["temperature"] == "warm"}
        self.assertEqual({(item["case_id"], item["block"]) for item in pilots}, {(cell, block) for cell in cells for block in range(3)})
        self.assertTrue(all((item["probe"], item["samples"], item["warmup"]) == ("off", 64, 0) for item in pilots))
        self.assertFalse(any(item["phase"] == "warmup-pilot" for item in experiment.schedule(workload.plan("paper"))))

    def resource_rows(self, selected):
        cases = {case["id"]:case for case in selected["cases"]}
        rows = []
        for item in experiment.schedule(selected):
            count = experiment.transaction_count(cases[item["case_id"]], item)
            rows.append(dict(case_id=item["case_id"], phase=item["phase"], probe=item["probe"], block=item["block"],
                             transactions=count, service_ns=count * 100, process_wall_ns=count * 200,
                             raw_compressed_bytes=count * 40))
        return rows

    def test_paper_budget_counts_cold_seed_warmup_and_disk_headroom(self):
        pilot = workload.plan("perf")
        pilot["cases"] = [case for case in pilot["cases"] if case["factor"] == "deployment" and case["variant"] == "separate"][:2]
        paper = workload.plan("paper")
        paper["cases"] = deepcopy(pilot["cases"])
        paper["warmup_transactions"] = 32
        observations = self.resource_rows(pilot)
        budget = experiment.paper_budget(paper, observations, available_bytes=0, build_bytes=1000,
                                         pilot_id="pilot", pilot_sha256="a" * 64)
        self.assertFalse(budget["admitted"])
        self.assertFalse(budget["samples_reduced"])
        self.assertEqual(budget["sequences"], len(experiment.schedule(paper)))
        self.assertEqual(budget["estimated_process_wall_ns"], budget["transactions"] * 200)
        self.assertEqual(budget["estimated_raw_compressed_bytes"], budget["transactions"] * 40)
        self.assertEqual(budget["required_free_bytes"], budget["estimated_raw_compressed_bytes"] * 3 + 1000 + 64 * 1024**2)
        sufficient = experiment.paper_budget(paper, observations, available_bytes=budget["required_free_bytes"], build_bytes=1000,
                                              pilot_id="pilot", pilot_sha256="a" * 64)
        self.assertTrue(sufficient["admitted"])
        with self.assertRaises(ValueError):
            experiment.paper_budget(paper, [], available_bytes=10**12, build_bytes=1000, pilot_id="pilot", pilot_sha256="a" * 64)

    def pilot(self):
        pilot_plan = workload.plan("perf")
        canonical = workload.canonical_performance_cases(pilot_plan)
        warm_cells = [case["id"] for case in canonical if case["temperature"] == "warm"]
        rows = []
        for item in experiment.schedule(pilot_plan):
            if item["phase"] not in ("performance", "serial-reference", "setup-reference"):
                continue
            identity = f'{item["case_id"]}:{item["block"]}:{item["phase"]}'
            rows.append(dict(case_id=item["case_id"], block=item["block"], phase=item["phase"], cpu=0,
                sequence_id=identity, process_instance_id="process:" + identity,
                semantic_digests=[f"synthetic-state:{i}" for i in range(20)],
                observations=[dict(wall_ns=100, cpu_ns=50, gas=10, instructions=10,
                                   cross_domain_calls=0, address_space_capacity_bytes=1 << 32) for _ in range(20)]))
        proof = dict(matrix_complete=True, profile="perf", resource_observations=self.resource_rows(pilot_plan),
            optimization_validation=optimization_validation(rows, canonical),
            warmup_convergence=experiment.warmup_convergence(self.warmup_rows(warm_cells, 16), warm_cells))
        pilot = self.root / "pilot"
        dump(pilot / "run.json", dict(run_id="pilot", build_sha256=workload.sha(self.bundle / "build.json"),
                                     address_control=experiment.domain_execution.ADDRESS_CONTROL))
        dump(pilot / "config/execution.json", self.topology)
        dump(pilot / "derived/summary.json", proof)
        return pilot, proof

    def prepare_paper(self, pilot, proof):
        with patch.object(experiment, "collect", return_value=proof), patch.object(experiment, "probe_capabilities", return_value={}):
            experiment.prepare(self.bundle, self.run, "paper", pilot=pilot)

    def test_paper_warmup_warning_survives_preparation_replay_and_export(self):
        pilot, proof = self.pilot()
        warmup = proof["warmup_convergence"]
        # Synthetic windows reproduce both observed deviations in the 54 run.
        changes = {("size-3-group-no-callback-warm", 1): (12794469, 16070107, False),
                   ("deployment-static-static-no-callback-warm", 2): (12638737, 16333644, True)}
        for row in warmup["blocks"]:
            key = row["case_id"], row["block"]
            if key in changes:
                reference, window, half = changes[key]
                row["wall_ns"] = [reference, reference + 1] * 32
                row["wall_ns"][16:24] = [window, window + int(half)] * 4
        cells = sorted({row["case_id"] for row in warmup["blocks"]})
        warmup = experiment.warmup_convergence(warmup["blocks"], cells)
        proof["warmup_convergence"] = warmup
        dump(pilot / "derived/summary.json", proof)
        self.assertEqual(warmup["status"], "warning")
        self.assertEqual(len(warmup["warnings"]), 2)
        log = io.StringIO()
        with patch("sys.stderr", log):
            self.prepare_paper(pilot, proof)
        for text in ("WARNING E03", "kind=warmup", "25.601980%", "29.234779%", "continuing"):
            self.assertIn(text, log.getvalue())
        _, _, selected, timeline = experiment.context(self.run)
        self.assertEqual(selected["warmup_transactions"], 16)
        self.assertEqual(selected["blocks"], 20)
        self.assertTrue(all(item["warmup"] == 16 for item in timeline if item["phase"] == "performance"
                            and item["case_id"].endswith("-warm")))
        self.assertEqual(experiment.read(self.run / "config/warmup-pilot.json"), warmup)
        output = self.root / "warmup-warning.tar.gz"
        with patch.object(experiment, "collect", return_value={"matrix_complete": True}):
            experiment.export(self.run, output)
        relocated = self.root / "relocated"
        with tarfile.open(output, "r:gz") as archive:
            # This archive contains only the temporary fixture created above.
            archive.extractall(relocated)
        _, _, replay_plan, replay_schedule = experiment.context(relocated / "run")
        self.assertEqual(replay_plan, selected)
        self.assertEqual(replay_schedule, timeline)
        self.assertEqual(experiment.read(relocated / "run/config/warmup-pilot.json"), warmup)

    def test_paper_warmup_fallback_is_frozen_and_tampered_proof_still_fails(self):
        pilot, proof = self.pilot()
        rows = proof["warmup_convergence"]["blocks"]
        rows[0]["wall_ns"] = [300] * 40 + [100] * 24
        cells = sorted({row["case_id"] for row in rows})
        proof["warmup_convergence"] = experiment.warmup_convergence(rows, cells)
        with patch("sys.stderr", io.StringIO()):
            self.prepare_paper(pilot, proof)
        _, _, selected, _ = experiment.context(self.run)
        self.assertEqual(selected["warmup_transactions"], 32)
        frozen = experiment.read(self.run / "config/warmup-pilot.json")
        frozen["warmup_transactions"] = 0
        frozen["warnings"] = []
        dump(self.run / "config/warmup-pilot.json", frozen)
        meta = experiment.read(self.run / "run.json")
        meta["warmup_proof_sha256"] = workload.sha(self.run / "config/warmup-pilot.json")
        dump(self.run / "run.json", meta)
        with self.assertRaisesRegex(ValueError, "warmup"):
            experiment.context(self.run)

    def test_paper_rejects_pilot_with_different_process_layout_control(self):
        pilot, proof = self.pilot()
        meta = experiment.read(pilot / "run.json")
        del meta["address_control"]
        dump(pilot / "run.json", meta)
        with self.assertRaisesRegex(ValueError, "process address control"):
            self.prepare_paper(pilot, proof)
        self.assertFalse(self.run.exists())

    def test_paper_admission_freezes_pilot_warmup_and_revalidates_budget(self):
        pilot, proof = self.pilot()
        rejected = deepcopy(proof)
        rejected["warmup_convergence"]["status"] = "not-converged"
        with patch.object(experiment, "collect", return_value=rejected), self.assertRaises(ValueError):
            experiment.prepare(self.bundle, self.run, "paper", pilot=pilot)
        self.assertFalse(self.run.exists())
        self.prepare_paper(pilot, proof)
        _, _, selected, _ = experiment.context(self.run)
        self.assertEqual(selected["warmup_transactions"], 16)
        budget = experiment.read(self.run / "config/paper-budget.json")
        self.assertTrue(budget["admitted"])
        budget["transactions"] -= 1
        dump(self.run / "config/paper-budget.json", budget)
        meta = experiment.read(self.run / "run.json")
        meta["budget_sha256"] = workload.sha(self.run / "config/paper-budget.json")
        dump(self.run / "run.json", meta)
        with self.assertRaises(ValueError):
            experiment.context(self.run)

    def test_paper_rejects_missing_failed_or_different_cpu_optimization_pilot(self):
        pilot, proof = self.pilot()
        for mutation in ("missing", "failed", "different-cpu"):
            with self.subTest(mutation=mutation):
                candidate = deepcopy(proof)
                if mutation == "missing":
                    candidate.pop("optimization_validation")
                elif mutation == "failed":
                    candidate["optimization_validation"]["status"] = "failed"
                else:
                    different = dict(self.topology, cpus=[1], affinity=[1])
                    dump(pilot / "config/execution.json", different)
                with self.assertRaisesRegex(ValueError, "validate|topology"):
                    self.prepare_paper(pilot, candidate)
                self.assertFalse(self.run.exists())

    def test_paper_timing_warning_continues_through_validation_and_export(self):
        pilot, proof = self.pilot()
        optimization = proof["optimization_validation"]
        case_id = "external-ratio-50-static-callback-warm"
        # Reproduce the 117 incident's medians as a synthetic lifecycle fixture.
        medians = {"serial-reference": (18850942, 18854498), "performance": (16503402, 16489255)}
        for row in optimization["rows"]:
            if row["case_id"] == case_id and row["block"] == 0:
                wall, cpu = medians[row["phase"]]
                for observation in row["observations"]:
                    observation.update(wall_ns=wall, cpu_ns=cpu)
        optimization = optimization_validation(optimization["rows"], optimization["required_cells"])
        proof["optimization_validation"] = optimization
        dump(pilot / "derived/summary.json", proof)
        self.assertEqual(optimization["status"], "warning")
        self.assertEqual(optimization["result"], dict(comparisons=441, passed=441, failed=0, warned=1))
        log = io.StringIO()
        with patch("sys.stderr", log):
            self.prepare_paper(pilot, proof)
        warning = log.getvalue()
        self.assertEqual(warning.count("WARNING E03 pilot"), 2)
        for text in (case_id, "block=0", "kind=parallel", "metric=wall_ns", "metric=cpu_ns",
                     "12.453171%", "12.544715%", "exceeds 10%", "continuing"):
            self.assertIn(text, warning)
        _, _, selected, timeline = experiment.context(self.run)
        self.assertEqual(selected["warmup_transactions"], 16)
        self.assertEqual(selected["blocks"], 20)
        self.assertTrue(any(item["phase"] == "performance" for item in timeline))
        self.assertEqual(experiment.read(self.run / "config/optimization-pilot.json"), optimization)
        output = self.root / "warning-export.tar.gz"
        with patch.object(experiment, "collect", return_value={"matrix_complete": True}):
            experiment.export(self.run, output)
        with tarfile.open(output, "r:gz") as archive:
            frozen = json.load(archive.extractfile("run/config/optimization-pilot.json"))
        self.assertEqual(frozen, optimization)
        self.assertEqual(optimization_validation(frozen["rows"], frozen["required_cells"]), frozen)

    def test_paper_recomputes_optimization_proof_after_resealing(self):
        pilot, proof = self.pilot()
        self.prepare_paper(pilot, proof)
        evidence = experiment.read(self.run / "config/optimization-pilot.json")
        evidence["rows"][0]["observations"][0]["gas"] += 1
        dump(self.run / "config/optimization-pilot.json", evidence)
        meta = experiment.read(self.run / "run.json")
        meta["optimization_proof_sha256"] = workload.sha(self.run / "config/optimization-pilot.json")
        dump(self.run / "run.json", meta)
        with self.assertRaisesRegex(ValueError, "optimization proof"):
            experiment.context(self.run)

    def test_resealed_policy_cannot_drop_cells_or_relax_frozen_requirements(self):
        from domain_statistics import freeze_policy
        pilot, proof = self.pilot()
        self.prepare_paper(pilot, proof)
        original = experiment.read(self.run / "config/policy.json")
        mutations = [dict(cells=original["cells"][:-1]),
                     dict(relative_ci_limits={"p50": 1, "p95": 1}),
                     dict(split_drift_limits={"p50": 1, "p95": 1}),
                     dict(seed=original["seed"] + 1)]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                arguments = dict(pilot_id=original["pilot_id"], pilot_sha256=original["pilot_sha256"],
                                 cells=original["cells"], warmup_transactions=original["warmup_transactions"])
                arguments.update(mutation)
                dump(self.run / "config/policy.json", freeze_policy(**arguments))
                meta = experiment.read(self.run / "run.json")
                meta["policy_sha256"] = workload.sha(self.run / "config/policy.json")
                dump(self.run / "run.json", meta)
                with self.assertRaisesRegex(ValueError, "fixed statistical requirements"):
                    experiment.context(self.run)

    def test_valid_raw_still_requires_successful_execution_completion(self):
        case = next(c for c in workload.cases() if c["factor"] not in experiment.PERFORMANCE)
        self.prepare([case["id"]])
        meta, _, _, timeline = experiment.context(self.run)
        self.assertEqual(len(timeline), 1)
        item = timeline[0]
        sample = self.run / "raw/00000"
        request = experiment.request_for(self.bundle, experiment.read(self.bundle / "packages.json"),
                                         case, item, f'{meta["run_id"]}:0', recorded_bundle=meta["build_origin"])
        dump(sample / "request.json", request)
        clock = dict(loop_iterations=256, empty_brackets_ns=[1] * 32,
                     cpu_brackets_ns=[1] * 32, empty_loops_ns=[1] * 32)
        raw = dict(process_instance_id="123-999", sequence_id=request["sequence_id"],
                   timing_calibration=dict(before=clock, after=clock),
                   transactions=[dict(role="measure", service_start_ns=100, service_end_ns=200)])
        with gzip.open(sample / "sequence.json.gz", "wb") as stream:
            stream.write(experiment.encoded(raw))
        driver = str(self.bundle / "driver")
        (sample / "process.maps").write_text(f"10000-11000 r-xp 00000000 01:01 1 {driver}\n")
        dump(sample / "startup.json", dict(schema=experiment.domain_execution.ADDRESS_CONTROL["schema"],
            pid=123, driver=driver, start_ticks=1, personality=0x40000, load_bias=0x10000))
        dump(sample / "attempt.json", dict(item, index=0, cpu=0, returncode=0, status="valid",
            command=experiment.domain_execution.native_command(0, self.bundle, sample, meta["address_control"]),
            process_wall_ns=200, files={p.name: workload.sha(p) for p in sample.iterdir()}))
        proof = dict(observations=[dict(wall_ns=100, cpu_ns=50)], semantic_digests=["synthetic-state"])
        success = dict(completed_attempts=1, failures=[], cancelled=False)
        records = [None, dict(success, cancelled=True), dict(success, failures=["worker failed"]),
                   dict(success, completed_attempts=0), dict(success, completed_attempts=True), success]
        for record in records:
            with self.subTest(record=record):
                if record is not None:
                    dump(self.run / "execution.json", record)
                with patch.object(experiment.domain_oracle, "verify", return_value=proof), \
                     patch.object(experiment, "symbols_for", return_value=None), patch("domain_plot.report"):
                    result = experiment.collect(self.run)
                self.assertEqual(result["verified_sequences"], 1)
                expected = 0 if record == success and type(record["completed_attempts"]) is int else 1
                self.assertEqual(len(result["failures"]), expected)
                self.assertTrue(all(row["phase"] == "execution" for row in result["failures"]))

    def test_paper_aliases_do_not_expand_stopping_population_or_hide_missing_blocks(self):
        pilot, proof = self.pilot()
        self.prepare_paper(pilot, proof)
        with patch("domain_plot.report"):
            summary = experiment.collect(self.run)
        self.assertFalse(summary["matrix_complete"])
        self.assertEqual(summary["independent_performance_cells"], 98)
        self.assertEqual(len(summary["statistics"]), 126)
        self.assertEqual(summary["stopping"]["action"], "stop-diagnostic")
        self.assertEqual(len(summary["stopping"]["reasons"]), 98)
        for label, canonical in summary["performance_aliases"].items():
            self.assertEqual(summary["statistics"][label], summary["statistics"][canonical])
            self.assertEqual(len(summary["statistics"][label]["attempts"]), 20)

    def test_declared_subset_selects_frozen_metadata_package_and_keeps_original_request_path(self):
        case = next(case for case in workload.cases() if case["factor"] == "declaration" and case["declared"] == 4)
        packages = {"internal-group-8-declared-4":dict(path="artifacts/internal-group-8-declared-4.bpa", sha256="b" * 64)}
        item = dict(phase="correctness", probe="trace", warmup=0, samples=1)
        request = experiment.request_for(self.bundle, packages, case, item, "original:7", recorded_bundle="/original/build")
        self.assertEqual(request["bpa"], "/original/build/artifacts/internal-group-8-declared-4.bpa")
        self.assertEqual(request["kernel_sha256"], workload.sha(self.bundle / "kernel.elf"))
        self.assertEqual(request["sequence_id"], "original:7:1")

    def test_export_relocates_only_reference_not_original_raw(self):
        self.prepare()
        raw = self.run / "raw/00000/request.json"
        raw.parent.mkdir()
        raw.write_bytes(b'{"immutable":"/original/absolute/path"}')
        original = raw.read_bytes()
        output = self.root / "export.tar.gz"
        with patch.object(experiment, "collect", return_value={"matrix_complete": True}):
            experiment.export(self.run, output)
        with tarfile.open(output, "r:gz") as archive:
            names = archive.getnames()
            self.assertEqual(names.count("run/config/build-reference.json"), 1)
            reference = json.load(archive.extractfile("run/config/build-reference.json"))
            self.assertEqual(reference["path"], "../../build")
            self.assertEqual(archive.extractfile("run/raw/00000/request.json").read(), original)
            compile(archive.extractfile("verify.py").read(), "verify.py", "exec")
        self.assertEqual(raw.read_bytes(), original)
        self.assertNotEqual(experiment.read(self.run / "config/build-reference.json")["path"], "../../build")


if __name__ == "__main__":
    unittest.main()
