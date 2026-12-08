"""Behavioral tests use a tiny disposable checkout; never touch production code."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="txplane-experiment-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        # Published campaigns and retrieved archives are not inputs to these
        # dispatcher fixtures. Copying and committing them for every test makes
        # a protocol check slower than the native smoke it protects.
        shutil.copytree(ROOT, self.root / "experiments", ignore=shutil.ignore_patterns(
            ".venv", "__pycache__", "results", "test-result", "logs", "provenance", "target", "out", "publication",
            "g3-v4-20261102", "formal-acceptance.json", "formal-archive-lock.json"))
        self.exp = self.root / "experiments"
        repo = ROOT.parent
        for name in ("Cargo.lock", "rust-toolchain.toml", "vm/scripts/test_e2e_summary_policy.py", "vm/scripts/configuration_fixture.py", "vm/scripts/e2e-txplane-t1-t8.sh", "vm/scripts/e2e-txplane-t6-t8.sh", "vm/scripts/build-toolchain-preflight.sh"):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(repo / name, target)
        for name in ("txplane.toml", "scripts/configure.py", "scripts/txplane-build.py", "scripts/environment/load-build-env.sh",
                     "scripts/build-toolchains.json", "scripts/build_tools/native_build_policy.py", "common/txplane_abi/build.rs",
                     "common/txplane_abi/src/protocol/stable_v1/mod.rs"):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(repo / name, target)
        for package in ("txplane_config", "txplane_build_cache"):
            shutil.copytree(repo / "scripts" / package, self.root / "scripts" / package,
                            ignore=shutil.ignore_patterns("__pycache__"))
        self.command = [sys.executable, "-B", str(self.exp / "support/runner/main.py")]
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Runner Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "test fixture")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], capture_output=True, check=True).stdout

    def run_cli(self, *args, code=0):
        result = subprocess.run([*self.command, *args], cwd=self.root, text=True, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return result

    def runs(self):
        return sorted((self.exp / "results/E08/quick").glob("*/run.json"))

    def harness(self, *prefix, action="all", **kwargs):
        return self.run_cli(*prefix, action, "E08", "--case", "E08-HARNESS", **kwargs)

    def latest(self):
        return self.runs()[-1].parent

    def stage(self, action, run, code=0):
        return self.run_cli(action, "E08", "--run-id", run.name, code=code)

    def hashes(self, run):
        return {str(p.relative_to(run)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in (run / "raw").rglob("*") if p.is_file()}

    def test_discovery_and_dry_run_have_no_writes(self):
        before = self.git("status", "--porcelain")
        listing = self.run_cli("list").stdout
        for n in range(1, 9):
            self.assertIn(f"E{n:02}", listing)
        config = json.loads(self.run_cli("--dry-run", "all", "--until", "E04").stdout)
        self.assertTrue(config["configs"])
        self.assertEqual(before, self.git("status", "--porcelain"))
        self.assertFalse((self.exp / "results").exists())

    def test_fresh_full_plan_without_saved_results_or_g5_acceptance(self):
        from reviewer_recipes import TARGETS
        for name in ('results', 'test-result', 'publication'):
            self.assertFalse((self.exp / name).exists())
        entry = [str(self.exp / 'run.sh'), 'reproduce', '--full', '--dry-run']
        for selection in ([], ['--target', 'E07-G5']):
            with self.subTest(selection=selection):
                plan = json.loads(subprocess.check_output([*entry, *selection], cwd=self.root))
                expected = list(TARGETS) if not selection else ['E07-G5']
                self.assertEqual(plan['targets'], expected)
                self.assertEqual([row['target'] for row in plan['results']], expected)
        self.assertFalse((self.exp / 'results').exists())

    def test_prepare_records_environment_without_probing_disk_space(self):
        import main as runner

        with patch.multiple(runner, ROOT=self.root, EXP=self.exp, RESULTS=self.exp / "results"):
            experiment = next(e for e in runner.registries() if e["id"] == "E08")
            case = next(c for c in experiment["case_configs"] if c["id"] == "E08-HARNESS")
            config = runner.resolved(experiment, case, runner.profile_config("quick"))
            with patch("os.statvfs", side_effect=AssertionError("unexpected disk capacity probe")):
                run = runner.prepare(config, {}, "no-disk-probe")
            runner.integrity(run, readonly=True)
        environment = json.loads((run / "prepare.json").read_text())["environment"]
        self.assertIn("affinity", environment)
        self.assertNotIn("disk_free_bytes", environment)

    def test_e08_smoke_source_hashes_survive_checkout_under_target(self):
        import main as runner

        nested = self.root / "target/checkout"
        nested.mkdir(parents=True)
        self.exp.rename(nested / "experiments")
        for name in ("Cargo.lock", "rust-toolchain.toml"):
            shutil.copyfile(self.root / name, nested / name)
        prefix = "experiments/workloads/w-smoke-v1/"
        guest = nested / prefix / "guest.rs"
        generated = nested / prefix / "target/probe.bin"
        generated.parent.mkdir()
        generated.write_bytes(b"generated")
        notes = nested / "experiments/manifests/local-review.md"
        notes.write_text("review notes")
        with patch.multiple(runner, ROOT=nested, EXP=nested / "experiments"):
            experiment = next(e for e in runner.registries() if e["id"] == "E08")
            case = next(c for c in experiment["case_configs"] if c["id"] == "E08-A")
            inputs = runner.resolved(experiment, case, runner.profile_config("quick"))["input_sha256"]
        self.assertEqual(inputs[prefix + "guest.rs"], hashlib.sha256(guest.read_bytes()).hexdigest())
        self.assertIn(prefix + "modules/e01_root/src/lib.rs", inputs)
        self.assertNotIn(prefix + "target/probe.bin", inputs)
        self.assertIn("experiments/manifests/evidence.yaml", inputs)
        self.assertNotIn(notes.relative_to(nested).as_posix(), inputs)
        self.assertNotIn("experiments/manifests/README.md", inputs)

    def test_e07_real_cases_have_distinct_explicit_routes(self):
        listing = self.run_cli("list", "E07").stdout
        for case in ("E07-COST-CLEANUP", "E07-SHARE-IPC", "E07-SEMANTIC-PLACEMENT-SEC"):
            self.assertIn(case, listing)
        cleanup = json.loads(self.run_cli("--dry-run", "all", "E07",
            "--case", "E07-COST-CLEANUP").stdout)
        self.assertEqual(cleanup["case_id"], "E07-COST-CLEANUP")
        ipc = json.loads(self.run_cli("--dry-run", "all", "E07",
            "--case", "E07-SHARE-IPC").stdout)
        self.assertEqual(ipc["case_id"], "E07-SHARE-IPC")
        self.assertEqual({s["study"] for s in ipc["studies"]}, {"full-read", "write-locality"})
        retired = self.run_cli("--dry-run", "all", "E07", "--case", "E07-SHARE-IPC",
                               "--e07-g2-baseline-ref", "HEAD", code=2)
        self.assertIn("unrecognized arguments", retired.stderr)
        security = json.loads(self.run_cli("--dry-run", "all", "E07",
            "--case", "E07-SEMANTIC-PLACEMENT-SEC").stdout)
        self.assertEqual(security["case"], "E07-SEMANTIC-PLACEMENT-SEC")
        self.assertEqual(security["status"], "pilot")
        coin = json.loads(self.run_cli("--dry-run", "all", "E07",
            "--case", "E07-SEMANTIC-PLACEMENT-FUNC").stdout)
        self.assertEqual(coin["case"], "E07-SEMANTIC-PLACEMENT-FUNC")
        self.assertEqual(set(coin["routes"]), {"A", "B", "C"})
        for action in ("run", "verify", "plot"):
            self.assertIn("specify --case", self.run_cli(action, "E07", code=2).stderr)
        for target in ('E07','all'):
            retired = self.run_cli('--dry-run','all',target,'--case','E07-COST-CLEANUP',
                                   '--e07-baseline-ref','HEAD',code=2)
            self.assertIn('unrecognized arguments', retired.stderr)
        aggregate = json.loads(self.run_cli("--dry-run", "all", "all").stdout)
        self.assertIn("E07-G1", aggregate["targets"])
        self.assertFalse((self.exp / "results").exists())

    def test_perf_workloads_and_loop_diagnostics_remain_discoverable_together(self):
        listing = self.run_cli("list", "E06").stdout
        for name in ("E06-STAGES", "E06-MATRIX", "E06-SENSITIVE", "E06-APPLICATION", "E06-LOOP-COST"):
            self.assertIn(name, listing)
        preview = json.loads(self.run_cli("--dry-run", "--profile", "perf", "all", "E06",
                                          "--case", "E06-APPLICATION").stdout)
        self.assertEqual(len(preview["configs"][0]["workload_plan"]["cells"]), 15)
        loop = json.loads(self.run_cli("--dry-run", "--profile", "debug", "all", "E06",
                                       "--case", "E06-LOOP-COST", "--loop-workload", "object-bulk").stdout)
        self.assertEqual(loop["configs"][0]["loop_workload"], "object-bulk")
        self.assertFalse((self.exp / "results").exists())

    def test_engineering_acceptance_selector_is_explicit_and_scoped(self):
        self.run_cli("--dry-run", "accept", "E06", "--case", "E06-STAGES",
                     "--e06-admission-level", "engineering", "--e06-campaign", "campaign.json")
        self.run_cli("--dry-run", "all", "E09", "--e06-campaign", "campaign.json", code=2)
        for target in ("E02", "E03", "E08", "E09"):
            self.run_cli("--dry-run", "all", target, "--e06-admission-level", "engineering", code=2)
        self.run_cli("--dry-run", "all", "E06", "--case", "E06-STAGES",
                     "--e06-admission-level", "engineering", code=2)
        self.assertFalse((self.exp / "results").exists())

    def test_loop_options_cannot_be_silently_ignored_by_other_dispatchers(self):
        for target in ("E02", "E03"):
            failure = self.run_cli("--dry-run", "all", target, "--loop-workload", "object-bulk", code=2)
            self.assertIn("E06-LOOP-COST", failure.stderr)
        self.assertFalse((self.exp / "results").exists())

    def test_t6_pilot_preview_and_invalid_selectors(self):
        args = ("--dry-run", "--profile", "perf", "all", "E03", "--case", "E03-DOMAIN")
        preview = json.loads(self.run_cli(*args, "--t6-cell", "d2-partial-c1-b4").stdout)
        selected = preview["configs"][0]["workload_plan"]
        self.assertEqual(selected["coverage"], {"cells": 2, "independent_sequences": 14, "measured_transactions": 280})
        self.run_cli(*args, "--t6-cell", "d1-separate-c1-b4", code=2)
        self.run_cli(*args, "--t6-cell", "typo", code=2)
        self.run_cli(*args, "--t6-cell", "d2-partial-c1-b4", "--t6-pilot-run", "unused", code=2)
        self.run_cli("--dry-run", "all", "E08", "--t6-cell", "d2-partial-c1-b4", code=2)
        self.run_cli("verify", "E03", "--t6-pilot-run", "unused", code=2)
        # E01's new batch selector must not bypass the OPT-004 build gates.
        self.run_cli("run", "E03", "--case", "E03-DOMAIN", "--batch-id", "unused", code=2)
        self.run_cli("run", "E06", "--case", "E06-STAGES", "--stage-build", "unused",
                     "--batch-id", "unused", code=2)
        self.assertFalse((self.exp / "results").exists())

    def test_planned_and_paper_cannot_pass(self):
        self.run_cli("run", "E01", code=2)
        self.run_cli("--profile", "paper", "all", "--run-id", "fixture", code=2)
        self.assertFalse(self.runs())

    def test_t6_perf_preview_and_execution_boundary(self):
        before = self.git("status", "--porcelain")
        preview = json.loads(self.run_cli("--dry-run", "--profile", "perf", "all", "E03", "--t6-build", "unused").stdout)
        plan = preview["configs"][0]["workload_plan"]
        self.assertEqual(plan["coverage"], {"cells": 16, "independent_sequences": 112,
                                           "measured_transactions": 2240})
        self.assertEqual(plan["execution"]["status"], "NOT_RUN")
        self.run_cli("--profile", "perf", "all", "E03", code=2)
        self.assertFalse((self.exp / "results").exists())
        self.assertEqual(before, self.git("status", "--porcelain"))

    def test_domain_ready_label_cannot_bypass_capabilities(self):
        path = self.exp / "e03-domain-tradeoff/cases/domain/case.toml"
        content = path.read_text().replace('status = "conditional"', 'status = "ready"')
        content = content.replace('command = []', 'command = ["python3", "not-a-driver"]')
        path.write_text(content)
        failure = self.run_cli("--profile", "perf", "all", "E03", code=2)
        self.assertIn("--domain-build sealed bundle is required", failure.stderr)
        self.assertFalse((self.exp / "results").exists())

    def test_domain_preview_keeps_all_required_cases_and_paper_is_gated(self):
        preview = json.loads(self.run_cli("--dry-run", "--profile", "quick", "all", "E03", "--run-id", "fixture").stdout)
        self.assertEqual(preview["workload_id"], "W-DOMAIN-TRADEOFF")
        self.assertEqual(len(preview["cases"]), 193)
        self.assertEqual(sum(c["kind"] == "material" for c in preview["cases"]), 8)
        self.assertEqual({c["variant"] for c in preview["cases"]}, {"separate", "group", "static"})
        self.run_cli("--profile", "paper", "all", "E03", "--run-id", "fixture", code=2)
        self.assertFalse((self.exp / "results").exists())

    def test_normal_matrix_preview_and_execution_boundary(self):
        before = self.git("status", "--porcelain")
        preview = json.loads(self.run_cli("--dry-run", "--profile", "perf", "all", "E06", "--case", "E06-MATRIX").stdout)
        plan = preview["configs"][0]["workload_plan"]
        self.assertEqual(plan["coverage"]["cells"], 17)
        self.assertEqual(plan["coverage"]["measured_transactions"], 1449)
        self.run_cli("--profile", "perf", "all", "E06", "--case", "E06-MATRIX", code=2)
        self.assertEqual(before, self.git("status", "--porcelain"))
        path = self.exp / "e06-cost-breakdown/cases/matrix/case.toml"
        path.write_text(path.read_text().replace('status = "conditional"', 'status = "ready"')
                        .replace('command = []', 'command = ["python3", "not-a-driver"]'))
        result = self.run_cli("--profile", "perf", "all", "E06", "--case", "E06-MATRIX", code=2)
        self.assertIn("--workload-build", result.stderr)
        self.assertFalse((self.exp / "results").exists())

    def test_sensitive_preview_and_ready_label_boundary(self):
        preview = json.loads(self.run_cli("--dry-run", "--profile", "perf", "all", "E06", "--case", "E06-SENSITIVE").stdout)
        self.assertEqual(preview["configs"][0]["workload_plan"]["coverage"]["cells"], 66)
        path = self.exp / "e06-cost-breakdown/cases/sensitive/case.toml"
        path.write_text(path.read_text().replace('status = "conditional"', 'status = "ready"')
                        .replace('command = []', 'command = ["python3", "not-a-driver"]'))
        result = self.run_cli("--profile", "perf", "all", "E06", "--case", "E06-SENSITIVE", code=2)
        self.assertIn("--workload-build", result.stderr)
        self.assertFalse((self.exp / "results").exists())

    def test_two_quick_cases_complete_with_honest_status(self):
        for case in ("E08-HARNESS", "E08-SUMMARY-POLICY"):
            self.run_cli("all", "E08", "--case", case)
        self.assertEqual(len(self.runs()), 2)
        for saved in self.runs():
            metadata = json.loads(saved.read_text())
            state = json.loads((saved.parent / "status.json").read_text())
            self.assertEqual(state["state"], "verified")
            self.assertFalse(metadata["science_pass"])
            self.assertFalse(metadata["paper_candidate"])
            self.assertEqual(metadata["run_kind"], "fixture-only")
            self.assertTrue((saved.parent / "tables/gate.tsv").exists())

    def test_real_loop_requires_explicit_artifact_identity(self):
        result = self.run_cli("--profile", "debug", "all", "E08", "--case", "E08-LOOP-PAIR", code=2)
        self.assertIn("--loop-artifacts", result.stderr)
        self.assertFalse(list((self.exp / "results/E08/debug").glob("*/run.json")))

    def test_loop_artifacts_cannot_change_another_case(self):
        result = self.run_cli("all", "E08", "--case", "E08-HARNESS", "--loop-artifacts", "missing.json", code=2)
        self.assertIn("E08-LOOP-PAIR", result.stderr)

    def test_e06_loop_cost_is_explicit_debug_only_with_frozen_workload(self):
        result = self.run_cli("--profile", "debug", "all", "E06", "--case", "E06-LOOP-COST", code=2)
        self.assertIn("--loop-artifacts", result.stderr)
        self.run_cli("all", "E06", "--case", "E06-LOOP-COST", code=2)
        result = self.run_cli("--profile", "debug", "--dry-run", "all", "E06",
                              "--case", "E06-LOOP-COST", "--loop-workload", "reentry-32")
        config = json.loads(result.stdout)["configs"][0]
        self.assertEqual(config["case"]["command"][1], "experiments/support/runner/loop_cost.py")
        self.assertEqual(config["case"]["oracle_command"][1], "experiments/support/runner/loop_cost_verify.py")
        self.assertEqual(config["case"]["command"][-1], "experiments/workloads/opt003-reentry-32.json")
        self.assertIs(config["loop_measurement"]["semantic_probe"], False)
        self.assertEqual(config["loop_measurement"]["pairs"], 7)
        self.run_cli("--profile", "debug", "all", "E06", "--case", "E06-STAGES",
                     "--loop-artifacts", "missing.json", code=2)

    def test_loop_workloads_have_distinct_frozen_configurations(self):
        identities = []
        for workload, suffix in (("steady", "fib-diagnostic"), ("redeploy", "fib-redeploy"),
                                 ("oog", "fib-oog"), ("cross-domain", "cross-domain"),
                                 ("reentry", "reentry"), ("reentry-32", "reentry-32"),
                                 ("fib-32", "fib-32"), ("loop-mix", "loop-mix"),
                                 ("object-effects", "object-effects"),
                                 ("object-effects-security", "object-effects-security"), ("object-bulk", "object-bulk")):
            result = self.run_cli("--profile", "debug", "--dry-run", "all", "E08",
                                  "--case", "E08-LOOP-PAIR", "--loop-workload", workload)
            config = json.loads(result.stdout)["configs"][0]
            path = f"experiments/workloads/opt003-{suffix}.json"
            self.assertEqual(config["loop_workload"], workload)
            self.assertEqual(config["case"]["command"][-1], path)
            self.assertEqual(config["case"]["oracle_command"][-1], path)
            self.assertEqual(config["input_sha256"][path], hashlib.sha256((self.root / path).read_bytes()).hexdigest())
            identities.append(json.dumps(config, sort_keys=True))
        self.assertEqual(len(set(identities)), 11)
        self.run_cli("all", "E08", "--case", "E08-HARNESS", "--loop-workload", "oog", code=2)

    def test_separate_stages_and_unverified_plot(self):
        self.harness(action="run")
        run = self.latest()
        self.stage("plot", run, code=2)
        self.stage("collect", run)
        self.stage("verify", run)
        self.stage("plot", run)

    def test_duplicate_id_refused_and_overwrite_appends(self):
        self.run_cli("all", "E08", "--case", "E08-HARNESS", "--run-id", "fixed")
        before = self.hashes(self.latest())
        self.run_cli("all", "E08", "--case", "E08-HARNESS", "--run-id", "fixed", code=2)
        self.harness("--overwrite")
        self.assertEqual(len(self.runs()), 2)
        self.assertEqual(before, self.hashes(self.exp / "results/E08/quick/fixed"))

    def test_skip_requires_verified_matching_checksums(self):
        self.harness()
        run = self.latest()
        original = self.hashes(run)
        self.harness("--skip-existing")
        self.assertEqual(len(self.runs()), 1)
        self.assertEqual(original, self.hashes(run))
        next((run / "raw").glob("*/result.json")).write_text("{}")
        self.harness("--skip-existing", code=2)
        self.assertEqual(len(self.runs()), 1)

    def test_tamper_raw_or_frozen_input_rejected(self):
        self.harness()
        run = self.latest()
        golden = run / "config/inputs/experiments/e08-consistency/expected/harness.json"
        golden.write_text("{}")
        self.stage("verify", run, code=2)
        self.assertEqual(json.loads((run / "status.json").read_text())["state"], "infrastructure-fail")
        self.stage("plot", run, code=2)

    def test_tamper_derived_rejected(self):
        self.harness()
        run = self.latest()
        (run / "derived/samples.json").write_text("{}")
        self.stage("plot", run, code=2)

    def test_rebuild_derived_and_tables_from_frozen_raw(self):
        self.harness()
        run = self.latest()
        original, table = self.hashes(run), (run / "tables/gate.tsv").read_bytes()
        shutil.rmtree(run / "derived")
        shutil.rmtree(run / "tables")
        (run / "tables").mkdir()
        self.stage("collect", run)
        self.stage("verify", run)
        self.stage("plot", run)
        self.assertEqual(original, self.hashes(run))
        self.assertEqual(table, (run / "tables/gate.tsv").read_bytes())

    def test_semantic_failure_preserved_and_not_resumed(self):
        golden = self.exp / "e08-consistency/expected/harness.json"
        value = json.loads(golden.read_text())
        value["restored_pages"] = []
        golden.write_text(json.dumps(value))
        self.harness(code=1)
        run = self.latest()
        self.assertEqual(json.loads((run / "status.json").read_text())["state"], "semantic-fail")
        self.assertTrue(self.hashes(run))
        self.harness("--resume", code=2)

    def test_infrastructure_failure_retained(self):
        fixture = self.exp / "support/runner/fixture.py"
        fixture.write_text("raise SystemExit(42)\n")
        self.harness(code=1)
        run = self.latest()
        self.assertEqual(json.loads((run / "status.json").read_text())["state"], "infrastructure-fail")
        self.stage("collect", run)
        self.stage("verify", run, code=1)
        self.assertTrue(self.hashes(run))

    def test_prepare_then_resume(self):
        self.harness(action="prepare")
        run = self.latest()
        self.harness("--resume")
        self.assertEqual(len(self.runs()), 1)
        self.assertEqual(json.loads((run / "status.json").read_text())["state"], "verified")

    def test_resume_changed_source_rejected(self):
        self.harness(action="prepare")
        fixture = self.exp / "support/runner/fixture.py"
        fixture.write_text(fixture.read_text() + "\n# changed\n")
        self.harness("--resume", code=2)

    def test_interruption_retains_attempt_and_resume_finishes(self):
        fixture = self.exp / "support/runner/fixture.py"
        fixture.write_text("import os, time\nfrom pathlib import Path\n"
                           "(Path(os.environ['TXPLANE_SAMPLE_DIR']) / 'started').write_text('ready')\n"
                           "if len(list((Path(os.environ['TXPLANE_RUN_DIR']) / 'raw').iterdir())) == 1: time.sleep(30)\n" + fixture.read_text())
        proc = subprocess.Popen([*self.command, "all", "E08", "--case", "E08-HARNESS"], cwd=self.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                # The parent opens stdout before spawning. Wait for the child
                # itself so this test interrupts execution, not launch setup.
                if list((self.exp / "results").glob("E08/quick/*/raw/*/started")):
                    break
                time.sleep(0.02)
            else:
                self.fail("fixture never started")
            proc.send_signal(signal.SIGTERM)
            proc.communicate(timeout=8)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        run = self.latest()
        self.assertEqual(json.loads((run / "status.json").read_text())["state"], "interrupted")
        original = self.hashes(run)
        self.harness("--resume")
        self.assertEqual(json.loads((run / "status.json").read_text())["state"], "verified")
        self.assertTrue(original.items() <= self.hashes(run).items())
        self.assertEqual(len(list((run / "raw").glob("*/attempt.json"))), 2)

    def test_adapter_cannot_reseal_previous_evidence(self):
        fixture = self.exp / "support/runner/fixture.py"
        fixture.write_text(fixture.read_text() + "\n(Path(os.environ['TXPLANE_RUN_DIR']) / 'run.json').write_text('{}')\n")
        self.harness(code=2)
        self.assertEqual(json.loads((self.latest() / "status.json").read_text())["state"], "infrastructure-fail")

    def test_path_traversal_and_invalid_cli_rejected(self):
        self.run_cli("verify", "E08", "--run-id", "../../outside", code=2)
        self.run_cli("run", "E99", code=2)
        self.run_cli("--overwrite", "run", "E08", "--run-id", "fixed", code=2)
        self.assertFalse(self.runs())

    def test_non_object_oracle_is_infrastructure_failure(self):
        (self.exp / "support/runner/fixture_oracle.py").write_text("print('[]')\n")
        self.harness(code=1)
        run = self.latest()
        self.assertEqual(json.loads((run / "status.json").read_text())["state"], "infrastructure-fail")
        self.assertIn("JSON object", (run / "derived/verification.json").read_text())

    def test_same_id_different_profiles_have_independent_indices(self):
        self.run_cli("all", "E08", "--case", "E08-HARNESS", "--run-id", "shared")
        index = self.exp / "provenance/E08/quick/shared.json"
        original = index.read_bytes()
        self.run_cli("--profile", "debug", "all", "E08", "--case", "E08-HARNESS", "--run-id", "shared")
        self.assertEqual(original, index.read_bytes())
        self.assertTrue((self.exp / "provenance/E08/debug/shared.json").exists())
        self.assertTrue((self.exp / "results/tables/E08/quick/shared.json").exists())
        self.assertTrue((self.exp / "results/tables/E08/debug/shared.json").exists())


if __name__ == "__main__":
    unittest.main()
