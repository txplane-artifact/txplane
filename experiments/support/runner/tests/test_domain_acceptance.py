"""Negative proof admission tests; synthetic logs never count as product runs."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from copy import deepcopy

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from domain_acceptance import (check_tests, check_test_command, check_strict,
                               check_replay, check_export, check_matrix_profile, completion, optional, COMPONENTS, STAGES)
import domain_acceptance as acceptance
from t6_scan import encoded, sha, read

ROOT = Path(__file__).resolve().parents[4]
CHECKER = ROOT / "vm/scripts/e2e-txplane-stable-v1.sh"
RUST = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 10 filtered out\n"
PYTHON = "Ran 2 tests in 0.01s\n\nOK\n"


def strict_fixture(root):
    def summary(scope, **extra):
        return "TXPLANE_E2E_SUMMARY " + " ".join(f"{k}={v}" for k,v in
            dict(scope=scope,mode="run",status="PASS",**extra).items()) + "\n"
    (root/"summary.txt").write_text(summary("stable-v1-t1-t10",suite_id=7,source_strict=1,candidate=1,suite_frozen=0,stages_fail=0))
    (root/"timings.tsv").write_text("stage\tseconds\texit\n"+"".join(f"{s}\t1\t0\n" for s in STAGES))
    for name in ["source-changes.txt"]+[f"source-after-{s}.txt" for s in STAGES]:
        (root/name).write_text("")
    (root/"provenance.txt").write_text("source_strict=1\nsuite_id=7\nrelease_state=candidate\nsource_commit="+"a"*40+"\n")
    (root/"t1-t8.log").write_text(summary("t1-t5",product_fail=0,infra_fail=0,fallback=0)
        +summary("t6-t8-final-acceptance",product_fail=0,infra_fail=0,coverage_missing=0,fallback=0)
        +summary("t1-t8",stages_fail=0,stages_pass=2))
    (root/"components.log").write_text(summary("stable-v1-components",failed=0,checks_pass=14))
    (root/"t9.log").write_text(summary("t9-final-acceptance",performance_rc=0,acceptance_rc=0,source_dirty=0)
        +"TXPLANE_T9_ACCEPTANCE_SUMMARY mode=full performance=PASS overall=PASS pass=45 fail=0 blocked=0 not_run=0\n"
        +"TXPLANE_T9_INVARIANT_SUMMARY pass=10 fail=0 blocked=0 not_run=0 partial=0\n")
    (root/"t10.log").write_text(summary("t10-final-acceptance",suite_id=7,source_strict=1,
                                        product_fail=0,infra_fail=0,coverage_missing=0,fallback=0))
    for name in COMPONENTS:
        (root/f"component-{name}.log").write_text(PYTHON*4 if name=="gate-oracles" else RUST)


def acceptance_fixture(root, *, checkpoint=None, legacy=False):
    """Sealed admission fixture; never counts as real execution evidence."""
    import domain_workloads as workload
    from domain_experiment import CHECKPOINT_SCHEMA, checkpoint_prefix, schedule
    run, bundle = root / "run", root / "build"
    for path in (run / "config", run / "validation/strict", run / "validation/tests", bundle):
        path.mkdir(parents=True)
    def dump(path, value):
        path.write_bytes(encoded(value))
    profile = "paper" if checkpoint else "quick"
    plan = workload.plan(profile, sampling_revision=1)
    if checkpoint:
        plan["blocks"] = 40
    timeline = schedule(plan)
    dump(run / "config/plan.json", plan)
    dump(run / "config/schedule.json", timeline)
    dump(bundle / "build.json", dict(recipe="domain-stable-v1-release-v1" if legacy else "domain-out-of-tree-v2"))
    source = {acceptance.CHECKER: acceptance._hash(CHECKER)}
    dump(bundle / "source-files.json", source)
    meta = dict(run_id="synthetic-admission", profile=profile, full_matrix=True,
                build_sha256=acceptance._hash(bundle / "build.json"),
                plan_sha256=acceptance._hash(run / "config/plan.json"),
                schedule_sha256=acceptance._hash(run / "config/schedule.json"))
    count = len(timeline)
    if checkpoint:
        meta["checkpoint_protocol"] = CHECKPOINT_SCHEMA
        dump(run / "config/policy.json", dict(block_checkpoints=[20, 40]))
        meta["policy_sha256"] = acceptance._hash(run / "config/policy.json")
        (run / "checkpoints").mkdir()
        hashes = {}
        for point in [n for n in (20, 40) if n <= checkpoint]:
            _, prefix = checkpoint_prefix(plan, timeline, point)
            state = dict(schema=CHECKPOINT_SCHEMA, completed_attempts=len(prefix), failures=[], cancelled=False,
                         completed_blocks=point, maximum_blocks=40)
            dump(run / "checkpoints" / f"{point}-execution.json", state)
            decision = dict(action="stop-valid") if point == checkpoint else dict(action="extend-fixed-batch", next_checkpoint=40)
            record = dict(schema=CHECKPOINT_SCHEMA, blocks=point, maximum_blocks=40, completed_attempts=len(prefix),
                          policy_sha256=meta["policy_sha256"], schedule_sha256=sha(encoded(timeline)),
                          prefix_schedule_sha256=sha(encoded(prefix)), decision=decision)
            path = run / "checkpoints" / f"{point}.json"
            dump(path, record)
            hashes[str(point)] = acceptance._hash(path)
        dump(run / "execution.json", dict(state, checkpoint_records=hashes))
        count = state["completed_attempts"]
    elif not legacy:
        dump(run / "execution.json", dict(completed_attempts=count, failures=[], cancelled=False))
    dump(run / "run.json", meta)
    validation = run / "validation"
    strict_fixture(validation / "strict")
    (validation / "strict-checker.sh").write_bytes(CHECKER.read_bytes())
    source_hash = acceptance._hash(bundle / "source-files.json")
    dump(validation / "source-proof.json", dict(source_files=source, source_files_sha256=source_hash,
         validation_commit="a" * 40))
    tests = {}
    for kind in sorted(acceptance.LEGACY_TEST_KINDS if legacy else acceptance.TEST_KINDS):
        if kind in ("runner", "e02"):
            directory = "experiments/support/runner/tests" if kind == "runner" else "experiments/e02-authorization/tests"
            argv = ["python3", "-B", "-m", "unittest", "discover", "-s", directory]
            log = PYTHON
        else:
            selectors = dict(protocol="workloads::protocol", domain="workloads::domain_sequence::tests",
                             allocator="observed_allocator_highwater_counts_owned_extents_and_resets")
            argv = ["cargo", "test", "-p", "riscv32_vm" if kind == "allocator" else "txplane-chain",
                    "--features", "workload-measurement", "--lib", selectors[kind]]
            log = RUST
        (validation / "tests" / f"{kind}.log").write_text(log)
        tests[kind] = dict(argv=argv, returncode=0, counts=check_tests(log, kind), source_files_sha256=source_hash)
    replay = dict(matrix_complete=True, engineering_complete=False, verified_cases=len(plan["cases"]),
                  verified_sequences=count, failures=[])
    (validation / "replay.log").write_text(json.dumps(replay) + "\n")
    record = dict(schema=acceptance.LEGACY_SCHEMA if legacy else acceptance.SCHEMA,
                  run_id=meta["run_id"], run_sha256=acceptance._hash(run / "run.json"), build_sha256=meta["build_sha256"],
                  source_files_sha256=source_hash, expected_cases=len(plan["cases"]), expected_sequences=count,
                  tests=tests, replay=dict(returncode=0, result=replay, scope="synthetic fixture"),
                  files=acceptance._inventory(validation))
    if not legacy:
        record["execution_files"] = acceptance.execution_files(run)
    dump(validation / "record.json", record)
    return run, bundle


def completion_fixture():
    plan = dict(profile="paper", cases=[dict(id=name, factor="deployment") for name in ("cold", "warm")],
                performance_aliases=dict(cold="cold", warm="warm", reused_cold="cold"),
                blocks=20, measured_transactions=500)
    contract = dict(science_gate=["C2", "H0", "H1", "H5", "H6-S"])
    summary = dict(profile="paper", matrix_complete=True, engineering_complete=True,
                   stopping=dict(action="stop-valid"),
                   statistics={name:dict(status="qualified", n=10000, independent_clusters=20,
                       samples_per_cluster=[500] * 20, source_run_ids=["paper-fixture"]) for name in ("cold", "warm")},
                   timing_calibration={name + "::performance::off":dict(service=dict(status="resolved"),
                       process_cpu=dict(status="resolved")) for name in ("cold", "warm")},
                   probe_calibration={name:dict(status="valid", semantic_equivalence=dict(status="PASS"))
                                      for name in ("cold", "warm")})
    return summary, contract, plan


class DomainSourceAcceptanceTests(unittest.TestCase):
    """Use real Git provenance; no synthetic receipt is product evidence."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.source = self.base / "source"
        self.bundle = self.base / "bundle"
        self.source.mkdir()

    def fixture(self, *, link=True, modern=True):
        from build_storage import record_source, source_identity
        for name in ("entry.rs", "same.rs"):
            (self.source / name).write_text("fn main() {}\n")
        if link:
            (self.source / "selected.rs").symlink_to("entry.rs")
        for args in (("init", "-q"), ("add", "--all"),
                     ("-c", "user.name=E03 source test", "-c", "user.email=test@invalid",
                      "commit", "-qm", "fixture")):
            subprocess.run(["git", "-C", str(self.source), *args], check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if modern:
            self.provenance = record_source(self.source, self.bundle)
        else:
            self.bundle.mkdir()
        files = source_identity(self.source)
        (self.bundle / "source-files.json").write_bytes(encoded(files))
        commit = subprocess.check_output(["git", "-C", str(self.source), "rev-parse", "HEAD"], text=True).strip()
        (self.bundle / "build.json").write_bytes(encoded(dict(source_commit=commit)))
        return commit

    def test_current_provenance_accepts_exact_internal_source_links(self):
        commit = self.fixture()
        proof = acceptance.check_source(self.source, self.bundle)
        self.assertEqual(proof["validation_commit"], commit)
        self.assertEqual(proof["source_files"], self.provenance["files"])
        self.assertEqual(self.provenance["layout"]["selected.rs"], dict(mode="120000", target="entry.rs"))

    def test_current_provenance_rejects_same_bytes_with_changed_link_target(self):
        self.fixture()
        link = self.source / "selected.rs"
        link.unlink()
        link.symlink_to("same.rs")
        with self.assertRaisesRegex(ValueError, "source modes/links differ"):
            acceptance.check_source(self.source, self.bundle)

    def test_current_provenance_rejects_materialized_link_and_executable_mode_change(self):
        self.fixture()
        link = self.source / "selected.rs"
        data = link.read_bytes()
        link.unlink()
        link.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "source modes/links differ"):
            acceptance.check_source(self.source, self.bundle)
        link.unlink()
        link.symlink_to("entry.rs")
        (self.source / "entry.rs").chmod(0o755)
        with self.assertRaisesRegex(ValueError, "source modes/links differ"):
            acceptance.check_source(self.source, self.bundle)

    def test_current_provenance_rejects_external_and_dangling_links(self):
        self.fixture()
        external = self.base / "external.rs"
        external.write_bytes((self.source / "entry.rs").read_bytes())
        link = self.source / "selected.rs"
        link.unlink()
        link.symlink_to(external)
        with self.assertRaisesRegex(ValueError, "external source symlink"):
            acceptance.check_source(self.source, self.bundle)
        link.unlink()
        link.symlink_to("missing.rs")
        with self.assertRaisesRegex(ValueError, "must name an existing file"):
            acceptance.check_source(self.source, self.bundle)

    def test_current_provenance_rejects_changed_source_bytes_and_extra_files(self):
        self.fixture()
        path = self.source / "entry.rs"
        before = path.read_bytes()
        path.write_bytes(before + b"// changed\n")
        with self.assertRaisesRegex(ValueError, "source differs"):
            acceptance.check_source(self.source, self.bundle)
        path.write_bytes(before)
        (self.source / "extra.rs").write_bytes(before)
        with self.assertRaisesRegex(ValueError, "source differs"):
            acceptance.check_source(self.source, self.bundle)

    def test_current_provenance_must_bind_the_same_source_inventory(self):
        self.fixture()
        record = read(self.bundle / "source.json")
        record["files"]["same.rs"] = "0" * 64
        (self.bundle / "source.json").write_bytes(encoded(record))
        with self.assertRaisesRegex(ValueError, "source provenance differs"):
            acceptance.check_source(self.source, self.bundle)

    def test_legacy_source_without_layout_still_rejects_links(self):
        self.fixture(modern=False)
        with self.assertRaisesRegex(ValueError, "validation source contains symlinks"):
            acceptance.check_source(self.source, self.bundle)

    def test_legacy_regular_source_remains_accepted(self):
        commit = self.fixture(link=False, modern=False)
        self.assertEqual(acceptance.check_source(self.source, self.bundle)["validation_commit"], commit)


class DomainAcceptanceTests(unittest.TestCase):
    def test_current_primary_pairs_allow_crossing_zero_and_require_every_declared_block(self):
        from domain_experiment import run_plan, paper_decision
        from domain_workloads import comparison_pairs
        plan, _ = run_plan("paper")
        pairs = list(comparison_pairs(plan))
        self.assertTrue(pairs)
        record = dict(status="paired-ci-available", independent_pairs=20,
                      pairs=[dict(block_id=i) for i in range(20)], delta=dict(estimate=-1, ci95=[-3, 2]))
        comparisons = {left + "::" + right: {"wall_ns": record} for left, right in pairs}
        probe = dict(status="valid", semantic_equivalence=dict(status="PASS"))
        summary = dict(stopping=dict(action="stop-valid"), matrix_complete=True, failures=[],
                       probe_calibration={c["id"]: probe for c in plan["cases"] if c["factor"] == "deployment"},
                       paired_comparisons=comparisons)
        self.assertEqual(paper_decision(plan, summary)["action"], "stop-valid")
        key = next(iter(comparisons))
        for change in ({"independent_pairs": 19}, {"pairs": record["pairs"][:-1]},
                       {"delta": dict(estimate=0, ci95=[0, float("nan")])}):
            comparisons[key] = {"wall_ns": record | change}
            self.assertEqual(paper_decision(plan, summary)["action"], "stop-diagnostic")
        del comparisons[key]
        self.assertFalse(acceptance.complete_pairs(summary, plan))

    def test_v2_admits_complete_twenty_block_prefix_and_full_forty(self):
        for checkpoint, count in ((None, 453), (20, 2999), (40, 5679)):
            with self.subTest(checkpoint=checkpoint), tempfile.TemporaryDirectory() as temporary:
                run, bundle = acceptance_fixture(Path(temporary), checkpoint=checkpoint)
                self.assertEqual(acceptance.execution_coverage(run)[0], count)
                self.assertTrue(optional(run, bundle)["engineering_complete"])

    def test_v1_record_remains_readable_without_new_terminal_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            run, bundle = acceptance_fixture(Path(temporary), legacy=True)
            self.assertFalse((run / "execution.json").exists())
            self.assertNotIn("execution_files", read(run / "validation/record.json"))
            self.assertTrue(optional(run, bundle)["engineering_complete"])

    def test_v2_binds_execution_and_checkpoint_bytes_and_complete_coverage(self):
        for change in ("decision-bytes", "state-count", "execution-bytes", "missing-decision", "unplanned-decision"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                run, bundle = acceptance_fixture(Path(temporary), checkpoint=20)
                if change in ("decision-bytes", "execution-bytes"):
                    path = run / ("checkpoints/20.json" if change == "decision-bytes" else "execution.json")
                    path.write_bytes(path.read_bytes() + b"\n")
                elif change == "state-count":
                    path = run / "checkpoints/20-execution.json"
                    path.write_bytes(encoded(read(path) | dict(completed_attempts=2998)))
                elif change == "missing-decision":
                    (run / "checkpoints/20.json").unlink()
                else:
                    (run / "checkpoints/40.json").write_text("{}")
                with self.assertRaises(ValueError):
                    optional(run, bundle)

    def test_v2_rejects_continuing_after_terminal_earlier_checkpoint(self):
        with tempfile.TemporaryDirectory() as temporary:
            run, bundle = acceptance_fixture(Path(temporary), checkpoint=40)
            path = run / "checkpoints/20.json"
            path.write_bytes(encoded(read(path) | dict(decision=dict(action="stop-valid"))))
            execution = read(run / "execution.json")
            execution["checkpoint_records"]["20"] = acceptance._hash(path)
            (run / "execution.json").write_bytes(encoded(execution))
            record_path = run / "validation/record.json"
            record_path.write_bytes(encoded(read(record_path) | dict(execution_files=acceptance.execution_files(run))))
            with self.assertRaisesRegex(ValueError, "terminal prefix"):
                optional(run, bundle)

    def test_verify_cli_recollects_raw_and_rejects_other_bundle(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); run, bundle = root / "run", root / "build"
            argv = ["verify", "--run", str(run), "--bundle", str(bundle)]
            with patch("domain_experiment.context", return_value=({}, bundle, {}, [])), \
                    patch("domain_experiment.collect", side_effect=ValueError("raw checksum changed")) as collect:
                with self.assertRaisesRegex(ValueError, "raw checksum changed"):
                    acceptance.main(argv)
                collect.assert_called_once_with(run)
                collect.reset_mock()
                with self.assertRaisesRegex(ValueError, "differs from the run reference"):
                    acceptance.main(argv[:-1] + [str(root / "other-build")])
                collect.assert_not_called()
            with patch("domain_experiment.context", side_effect=ValueError("E03 bundle checksum/file inventory mismatch")), \
                    patch("domain_experiment.collect") as collect:
                with self.assertRaisesRegex(ValueError, "checksum/file inventory mismatch"):
                    acceptance.main(argv)
                collect.assert_not_called()

    def test_local_completion_never_promotes_unbound_external_gates(self):
        summary, contract, plan = completion_fixture()
        result = completion(summary, contract, plan)
        self.assertTrue(result["e03_complete"])
        self.assertFalse(result["science_pass"])
        self.assertFalse(result["artifact_ready"])
        self.assertEqual(set(result["scientific_blockers"]), set(contract["science_gate"]))
        for mutation in (dict(profile="quick"), dict(engineering_complete=False), dict(matrix_complete=False),
                         dict(stopping=dict(action="stop-diagnostic")),
                         dict(probe_calibration={"cold": summary["probe_calibration"]["cold"]})):
            self.assertFalse(completion(summary | mutation, contract, plan)["e03_complete"])
        failed = dict(status="invalid", semantic_equivalence=dict(status="FAIL"))
        self.assertFalse(completion(summary | dict(probe_calibration=dict(cold=failed, warm=failed)), contract, plan)["probe_semantics_qualified"])

    def test_clock_threshold_warns_but_missing_calibration_still_blocks_completion(self):
        summary, contract, plan = completion_fixture()
        result = completion(summary, contract, plan)
        self.assertTrue(result["timing_resolution_qualified"])
        self.assertEqual(result["timing_resolution_pending"], [])
        original = deepcopy(summary)
        for change in ("all-missing", "cell-missing", "service-missing", "cpu-missing", "service-unresolved",
                       "cpu-unresolved", "alias-only", "trace-only"):
            with self.subTest(change=change):
                modified = deepcopy(summary)
                clocks = modified["timing_calibration"]
                row = clocks["cold::performance::off"]
                if change == "all-missing":
                    del modified["timing_calibration"]
                elif change == "cell-missing":
                    del clocks["cold::performance::off"]
                elif change.endswith("-missing"):
                    del row["service" if change.startswith("service") else "process_cpu"]
                elif change.endswith("-unresolved"):
                    row["service" if change.startswith("service") else "process_cpu"]["status"] = "requires-legal-batching-or-coarser-stage"
                else:
                    replacement = "reused_cold::performance::off" if change == "alias-only" else "cold::calibration::trace"
                    clocks[replacement] = clocks.pop("cold::performance::off")
                result = completion(modified, contract, plan)
                self.assertEqual(result["e03_complete"], change.endswith("-unresolved"))
                self.assertFalse(result["timing_resolution_qualified"])
                self.assertTrue(result["timing_resolution_pending"])
                self.assertTrue(result["statistical_qualified"])
                self.assertEqual(modified["stopping"], original["stopping"])
        self.assertEqual(summary, original)

    def test_timing_gate_does_not_require_diagnostic_stages_or_cpu_tail_qualification(self):
        summary, contract, plan = completion_fixture()
        summary["timing_calibration"]["cold::stages::off"] = dict(service=dict(status="insufficient-stage-observations"))
        summary["metric_statistics"] = dict(cold=dict(cpu_ns=dict(status="diagnostic")))
        result = completion(summary, contract, plan)
        self.assertTrue(result["e03_complete"])
        self.assertTrue(result["timing_resolution_qualified"])
        failed = deepcopy(summary)
        failed["statistics"]["cold"]["status"] = "diagnostic"
        self.assertFalse(completion(failed, contract, plan)["statistical_qualified"])
        self.assertTrue(completion(failed, contract, plan)["e03_complete"])
        failed = summary | dict(stopping=dict(action="stop-diagnostic"))
        result = completion(failed, contract, plan)
        self.assertFalse(result["e03_complete"])
        self.assertTrue(result["statistical_qualified"])

    def test_revised_primary_completion_keeps_validity_but_not_tail_precision_gate(self):
        summary, contract, plan = completion_fixture()
        plan.update(sampling_revision=2,blocks=20,measured_transactions=50)
        for value in summary['statistics'].values():
            value.update(status='diagnostic',n=1000,independent_clusters=20,
                samples_per_cluster=[50]*20,source_run_ids=['formal-fixture'])
        result=completion(summary,contract,plan)
        self.assertTrue(result['e03_complete'])
        self.assertFalse(result['science_pass'])
        for change in [('n',999),('status','invalid'),('status','unknown'),('source_run_ids',[]),('samples_per_cluster',[50]*19)]:
            changed=deepcopy(summary);changed['statistics']['cold'][change[0]]=change[1]
            with self.subTest(change=change):self.assertFalse(completion(changed,contract,plan)['e03_complete'])
        self.assertFalse(completion(summary|dict(matrix_complete=False),contract,plan)['e03_complete'])
        self.assertFalse(completion(summary|dict(engineering_complete=False),contract,plan)['e03_complete'])

    def test_paper_matrix_can_bind_its_own_engineering_proof(self):
        for profile in ("quick", "paper"):
            check_matrix_profile(dict(profile=profile, full_matrix=True))
            with self.assertRaises(ValueError):
                check_matrix_profile(dict(profile=profile, full_matrix=False))
        for profile in ("perf", "synthetic", None):
            with self.assertRaises(ValueError):
                check_matrix_profile(dict(profile=profile, full_matrix=True))

    def test_no_record_remains_pending(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertFalse(optional(Path(temp),Path(temp)/"absent-build")["engineering_complete"])

    def test_zero_ignored_skipped_and_failed_tests_rejected(self):
        self.assertEqual(check_tests(PYTHON,"runner")["passed"],2)
        self.assertEqual(check_tests(RUST,"protocol")["passed"],2)
        for text in (PYTHON.replace("Ran 2","Ran 0"),PYTHON.replace("OK","OK (skipped=1)"),PYTHON.replace("OK","FAILED (failures=1)")):
            with self.assertRaises(ValueError):check_tests(text,"runner")
        for text in (RUST.replace("2 passed","0 passed"),RUST.replace("0 ignored","1 ignored"),RUST.replace("0 failed","1 failed"),""):
            with self.assertRaises(ValueError):check_tests(text,"protocol")

    def test_test_selection_cannot_be_narrowed_or_unbuilt(self):
        argv=["python3","-B","-m","unittest","discover","-s","experiments/support/runner/tests","-v"]
        check_test_command("runner",argv)
        with self.assertRaises(ValueError):check_test_command("runner",argv+["-p","test_domain_oracle.py"])
        rust=["cargo","test","-p","txplane-chain","--features","workload-measurement,foundation-e2e","--lib","workloads::protocol"]
        check_test_command("protocol",rust)
        with self.assertRaises(ValueError):check_test_command("protocol",rust+["--no-run"])
        domain = [value if value != "workloads::protocol" else "workloads::domain_sequence::tests" for value in rust]
        check_test_command("domain", domain)
        with self.assertRaises(ValueError):check_test_command("domain", rust)

    def test_gate_oracles_require_all_four_nonempty_successful_groups(self):
        self.assertEqual(check_tests(PYTHON * 4, "gate-oracles")["suites"], 4)
        for text in (PYTHON * 3, PYTHON * 5,
                     PYTHON * 3 + PYTHON.replace("Ran 2", "Ran 0"),
                     PYTHON * 3 + PYTHON.replace("OK", "FAILED (failures=1)")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                check_tests(text, "gate-oracles")

    def test_equivalent_filter_flags_or_additional_selectors_cannot_narrow_coverage(self):
        python = ["python3", "-B", "-m", "unittest", "discover", "-s", "experiments/support/runner/tests"]
        for extra in (["--pattern=test_domain_oracle.py"], ["-ptest_domain_oracle.py"], ["-kprobe"],
                      ["-k", "probe"], ["--pattern", "test_domain_oracle.py"], ["test_domain_oracle.py"]):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                check_test_command("runner", python + extra)
        rust = ["cargo", "test", "--offline", "--locked", "-p", "txplane-chain", "--features",
                "workload-measurement", "--lib", "workloads::domain_sequence::tests"]
        check_test_command("domain", rust + ["--", "--nocapture"])
        for extra in (["--", "--skip=probe"], ["--", "--skip", "probe"], ["--", "--exact"],
                      ["other_selector"], ["--", "other_selector"], ["workloads::domain_sequence::tests"],
                      ["--", "workloads::domain_sequence::tests::single_case"]):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                check_test_command("domain", rust + extra)

    def test_strict_gate_reuses_actual_child_checker(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);strict_fixture(root)
            result=check_strict(root,CHECKER)
            self.assertEqual(result["summary"]["scope"],"stable-v1-t1-t10")
            log=root/"t9.log";log.write_text(log.read_text().replace("pass=45","pass=44"))
            with self.assertRaisesRegex(ValueError,"child t9"):check_strict(root,CHECKER)

    def test_development_list_or_dirty_source_is_not_strict(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);strict_fixture(root)
            log=root/"summary.txt";original=log.read_text()
            for before,after in (("status=PASS","status=DEV_PASS"),("mode=run","mode=list"),("source_strict=1","source_strict=0")):
                log.write_text(original.replace(before,after))
                with self.assertRaises(ValueError):check_strict(root,CHECKER)
            log.write_text(original);(root/"source-after-t9.txt").write_text(" M Cargo.toml\n")
            with self.assertRaisesRegex(ValueError,"source changed"):check_strict(root,CHECKER)

    def test_child_pass_does_not_hide_zero_component_tests(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);strict_fixture(root)
            (root/"component-vm-library.log").write_text(RUST.replace("2 passed","0 passed"))
            with self.assertRaisesRegex(ValueError,"zero-test"):check_strict(root,CHECKER)

    def test_current_final_strict_keeps_prepare_and_reports_explicit_ignored_components(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            strict_fixture(root)
            top = root/'summary.txt'
            top.write_text(top.read_text().rstrip() + ' stable_kind=final t9_performance=PASS stable_final=PASS\n')
            timings = root/'timings.tsv'
            header, stages = timings.read_text().split('\n', 1)
            timings.write_text(header + '\nprepare\t2\t0\n' + stages)
            optional_rust = RUST.replace('0 ignored', '1 ignored')
            (root/'component-vm-library.log').write_text(optional_rust)
            report = check_strict(root, CHECKER)
            self.assertEqual(report['component_tests']['vm-library']['ignored'], 1)
            with self.assertRaisesRegex(ValueError, 'ignored'):
                check_tests(optional_rust, 'protocol')
            timings.write_text(header + '\n' + stages)
            with self.assertRaisesRegex(ValueError, 'stages'):
                check_strict(root, CHECKER)

    def test_replay_requires_complete_unique_actual_population(self):
        import json
        row=dict(matrix_complete=True,engineering_complete=False,verified_cases=192,verified_sequences=464,failures=[])
        text=json.dumps(row)
        self.assertEqual(check_replay(text,192,464),row)
        for bad in (text+"\n"+text,json.dumps(row|dict(failures=["bad hash"])),json.dumps(row|dict(verified_cases=191)),"success"):
            with self.assertRaises(ValueError):check_replay(bad,192,464)

    def test_export_must_preserve_raw_and_include_all_build_inputs(self):
        import io
        import json
        import tarfile
        from t6_scan import encoded,sha
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);run=root/"run";bundle=root/"build"
            (run/"raw").mkdir(parents=True);(run/"config").mkdir();bundle.mkdir()
            (bundle/"driver").write_bytes(b"synthetic-binary")
            (bundle/"build.json").write_bytes(encoded(dict(files={"driver":sha(b"synthetic-binary")})))
            (run/"run.json").write_bytes(encoded(dict(run_id="synthetic")))
            (run/"execution.json").write_bytes(encoded(dict(completed_attempts=1, failures=[], cancelled=False)))
            (run/"checkpoints").mkdir()
            (run/"checkpoints/20.json").write_bytes(encoded(dict(decision=dict(action="stop-valid"))))
            (run/"raw/one.json").write_bytes(b"immutable-synthetic-raw")
            reference=encoded(dict(schema="txplane.domain-tradeoff.build-reference.v1",path="../../build",
                                   build_sha256=sha((bundle/"build.json").read_bytes())))
            (run/"config/build-reference.json").write_bytes(reference)
            def archive(path,omit=()):
                with tarfile.open(path,"w:gz") as stream:
                    stream.add(bundle,arcname="build");stream.add(run,arcname="run", filter=lambda e: None if e.name in omit else e)
                    data=b"print('synthetic verification')\n";entry=tarfile.TarInfo("verify.py");entry.size=len(data)
                    stream.addfile(entry,io.BytesIO(data))
            output=root/"export.tar.gz";archive(output)
            self.assertEqual(len(check_export(output,run,bundle)),64)
            for missing in ("run/execution.json", "run/checkpoints/20.json"):
                incomplete = root / "incomplete.tar.gz"
                archive(incomplete, omit=(missing,))
                with self.assertRaisesRegex(ValueError, "omitted or changed"):
                    check_export(incomplete, run, bundle)
            (run/"raw/one.json").write_bytes(b"changed-synthetic-raw")
            with self.assertRaisesRegex(ValueError,"omitted or changed"):check_export(output,run,bundle)


if __name__ == "__main__":
    unittest.main()
