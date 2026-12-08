#!/usr/bin/env python3
"""Exercise the Bash gate itself. Synthetic fixtures here are NOT T10 acceptance."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "vm/scripts/e2e-txplane-t10.sh"
INVENTORY = json.loads((ROOT / "vm/scripts/t10-cases.json").read_text())["cases"]
ROLES = {"kernel", "object_reader", "object_writer", "multi_member", "byte_return",
         "observe_module", "observe_error_module", "observe_no_write_module", "direct_module", "cross_view",
         "call_enter_deny_module"}
ROLES.update(f"observe_{n}" for n in (0, 1, 2, 8, 9, 20))
BOUND_OBJECT_TESTS = (
    "t1_chain_real_engine_terminal_matrix",
    "an_executed_transaction_commits_and_settles_fees",
    "an_object_whose_span_was_never_reported_holds_the_import_closed",
    "real_guest_simulation_observes_pre_rollback_capacity",
)


def write_json(path, value):
    path.write_text(json.dumps(value))


def evidence(case_id, run_id, commit, kernel):
    outcome = dict(result="00", error=None, effects=[], events=[], gas=12, suite_id=7,
                   kernel_sha256=kernel, cost_digest="c" * 64)
    return dict(schema=1, case_id=case_id, run_id=run_id, source_commit=commit,
                suite_id=7, profile_version=2, execution_kind="real_vm", fallback=0,
                kernel_sha256=kernel, active_revision_digest="a" * 64,
                profile_seal_digest="d" * 64, status="PASS", sessions_cleaned=True,
                observations=[{"fixture": "gate unit test, NOT execution evidence"}],
                cold=outcome, warm=copy.deepcopy(outcome),
                counters=dict(engine_builds=1, module_links=1, domain_builds=1,
                              object_copies=1, copied_bytes=4))


def artifact_fixture(output, commit):
    output.mkdir(exist_ok=True)
    rows = []
    for role in sorted(ROLES):
        file = output / role
        file.write_bytes(role.encode())
        rows.append(dict(role=role, path=role,
                         sha256=hashlib.sha256(file.read_bytes()).hexdigest()))
    result = dict(schema=1, suite_id=7, kernel_release=1, source_commit=commit,
                  fallback=0, artifacts=rows)
    write_json(output / "manifest.json", result)
    return result


def fixture_command(label, output, commit):
    """Only the unit-test shell calls this; production exposes no fixture switch."""
    output = Path(output)
    scenario = os.environ.get("TEST_SCENARIO", "")
    if label == "abi-release" and scenario == "abi-lock-fail":
        return 1
    elif label == "real-inventory" and scenario == "missing-dependencies":
        return 101
    elif label == "real-inventory":
        for row in INVENTORY:
            print(row["test"] + ": test")
        for name in ("fib_baseline", "object_writes_and_rollback", "observe_boundaries", "observe_twenty"):
            print("t10_suite5_real_" + name + ": test")
    elif label == "real-inventory-ignored":
        if scenario == "ignored":
            print(INVENTORY[0]["test"] + ": test")
    elif label == "stable-artifacts":
        if scenario == "artifact-build-fail":
            return 1
        artifact_fixture(output / "artifacts", commit)
    elif label == "toolchains-final":
        (output / "build-toolchains-final.json").write_text("{}\n")
    elif label in {row["id"] for row in INVENTORY}:
        if scenario == "zero-real" and label == INVENTORY[0]["id"]:
            print("test result: ok. 0 passed; 0 failed; 0 ignored;")
            return 0
        kernel = hashlib.sha256(b"kernel").hexdigest()
        value = evidence(label, output.name, commit, kernel)
        if scenario == "stale-evidence" and label == INVENTORY[0]["id"]:
            value["run_id"] = "old-run"
        write_json(output / (label + ".json"), value)
        print("test result: ok. 1 passed; 0 failed; 0 ignored;")
    elif label == "chain-t1-bound-object-inventory":
        for name in BOUND_OBJECT_TESTS:
            print(f"{name}: test")
    elif label == "chain-t1-bound-object-inventory-ignored" and scenario == "ignored-bound-object":
        print(f"{BOUND_OBJECT_TESTS[0]}: test")
    elif label == "chain-t1-bound-object":
        for name in BOUND_OBJECT_TESTS:
            print(f"test {name} ... ok")
        print("test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;")
    elif label in ("abi-unit", "chain-t10", "chain-profile", "chain-profile-inventory"):
        if label != "abi-unit" and scenario == "require-candidate-kernel":
            expected = str(output / "artifacts/source/kernel/kernel.elf")
            if (not (output / "artifacts/manifest.json").exists()
                    or os.environ.get("TXPLANE_RISCV32_KERNEL") != expected
                    or os.environ.get("TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL") != "1"):
                print("candidate test did not receive this run's validated Kernel")
                return 101
        if label.startswith("chain-profile"):
            tests = [
                "bpa::tests::suite5_member_indices_are_domain_local_without_changing_old_packages",
                "chain::runner::t10_tests::suite5_restore_rejects_a_different_suite_without_mutation",
            ]
            if scenario != "profile-legacy-only":
                tests.extend(f"vm::backends::txplane_rv32::{module}::tests::example"
                             for module in ("execution_candidate", "execution_code", "execution_image"))
            for name in tests:
                print(f"{name}: test" if label.endswith("inventory") else f"test {name} ... ok")
            if label == "chain-profile":
                print(f"test result: ok. {len(tests)} passed; 0 failed; 0 ignored;")
            return 0
        print("test result: ok. 1 passed; 0 failed; 0 ignored;")
    return 0


class GateTests(unittest.TestCase):
    def test_entry_exits_without_reading_appended_source_after_main(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / 'entry.sh'
            footer = SCRIPT.read_text().rsplit('# Sourceable for regression tests;', 1)[1]
            footer = footer[footer.index('if [['):]
            script.write_text('report_total_duration() { :; }\n'
                'main() { touch "$READY"; while [[ ! -e "$RESUME" ]]; do sleep .01; done; return 7; }\n' + footer)
            env = os.environ | {name: str(root / name) for name in ('READY', 'RESUME', 'UNEXPECTED')}
            process = subprocess.Popen(['bash', str(script)], env=env)
            try:
                deadline = time.monotonic() + 5
                while not (root / 'READY').exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue((root / 'READY').exists())
                with script.open('a') as stream:
                    stream.write('\ntouch "$UNEXPECTED"\n')
                (root / 'RESUME').touch()
                self.assertEqual(process.wait(timeout=5), 7)
                self.assertFalse((root / 'UNEXPECTED').exists())
            finally:
                if process.poll() is None:
                    process.kill(); process.wait()

    def setUp(self):
        temporary_root = ROOT / "target/gate-unit-tmp"
        temporary_root.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(prefix="t10-gate-unit-", dir=temporary_root)
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name)
        self.shell("evidence_json init commit")
        self.shell("evidence_json inventory")
        self.shell("evidence_json row reuse_full LISTED ''")
        manifest = self.manifest()
        manifest["artifacts"] = {"kernel": {"sha256": "b" * 64}}
        write_json(self.output / "run.json", manifest)
        self.record = evidence("reuse_full", self.output.name, "commit", "b" * 64)
        write_json(self.output / "reuse-baseline.json", self.record["cold"])

    def shell(self, code, *, env=None, expected=0):
        result = subprocess.run(
            ["bash", "-c", 'source "$TEST_SCRIPT"\nTARGET_DIR="$TEST_OUTPUT"\n'
             'INFRA_FAIL=0\nPRODUCT_FAIL=0\nprepare_acceptance_build_cache() { :; };\n' + code],
            env=os.environ | {"TEST_SCRIPT": str(SCRIPT), "TEST_OUTPUT": str(self.output)}
            | (env or {}), text=True, capture_output=True,
        )
        if expected is not None:
            self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def manifest(self):
        return json.loads((self.output / "run.json").read_text())

    def validate(self, value, accepted=True):
        write_json(self.output / "reuse_full.json", value)
        result = self.shell("evidence_json case reuse_full", expected=0 if accepted else 1)
        row = self.manifest()["cases"][0]
        self.assertEqual(row["status"], "PASS" if accepted else "FAIL", result.stderr)

    def test_inventory_is_complete_and_unique(self):
        result = self.shell("evidence_json inventory")
        rows = [line.split("\t") for line in result.stdout.splitlines()]
        self.assertEqual(len(rows), 46)
        self.assertEqual(len({row[0] for row in rows}), 46)
        self.assertTrue(all(row[2] == "t10_real_" + row[0] for row in rows))

    def test_bound_object_gate_requires_each_real_test_not_just_total(self):
        rows = [f"test {name} ... ok" for name in BOUND_OBJECT_TESTS]
        summary = "test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s"
        variants = {
            "valid": rows + [summary],
            "old-three": rows[:-1] + [summary.replace("4 passed", "3 passed")],
            "renamed": rows[:-1] + ["test unrelated_replacement ... ok", summary],
            "duplicate": rows[:-1] + [rows[0], summary],
            "ignored": rows[:-1] + [rows[-1].replace("... ok", "... ignored"), summary],
            "failed": rows[:-1] + [rows[-1].replace("... ok", "... FAILED"), summary],
            "summary-only": [summary],
            "duplicate-summary": rows + [summary, summary],
            "filtered": rows + [summary.replace("0 filtered out", "1 filtered out")],
            "extra": rows + ["test unexpected ... ok", summary.replace("4 passed", "5 passed")],
        }
        diagnostic = ("TXPLANE_MEMORY_BACKEND transaction_id=15 requested=software-mmu "
                      "actual=software-mmu ready=1 compiled_policy=software-mmu-only pid=2230722\n")
        for variant, lines in variants.items():
            for interleaved in (False, True):
                with self.subTest(variant=variant, interleaved=interleaved):
                    text = "\n".join(lines) + "\n"
                    if interleaved:
                        text = text.replace(" ... ", " ... " + diagnostic)
                    (self.output / "chain-t1-bound-object.log").write_text(text)
                    result = self.shell('verify_bound_object_results "$TARGET_DIR/chain-t1-bound-object.log"', expected=None)
                    self.assertEqual(result.returncode == 0, variant == "valid", result.stdout + result.stderr)

    def test_bound_object_gate_accepts_complete_backend_records_inside_result_rows(self):
        rows = [f"test {name} ... ok\n" for name in BOUND_OBJECT_TESTS]
        summary = "test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s\n"
        log = self.output / "chain-t1-bound-object.log"
        for backend, policy in (("software-mmu", "software-mmu-only"),
                                ("host-mmu", "host-mmu-only"),
                                ("host-mmu", "dual-capability")):
            diagnostic = (f"TXPLANE_MEMORY_BACKEND transaction_id=15 requested={backend} "
                          f"actual={backend} ready=1 compiled_policy={policy} pid=2230722\n")
            for offset in (0, 8, rows[0].index(" ... ") + 5, len(rows[0]) - 2, len(rows[0]) - 1):
                with self.subTest(backend=backend, policy=policy, offset=offset):
                    # Include standalone, consecutive and in-word records: stderr
                    # can arrive between any two writes made by libtest.
                    split = rows[0][:offset] + diagnostic * 2 + rows[0][offset:]
                    text = diagnostic + split + "".join(rows[1:]) + diagnostic + summary
                    log.write_text(text)
                    self.shell('verify_bound_object_results "$TARGET_DIR/chain-t1-bound-object.log"')
                    self.assertEqual(log.read_text(), text, "raw evidence must remain unchanged")

    def test_bound_object_gate_rejects_unrecognized_or_incomplete_split_results(self):
        rows = [f"test {name} ... ok\n" for name in BOUND_OBJECT_TESTS]
        summary = "test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        diagnostic = ("TXPLANE_MEMORY_BACKEND transaction_id=15 requested=software-mmu "
                      "actual=software-mmu ready=1 compiled_policy=software-mmu-only pid=2230722\n")
        for record in ("unrelated diagnostic\n", diagnostic.replace("pid=2230722", "pid=unknown"),
                       diagnostic.replace("ready=1", "ready=0"), diagnostic.rstrip("\n"),
                       diagnostic + "FAILED\n", diagnostic + "ignored\n"):
            with self.subTest(record=record):
                text = rows[0].replace(" ... ", " ... " + record) + "".join(rows[1:]) + summary
                (self.output / "chain-t1-bound-object.log").write_text(text)
                self.shell('verify_bound_object_results "$TARGET_DIR/chain-t1-bound-object.log"', expected=1)
        text = rows[0].replace("ok\n", diagnostic) + "".join(rows[1:]) + summary
        (self.output / "chain-t1-bound-object.log").write_text(text)
        self.shell('verify_bound_object_results "$TARGET_DIR/chain-t1-bound-object.log"', expected=1)

    def test_candidate_cannot_self_authorize_publication(self):
        root = self.output / "release-fixture"
        release = root / "common/txplane_abi/releases/stable-v1"
        release.mkdir(parents=True)
        for name in ("wire-manifest.txt", "profile-vectors.txt"):
            (release / name).write_text("unit-test-only\n")
        text = ('suite_id = 7\nname = "TxPlane Stable ABI V1"\nstate = "candidate"\n'
                'reviewed = false\nfrozen = false\ne2e_ready = false\n')
        lock = release / "abi-lock.toml"
        lock.write_text(text)
        result = self.shell('REPO_ROOT="$TEST_RELEASE_ROOT"\nevidence_json abi',
                            env={"TEST_RELEASE_ROOT": str(root)})
        self.assertEqual(result.stdout.strip(), "1\t0")
        self.assertIs(self.manifest()["suite_frozen"], False)
        for original, replacement in (
            ('suite_id = 7', 'suite_id = 5'), ('state = "candidate"', 'state = "frozen"'),
            ('reviewed = false', 'reviewed = true'), ('frozen = false', 'frozen = true'),
            ('e2e_ready = false', 'e2e_ready = true'), ('frozen = false', 'frozen = "false"'),
            ('frozen = false\n', ''),
        ):
            lock.write_text(text.replace(original, replacement))
            self.shell('REPO_ROOT="$TEST_RELEASE_ROOT"\nevidence_json abi',
                       env={"TEST_RELEASE_ROOT": str(root)}, expected=1)

    def test_positive_identity_record(self):
        self.validate(self.record)

    def test_stale_mixed_suite_fallback_and_missing_observations_rejected(self):
        for key, bad in (("schema", 2), ("case_id", "wrong"), ("run_id", "old"),
                         ("source_commit", "old"), ("suite_id", 4), ("profile_version", 1),
                         ("kernel_sha256", "e" * 64), ("fallback", 1),
                         ("execution_kind", "mock"), ("sessions_cleaned", False),
                         ("status", "FAIL"), ("observations", []),
                         ("active_revision_digest", "bad"), ("profile_seal_digest", "")):
            with self.subTest(key=key):
                self.validate(dict(self.record, **{key: bad}), accepted=False)

    def test_missing_and_malformed_evidence_rejected(self):
        self.shell("evidence_json case reuse_full", expected=1)
        (self.output / "reuse_full.json").write_text("{")
        self.shell("evidence_json case reuse_full", expected=1)

    def test_gas_cost_effect_event_and_counter_gaps_rejected(self):
        for key in ("result", "error", "gas", "cost_digest", "events", "effects", "kernel_sha256", "suite_id"):
            bad = copy.deepcopy(self.record)
            bad["warm"][key] = "different"
            with self.subTest(key=key):
                self.validate(bad, accepted=False)
        for field in self.record["counters"]:
            for invalid in (None, -1, True):
                bad = copy.deepcopy(self.record)
                bad["counters"][field] = invalid
                with self.subTest(field=field, invalid=invalid):
                    self.validate(bad, accepted=False)

    def test_reuse_modes_must_match_cold_rebuild(self):
        changed = copy.deepcopy(self.record)
        changed["cold"]["gas"] += 1
        changed["warm"]["gas"] += 1
        self.validate(changed, accepted=False)
        (self.output / "reuse-baseline.json").unlink()
        self.validate(self.record, accepted=False)

    def test_artifact_provenance_rejects_wrong_identity_roles_hash_and_escape(self):
        folder = self.output / "artifacts"
        original = artifact_fixture(folder, "commit")
        self.shell("evidence_json artifacts")
        invalid = []
        for field, value in (("schema", 2), ("suite_id", 4), ("source_commit", "old"), ("fallback", 1)):
            invalid.append(dict(original, **{field: value}))
        invalid.append(dict(original, artifacts=original["artifacts"][:-1]))
        invalid.append(dict(original, artifacts=original["artifacts"] + original["artifacts"][:1]))
        for key, value in (("sha256", "0" * 64), ("path", "../outside")):
            changed = copy.deepcopy(original)
            changed["artifacts"][0][key] = value
            invalid.append(changed)
        for index, value in enumerate(invalid):
            with self.subTest(index=index):
                write_json(folder / "manifest.json", value)
                self.shell("evidence_json artifacts", expected=1)
        # Existing files outside the artifact root are also forbidden via symlinks.
        outside = self.output / "outside"
        outside.write_bytes(b"outside")
        (folder / "link").symlink_to(outside)
        changed = copy.deepcopy(original)
        changed["artifacts"][0].update(path="link", sha256=hashlib.sha256(b"outside").hexdigest())
        write_json(folder / "manifest.json", changed)
        self.shell("evidence_json artifacts", expected=1)

    def test_zero_and_ignored_components_rejected(self):
        for passed, ignored, accepted in ((0, 0, False), (1, 1, False), (2, 0, True)):
            (self.output / "component.log").write_text(
                f"test result: ok. {passed} passed; 0 failed; {ignored} ignored;\n")
            self.shell('component_result_ok "$TARGET_DIR/component.log"', expected=0 if accepted else 1)

    def test_development_mode_accepts_clean_private_snapshot(self):
        self.shell("source_changes() { :; }; SOURCE_COMMIT=commit; capture_source_provenance",
                   env={"TXPLANE_STRICT_SOURCE": "0"})
        self.assertEqual(self.manifest()["infra"], [])

    def test_temporary_directory_and_source_changes_at_finish(self):
        result = self.shell('''
prepare_run
python3 -c 'import tempfile; print("TMP=" + tempfile.gettempdir())'
printf 'RUN=%s\\n' "$TARGET_DIR"
MODE=list
source_changes() { echo '?? chain/new-source.rs'; }
finish
''', env={"TXPLANE_T10_RESULTS": str(self.output / "runs"), "TMPDIR": "/unavailable"}, expected=1)
        lines = result.stdout.splitlines()
        run = next(line[4:] for line in lines if line.startswith("RUN="))
        self.assertIn("TMP=" + run + "/tmp", lines)
        saved = json.loads((Path(run) / "summary.json").read_text())
        self.assertIn("source tree is dirty at finish", saved["infra"])

    def test_host_profile_and_stage_timings(self):
        for profile, expected in (("release", "release"), ("debug", "test")):
            result = self.shell('''cargo() { printf '%s\\n' "$@"; }
python3() {
  if [[ "${1:-}" == -B && "${2:-}" == "$REPO_ROOT/scripts/txplane-build.py" ]]; then
    shift 4
    cargo "$@"
  else
    command python3 "$@"
  fi
}
run_logged profile "$REPO_ROOT" host_cargo -p txplane_abi --lib
''', env={"PROFILE": profile})
            command = self.manifest()["commands"][-1]
            self.assertEqual(command["argv"][:2], ["python3", "-B"])
            self.assertEqual(Path(command["argv"][2]).name, "txplane-build.py")
            self.assertEqual(command["argv"][3:8], ["run", "cargo", "test", "--profile", expected])
            self.assertIn("STAGE_TIMING name=profile", result.stdout)
            self.assertIn("profile\t", (self.output / "timings.tsv").read_text())

    def test_failed_command_exit_and_log_digest_are_preserved(self):
        result = self.shell('run_logged bad "$REPO_ROOT" bash -c "echo diagnostic; exit 7"', expected=7)
        self.assertIn("FAIL bad", result.stdout)
        command = self.manifest()["commands"][-1]
        self.assertEqual(command["exit_code"], 7)
        self.assertEqual(command["sha256"], hashlib.sha256((self.output / "bad.log").read_bytes()).hexdigest())
        timing = (self.output / "timings.tsv").read_text().strip().split("\t")
        self.assertEqual(timing[0], "bad")
        self.assertTrue(timing[1].isdigit())
        self.assertEqual(timing[2], "7")

    def test_invalid_strict_mode_stops_before_preparation(self):
        for value in ("2", "true", "-1"):
            for argument in ("", "--list", "--full"):
                with self.subTest(value=value, argument=argument):
                    result = self.shell('''
prepare_run() { echo UNEXPECTED_PREPARATION; return 99; }
main ${TEST_ARGUMENT:+"$TEST_ARGUMENT"}
''', env={"TXPLANE_STRICT_SOURCE": value, "TEST_ARGUMENT": argument}, expected=2)
                    self.assertNotIn("UNEXPECTED_PREPARATION", result.stdout)
                    self.assertIn("reason=invalid_strict_source", result.stdout)
                    self.assertIn("infra_fail=1", result.stdout)
                    self.assertIn("tests_run=0", result.stdout)
                    self.assertIn("TXPLANE_STRICT_SOURCE=0|1 ./vm/scripts/e2e-txplane-t10.sh",
                                  result.stderr)

    def test_default_and_explicit_strict_mode_reach_preparation(self):
        for setup in ("unset TXPLANE_STRICT_SOURCE", "TXPLANE_STRICT_SOURCE=1", "TXPLANE_STRICT_SOURCE=0"):
            with self.subTest(setup=setup):
                result = self.shell(setup + '''
prepare_run() { echo REACHED_PREPARATION; return 1; }
main
''', expected=1)
                self.assertIn("REACHED_PREPARATION", result.stdout)
                self.assertNotIn("reason=invalid_strict_source", result.stdout)

    def test_help_is_available_with_invalid_strict_mode(self):
        result = self.shell("main --help", env={"TXPLANE_STRICT_SOURCE": "0"})
        self.assertIn("Usage:", result.stdout)
        self.assertNotIn("status=FAIL", result.stdout)

    def test_full_delegates_once_without_running_t10_twice(self):
        result = self.shell('''
prepare_run() { echo UNEXPECTED_T10; return 99; }
bash() { printf 'DELEGATED:%s\\n' "$*"; return 17; }
main --full
''', expected=17)
        self.assertNotIn("UNEXPECTED_T10", result.stdout)
        self.assertEqual(result.stdout.count("DELEGATED:"), 1)
        self.assertIn("e2e-txplane-stable-v1.sh", result.stdout)

    def run_flow(self, scenario="", argument="", strict="1"):
        # Mock only external execution and source state. The real Bash scheduling,
        # exact-test checks, JSON validators and final summary all run unchanged.
        result = self.shell('''
source_changes() { :; }
prepare_development_source() { :; }
check_build_toolchains() {
  printf '{}\n' >"$TARGET_DIR/build-toolchains.json"
  : >"$TARGET_DIR/build-toolchains.log"
  [[ "$TEST_SCENARIO" != toolchain-fail ]]
}
verify_build_toolchains_stable() {
  printf '{}\n' >"$TARGET_DIR/build-toolchains-final.json"
  : >"$TARGET_DIR/build-toolchains-final.log"
}
prepare_real_executable() {
  REAL_TEST_EXECUTABLE="$TARGET_DIR/fixture-test"
  export TEST_POOL_TARGET="$TARGET_DIR" TEST_POOL_COMMIT="$SOURCE_COMMIT"
  cat >"$REAL_TEST_EXECUTABLE" <<'FIXTURE'
#!/usr/bin/env python3
import os,subprocess,sys
sys.exit(subprocess.call([sys.executable,os.environ['TEST_DRIVER'],'--fixture',
    os.environ['TXPLANE_T10_CASE'],os.environ['TEST_POOL_TARGET'],os.environ['TEST_POOL_COMMIT']]))
FIXTURE
  chmod +x "$REAL_TEST_EXECUTABLE"
}
run_logged() {
  local label="$1" cwd="$2" code=0; shift 2
  if [[ "$label" == real-case-pool ]]; then
    "$@" >"$TARGET_DIR/$label.log" 2>&1 || code=$?
  else
    python3 "$TEST_DRIVER" --fixture "$label" "$TARGET_DIR" "$SOURCE_COMMIT" >"$TARGET_DIR/$label.log" 2>&1 || code=$?
  fi
  evidence_json command "$label" "$cwd" "$code" "$TARGET_DIR/$label.log" "$@"
  return "$code"
}
if [[ -n "$TEST_ARGUMENT" ]]; then main "$TEST_ARGUMENT"; else main; fi
''', env={"TEST_DRIVER": str(Path(__file__).resolve()), "TEST_SCENARIO": scenario,
          "TEST_ARGUMENT": argument, "TXPLANE_STRICT_SOURCE": strict, "TXPLANE_T10_RESULTS": str(self.output / "flows")},
                            expected=None)
        run = next((self.output / "flows").glob("run-*"))
        return result, json.loads((run / "summary.json").read_text())

    def test_development_full_flow_and_only_mode_report_dev_pass(self):
        for argument in ("", "--t10-only"):
            with self.subTest(argument=argument):
                result, summary = self.run_flow(argument=argument, strict="0")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(summary["status"], "DEV_PASS")
                self.assertEqual(summary["scope"], "t10-development-integration")
                self.assertEqual(summary["source_strict"], 0)
                self.assertEqual(len(summary["cases"]), 46)
                self.assertIn("scope=t10-development-integration", result.stdout)
                self.assertNotIn("scope=t10-final-acceptance", result.stdout)
                self.assertNotIn("scope=t1-t10-", result.stdout)
                self.assertNotIn("t9_regression", summary)
                import shutil
                shutil.rmtree(self.output / "flows")

    def test_t10_only_runs_cases_without_regression_or_umbrella_claim(self):
        result, summary = self.run_flow(argument="--t10-only")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(summary["status"], "PASS")
        self.assertEqual(len(summary["cases"]), 46)
        labels = [cmd["label"] for cmd in summary["commands"]]
        self.assertNotIn("t1-t8", labels)
        self.assertNotIn("t9", labels)
        self.assertNotIn("regression-clone", labels)
        self.assertNotIn("scope=t1-t10-", result.stdout)
        self.assertNotIn("t9_regression", summary)

    def test_candidate_components_wait_for_and_bind_validated_artifacts(self):
        result, summary = self.run_flow(scenario="require-candidate-kernel")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        labels = [cmd["label"] for cmd in summary["commands"]]
        for label in ("chain-t10", "chain-profile"):
            self.assertLess(labels.index("stable-artifacts"), labels.index(label))
            self.assertLess(labels.index(label), labels.index(INVENTORY[0]["id"]))

    def test_failed_artifact_build_does_not_run_candidate_components(self):
        result, summary = self.run_flow(scenario="artifact-build-fail")
        self.assertNotEqual(result.returncode, 0)
        labels = [cmd["label"] for cmd in summary["commands"]]
        self.assertNotIn("chain-t10", labels)
        self.assertNotIn("chain-profile", labels)
        self.assertEqual(summary["coverage_missing"], 46)

    def test_chain_profile_rejects_only_the_two_legacy_matches(self):
        result, summary = self.run_flow("profile-legacy-only")
        self.assertNotEqual(result.returncode, 0)
        for module in ("execution_candidate", "execution_code", "execution_image"):
            self.assertTrue(any("chain-profile" in msg and module in msg for msg in summary["infra"]))

    def test_bash_default_flow_schedules_all_46_cases_without_old_suites(self):
        result, summary = self.run_flow()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(summary["status"], "PASS")
        self.assertIs(summary["suite_frozen"], False)
        self.assertIn("suite_frozen=0", result.stdout)
        self.assertEqual(len(summary["cases"]), 46)
        self.assertTrue(all(row["status"] == "PASS" for row in summary["cases"]))
        commands = summary["commands"]
        labels = [cmd["label"] for cmd in commands]
        self.assertLess(labels.index("stable-artifacts"), labels.index(INVENTORY[0]["id"]))
        self.assertLess(labels.index("chain-t1-bound-object"), labels.index(INVENTORY[0]["id"]))
        self.assertNotIn("t1-t8", labels)
        self.assertNotIn("t9", labels)
        for command in commands:
            if command["label"] in {row["id"] for row in INVENTORY}:
                self.assertIn("--exact", command["argv"])
                self.assertIn("--test-threads=1", command["argv"])
                self.assertNotEqual(Path(command["argv"][0]).name,"cargo")
        self.assertIn('real-case-pool',labels)

    def test_missing_dependencies_fail_before_compilation_without_reducing_inventory(self):
        result, summary = self.run_flow("missing-dependencies")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(summary["status"], "FAIL")
        self.assertEqual(len(summary["cases"]), 46)
        self.assertGreater(summary["infra_fail"], 0)
        labels = [item["label"] for item in summary["commands"]]
        self.assertIn("real-inventory", labels)
        self.assertNotIn("stable-artifacts", labels)

    def test_bash_list_never_builds_artifacts_or_runs_acceptance(self):
        result, summary = self.run_flow(argument="--list")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(summary["mode"], "list")
        self.assertTrue(all(row["status"] == "LISTED" for row in summary["cases"]))
        self.assertEqual([cmd["label"] for cmd in summary["commands"]],
                         ["abi-release", "real-inventory", "real-inventory-ignored", "chain-profile-inventory",
                          "chain-profile-inventory-ignored", "chain-t1-bound-object-inventory",
                          "chain-t1-bound-object-inventory-ignored"])

    def test_failed_release_verification_cannot_claim_frozen(self):
        result, summary = self.run_flow("abi-lock-fail")
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(summary["suite_frozen"])
        self.assertIn("suite_frozen=unknown", result.stdout)
        self.assertGreater(summary["infra_fail"], 0)
        self.assertEqual(summary["coverage_missing"], 46)

    def test_bash_flow_rejects_zero_real_tests(self):
        result, summary = self.run_flow("zero-real")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(summary["cases"][0]["status"], "FAIL")
        self.assertEqual(summary["product_fail"], 1)

    def test_bash_flow_rejects_stale_evidence(self):
        result, summary = self.run_flow("stale-evidence")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(summary["cases"][0]["status"], "FAIL")

    def test_bash_list_rejects_ignored_tests(self):
        result, summary = self.run_flow("ignored", "--list")
        self.assertEqual(result.returncode, 1)
        self.assertGreater(summary["infra_fail"], 0)

    def test_bash_list_rejects_an_ignored_bound_object_method(self):
        result, summary = self.run_flow("ignored-bound-object", "--list")
        self.assertEqual(result.returncode, 1)
        self.assertTrue(any("bound-object" in reason for reason in summary["infra"]))

    def test_bash_flow_cannot_swallow_a_toolchain_helper_failure(self):
        result, summary = self.run_flow("toolchain-fail")
        self.assertEqual(result.returncode, 1)
        self.assertGreater(summary["infra_fail"], 0)
        self.assertEqual(summary["coverage_missing"], 46)
        self.assertNotIn("stable-artifacts", [cmd["label"] for cmd in summary["commands"]])
        self.assertIn("toolchains-final", [cmd["label"] for cmd in summary["commands"]])
        self.assertIn("toolchains-final", summary["toolchains"])


class SourceCheckTests(unittest.TestCase):
    """Run production Bash checks through their CLI helper and real Git."""

    ENTRIES = ('acceptance', 'builder', 't9')

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='t10-source-check-')
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / 'source with spaces'
        self.root.mkdir()
        helper = 'experiments/support/runner/workspace_paths.py'
        self.put(helper, (ROOT / helper).read_text())
        self.put('main.rs', 'original\n')
        self.put('removed.rs', 'original\n')
        self.git('init', '-q')
        self.commit()
        self.output = self.base / 'evidence'
        self.output.mkdir()

    def put(self, name, contents='generated\n'):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)
        return path

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args], stderr=subprocess.STDOUT)

    def commit(self):
        self.git('add', '--all')
        self.git('-c', 'user.name=Source check test', '-c', 'user.email=test@invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture')

    def shell(self, code, **extra_env):
        env = os.environ | dict(TEST_SCRIPT=str(SCRIPT), TEST_ROOT=str(self.root),
                                TEST_OUTPUT=str(self.output), PROFILE='release',
                                PATH=str(Path(sys.executable).parent) + os.pathsep + os.environ['PATH'],
                                PYTHONDONTWRITEBYTECODE='1', TXPLANE_STRICT_SOURCE='1') | extra_env
        return subprocess.run(['bash', '-c', code], input='', env=env, text=True,
                              capture_output=True, timeout=15)

    def check(self, entry, **env):
        if entry == 'acceptance':
            code = 'source "$TEST_SCRIPT"\nREPO_ROOT="$TEST_ROOT"\nsource_changes'
        else:
            # These scripts execute immediately when sourced. Extract their
            # actual functions without starting build/performance operations.
            name = 'build-stable-t10-artifacts.sh' if entry == 'builder' else 'e2e-txplane-9.sh'
            source = (SCRIPT.parent / name).read_text()
            start = source.index('source_changes() {')
            function = source[start:source.index('\n}\n', start) + 3]
            code = 'set -uo pipefail\nREPO_ROOT="$TEST_ROOT"\n' + function + '\nsource_changes "$TEST_ROOT"'
        return self.shell(code, **env)

    def outputs(self):
        for name in ('target/tools/rustup/settings.toml',
                     'contract-examples/demo/target/build.o',
                     'contract-examples/demo/modules/fib/target-gen-meta/meta',
                     'contract-examples/demo/modules/fib/deps/0x1/package.abi',
                     'contract-examples/demo/modules/fib/out/fib.so',
                     'contract-examples/demo/out/demo.bpa',
                     'contract-examples/demo/.make/module-deps.modules_fib.mk',
                     'scripts/__pycache__/fixture.cpython-311.pyc',
                     'kernel/kernel.elf',
                     'contract-examples/txplane_t7_entryprobe/security-modules/out/check.elf'):
            self.put(name)

    def assert_changes(self, expected):
        for entry in self.ENTRIES:
            with self.subTest(entry=entry):
                result = self.check(entry)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(set(result.stdout.splitlines()), set(expected))

    def test_generated_outputs_pass_both_real_shell_checks_without_mutating_git(self):
        self.outputs()
        status = self.git('status', '--porcelain=v1', '-z')
        index = (self.root / '.git/index').read_bytes()
        self.assertTrue(status)
        self.assert_changes([])
        self.assertEqual((self.root / '.git/index').read_bytes(), index)
        self.assertEqual(self.git('status', '--porcelain=v1', '-z'), status)

    def test_new_staged_modified_and_deleted_sources_are_reported(self):
        self.outputs()
        self.put('main.rs', 'edited\n')
        (self.root / 'removed.rs').unlink()
        self.put('staged.rs', 'new staged source\n')
        self.git('add', 'staged.rs')
        self.put('contract-examples/demo/modules/fib/src/new.rs', 'new source\n')
        self.put('contract-examples/demo/.make/manual.mk', 'new make input\n')
        self.assert_changes([' M main.rs', ' D removed.rs', 'A  staged.rs',
                             '?? contract-examples/demo/modules/fib/src/new.rs',
                             '?? contract-examples/demo/.make/manual.mk'])

    def test_tracked_files_in_generated_paths_are_never_hidden(self):
        names = ('kernel/kernel.elf', 'contract-examples/txplane_fib_entry/out/input.rs',
                 'contract-examples/demo/.make/module-deps.modules_fib.mk',
                 'contract-examples/txplane_t7_entryprobe/security-modules/out/input.rs')
        for name in names:
            self.put(name, 'tracked input\n')
        self.commit()
        for name in names:
            self.put(name, 'edited input\n')
        self.assert_changes([' M ' + name for name in names])
        self.git('add', '--', *names)
        self.assert_changes(['M  ' + name for name in names])
        for name in names:
            (self.root / name).unlink()
        self.git('add', '--', *names)
        self.assert_changes(['D  ' + name for name in names])
        new = 'contract-examples/txplane_fib_entry/out/new.rs'
        self.put(new, 'new staged input\n')
        self.git('add', new)
        self.assert_changes(['D  ' + name for name in names] + ['A  ' + new])

    def test_hidden_index_edits_fail_both_real_shell_checks(self):
        for flag in ('assume-unchanged', 'skip-worktree'):
            self.git('update-index', '--' + flag, 'main.rs')
            self.put('main.rs', 'hidden edit\n')
            for entry in self.ENTRIES:
                with self.subTest(flag=flag, entry=entry):
                    result = self.check(entry)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('hidden index flags', result.stderr)
            self.git('update-index', '--no-' + flag, 'main.rs')
            self.put('main.rs', 'original\n')

    def test_git_query_failure_cannot_be_reported_as_clean(self):
        binary = self.base / 'bin/git'
        binary.parent.mkdir()
        binary.write_text('#!/bin/sh\nexit 7\n')
        binary.chmod(0o755)
        for entry in self.ENTRIES:
            with self.subTest(entry=entry):
                result = self.check(entry, PATH=str(binary.parent) + os.pathsep + os.environ['PATH'])
                self.assertNotEqual(result.returncode, 0)

    def provenance(self, change_during=''):
        return self.shell('''source "$TEST_SCRIPT"
REPO_ROOT="$TEST_ROOT"
TARGET_DIR="$TEST_OUTPUT"
INFRA_FAIL=0
SOURCE_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)"
evidence_json init "$SOURCE_COMMIT"
capture_source_provenance
''' + change_during + '\nverify_source_provenance_stable')

    def test_real_capture_and_finish_accept_generated_outputs(self):
        self.outputs()
        result = self.provenance()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads((self.output / 'run.json').read_text())['infra'], [])
        for name in ('source-changes.txt', 'source-changes-after.txt'):
            self.assertEqual((self.output / name).read_bytes(), b'')

    def test_real_capture_and_finish_record_existing_source_changes(self):
        self.outputs()
        self.put('main.rs', 'edited before start\n')
        result = self.provenance()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads((self.output / 'run.json').read_text())['infra'],
                         ['source tree is dirty at start', 'source tree is dirty at finish'])
        for name in ('source-changes.txt', 'source-changes-after.txt'):
            self.assertEqual((self.output / name).read_text(), ' M main.rs\n')

    def test_real_finish_detects_source_changes_after_capture(self):
        self.outputs()
        result = self.provenance('printf "changed\\n" >"$REPO_ROOT/main.rs"')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads((self.output / 'run.json').read_text())['infra'],
                         ['source tree is dirty at finish'])
        self.assertEqual((self.output / 'source-changes.txt').read_bytes(), b'')
        self.assertEqual((self.output / 'source-changes-after.txt').read_text(), ' M main.rs\n')

    def test_default_cli_keeps_legacy_stdin_filter_behavior(self):
        status = ' M main.rs\n?? target/build.o\n M release/README.md\n'
        result = subprocess.run([sys.executable, '-B', self.root / 'experiments/support/runner/workspace_paths.py'],
                                input=status, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, ' M main.rs\n?? target/build.o\n')

    def test_acceptance_file_exception_does_not_hide_a_directory(self):
        self.put('kernel/kernel.elf/source.rs', 'real input\n')
        self.assert_changes(['?? kernel/kernel.elf/source.rs'])

    def test_acceptance_exceptions_do_not_change_the_experiment_policy(self):
        self.outputs()
        result = subprocess.run([sys.executable, '-B', self.root / 'experiments/support/runner/workspace_paths.py',
                                 '--status', self.root], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(result.stdout.splitlines()), {
            '?? kernel/kernel.elf',
            '?? contract-examples/txplane_t7_entryprobe/security-modules/out/check.elf',
        })
        self.assert_changes([])


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--fixture":
        raise SystemExit(fixture_command(*sys.argv[2:]))
    unittest.main()
