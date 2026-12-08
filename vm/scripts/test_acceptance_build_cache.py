"""Compiler reuse must not reuse acceptance evidence or change the test gate."""
import os
from pathlib import Path
import shutil
import json
import runpy
import threading
import time
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from acceptance_test_env import job_environment

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "vm/scripts/build-toolchain-preflight.sh"


class CompilerCacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="acceptance-cache-test-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.env = job_environment() | {
            "REPO_ROOT": str(ROOT),
            "TXPLANE_ACCEPTANCE_BUILD_CACHE": "1",
            "TXPLANE_ACCEPTANCE_CACHE_ROOT": str(self.base / "cache"),
        }
        self.env.pop("TXPLANE_ACCEPTANCE_CACHE_FD", None)

    def shell(self, command, **changes):
        return subprocess.run(["bash", "-eu", "-c", f'source "{HELPER}"\n' + command],
                              env=self.env | changes, capture_output=True, text=True, timeout=30)

    def test_nested_lease_and_suite_isolation(self):
        result = self.shell('''
prepare_acceptance_build_cache 5
parent="$TXPLANE_ACCEPTANCE_HOST_TARGET"
tools="$GEN_CONTRACT_META_BUILD_TARGET_DIR"
bash -eu -c 'source "$REPO_ROOT/vm/scripts/build-toolchain-preflight.sh"; prepare_acceptance_build_cache 4'
[[ "$parent" == "$TXPLANE_ACCEPTANCE_HOST_TARGET" ]]
prepare_acceptance_build_cache 4
[[ "$parent" != "$TXPLANE_ACCEPTANCE_HOST_TARGET" ]]
[[ "$tools" == "$GEN_CONTRACT_META_BUILD_TARGET_DIR" ]]
if flock -n "$TXPLANE_ACCEPTANCE_CACHE_ROOT/compiler.lock" true; then exit 99; fi
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # After the parent and all children exit, the lease must be released.
        result = subprocess.run(["flock", "-n", str(self.base / "cache/compiler.lock"), "true"])
        self.assertEqual(result.returncode, 0)

    def test_keys_reuse_across_checkouts_but_change_with_flags(self):
        command = 'prepare_acceptance_build_cache 4\nprintf "KEY=%s\\n" "$TXPLANE_ACCEPTANCE_HOST_TARGET"'
        original = self.shell(command)
        checkout = self.base / "checkout"
        (checkout / "scripts").mkdir(parents=True)
        for name in ("rust-toolchain.toml", "scripts/build-toolchains.json"):
            shutil.copyfile(ROOT / name, checkout / name)
        same = self.shell(command, REPO_ROOT=str(checkout))
        changed = self.shell(command, RUSTFLAGS="--cfg acceptance_cache_test")
        for result in (original, same, changed):
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(original.stdout, same.stdout)
        self.assertNotEqual(original.stdout, changed.stdout)
        self.assertFalse((checkout / "target").exists())

    def test_disable_and_invalid_mode(self):
        result = self.shell("prepare_acceptance_build_cache 5", TXPLANE_ACCEPTANCE_BUILD_CACHE="0")
        self.assertEqual(result.returncode, 0)
        self.assertFalse((self.base / "cache").exists())
        result = self.shell("prepare_acceptance_build_cache 5", TXPLANE_ACCEPTANCE_BUILD_CACHE="yes")
        self.assertNotEqual(result.returncode, 0)

    def test_failed_toolchain_cannot_select_cache(self):
        result = self.shell("rustc() { return 7; }; prepare_acceptance_build_cache 5")
        self.assertNotEqual(result.returncode, 0)

    def test_kernel_strict_cold_build_is_unchanged(self):
        result = self.shell("STRICT_SOURCE=1; configure_kernel_build_cache; [[ $KERNEL_BUILD_CACHE == 0 ]]",
                            TXPLANE_KERNEL_BUILD_CACHE="0")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.shell("STRICT_SOURCE=1; configure_kernel_build_cache", TXPLANE_KERNEL_BUILD_CACHE="1")
        self.assertNotEqual(result.returncode, 0)

    def test_banner_explicitly_distinguishes_failure_and_partial_scope(self):
        result = self.shell('acceptance_banner "SELECTED CHECKS ONLY" PASS 1; acceptance_banner "T1-T10" FAIL 2')
        self.assertEqual(result.returncode, 0)
        self.assertIn("SELECTED CHECKS ONLY : PASS", result.stdout)
        self.assertIn("T1-T10 : FAIL", result.stdout)

    def test_fib_benchmark_consumes_the_selected_compiler_output(self):
        script = (ROOT / "chain/txplane-chain/scripts/e2e-ledger-benchmark.sh").read_text()
        assignments = "\n".join(line for line in script.splitlines()
                                if line.startswith(("NODE_BIN=", "LOADGEN_BIN=")))
        for target in (str(self.base / "host cache"), ""):
            result = self.shell(assignments + '\nprintf "%s\\n" "$LOADGEN_BIN"',
                                WORKSPACE_DIR=str(ROOT), CARGO_TARGET_DIR=target)
            self.assertEqual(result.returncode, 0, result.stderr)
            chosen = Path(target) if target else ROOT / "target"
            self.assertEqual(result.stdout.splitlines(),
                             [str(chosen / "release" / name)
                              for name in ("txplane-ledger-loadgen",)])

    def test_build_batch_joins_every_task_and_keeps_each_failure(self):
        for jobs in (1, 2, 4):
            directory = self.base / f"batch-{jobs}"
            result = self.shell(r'''
work() { printf 'start\n' >>"$EVENTS"; sleep 0.1; printf 'end\n' >>"$EVENTS"; }
first() { work; }
second() { work; return 7; }
third() { work; }
fourth() { work; }
if acceptance_build_batch "$BATCH" first second third fourth; then exit 99; fi
acceptance_build_result "$BATCH" first
if acceptance_build_result "$BATCH" second; then exit 99; else [[ $? == 7 ]]; fi
acceptance_build_result "$BATCH" third
acceptance_build_result "$BATCH" fourth
# Refuse an old result directory, invalid job count, duplicate tasks and absent status.
if acceptance_build_batch "$BATCH" first; then exit 99; fi
if TXPLANE_ACCEPTANCE_BUILD_JOBS=0 acceptance_build_batch "$BATCH-new" first; then exit 99; fi
if acceptance_build_batch "$BATCH-new" first first; then exit 99; fi
if acceptance_build_result "$BATCH" absent; then exit 99; fi
''', BATCH=str(directory), EVENTS=str(directory) + ".events", TXPLANE_ACCEPTANCE_BUILD_JOBS=str(jobs))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            active = peak = starts = 0
            for event in Path(str(directory) + ".events").read_text().splitlines():
                active += 1 if event == "start" else -1
                starts += event == "start"
                peak = max(peak, active)
            self.assertEqual((starts, active), (4, 0))
            self.assertEqual(peak, jobs)

    def test_t9_precompiles_unpinned_and_preserves_formal_measurement(self):
        tools = self.base / "bin"
        tools.mkdir()
        cargo = tools / "cargo"
        cargo.write_text('''#!/usr/bin/env python3
import json, os, sys
with open(os.environ["COMMANDS"], "a") as f:
    f.write(json.dumps({"args":sys.argv[1:], "pinned":os.environ.get("TEST_PINNED"),
        "required":os.environ.get("TXPLANE_T9_PERF_REQUIRE_PINNED"),
        "warmup":os.environ.get("TXPLANE_T9_PERF_WARMUP"),
        "repetitions":os.environ.get("TXPLANE_T9_PERF_REPETITIONS")}) + "\\n")
sys.exit(7 if "--no-run" in sys.argv and os.environ.get("FAIL_PRECOMPILE") == "1" else 0)
''')
        taskset = tools / "taskset"
        taskset.write_text('#!/bin/sh\nshift 2\nexport TEST_PINNED=1\nexec "$@"\n')
        cargo.chmod(0o755)
        taskset.chmod(0o755)
        source = (ROOT / "contract-examples/txplane_t9_serial_callback/makefile").read_text()
        # Execute the actual compile/measurement recipes. Other Make prerequisites
        # are covered by the real full gate, not replaced in production.
        commands = "\n".join(line.strip() for line in source.splitlines()
                             if "--no-run" in line or "&& taskset " in line)
        performance_method = next(line.split("=", 1)[1].strip() for line in source.splitlines()
                                  if line.startswith("T9_PERF_METHOD ="))
        commands = commands.replace("$(T9_PERF_METHOD)", performance_method)
        for key, value in {"MAKEFILE_DIR": str(ROOT / "contract-examples/txplane_t9_serial_callback") + "/",
                           "WORKSPACE_ROOT": str(ROOT), "T9_CHAIN_FEATURES": "foundation-e2e",
                           "TXPLANE_T9_SUITE": "7", "T9_HOST_TARGET": str(self.base / "host cache"),
                           "TXPLANE_T9_PERF_CPU": "0", "abspath $(TXPLANE_T9_PERF_OUTPUT)": str(self.base / "performance.json")}.items():
            commands = commands.replace("$(" + key + ")", value)
        commands = commands.replace("$$", "$")
        for fail in (0, 1):
            output = self.base / f"commands-{fail}"
            result = self.shell(commands, PATH=str(tools) + ":" + os.environ["PATH"],
                                COMMANDS=str(output), FAIL_PRECOMPILE=str(fail))
            rows = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual(result.returncode, 7 if fail else 0, result.stderr)
            self.assertEqual(len(rows), 1 if fail else 2)
            self.assertIsNone(rows[0]["pinned"])
            self.assertIn("--no-run", rows[0]["args"])
            if not fail:
                self.assertEqual(rows[1]["pinned"], "1")
                self.assertEqual((rows[1]["required"], rows[1]["warmup"], rows[1]["repetitions"]), ("1", "3", "20"))
                # The measured command also selects one ignored performance method.
                self.assertEqual(rows[0]["args"][:-1], rows[1]["args"][:-5])
                self.assertEqual(rows[1]["args"][-4:], ["--", "--exact", "--ignored", "--nocapture"])

    def test_observe_parallel_builds_all_counts_and_fails_before_publication(self):
        script = ROOT / "contract-examples/txplane_t10_acceptance/build-observe.py"
        for fail in (False, True):
            output = self.base / f"observe-{fail}"
            lock = threading.Lock()
            state = {"active": 0, "peak": 0, "starts": 0, "asm": 0, "verify": 0}

            def command(args, **kwargs):
                if args[0] == "make":
                    with lock:
                        state["starts"] += 1
                        state["active"] += 1
                        state["peak"] = max(state["peak"], state["active"])
                    time.sleep(0.05)
                    with lock:
                        state["active"] -= 1
                    if fail and "/observe-2/" in args[2]:
                        raise subprocess.CalledProcessError(7, args)
                elif args[0] == "riscv64-unknown-elf-as":
                    self.assertEqual(state["active"], 0)
                    state["asm"] += 1
                elif "verify" in args:
                    state["verify"] += 1
                return subprocess.CompletedProcess(args, 0)

            environment = job_environment(TXPLANE_ACCEPTANCE_BUILD_JOBS="2")
            with patch.object(sys, "argv", [str(script), "--output", str(output)]), \
                 patch.dict(os.environ, environment, clear=True), \
                 patch("subprocess.run", side_effect=command), \
                 patch("subprocess.check_output", side_effect=lambda args, **kw: "host: x86_64-unknown-linux-gnu\n" if "-vV" in args else "/tmp/test-sysroot\n"):
                if fail:
                    with self.assertRaises(subprocess.CalledProcessError):
                        runpy.run_path(str(script), run_name="__main__")
                else:
                    runpy.run_path(str(script), run_name="__main__")
            self.assertEqual(state["active"], 0)
            self.assertLessEqual(state["peak"], 2)
            self.assertEqual(state["asm"], 0 if fail else 4)
            if not fail:
                self.assertEqual((state["starts"], state["verify"]), (6, 6))
                self.assertEqual({p.name for p in output.glob("observe-*")},
                                 {f"observe-{n}" for n in (0, 1, 2, 8, 9, 20)}
                                 | {"observe-layout.inc"})

    def test_inventory_precompile_keeps_original_features_and_stops_on_failure(self):
        source = (ROOT / "vm/scripts/e2e-txplane-t6-t8.sh").read_text()
        arrays = source[source.index("ABI_CMD=("):source.index("declare -A DISCOVERED_COUNT")]
        start = source.index("precompile_inventory() {")
        function = source[start:source.index("\n}", start) + 2]
        command = r'''
PROFILE=release OFFLINE=1 PACKER_TARGET=/tmp/packer PACKER_MANIFEST=/tmp/packer/Cargo.toml
cargo() {
  printf '%s\n' "$*"
  [[ "${FAIL_PRECOMPILE:-0}" == 0 ]]
}
python3() {
  if [[ "${2:-}" == */scripts/txplane-build.py ]]; then shift 4; cargo "$@";
  else command python3 "$@"; fi
}
''' + arrays + function + "\nprecompile_inventory"
        good = self.shell(command, FAIL_PRECOMPILE="0")
        self.assertEqual(good.returncode, 0, good.stderr)
        rows = good.stdout.splitlines()
        self.assertEqual(len(rows), 3)
        self.assertIn("--features riscv32-vm,software-mmu-only", rows[0])
        self.assertIn("--features riscv32-vm", rows[1])
        self.assertIn("--features foundation-e2e", rows[2])
        for row in rows:
            self.assertIn("--release", row)
            self.assertIn("--offline", row)
            self.assertIn("--no-run", row)
        bad = self.shell(command, FAIL_PRECOMPILE="1")
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(len(bad.stdout.splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
