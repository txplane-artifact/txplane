#!/usr/bin/env python3
"""Validate bounded workers, failure propagation, log retention and parent state."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from acceptance_test_env import job_environment

HELPER = Path(__file__).with_name('acceptance-build-jobs.sh').resolve()
TEMP_ROOT = HELPER.parents[2] / 'target/gate-unit-tmp'
TEMP_ROOT.mkdir(parents=True, exist_ok=True)


class BuildJobsTests(unittest.TestCase):
    def run_jobs(self, jobs, strict="0"):
        with tempfile.TemporaryDirectory(dir=TEMP_ROOT) as tmp:
            result = subprocess.run(['bash', '-c', '''
set -uo pipefail
source "$HELPER"
STRICT_SOURCE="$TEST_STRICT"
configure_acceptance_build_jobs || exit
work() {
  printf 'start %s\\n' "$(date +%s%N)"
  sleep "$1"
  printf 'end %s\\n' "$(date +%s%N)"
  return "$2"
}
acceptance_build_submit "$OUT/a" work .15 7
acceptance_build_submit "$OUT/b" work .05 0
acceptance_build_submit "$OUT/c" work .05 9
for name in a b c; do
  status=0
  acceptance_build_execute "$OUT/$name" false || status=$?
  printf '%s=%s\\n' "$name" "$status"
done
changed=0
parent_action() { changed=42; }
acceptance_build_execute "$OUT/parent" parent_action
printf 'parent=%s\\n' "$changed"
acceptance_build_drain
printf 'remaining=%s\\n' "${#ACCEPTANCE_BUILD_PID[@]}"
'''], env=job_environment() | {'HELPER': str(HELPER), 'OUT': tmp, 'TXPLANE_BUILD_JOBS': str(jobs),
                       'CARGO_BUILD_JOBS': str(jobs), 'TEST_STRICT': strict},
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for value in ('a=7', 'b=0', 'c=9', 'parent=42', 'remaining=0'):
                self.assertIn(value, result.stdout)
            events = []
            for name in ('a', 'b', 'c'):
                lines = (Path(tmp) / name).read_text().splitlines()
                self.assertEqual(len(lines), 2)
                for line in lines:
                    kind, timestamp = line.split()
                    events.append((int(timestamp), 1 if kind == 'start' else -1))
            active = peak = 0
            for _, change in sorted(events):
                active += change
                peak = max(peak, active)
            self.assertEqual(active, 0)
            return peak

    def test_serial_and_parallel_bound(self):
        self.assertEqual(self.run_jobs(1), 1)
        self.assertEqual(self.run_jobs(2), 2)

    def test_fixture_owns_configuration_under_prepared_campaign(self):
        parent = dict(TXPLANE_CONFIG_CLI='{"build.parallelism.build_jobs":4}',
                      TXPLANE_CONFIG='/missing/parent.toml', TXPLANE_LOCAL_CONFIG='/missing/local.toml',
                      TXPLANE_CONFIG_BUILD_JOBS='2', CARGO_BUILD_JOBS='2', TXPLANE_TEST_JOBS='4')
        with patch.dict(os.environ, parent):
            for jobs in ('1','2'):
                selected = subprocess.run(
                    ['bash','-c','source "$HELPER" && configure_acceptance_build_jobs && echo "$CARGO_BUILD_JOBS"'],
                    env=job_environment(HELPER=str(HELPER), TXPLANE_BUILD_JOBS=jobs),
                    capture_output=True, text=True, check=True)
                self.assertEqual(selected.stdout.strip(), jobs)
            self.assertEqual({key: os.environ[key] for key in parent}, parent)

    def test_conflicting_job_aliases_remain_rejected(self):
        result = subprocess.run(
            ['bash', '-c', 'source "$HELPER"; configure_acceptance_build_jobs'],
            env=job_environment(HELPER=str(HELPER), TXPLANE_BUILD_JOBS='1', CARGO_BUILD_JOBS='2'),
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('conflicts with legacy CARGO_BUILD_JOBS', result.stderr)

    def test_fast_flags_are_scoped_to_host_commands(self):
        env = job_environment(HELPER=str(HELPER))
        env.pop('TXPLANE_FAST_HOST_BUILD', None)
        env.pop('CARGO_PROFILE_RELEASE_LTO', None)
        env.pop('CARGO_PROFILE_RELEASE_CODEGEN_UNITS', None)
        result = subprocess.run(['bash', '-c', '''
source "$HELPER"
STRICT_SOURCE=0 PROFILE=release
configure_acceptance_build_jobs
"${HOST_CARGO_ENV[@]}" bash -c 'echo host=$CARGO_PROFILE_RELEASE_LTO/$CARGO_PROFILE_RELEASE_CODEGEN_UNITS'
bash -c 'echo guest=${CARGO_PROFILE_RELEASE_LTO-unset}/${CARGO_PROFILE_RELEASE_CODEGEN_UNITS-unset}'
TXPLANE_FAST_HOST_BUILD=0
configure_acceptance_build_jobs
echo optout=${#HOST_CARGO_ENV[@]}
STRICT_SOURCE=1 TXPLANE_FAST_HOST_BUILD=1
configure_acceptance_build_jobs
echo strict=${#HOST_CARGO_ENV[@]}
'''], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        for expected in ('host=false/16', 'guest=unset/unset', 'optout=0', 'strict=0'):
            self.assertIn(expected, result.stdout)

    def test_tools_use_selected_shared_cache_paths(self):
        with tempfile.TemporaryDirectory(dir=TEMP_ROOT) as tmp:
            base = Path(tmp)
            packer = base / 'shared packer/release/rust_bpa_pack'
            metadata = base / 'shared metadata/debug/gen_contract_meta'
            for binary in (packer, metadata):
                binary.parent.mkdir(parents=True)
                binary.write_text('#!/bin/sh\nexit 0\n')
                binary.chmod(0o755)
            result = subprocess.run(['bash', '-eu', '-c', r'''
source "$HELPER"
cargo() { printf '%s\n' "$@"; }
python3() {
  if [[ "${2:-}" == */scripts/txplane-build.py ]]; then shift 4; cargo "$@";
  else command python3 "$@"; fi
}
acceptance_build_tools "$REPO_ROOT/packer/Cargo.toml" "$PACKER"
'''], env=job_environment() | {'HELPER': str(HELPER), 'REPO_ROOT': str(base),
                'PACKER': str(packer), 'GEN_CONTRACT_META_BUILD_TARGET_DIR': str(metadata.parents[1]),
                'OFFLINE': '1'}, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = result.stdout.splitlines()
            targets = [lines[i + 1] for i, value in enumerate(lines) if value == '--target-dir']
            self.assertEqual(targets, [str(packer.parents[1]), str(metadata.parents[1])])

    def test_strict_parallelism_keeps_failures_logs_and_parent_state(self):
        self.assertEqual(self.run_jobs(2, strict="1"), 2)

    def test_strict_mode_bounds_workers_without_changing_build_flags(self):
        result = subprocess.run(['bash', '-c', 'source "$HELPER"; STRICT_SOURCE=1; configure_acceptance_build_jobs; echo "$ACCEPTANCE_BUILD_JOBS"'],
                                env=job_environment() | {'HELPER': str(HELPER), 'TXPLANE_BUILD_JOBS': '4'}, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), '4')


if __name__ == '__main__':
    unittest.main()
