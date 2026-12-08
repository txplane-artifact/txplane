#!/usr/bin/env bash
# T9 strict acceptance: formal P01-P07 evidence plus all mapped correctness cases.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
T9_DIR="$REPO_ROOT/contract-examples/txplane_t9_serial_callback"
RESULTS_ROOT="${TXPLANE_T9_RESULTS:-$REPO_ROOT/target/t9-e2e}"
WARMUP="${TXPLANE_T9_PERF_WARMUP:-3}"
REPETITIONS="${TXPLANE_T9_PERF_REPETITIONS:-20}"

usage() {
  cat <<'EOF'
Usage: e2e-txplane-9.sh [--list|--correctness-only]

Run the following stages in order (functional tests can run in separate processes):
  1. Check the source workspace and toolchains.
  2. Collect the P01-P07 performance report (12 variants) on one CPU.
  3. Rebuild the Stable V1 / Suite 7 Kernel, BPA and security modules, then run all T9 component and real RV32 cases.
  4. Verify 45 cases, ten correctness invariants and the performance evidence, then print the results directory.

Defaults: warm-up=3, repetitions=20. Override with TXPLANE_T9_PERF_WARMUP,
TXPLANE_T9_PERF_REPETITIONS, TXPLANE_T9_PERF_CPU or TXPLANE_T9_RESULTS.
TXPLANE_TEST_JOBS=1..4 sets functional test parallelism. Performance measurements run serially.
--correctness-only runs the same Stable V1 / Suite 7 functional checks and ten invariants, skipping P01-P07.
Strict acceptance requires a clean source workspace at startup. Known build artifacts are excluded from the source check.
EOF
}

MODE=full
if [[ $# -gt 1 ]]; then usage >&2; exit 2; fi
case "${1:-}" in
  "") ;;
  --list)
    python3 -B - "$T9_DIR/contracts/acceptance-map.json" "$REPO_ROOT/scripts/acceptance" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[2])
from t9_suite_inventory import mapped_suites
value = json.load(open(sys.argv[1]))
suites = mapped_suites(value)
assert value['performance_cases'] == [f'P{i:02}' for i in range(1, 8)]
for row in suites:
    print('LISTED', row['name'], row['test'], ','.join(row['cases']))
for case in value['performance_cases']:
    print('LISTED', case, 'formal performance; warmup>=3, repetitions>=20')
print('T9 inventory only; no product acceptance was executed.')
PY
    exit $? ;;
  --correctness-only) MODE=correctness ;;
  -h|--help) usage; exit 0 ;;
  *) printf 'error: unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
esac

source_changes() {
  python3 -B "$REPO_ROOT/experiments/support/runner/workspace_paths.py" --status "$REPO_ROOT" --acceptance
}

if ! changes=$(source_changes) || [[ -n "$changes" ]]; then
  printf 'T9 strict acceptance requires a clean source worktree:\n' >&2
  printf '%s\n' "$changes" >&2
  exit 2
fi

source "$REPO_ROOT/vm/scripts/build-toolchain-preflight.sh"
prepare_acceptance_build_cache 7 || exit 2
# Keep every native T9 invocation on the backend selected by its caller. The
# Makefile defaults this value for direct software runs; exporting its actual
# make variable here
# prevents the formal performance compile from silently dropping Host-MMU.
export T9_CHAIN_FEATURES="$(acceptance_memory_features foundation-e2e)"

if [[ -x /usr/lib/llvm-14/bin/llvm-nm ]]; then
  export PATH="/usr/lib/llvm-14/bin:$PATH"
fi
command -v llvm-nm >/dev/null || {
  echo "llvm-nm is required; add /usr/lib/llvm-14/bin to PATH" >&2
  exit 2
}

if [[ -z "${TXPLANE_T9_PERF_CPU:-}" ]]; then
  TXPLANE_T9_PERF_CPU="$(python3 -B - <<'PY'
import os
print(min(os.sched_getaffinity(0)))
PY
)"
fi

mkdir -p "$RESULTS_ROOT"
RUN_DIR="$(mktemp -d "$RESULTS_ROOT/run-XXXXXX")"
PERFORMANCE_REPORT="$RUN_DIR/performance.json"
ACCEPTANCE_REPORT="$RUN_DIR/acceptance.json"
PERFORMANCE_LOG="$RUN_DIR/performance.log"
ACCEPTANCE_LOG="$RUN_DIR/acceptance.log"
export TXPLANE_T9_BUILD_LOGS="$RUN_DIR/module-builds"
printf 'stage\tseconds\texit\n' >"$RUN_DIR/timings.tsv"

printf 'T9 result directory: %s\n' "$RUN_DIR"
printf 'T9 parameters: mode=%s cpu=%s warmup=%s repetitions=%s suite=7\n' \
  "$MODE" "$TXPLANE_T9_PERF_CPU" "$WARMUP" "$REPETITIONS"

PERFORMANCE_RC=0
PERFORMANCE_STATUS=SKIPPED_BY_MODE
stage_started=$SECONDS
if [[ "$MODE" == full ]]; then
  TXPLANE_T9_PERF_WARMUP="$WARMUP" \
  TXPLANE_T9_PERF_REPETITIONS="$REPETITIONS" \
  make -C "$T9_DIR" measure-t9-formal \
    TXPLANE_T9_SUITE=7 \
    TXPLANE_T9_PERF_CPU="$TXPLANE_T9_PERF_CPU" \
    TXPLANE_T9_PERF_OUTPUT="$PERFORMANCE_REPORT" \
    2>&1 | tee "$PERFORMANCE_LOG"
  PERFORMANCE_RC="${PIPESTATUS[0]}"
  if [[ "$PERFORMANCE_RC" -eq 0 ]]; then PERFORMANCE_STATUS=PASS; else PERFORMANCE_STATUS=FAIL; fi
else
  printf 'P01-P07 formal performance collection skipped by correctness-only mode\n' \
    | tee "$PERFORMANCE_LOG"
fi
printf 'performance-and-build\t%s\t%s\n' "$((SECONDS-stage_started))" "$PERFORMANCE_RC" >>"$RUN_DIR/timings.tsv"

stage_started=$SECONDS
if [[ "$PERFORMANCE_RC" -eq 0 ]]; then
  ACCEPTANCE_ARGS=(--keep-logs --output "$ACCEPTANCE_REPORT")
  if [[ "$MODE" == full ]]; then
    ACCEPTANCE_ARGS+=(--performance-report "$PERFORMANCE_REPORT")
  else
    ACCEPTANCE_ARGS+=(--correctness-only)
  fi
  "$REPO_ROOT/scripts/acceptance/e2e-t9-acceptance.sh" "${ACCEPTANCE_ARGS[@]}" \
    2>&1 | tee "$ACCEPTANCE_LOG"
  ACCEPTANCE_RC="${PIPESTATUS[0]}"
else
  echo "formal performance collection failed; correctness acceptance was not started" \
    | tee "$ACCEPTANCE_LOG"
  ACCEPTANCE_RC=1
fi
printf 'correctness\t%s\t%s\n' "$((SECONDS-stage_started))" "$ACCEPTANCE_RC" >>"$RUN_DIR/timings.tsv"

SOURCE_DIRTY=0
if ! changes=$(source_changes) || [[ -n "$changes" ]]; then
  SOURCE_DIRTY=1
  printf 'source worktree changed during T9 execution:\n' >&2
  printf '%s\n' "$changes" >&2
fi

if [[ "$PERFORMANCE_RC" -eq 0 && "$ACCEPTANCE_RC" -eq 0 && "$SOURCE_DIRTY" -eq 0 ]]; then
  STATUS=PASS
  RC=0
else
  STATUS=FAIL
  RC=1
fi

if [[ "$MODE" == correctness ]]; then
  printf 'TXPLANE_E2E_SUMMARY scope=t9-correctness-regression mode=correctness status=%s performance=%s acceptance_rc=%s source_dirty=%s result_dir=%s\n' \
    "$STATUS" "$PERFORMANCE_STATUS" "$ACCEPTANCE_RC" "$SOURCE_DIRTY" "$RUN_DIR"
else
  printf 'TXPLANE_E2E_SUMMARY scope=t9-final-acceptance mode=run status=%s performance_rc=%s acceptance_rc=%s source_dirty=%s result_dir=%s\n' \
    "$STATUS" "$PERFORMANCE_RC" "$ACCEPTANCE_RC" "$SOURCE_DIRTY" "$RUN_DIR"
fi
exit "$RC"
