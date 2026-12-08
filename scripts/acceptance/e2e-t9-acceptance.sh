#!/usr/bin/env bash
# T9 real RV32 acceptance runner. Static expectations remain in cases.json;
# this script writes a separate, immutable result for the current execution.
set -euo pipefail

WORKSPACE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
T9_DIR="$WORKSPACE_ROOT/contract-examples/txplane_t9_serial_callback"
SECURITY_DIR="$T9_DIR/security-modules"
KERNEL_DIR="$WORKSPACE_ROOT/kernel"
CATALOG="$T9_DIR/contracts/cases.json"
MAPPING="$T9_DIR/contracts/acceptance-map.json"
REPORTER="$WORKSPACE_ROOT/scripts/acceptance/t9-acceptance-report.py"
PERFORMANCE_REPORT=""
ALLOW_INCOMPLETE=0
CORRECTNESS_ONLY=0
LIST_METHODS=0
KEEP_LOGS=0
ABI_SUITE=7
OUTPUT="${TXPLANE_T9_ACCEPTANCE_OUTPUT:-$WORKSPACE_ROOT/target/t9-e2e/t9-acceptance-result-$(date -u +%Y%m%dT%H%M%SZ)-$$.json}"

usage() {
  cat <<'EOF'
usage:
  scripts/acceptance/e2e-t9-acceptance.sh [options]

Options:
  --output PATH                New JSON result path (default: unique file in target/t9-e2e)
  --performance-report PATH    Verified P01-P07 formal-candidate JSON
  --correctness-only           Run functional acceptance and explicitly skip P01-P07
  --list-methods               Check registered methods against the compiled test binary and exit
  --allow-incomplete           Allow incomplete cases/invariants, but never FAIL
  --keep-logs                  Keep the temporary build/test logs
  -h, --help                   Show this message

The default exit status is strict: 0=all cases and invariants PASS,
1=gate/test failure, 3=incomplete cases or invariant evidence.
EOF
}

fail_usage() {
  echo "error: $*" >&2
  usage >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output)
      [[ $# -ge 2 ]] || fail_usage "--output requires a path"
      OUTPUT="$2"
      shift 2
      ;;
    --performance-report)
      [[ $# -ge 2 ]] || fail_usage "--performance-report requires a path"
      PERFORMANCE_REPORT="$2"
      shift 2
      ;;
    --correctness-only)
      CORRECTNESS_ONLY=1
      shift
      ;;
    --list-methods)
      LIST_METHODS=1
      shift
      ;;
    --allow-incomplete)
      ALLOW_INCOMPLETE=1
      shift
      ;;
    --keep-logs)
      KEEP_LOGS=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail_usage "unknown argument: $1"
      ;;
  esac
done

[[ ! -e "$OUTPUT" ]] || fail_usage "output already exists: $OUTPUT"
[[ "$CORRECTNESS_ONLY" != 1 || -z "$PERFORMANCE_REPORT" ]] \
  || fail_usage "--correctness-only cannot be combined with --performance-report"
[[ -z "$PERFORMANCE_REPORT" || -f "$PERFORMANCE_REPORT" ]] \
  || fail_usage "performance report not found: $PERFORMANCE_REPORT"
# Override any inherited test selector: one invocation must use one Suite.
export TXPLANE_T9_SUITE="$ABI_SUITE"
source "$WORKSPACE_ROOT/vm/scripts/build-toolchain-preflight.sh"
REPO_ROOT="$WORKSPACE_ROOT"
prepare_acceptance_build_cache "$ABI_SUITE"
HOST_TARGET="${TXPLANE_ACCEPTANCE_HOST_TARGET:-$WORKSPACE_ROOT/target}"

OUTPUT="$(realpath -m -- "$OUTPUT")"
mkdir -p "$(dirname "$OUTPUT")"
# Keep evidence beside the report: Stable removes its temporary source checkout.
LOG_DIR="$(mktemp -d "$(dirname "$OUTPUT")/txplane-t9-acceptance.XXXXXX")"
STATUS_TSV="$LOG_DIR/status.tsv"
touch "$STATUS_TSV"
cleanup() {
  if [[ "$KEEP_LOGS" == "1" ]]; then
    printf '\nT9 acceptance logs kept at %s\n' "$LOG_DIR"
  else
    rm -rf "$LOG_DIR"
  fi
}
trap cleanup EXIT

# Use the same Stable V1 suite-to-method mapping for execution and reporting.
python3 -B "$WORKSPACE_ROOT/scripts/acceptance/t9_suite_inventory.py" "$MAPPING" >"$LOG_DIR/mapped-suites.txt"
GRANT_ORACLE="$(python3 -B "$WORKSPACE_ROOT/scripts/acceptance/t9_suite_inventory.py" "$MAPPING" --selector grant_oracle_module)"
mapfile -t SUITES <"$LOG_DIR/mapped-suites.txt"

POOL_HELPER="$WORKSPACE_ROOT/vm/scripts/acceptance-test-pool.py"
prepare_test_executable() {
  python3 -B "$WORKSPACE_ROOT/scripts/txplane-build.py" run cargo test --release --target-dir "$HOST_TARGET" --offline --locked --manifest-path "$WORKSPACE_ROOT/Cargo.toml" \
    -p txplane-chain --features "$(acceptance_memory_features foundation-e2e)" \
    --test serial_callbacks --no-run --message-format=json >"$LOG_DIR/test-build.json" 2>"$LOG_DIR/test-build.log" &&
    TEST_EXECUTABLE="$(python3 -B "$POOL_HELPER" --cargo-messages "$LOG_DIR/test-build.json" \
      --target serial_callbacks --output-dir "$LOG_DIR/test-binary")"
}

if [[ "$LIST_METHODS" == 1 ]]; then
  prepare_test_executable || { cat "$LOG_DIR/test-build.log" >&2; exit 1; }
  python3 -B "$WORKSPACE_ROOT/scripts/acceptance/t9_suite_inventory.py" "$MAPPING" --executable "$TEST_EXECUTABLE"
  exit
fi
if [[ -x /usr/lib/llvm-14/bin/llvm-nm ]]; then
  export PATH="/usr/lib/llvm-14/bin:$PATH"
fi
command -v llvm-nm >/dev/null || fail_usage "llvm-nm is required; add /usr/lib/llvm-14/bin to PATH"

step() {
  printf '\n[%s/7] %s\n' "$1" "$2"
}

run_recorded() {
  local kind="$1"
  local name="$2"
  local log="$3"
  shift 3
  local cargo_test=0
  local command_script="${3:-}"
  if [[ "${1##*/}" == cargo && "${2:-}" == test ]] ||
     [[ "${command_script##*/}" == txplane-build.py && "${4:-}" == run && "${5:-}" == cargo && "${6:-}" == test ]]; then
    cargo_test=1
  fi
  set +e
  "$@" 2>&1 | tee "$log"
  local rc="${PIPESTATUS[0]}"
  set -e
  if [[ "$rc" -eq 0 && "$cargo_test" -eq 1 ]] &&
      ! grep -Eq '^test result: ok\. [1-9][0-9]* passed; 0 failed;' "$log"; then
    printf 'FAIL: Cargo returned success without executing any passing tests: %s\n' "$name" >&2
    rc=1
  fi
  if [[ "$rc" -eq 0 ]]; then
    printf '%s\t%s\tPASS\t%s\n' "$kind" "$name" "$log" >>"$STATUS_TSV"
  else
    printf '%s\t%s\tFAIL\t%s\n' "$kind" "$name" "$log" >>"$STATUS_TSV"
  fi
  return "$rc"
}

skip_recorded() {
  printf '%s\t%s\tSKIP\t%s\n' "$1" "$2" "not-run" >>"$STATUS_TSV"
}

BUILD_OK=1
run_recorded GATE invariant-oracle "$LOG_DIR/invariant-oracle.log" \
  python3 "$WORKSPACE_ROOT/scripts/tests/test_t9_invariant_report.py" || BUILD_OK=0
run_recorded GATE acceptance-oracle "$LOG_DIR/acceptance-oracle.log" \
  python3 "$WORKSPACE_ROOT/scripts/tests/test_t9_acceptance_report.py" || BUILD_OK=0
run_recorded GATE performance-oracle "$LOG_DIR/performance-oracle.log" \
  python3 -B "$T9_DIR/scripts/test-performance-report.py" || BUILD_OK=0
# Preserve the measured Kernel before building the separate security-evidence
# Kernel. Their digests differ; the report must match the measured binary.
PERFORMANCE_KERNEL=""
if [[ -n "$PERFORMANCE_REPORT" ]]; then
  PERFORMANCE_KERNEL="$LOG_DIR/performance-kernel.elf"
  cp "$KERNEL_DIR/kernel.elf" "$PERFORMANCE_KERNEL"
fi
step 1 "rebuild and verify the T9 BPA"
run_recorded GATE bpa "$LOG_DIR/bpa.log" make -C "$T9_DIR" verify-bpa || BUILD_OK=0

step 2 "rebuild four RV32 security modules and the isolated N17 fault probe"
if [[ "$BUILD_OK" == "1" ]]; then
  run_recorded GATE security-modules "$LOG_DIR/security-modules.log" make -C "$SECURITY_DIR" all || BUILD_OK=0
else
  skip_recorded GATE security-modules
fi

step 3 "rebuild the real RV32 Kernel"
if [[ "$BUILD_OK" == "1" ]]; then
  run_recorded GATE kernel "$LOG_DIR/kernel.log" \
    bash "$WORKSPACE_ROOT/vm/scripts/build-toolchain-preflight.sh" --kernel "$WORKSPACE_ROOT" --features security-evidence || BUILD_OK=0
else
  skip_recorded GATE kernel
fi

step 4 "run T9 contract and security-module component tests"
if [[ "$BUILD_OK" == "1" ]]; then
  run_recorded GATE packer-t9-validation "$LOG_DIR/packer-t9-validation.log" \
    python3 -B "$WORKSPACE_ROOT/scripts/txplane-build.py" run cargo test --release --target-dir "${RUST_BPA_PACK_BUILD_TARGET_DIR:-$WORKSPACE_ROOT/sdk-and-tools/tools/source/rust_bpa_pack/target}" --offline --locked \
      --manifest-path "$WORKSPACE_ROOT/sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml" \
      --bin rust_bpa_pack --features t9-validation || BUILD_OK=0
  run_recorded GATE contract-components "$LOG_DIR/contract-components.log" \
    python3 -B "$WORKSPACE_ROOT/scripts/txplane-build.py" run cargo test --release --offline --manifest-path "$T9_DIR/contracts/Cargo.toml" || BUILD_OK=0
  if [[ "$BUILD_OK" == "1" ]]; then
    run_recorded GATE security-components "$LOG_DIR/security-components.log" \
      make -C "$SECURITY_DIR" check || BUILD_OK=0
  else
    skip_recorded GATE security-components
  fi
else
  skip_recorded GATE packer-t9-validation
  skip_recorded GATE contract-components
  skip_recorded GATE security-components
fi

# This gate checks the read-only evidence decoder, not a guest Kernel unit
# test. It uses the repository's selected toolchain without a version override.
if [[ "$BUILD_OK" == "1" ]]; then
  run_recorded GATE grant-evidence "$LOG_DIR/grant-evidence.log" \
    python3 -B "$WORKSPACE_ROOT/scripts/txplane-build.py" run cargo test --release --target-dir "$HOST_TARGET" --offline --manifest-path "$WORKSPACE_ROOT/Cargo.toml" \
      -p txplane-chain --features "$(acceptance_memory_features foundation-e2e)" --lib \
      grant_snapshot_requires_complete_versioned_authority || BUILD_OK=0
else
  skip_recorded GATE grant-evidence
fi

if [[ "$BUILD_OK" == "1" ]]; then
  run_recorded GATE lifecycle-observer "$LOG_DIR/lifecycle-observer.log" \
    python3 -B "$WORKSPACE_ROOT/scripts/txplane-build.py" run cargo test --release --target-dir "$HOST_TARGET" --offline --manifest-path "$WORKSPACE_ROOT/Cargo.toml" \
      -p riscv32_vm --features "$(acceptance_memory_features test-support)" --lib core::test_support::tests || BUILD_OK=0
else
  skip_recorded GATE lifecycle-observer
fi

if [[ "$BUILD_OK" == "1" ]]; then
  run_recorded GATE grant-publication-oracle "$LOG_DIR/grant-publication-oracle.log" \
    python3 -B "$WORKSPACE_ROOT/scripts/txplane-build.py" run cargo test --release --target-dir "$HOST_TARGET" --offline --manifest-path "$WORKSPACE_ROOT/Cargo.toml" \
      -p txplane-chain --features "$(acceptance_memory_features foundation-e2e)" --test serial_callbacks \
      "${GRANT_ORACLE}::" -- --test-threads=1 || BUILD_OK=0
else
  skip_recorded GATE grant-publication-oracle
fi

if [[ "$ABI_SUITE" == 7 ]]; then
  if [[ "$BUILD_OK" == 1 ]]; then
    run_recorded GATE stable-release "$LOG_DIR/stable-release.log" \
      python3 -B "$WORKSPACE_ROOT/common/txplane_abi/tests/stable_release.py" --self-test || BUILD_OK=0
    run_recorded GATE stable-module "$LOG_DIR/stable-module.log" \
      make -C "$SECURITY_DIR" grant_shape_guard || BUILD_OK=0
    run_recorded GATE stable-chain-admission "$LOG_DIR/stable-chain-admission.log" \
      python3 -B "$WORKSPACE_ROOT/scripts/txplane-build.py" run cargo test --release --target-dir "$HOST_TARGET" --offline --locked --manifest-path "$WORKSPACE_ROOT/Cargo.toml" \
        -p txplane-chain --features "$(acceptance_memory_features foundation-e2e)" --lib \
        stable_security_requires_explicit_v3_or_v4_and_rejects_historical_requirements || BUILD_OK=0
    run_recorded GATE stable-vm-admission "$LOG_DIR/stable-vm-admission.log" \
      python3 -B "$WORKSPACE_ROOT/scripts/txplane-build.py" run cargo test --release --target-dir "$HOST_TARGET" --offline --locked --manifest-path "$WORKSPACE_ROOT/Cargo.toml" \
        -p riscv32_vm --features "$(acceptance_memory_features test-support)" --lib \
        core::t9_tests::suite6_requires_explicit_kernel_and_never_downgrades_security_v3 || BUILD_OK=0
  else
    skip_recorded GATE stable-release
    skip_recorded GATE stable-module
    skip_recorded GATE stable-chain-admission
    skip_recorded GATE stable-vm-admission
  fi
fi

step 5 "run mapped real RV32 integration suites"
if [[ "$BUILD_OK" == 1 ]]; then
  if prepare_test_executable; then
    printf 'GATE\ttest-precompile\tPASS\t%s\n' "$LOG_DIR/test-build.log" >>"$STATUS_TSV"
  else
    printf 'GATE\ttest-precompile\tFAIL\t%s\n' "$LOG_DIR/test-build.log" >>"$STATUS_TSV"
    BUILD_OK=0
  fi
fi
if [[ "$BUILD_OK" == 1 ]]; then
  python3 -B - "$LOG_DIR" "$TEST_EXECUTABLE" "$WORKSPACE_ROOT" "${SUITES[@]}" <<'PYJOBS'
import json,sys
from pathlib import Path
logs,binary,root,*suites=sys.argv[1:]
jobs=[]
for item in suites:
    name,method=item.split(':',1)
    jobs.append(dict(id=name,argv=[binary,method,'--exact','--nocapture','--test-threads=1'],
                     cwd=root,log=str(Path(logs)/f'{name}.log'),expected_tests=1))
Path(logs,'pool-jobs.json').write_text(json.dumps(jobs))
PYJOBS
  pool_rc=0
  python3 -B "$POOL_HELPER" --jobs-file "$LOG_DIR/pool-jobs.json" --output-dir "$LOG_DIR/test-pool" || pool_rc=$?
  # Only the parent writes the status map consumed by the original case and invariant reporters.
  if [[ -f "$LOG_DIR/test-pool/summary.json" ]]; then
    python3 -B - "$LOG_DIR/test-pool/summary.json" >>"$STATUS_TSV" <<'PYSTATUS'
import json,sys
for row in json.load(open(sys.argv[1]))['jobs']:
    print('SUITE',row['id'],'PASS' if row['status']=='PASS' else 'FAIL',row.get('log','not-run'),sep='\t')
PYSTATUS
  else
    for item in "${SUITES[@]}"; do skip_recorded SUITE "${item%%:*}"; done
  fi
  [[ "$pool_rc" == 0 ]] || printf 'GATE\ttest-pool\tFAIL\t%s\n' "$LOG_DIR/test-pool" >>"$STATUS_TSV"
else
  for item in "${SUITES[@]}"; do skip_recorded SUITE "${item%%:*}"; done
fi

step 6 "verify optional P01-P07 performance evidence"
if [[ -n "$PERFORMANCE_REPORT" && "$BUILD_OK" == "1" ]]; then
  run_recorded GATE performance-report "$LOG_DIR/performance-report.log" \
    python3 "$T9_DIR/scripts/verify-performance-report.py" \
      --expected-suite "$ABI_SUITE" --current-artifacts-root "$WORKSPACE_ROOT" \
      --kernel "$PERFORMANCE_KERNEL" "$PERFORMANCE_REPORT" || true
else
  skip_recorded GATE performance-report
fi

step 7 "emit per-case results and acceptance summary"
REPORT_ARGS=(
  --repo-root "$WORKSPACE_ROOT"
  --catalog "$CATALOG"
  --mapping "$MAPPING"
  --status-tsv "$STATUS_TSV"
  --output "$OUTPUT"
  --abi-suite "$ABI_SUITE"
)
if [[ -n "$PERFORMANCE_REPORT" ]]; then
  REPORT_ARGS+=(--performance-report "$PERFORMANCE_REPORT")
fi
if [[ "$ALLOW_INCOMPLETE" == "1" ]]; then
  REPORT_ARGS+=(--allow-incomplete)
fi
if [[ "$CORRECTNESS_ONLY" == "1" ]]; then
  REPORT_ARGS+=(--correctness-only)
fi
if [[ "$KEEP_LOGS" == "1" ]]; then
  REPORT_ARGS+=(--logs-retained)
fi
set +e
python3 "$REPORTER" "${REPORT_ARGS[@]}"
REPORT_RC="$?"
set -e
printf 'T9 acceptance report: %s\n' "$OUTPUT"
exit "$REPORT_RC"
