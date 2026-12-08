#!/usr/bin/env bash
# SDK and contract-artifact regression.
#
# This is the maintained SDK/contract regression boundary.
# It checks the host-side SDK/tooling, the RV32 guest build, metadata/ELF/BPA
# generation, and the maintained contract fixtures. Selected contract entries
# are also executed through the real deploy + invoke path in regression.sh.

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SDK_DIR="$ROOT_DIR/sdk-and-tools"
SDK_CRATES_DIR="$SDK_DIR/crates"
PACKER_DIR="$SDK_DIR/tools/source/rust_bpa_pack"
META_DIR="$SDK_DIR/tools/source/gen_contract_meta"
CONTRACT_DIR="$ROOT_DIR/contract-examples"
LOG_DIR="$ROOT_DIR/target/sdk-contract-regression"
META_BUILD_TARGET="$LOG_DIR/gen-contract-meta-target"
META_BIN="$META_BUILD_TARGET/release/gen_contract_meta"
COMPONENT_MATRIX="$ROOT_DIR/scripts/component-test-matrix.tsv"

# This component regression owns the SDK/contract artifact boundary and the
# execution paths that the current standalone runner can prove. Real T6/T7
# Kernel/VM acceptance is owned by vm/scripts/e2e-txplane-t1-t8.sh. T8's
# ordinary-contract Governance and FunctionKCall paths are exercised here with
# the same Stable V1 artifacts consumed by the authoritative T6-T8 acceptance.

PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$ROOT_DIR/scripts/configure.py" value --field build.host_profile)}" || exit 2
OFFLINE="${OFFLINE:-1}"
FULL_CONTRACT_BUILD="${FULL_CONTRACT_BUILD:-0}"
CLEAN_CONTRACT_BUILD="${CLEAN_CONTRACT_BUILD:-0}"

# Contract projects whose artifacts are checked by this regression. The
# execution projects below are also exercised through regression.sh.
CONTRACT_PROJECTS=(
  txplane_fib_entry
  txplane_fib_entry1
  txplane_entry_adapters
  txplane_foundation_acceptance
  txplane_market_front
  txplane_negative_jump
  txplane_object_handler
  txplane_object_market
  txplane_object_market_t6
  txplane_trust_group
  txplane_t8_governance
  txplane_t7_entryprobe_v2
)
PACK_PROJECTS=(
  txplane_fib_entry
  txplane_fib_entry1
  txplane_entry_adapters
  txplane_foundation_acceptance
  txplane_market_front
  txplane_negative_jump
  txplane_object_handler
  txplane_object_market
  txplane_object_market_t6
  txplane_trust_group
  txplane_t8_governance
  txplane_t7_entryprobe_v2
)
T8_FUNCTION_PROJECTS=(
  txplane_t8_function_kcall
)

KERNEL_FEATURES="${TXPLANE_KERNEL_FEATURES:-}"
KERNEL_PROFILE="${TXPLANE_KERNEL_PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$ROOT_DIR/scripts/configure.py" value --field build.kernel_profile)}" || exit 2
KERNEL_PATH="$ROOT_DIR/kernel/kernel.elf"
KERNEL_V1_PATH="$LOG_DIR/kernel-stable-v1.elf"
KERNEL_V2_PATH="$LOG_DIR/kernel-stable-v2.elf"
RUN_CONTRACT_EXECUTION="${RUN_CONTRACT_EXECUTION:-1}"

PASS=0
EXPECTED_FAILURES=0
FAIL=0
CASE_NO=0
FAILURES=()

validate_component_matrix() {
  [[ -f "$COMPONENT_MATRIX" ]] || {
    echo "missing component test matrix: $COMPONENT_MATRIX" >&2
    return 1
  }

  local rows
  if ! rows="$(awk -F '\t' '
    /^[[:space:]]*#/ || NF == 0 { next }
    !header {
      if ($1 != "id" || $2 != "tech_point" || $3 != "component" ||
          $4 != "kind" || $5 != "expectation" || $6 != "command") exit 2
      header = 1
      next
    }
    {
      if (NF != 6 || $1 == "" || $2 == "" || $3 == "" || $4 == "" ||
          $5 == "" || $6 == "") exit 3
      if (seen[$1]++) exit 4
      if ($4 !~ /^(host|rv32-build|artifact|execution)$/) exit 5
      if ($5 !~ /^(pass|expected-failure)$/) exit 6
      rows++
    }
    END {
      if (!header || rows == 0) exit 7
      print rows
    }
  ' "$COMPONENT_MATRIX")"; then
    echo "invalid component test matrix: $COMPONENT_MATRIX" >&2
    return 1
  fi

  local required
  for required in \
    $'kernel-artifact-evidence-interface\tcommon\t' \
    $'stable-v1-capacity-fixtures\tT6/T7/T8\t' \
    $'capacity-contract-handoff\tT6/T7\t' \
    $'k23-owner-rights-handoff\tT5/K23\t' \
    $'k24-artifact-composition\tT7/T8\t' \
    $'bpa-object-market-t6\tT6\t' \
    $'bpa-t7-entryprobe-v2\tT7\t' \
    $'t7-rust-guard-rv32-component\tT7\t' \
    $'bpa-t8-governance\tT8\t' \
    $'t8-function-artifact\tT8\t' \
    $'exec-t8-governance-function\tT8\t' \
    $'exec-t8-governance-entry-selectable\tT8\t' \
    $'exec-t8-governance-kcall-only\tT8\t' \
    $'exec-t8-function-kcall\tT8\t'; do
    grep -Fq "$required" "$COMPONENT_MATRIX" || {
      echo "component test matrix is missing required entry: ${required%%$'\t'*}" >&2
      return 1
    }
  done

  MATRIX_ROWS="$rows"
}

print_component_matrix() {
  awk -F '\t' '
    /^[[:space:]]*#/ || NF == 0 || $1 == "id" { next }
    { printf "  %-32s %-7s %-12s %-14s %-17s %s\n", $1, $2, $3, $4, $5, $6 }
  ' "$COMPONENT_MATRIX"
}

print_component_matrix_summary() {
  awk -F '\t' '
    /^[[:space:]]*#/ || NF == 0 || $1 == "id" { next }
    { tech[$2]++; kind[$4]++; total++ }
    END {
      printf "  rows: %d\n", total
      printf "  by technical point: common=%d T2/K22=%d T5/K23=%d T6=%d T7=%d T8=%d\n", tech["common"], tech["T2"], tech["T5/K23"], tech["T6"], tech["T7"], tech["T8"]
      printf "  by kind: host=%d rv32-build=%d artifact=%d execution=%d\n", kind["host"], kind["rv32-build"], kind["artifact"], kind["execution"]
    }
  ' "$COMPONENT_MATRIX"
}

usage() {
  cat <<'EOF'
usage: scripts/regression-sdk-contracts.sh [--list] [--full-contract-build]
       scripts/regression-sdk-contracts.sh [--clean-contract-build]

Environment:
  PROFILE=release             Host profile (default: txplane.toml)
  OFFLINE=1|0                 Use Cargo offline mode (default: 1)
  FULL_CONTRACT_BUILD=1       Rebuild and verify every contract-example BPA
  CLEAN_CONTRACT_BUILD=1      Clean every maintained contract before rebuilding
  RUN_CONTRACT_EXECUTION=0    Skip deploy + invoke execution cases

Options:
  --skip-contract-execution   Run component checks (including RV32 guards); skip deploy + invoke

The default run checks the maintained contract examples, rebuilds the
execution fixtures, and runs deploy + invoke for the supported user contracts.
This script validates the canonical T6/T7/T8 SDK fixtures. Real T6/T7
Kernel/VM acceptance is covered by vm/scripts/e2e-txplane-t1-t8.sh. T8
governance and FunctionKCall activation are deployed and invoked here through
the current Stable V1 runner interface.

The --list option validates and displays the canonical component test matrix
from scripts/component-test-matrix.tsv; it does not compile or execute tests.
EOF
}

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  usage
  exit 0
fi

LIST_ONLY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --list) LIST_ONLY=1 ;;
    --full-contract-build) FULL_CONTRACT_BUILD=1 ;;
    --clean-contract-build)
      FULL_CONTRACT_BUILD=1
      CLEAN_CONTRACT_BUILD=1
      ;;
    --skip-contract-execution) RUN_CONTRACT_EXECUTION=0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done

case "$PROFILE" in
  debug|release) ;;
  *) echo "PROFILE must be debug or release" >&2; exit 2 ;;
esac
case "$OFFLINE" in
  0|1) ;;
  *) echo "OFFLINE must be 0 or 1" >&2; exit 2 ;;
esac
case "$FULL_CONTRACT_BUILD" in
  0|1) ;;
  *) echo "FULL_CONTRACT_BUILD must be 0 or 1" >&2; exit 2 ;;
esac
case "$CLEAN_CONTRACT_BUILD" in
  0|1) ;;
  *) echo "CLEAN_CONTRACT_BUILD must be 0 or 1" >&2; exit 2 ;;
esac
case "$RUN_CONTRACT_EXECUTION" in
  0|1) ;;
  *) echo "RUN_CONTRACT_EXECUTION must be 0 or 1" >&2; exit 2 ;;
esac
if [[ "$CLEAN_CONTRACT_BUILD" == "1" ]]; then
  FULL_CONTRACT_BUILD=1
fi

MATRIX_ROWS=0
validate_component_matrix || exit 2

if [[ "$LIST_ONLY" == "1" ]]; then
  printf 'Shared ABI tests: txplane_abi\n'
  printf 'SDK host tests: txplane-artifact txplane-build txplane-derive txplane-function-sdk txplane-kernel-module txplane-security-sdk\n'
  printf 'SDK RV32 check: txplane-runtime (%s)\n' "$SDK_CRATES_DIR/.platform/riscv32im-unknown-linux-musl.json"
  printf 'rust_bpa_pack tests: %s\n' "$PACKER_DIR"
  printf 'gen_contract_meta tests/check: %s\n' "$META_DIR"
  printf 'Tool release builds: rust_bpa_pack gen_contract_meta\n'
  printf 'SDK crates make/system BPA: make -C sdk-and-tools/crates regression\n'
  printf 'Contract RV32 checks:\n'
  printf '  - %s\n' "${CONTRACT_PROJECTS[@]}"
  if [[ "$FULL_CONTRACT_BUILD" == "1" ]]; then
    if [[ "$CLEAN_CONTRACT_BUILD" == "1" ]]; then
      printf 'Contract clean rebuild + BPA verify: all maintained projects\n'
    else
      printf 'Contract rebuild + BPA verify: all maintained projects\n'
    fi
  else
    printf 'Contract rebuild + BPA verify: %s\n' "${PACK_PROJECTS[*]}"
    printf 'Other project BPA verification: existing generated BPA\n'
  fi
  printf 'T6/T7/T8 artifact checks:\n'
  printf '  - Kernel artifact evidence interface / fixture inventory (not actual VM consumption evidence)\n'
  printf '  - Stable V1 capacity fixtures (host structural checks; runtime budget NOT_RUN)\n'
  printf '  - txplane_capacity_boundaries (five BPA handoff cases; chain admission/execution NOT_RUN)\n'
  printf '  - txplane_owner_rights (K23 permission counterexample fixtures; chain execution NOT_RUN)\n'
  printf '  - txplane_trust_group (minimal direct call + isolated member)\n'
  printf '  - txplane_object_market_t6 (group exports + LinkBindings)\n'
  printf '  - txplane_t7_entryprobe_v2 (entry security metadata + TXAR modules)\n'
  printf '  - txplane_t8_governance (governance BPA)\n'
  printf '  - txplane_t8_function_kcall (FunctionKCall TXAR)\n'
  printf '  - txplane_governed_business (K24 artifact composition; chain scenarios NOT_RUN)\n'
  printf '\nCanonical component test matrix (%s rows):\n' "$MATRIX_ROWS"
  printf '  %-32s %-7s %-12s %-14s %-17s %s\n' id tech_point component kind expectation command
  print_component_matrix
  print_component_matrix_summary
  if [[ "$RUN_CONTRACT_EXECUTION" == "1" ]]; then
    printf 'Contract execution regressions (deploy + invoke):\n'
    awk -F '\t' '$4 == "execution" { printf "  - %s [%s]\n", $6, $5 }' "$COMPONENT_MATRIX"
  fi
  exit 0
fi

if [[ "$OFFLINE" == "1" ]]; then
  export CARGO_NET_OFFLINE=true
fi
# A regression must never silently rewrite a contract Cargo.lock while checking
# a workspace. Keep lock drift visible to the caller instead.
if [[ -n "${CARGOFLAGS:-}" ]]; then
  export CARGOFLAGS="$CARGOFLAGS --locked"
else
  export CARGOFLAGS="--locked"
fi

CARGO_PROFILE_ARGS=()
[[ "$PROFILE" == "release" ]] && CARGO_PROFILE_ARGS+=(--release)
CARGO_OFFLINE_ARGS=()
[[ "$OFFLINE" == "1" ]] && CARGO_OFFLINE_ARGS+=(--offline)
REGRESSION_MODE_ARGS=(--profile "$PROFILE")
if [[ "$OFFLINE" == "1" ]]; then
  REGRESSION_MODE_ARGS+=(--offline)
else
  REGRESSION_MODE_ARGS+=(--online)
fi

mkdir -p "$LOG_DIR"
printf 'component test matrix: PASS (%s rows)\n' "$MATRIX_ROWS"

slugify() {
  printf '%s' "$1" | tr -c '[:alnum:]' '_'
}

run_case() {
  local label="$1"
  shift
  CASE_NO=$((CASE_NO + 1))
  local log_file="$LOG_DIR/$(printf '%02d' "$CASE_NO")-$(slugify "$label").log"
  printf '\n==> %s\n' "$label"
  printf '    log: %s\n' "$log_file"
  if "$@" >"$log_file" 2>&1; then
    PASS=$((PASS + 1))
    printf '    PASS\n'
    tail -n 8 "$log_file" | sed 's/^/    | /'
    return 0
  else
    FAIL=$((FAIL + 1))
    FAILURES+=("$label")
    printf '    FAIL\n'
    tail -n 60 "$log_file" | sed 's/^/    | /'
    return 1
  fi
}

run_expected_failure_case() {
  local label="$1"
  local pattern="$2"
  shift 2
  CASE_NO=$((CASE_NO + 1))
  local log_file="$LOG_DIR/$(printf '%02d' "$CASE_NO")-$(slugify "$label").log"
  printf '\n==> %s\n' "$label"
  printf '    log: %s\n' "$log_file"
  if "$@" >"$log_file" 2>&1; then
    FAIL=$((FAIL + 1))
    FAILURES+=("$label (expected failure, command succeeded)")
    printf '    FAIL (command unexpectedly succeeded)\n'
    tail -n 60 "$log_file" | sed 's/^/    | /'
    return 1
  fi

  if grep -Eq -- "$pattern" "$log_file"; then
    EXPECTED_FAILURES=$((EXPECTED_FAILURES + 1))
    printf '    PASS (expected failure observed)\n'
    tail -n 12 "$log_file" | sed 's/^/    | /'
    return 0
  fi

  FAIL=$((FAIL + 1))
  FAILURES+=("$label (failure did not match: $pattern)")
  printf '    FAIL (unexpected failure reason)\n'
  tail -n 60 "$log_file" | sed 's/^/    | /'
  return 1
}

run_in_dir() {
  local dir="$1"
  shift
  (cd "$dir" && "$@")
}

build_t8_kernel_pair() {
  local v2_features="kernel-release-v2"
  if [[ -n "$KERNEL_FEATURES" ]]; then
    v2_features="$KERNEL_FEATURES,kernel-release-v2"
  fi

  cp -f "$KERNEL_PATH" "$KERNEL_V1_PATH" || return
  make -C "$ROOT_DIR/kernel" PROFILE="$KERNEL_PROFILE" \
    FEATURES="$v2_features" KERNEL_ELF="$KERNEL_V2_PATH" all check-layout || return
  if cmp -s "$KERNEL_V1_PATH" "$KERNEL_V2_PATH"; then
    echo "T8 kernel fixtures must be byte-distinct" >&2
    return 1
  fi
}

if [[ "$CLEAN_CONTRACT_BUILD" == "1" ]]; then
  printf '\n==> cleaning maintained T1-T5 contract outputs\n'
  for project in "${CONTRACT_PROJECTS[@]}" txplane_capacity_boundaries txplane_owner_rights; do
    run_case \
      "${project} clean generated outputs" \
      make -C "$CONTRACT_DIR/$project" clean
  done
fi

run_case \
  "regression CLI binding option tests (Cargo stub, not VM execution)" \
  python3 -B "$ROOT_DIR/scripts/tests/test_regression_options.py"

run_case \
  "Kernel artifact evidence interface tests (synthetic reports, not VM evidence)" \
  python3 -B "$ROOT_DIR/scripts/tests/test_kernel_evidence.py"

run_case \
  "Kernel compile-time fixture inventory (classification pending)" \
  python3 -B "$ROOT_DIR/scripts/acceptance/kernel-evidence.py" inventory \
    --source-root "$ROOT_DIR" --output "$LOG_DIR/kernel-fixture-inventory.json"

run_case \
  "Stable V1 capacity boundary fixtures (SDK/common host validation only)" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo run --manifest-path "$SDK_DIR/Cargo.toml" -p txplane-kernel-module \
    "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}" \
    --example capacity-fixtures -- "$LOG_DIR/capacity-fixtures"

run_case \
  "shared txplane_abi tests" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo test --manifest-path "$ROOT_DIR/Cargo.toml" --no-fail-fast \
    "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}" \
    -p txplane_abi --features stable-v1

run_case \
  "SDK artifact identity and reuse" \
  python3 -B "$ROOT_DIR/scripts/tests/test_txplane_compile_id.py"

run_case \
  "SDK host tool wrappers" \
  python3 -B -m unittest discover -s "$ROOT_DIR/scripts/tests" -p 'test_sdk_*.py'

run_case \
  "SDK host crates" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo test --manifest-path "$SDK_DIR/Cargo.toml" --no-fail-fast \
    "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}" \
    -p txplane-artifact -p txplane-build -p txplane-derive \
    -p txplane-function-sdk -p txplane-kernel-module -p txplane-security-sdk

run_case \
  "SDK request encoding and BCS decoding" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo test --manifest-path "$SDK_DIR/Cargo.toml" \
    "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}" \
    -p txplane-runtime --no-default-features --features request-encoding-tests,governance \
    --lib request_encoding_tests

run_case \
  "SDK Governance object input decoding" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo test --manifest-path "$SDK_DIR/Cargo.toml" \
    "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}" \
    -p txplane-runtime --no-default-features --features governance --lib governance::tests

run_case \
  "SDK signed KCALL error facade" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo test --manifest-path "$SDK_DIR/Cargo.toml" \
    "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}" \
    -p txplane-runtime --no-default-features --features governance --lib error::tests

run_case \
  "K22 SDK CallEnvelope selector validation" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo test --manifest-path "$SDK_DIR/Cargo.toml" \
    "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}" \
    -p txplane-runtime --no-default-features --lib entry_adapter::tests

run_case \
  "SDK txplane-runtime RV32 check" \
  run_in_dir "$SDK_CRATES_DIR" \
    python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo check "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}" \
      --target .platform/riscv32im-unknown-linux-musl.json -p txplane-runtime

run_case \
  "rust_bpa_pack unit tests" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo test --manifest-path "$PACKER_DIR/Cargo.toml" --no-fail-fast \
    "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}"

run_case \
  "rust_bpa_pack frozen T6-T8 test inventory" \
  env PROFILE="$PROFILE" OFFLINE="$OFFLINE" \
    python3 -B "$ROOT_DIR/experiments/support/runner/tests/test_packer_inventory.py"

run_case \
  "rust_bpa_pack release build" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo build --manifest-path "$PACKER_DIR/Cargo.toml" --release \
    "${CARGO_OFFLINE_ARGS[@]}"

run_case \
  "gen_contract_meta unit tests" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo test --manifest-path "$META_DIR/Cargo.toml" --no-fail-fast \
    "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}"

run_case \
  "SDK/common/chain module artifact compatibility" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo test --manifest-path "$ROOT_DIR/Cargo.toml" -p txplane-chain \
    --test sdk_module_artifact_compat "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}"

run_case \
  "gen_contract_meta release build" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo build --manifest-path "$META_DIR/Cargo.toml" --release \
    --target-dir "$META_BUILD_TARGET" \
    "${CARGO_OFFLINE_ARGS[@]}"

# Every later child process must use the source-built CLI from this isolated
# verification snapshot. In particular, K23 invokes `make runtime-abi` through
# Python and cannot inherit a Make command-line variable from the earlier case.
export GEN_CONTRACT_META="$META_BIN"

run_case \
  "gen_contract_meta CLI and toolchain check" \
  "$META_BIN" --check --toolchain rustc_contract_meta

run_case \
  "SDK crates make and system BPA" \
  make -C "$SDK_CRATES_DIR" GEN_CONTRACT_META="$META_BIN" \
    SYSTEM_BPA_ASSET="$LOG_DIR/system/0x1.bpa" regression

for project in "${CONTRACT_PROJECTS[@]}"; do
  run_case \
    "${project} RV32 contract check" \
    make -C "$CONTRACT_DIR/$project" check
done

is_pack_project() {
  local project="$1"
  if [[ "$FULL_CONTRACT_BUILD" == "1" ]]; then
    return 0
  fi
  for candidate in "${PACK_PROJECTS[@]}"; do
    [[ "$project" == "$candidate" ]] && return 0
  done
  return 1
}

for project in "${CONTRACT_PROJECTS[@]}"; do
  bpa="$CONTRACT_DIR/$project/out/$project.bpa"
  if is_pack_project "$project"; then
    run_case \
      "${project} metadata build and BPA verify" \
      make -C "$CONTRACT_DIR/$project" verify-bpa
  else
    run_case \
      "${project} committed BPA verify" \
      sh "$PACKER_DIR/run-in-tree.sh" verify --input "$bpa"
  fi
done

K22_OPTIONS=(--skip-build --profile "$PROFILE")
[[ "$OFFLINE" == "1" ]] && K22_OPTIONS+=(--offline)
run_case \
  "K22 entry adapter artifact negatives" \
  python3 -B "$ROOT_DIR/scripts/regression/regression-entry-adapters.py" \
    "${K22_OPTIONS[@]}" --skip-execution

# K24 is an artifact/handoff gate only. It does not claim a governance ->
# activation -> business workload or historical replay has executed.
# Its SECURITY packer verifies stack requirements against this Kernel. Build
# that prerequisite even when this script runs without preceding VM stages.
KERNEL_READY=0
if run_case \
  "kernel build for artifact and contract verification" \
  make -C "$ROOT_DIR/kernel" PROFILE="$KERNEL_PROFILE" FEATURES="$KERNEL_FEATURES" all check-layout; then
  [[ ! -s "$KERNEL_PATH" ]] || KERNEL_READY=1
fi
K24_OPTIONS=(--reuse-governance)
[[ "$OFFLINE" == "1" ]] && K24_OPTIONS+=(--offline)
run_case \
  "K24 governed business artifact composition and negatives" \
  python3 -B "$ROOT_DIR/scripts/regression/regression-governed-business.py" "${K24_OPTIONS[@]}"

# Multi-BPA boundary fixtures: build/verify once, without changing the chain
# runner or interpreting an artifact check as a real capacity rejection.
CAPACITY_OPTIONS=(--log-dir "$LOG_DIR/capacity-contracts")
[[ "$OFFLINE" == "1" ]] && CAPACITY_OPTIONS+=(--offline)
run_case \
  "Capacity contract artifacts and handoff negatives (chain NOT_RUN)" \
  python3 -B "$ROOT_DIR/scripts/regression/regression-capacity-contracts.py" "${CAPACITY_OPTIONS[@]}"

# K23 records test oracles, never SDK-provided object-type authority. Real
# restricted-type execution reports must be supplied by the chain consumer.
K23_OPTIONS=(--log-dir "$LOG_DIR/owner-rights")
[[ "$OFFLINE" == "1" ]] && K23_OPTIONS+=(--offline)
run_case \
  "K23 owner rights SDK, BPA and evidence interface (chain NOT_RUN)" \
  python3 -B "$ROOT_DIR/scripts/regression/regression-owner-rights.py" "${K23_OPTIONS[@]}"

for project in "${T8_FUNCTION_PROJECTS[@]}"; do
  run_case \
    "${project} FunctionKCall artifact build and verify" \
    make -C "$CONTRACT_DIR/$project" check
done

# These governance variants are separate from the default ABI3 T7 guards.
# Build them before the component tests, including the ABI4 guard execution.
run_case \
  "T7 typed SECURITY governance artifact" \
  make -C "$CONTRACT_DIR/txplane_t7_entryprobe_v2/security-modules" check-stable

# Host-driven component tests execute the Rust guard ELFs in RV32 with
# explicit input/config packets. They do not deploy or activate chain bindings.
# The contract and governance checks built the ELFs; run only the test harness.
run_case \
  "T7 Rust guard RV32 component execution" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo test --manifest-path "$CONTRACT_DIR/txplane_t7_entryprobe_v2/security-tests/Cargo.toml" \
    "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}"

run_case \
  "T7 SECURITY governance target resource preflight" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo run --manifest-path "$SDK_DIR/Cargo.toml" "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}" \
    -p txplane-kernel-module --bin txplane-security-pack -- verify \
    "$CONTRACT_DIR/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_deny_stable.txar" \
    --target-profile stable-v1

run_case \
  "T7 KCALL SECURITY governance target resource preflight" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo run --manifest-path "$SDK_DIR/Cargo.toml" "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}" \
    -p txplane-kernel-module --bin txplane-security-pack -- verify \
    "$CONTRACT_DIR/txplane_t7_entryprobe_v2/security-modules/out/kcall_function_guard.txar" \
    --target-profile stable-v1

run_case \
  "T8 FUNCTION target resource preflight" \
  python3 -B "$ROOT_DIR/scripts/txplane-build.py" run cargo run --manifest-path "$SDK_DIR/Cargo.toml" "${CARGO_PROFILE_ARGS[@]}" "${CARGO_OFFLINE_ARGS[@]}" \
    -p txplane-kernel-module --bin txplane-security-pack -- verify-function \
    "$CONTRACT_DIR/txplane_t8_function_kcall/out/merkle_verify.txar" \
    --target-profile stable-v1

run_contract_success_case() {
  local label="$1"
  shift
  run_case \
    "$label" \
    "$ROOT_DIR/scripts/regression/regression.sh" \
    "${REGRESSION_MODE_ARGS[@]}" \
    --kernel "$KERNEL_PATH" \
    --skip-kernel-build \
    --skip-contract-build \
    "$@"
}

run_contract_expected_failure_case() {
  local label="$1"
  local pattern="$2"
  shift 2
  run_expected_failure_case \
    "$label" \
    "$pattern" \
    "$ROOT_DIR/scripts/regression/regression.sh" \
    "${REGRESSION_MODE_ARGS[@]}" \
    --kernel "$KERNEL_PATH" \
    --skip-kernel-build \
    --skip-contract-build \
    "$@"
}

run_governance_case() {
  local label="$1"
  local mode="$2"
  local security_module="$CONTRACT_DIR/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_deny_stable.txar"
  local -a binding_options=()
  case "$mode" in
    system) ;;
    entry) binding_options+=(--governance-entry-selectable) ;;
    kcall)
      security_module="$CONTRACT_DIR/txplane_t7_entryprobe_v2/security-modules/out/kcall_function_guard.txar"
      binding_options+=(--security-hook kcall-request --security-kcall-id 100)
      ;;
    *) echo "unknown governance binding mode: $mode" >&2; return 2 ;;
  esac
  run_contract_success_case \
    "$label" \
    --contract "$CONTRACT_DIR/txplane_t8_governance" \
    --module kernel_governance --function extend_function_module \
    --kernel "$KERNEL_V1_PATH" \
    --function-module "$CONTRACT_DIR/txplane_t8_function_kcall/out/merkle_verify.txar" \
    --function-kcall-id 100 \
    --security-module "$security_module" \
    --kernel-upgrade "$KERNEL_V2_PATH" \
    --resource-limit 20000000 \
    --governance-probe "${binding_options[@]}"
}

if [[ "$RUN_CONTRACT_EXECUTION" == "1" ]]; then
  CONTRACT_RUNNER_SOURCE="$ROOT_DIR/chain/txplane-chain/src/bin/txplane-contract-runner.rs"
  if [[ ! -f "$CONTRACT_RUNNER_SOURCE" ]]; then
    FAIL=$((FAIL + 1))
    FAILURES+=("contract execution (runner unavailable)")
    printf '\nSkipping contract execution cases: chain runner is unavailable (%s).\n' \
      "$CONTRACT_RUNNER_SOURCE"
  elif [[ "$KERNEL_READY" == 1 ]]; then
    if [[ ! -f "$KERNEL_PATH" ]]; then
      FAIL=$((FAIL + 1))
      FAILURES+=("kernel build for contract execution (kernel not found: $KERNEL_PATH)")
      printf '    FAIL (kernel was not produced: %s)\n' "$KERNEL_PATH"
    else
      run_case \
        "K22 shared/independent root and cross-domain execution" \
        python3 -B "$ROOT_DIR/scripts/regression/regression-entry-adapters.py" \
          "${K22_OPTIONS[@]}" --execution-only --kernel "$KERNEL_PATH" \
          --log-dir "$LOG_DIR/k22-execution"

      run_contract_success_case \
        "txplane_market_front::market_front::buy_demo(1000,250)" \
        --contract "$CONTRACT_DIR/txplane_market_front" \
        --module market_front --function buy_demo --param 1000 --param 250

      run_contract_success_case \
        "txplane_fib_entry::fib_boot" \
        --contract "$CONTRACT_DIR/txplane_fib_entry" \
        --module fib --function fib_boot

      run_contract_success_case \
        "txplane_fib_entry::fib_boot_v1" \
        --contract "$CONTRACT_DIR/txplane_fib_entry" \
        --module fib --function fib_boot_v1

      run_contract_success_case \
        "txplane_fib_entry::fib_boot_with_params(30)" \
        --contract "$CONTRACT_DIR/txplane_fib_entry" \
        --module fib --function fib_boot_with_params --param 30

      run_contract_success_case \
        "txplane_fib_entry1::fib_boot_with_argument(30)" \
        --contract "$CONTRACT_DIR/txplane_fib_entry1" \
        --module fib --function fib_boot_with_argument --param 30

      run_contract_success_case \
        "txplane_object_handler::counter::create" \
        --contract "$CONTRACT_DIR/txplane_object_handler" \
        --module counter --function create

      run_contract_success_case \
        "txplane_object_handler::counter::create_and_transfer" \
        --contract "$CONTRACT_DIR/txplane_object_handler" \
        --module counter --function create_and_transfer

      run_contract_success_case \
        "txplane_object_handler::counter::create_and_delete" \
        --contract "$CONTRACT_DIR/txplane_object_handler" \
        --module counter --function create_and_delete

      run_contract_success_case \
        "txplane_object_handler::counter::counter_all_test" \
        --contract "$CONTRACT_DIR/txplane_object_handler" \
        --module counter --function counter_all_test

      run_contract_success_case \
        "txplane_trust_group::group_caller::invoke(41) cold/warm" \
        --contract "$CONTRACT_DIR/txplane_trust_group" \
        --module group_caller --function invoke --param 41 --repeat 2

      run_contract_success_case \
        "txplane_object_market_t6::market_front::buy_demo(7) cold/warm" \
        --contract "$CONTRACT_DIR/txplane_object_market_t6" \
        --module market_front --function buy_demo --param 7 --repeat 2

      run_contract_success_case \
        "txplane_object_market_t6::liquidator::liquidate_demo(7) mixed-domain cold/warm" \
        --contract "$CONTRACT_DIR/txplane_object_market_t6" \
        --module liquidator --function liquidate_demo --param 7 --repeat 2

      run_contract_success_case \
        "T7 Rust DecisionGuard ALLOW" \
        --contract "$CONTRACT_DIR/txplane_fib_entry" --module fib --function fib_boot \
        --security-module "$CONTRACT_DIR/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_allow.txar"

      run_contract_expected_failure_case \
        "T7 Rust DecisionGuard DENY (expected policy rejection)" \
        '^invoke: status=Rejected\(InvalidEffect\).*failure_kind=SemanticError failure_code=77 ' \
        --contract "$CONTRACT_DIR/txplane_fib_entry" --module fib --function fib_boot \
        --security-module "$CONTRACT_DIR/txplane_t7_entryprobe_v2/security-modules/out/decision_guard_deny.txar"

      run_contract_success_case \
        "txplane_t8_function_kcall::function_caller::verify_known_pair" \
        --bpa "$CONTRACT_DIR/txplane_t8_function_kcall/out/txplane_t8_function_kcall.bpa" \
        --module function_caller --function verify_known_pair \
        --function-module "$CONTRACT_DIR/txplane_t8_function_kcall/out/merkle_verify.txar" \
        --function-kcall-id 0x830

      if run_case \
        "T8 byte-distinct compatible kernel pair" \
        build_t8_kernel_pair; then
        # These prove governance submission and activation preparation for
        # each binding shape, not K24's subsequent business-entry ALLOW/DENY.
        run_governance_case \
          "txplane_t8_governance::kernel_governance governance probe" system
        run_governance_case \
          "txplane_t8_governance::kernel_governance entry-selectable governance probe" entry
        run_governance_case \
          "txplane_t8_governance::kernel_governance KCALL-only governance probe" kcall

        run_contract_success_case \
          "txplane_t8_governance::function_kcall_acceptance::verify_known_pair" \
          --bpa "$CONTRACT_DIR/txplane_t8_governance/out/txplane_function_kcall_acceptance.bpa" \
          --module function_kcall_acceptance --function verify_known_pair \
          --kernel "$KERNEL_V1_PATH" \
          --function-module "$CONTRACT_DIR/txplane_t8_function_kcall/out/merkle_verify.txar" \
          --function-kcall-id 100
      else
        printf '\nSkipping T8 execution cases because the distinct kernel pair build failed.\n'
      fi

      run_contract_expected_failure_case \
        "txplane_negative_jump::instruction::boot_test (expected deploy failure)" \
        'DeploymentVerificationFailed|E-(ISA|CFI)-[0-9]{3}' \
        --contract "$CONTRACT_DIR/txplane_negative_jump" \
        --module instruction --function boot_test
    fi
  else
    printf '\nSkipping contract execution cases because the kernel build failed.\n'
  fi
fi

printf '\n=== SDK + contract regression summary ===\n'
printf 'passed cases: %d\n' "$PASS"
printf 'expected failures: %d\n' "$EXPECTED_FAILURES"
printf 'failed cases: %d\n' "$FAIL"
if ((FAIL)); then
  printf 'failures:\n'
  printf '  - %s\n' "${FAILURES[@]}"
  exit 1
fi
printf 'SDK and contract regression passed.\n'
