#!/usr/bin/env bash
# Serial umbrella for the frozen T1-T5 Foundation gate and final T6-T8 acceptance.
# Both stages always run, so an early failure cannot hide the other stage's result.

set -uo pipefail

# Measure the whole entry, including preparation, lock waits and child gates.
ENTRY_STARTED=$SECONDS
ENTRY_TIMINGS_FILE=""
report_total_duration() {
  local status=$? elapsed=$((SECONDS - ENTRY_STARTED))
  printf '\nTotal runtime [%s]: %02dh %02dm %02ds (%d seconds, exit code %d)\n' \
    "e2e-txplane-t1-t8.sh" "$((elapsed / 3600))" "$((elapsed / 60 % 60))" "$((elapsed % 60))" "$elapsed" "$status"
  printf 'TOTAL_TIMING entry=%s seconds=%s command_exit=%s\n' "e2e-txplane-t1-t8.sh" "$elapsed" "$status"
  if [[ -n "$ENTRY_TIMINGS_FILE" && -f "$ENTRY_TIMINGS_FILE" ]]; then
    printf 'TOTAL\t%s\t%s\n' "$elapsed" "$status" >>"$ENTRY_TIMINGS_FILE" || true
  fi
  return "$status"
}
trap report_total_duration EXIT

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# Keep parent reports and child evidence configurable as one explicit result
# tree.  Stable verification sets these outside its throwaway source checkout.
TARGET_DIR="${TXPLANE_T1_T8_RESULTS:-$REPO_ROOT/target/t1-t8-e2e}"
FOUNDATION_SCRIPT="$REPO_ROOT/vm/scripts/e2e-txplane-foundation.sh"
T6_T8_SCRIPT="$REPO_ROOT/vm/scripts/e2e-txplane-t6-t8.sh"
KERNEL_DIR="$REPO_ROOT/kernel"
KERNEL_ELF="$KERNEL_DIR/kernel.elf"
MODE="run"
SCRIPT_ARG=""
STRICT_SOURCE="${TXPLANE_STRICT_SOURCE:-1}"
# Share the host profile with T6-T8 and avoid running real RV32 flows in debug.
PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$REPO_ROOT/scripts/configure.py" value --field build.host_profile)}" || exit 2
export PROFILE
if [[ "$STRICT_SOURCE" != 0 && "$STRICT_SOURCE" != 1 ]]; then
  printf 'TXPLANE_STRICT_SOURCE must be 0 or 1\n' >&2
  exit 2
fi
T6_T8_SCOPE=t6-t8-final-acceptance
SUMMARY_SCOPE=t1-t8
SUCCESS_STATUS=PASS

export TXPLANE_FOUNDATION_RESULTS="${TXPLANE_FOUNDATION_RESULTS:-$TARGET_DIR/foundation}"
export TXPLANE_T6_T8_RESULTS="${TXPLANE_T6_T8_RESULTS:-$TARGET_DIR/t6-t8}"

usage() {
  cat <<'EOF'
Usage: e2e-txplane-t1-t8.sh [--list]

Runs serially (host PROFILE defaults to release; an explicit PROFILE is preserved):
  1. T1-T5 Foundation real integration gate
  2. T6-T8 Stable V1 final acceptance

Both stages run even if the first fails. Run e2e-txplane-t6-t8.sh directly for
the T6-T8-only final acceptance.

Coverage ownership: this entry owns all T1-T8 regressions. After running it,
use e2e-txplane-t10.sh --t10-only for Stable V1 without repeating T1-T8/T9.
For one complete T1-T10 run, invoke e2e-txplane-stable-v1.sh. T9 formal
performance and T10 execute once each after this scope.

TXPLANE_STRICT_SOURCE=0 enables development integration. Each stage builds its
Suite 7 Kernel without replacing tracked chain assets.
Development runs reuse Cargo Kernel intermediates; each
stage still builds and validates fresh output/evidence and runs every test.
Set TXPLANE_KERNEL_BUILD_CACHE=0 to cold-build the acceptance kernels again.
Strict final acceptance remains read-only and always uses fresh Kernel targets.
Development builds default to up to four independent build workers.
TXPLANE_BUILD_JOBS=1 selects serial builds; CARGO_BUILD_JOBS overrides the
per-workspace compiler limit. SDK tools build once, and all tests still run.
Development host builds retain release optimization but disable LTO and use 16
codegen units by default. TXPLANE_FAST_HOST_BUILD=0 restores manifest defaults.
These host-only settings do not change Kernel or RV32 contract builds.
Stage and total durations are written to target/t1-t8-e2e/timings.tsv.
The total wall time is printed on exit, including failed runs.
EOF
}

if [[ $# -gt 1 ]]; then usage >&2; exit 2; fi
case "${1:-}" in
  "") ;;
  --list) MODE="list"; SCRIPT_ARG="--list" ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac
if [[ "$MODE" == run && "$STRICT_SOURCE" == 0 ]]; then
  T6_T8_SCOPE=t6-t8-development-integration
  SUMMARY_SCOPE=t1-t8-development-integration
  SUCCESS_STATUS=DEV_PASS
fi

mkdir -p "$TARGET_DIR"
if [[ "$MODE" == run && "${TXPLANE_ACCEPTANCE_FUNCTIONAL_ONLY:-0}" == 1 ]]; then
  T6_T8_SCOPE=t6-t8-functional-acceptance
  SUMMARY_SCOPE=t1-t8-functional
  if [[ "$STRICT_SOURCE" == 0 ]]; then
    T6_T8_SCOPE=t6-t8-functional-development
    SUMMARY_SCOPE=t1-t8-functional-development
  fi
fi
TIMINGS_FILE="$TARGET_DIR/timings.tsv"
ENTRY_TIMINGS_FILE="$TIMINGS_FILE"
printf 'stage\tseconds\tcommand_exit\n' >"$TIMINGS_FILE"
record_timing() {
  local label="$1" started="$2" status="$3"
  local elapsed=$((SECONDS - started))
  printf '%s\t%s\t%s\n' "$label" "$elapsed" "$status" >>"$TIMINGS_FILE"
  printf 'STAGE_TIMING name=%s seconds=%s command_exit=%s\n' "$label" "$elapsed" "$status"
}
: >"$TARGET_DIR/foundation.log"
: >"$TARGET_DIR/t6-t8.log"
STAGE_TOTAL=0
STAGE_PASS=0
STAGE_FAIL=0
FOUNDATION_STATUS="NOT_RUN"
T6_T8_STATUS="NOT_RUN"
FOUNDATION_FALLBACK="unknown"
FOUNDATION_INFRA="unknown"
FOUNDATION_PRODUCT="unknown"
T6_T8_FALLBACK="unknown"
T6_T8_INFRA="unknown"
T6_T8_PRODUCT="unknown"
T6_T8_MISSING="unknown"

prepare_development_chain_kernel() {
  # Each child builds and names its own stable Kernel. No tracked ELF rewrite.
  return 0
}

summary_field() {
  local line="$1" key="$2" field
  for field in $line; do
    if [[ "$field" == "$key="* ]]; then
      printf '%s\n' "${field#*=}"
      return 0
    fi
  done
  return 1
}

run_stage() {
  local label="$1" title="$2" script="$3" logfile="$4" expected_scope="$5"
  local started=$SECONDS
  STAGE_TOTAL=$((STAGE_TOTAL + 1))
  printf '\n=== %s ===\n' "$title"
  if [[ -n "$SCRIPT_ARG" ]]; then
    "$script" "$SCRIPT_ARG" 2>&1 | tee "$logfile"
  else
    "$script" 2>&1 | tee "$logfile"
  fi

  # Capture both statuses before any other command overwrites PIPESTATUS. A
  # successful child with an incomplete/unwritable evidence log is not a pass.
  local -a pipeline_status=("${PIPESTATUS[@]}")
  local command_status="${pipeline_status[0]:-125}"
  local tee_status="${pipeline_status[1]:-125}"
  record_timing "$label" "$started" "$command_status"
  local -a summary_lines=() reasons=()
  mapfile -t summary_lines < <(awk '/^TXPLANE_E2E_SUMMARY / {print}' "$logfile")

  [[ "$command_status" == "0" ]] || reasons+=("child exit=$command_status")
  [[ "$tee_status" == "0" ]] || reasons+=("tee exit=$tee_status")
  if [[ ${#summary_lines[@]} -ne 1 ]]; then
    reasons+=("terminal summary count=${#summary_lines[@]}, expected 1")
  fi

  local summary="${summary_lines[0]:-}"
  local scope="" summary_mode="" summary_status=""
  local fallback="unknown" infra="unknown" product="unknown" missing="unknown"
  local expected_status=PASS
  [[ "$label" == T6_T8 && "$MODE" == run ]] && expected_status="$SUCCESS_STATUS"
  if [[ ${#summary_lines[@]} -eq 1 ]]; then
    scope="$(summary_field "$summary" scope || true)"
    summary_mode="$(summary_field "$summary" mode || true)"
    summary_status="$(summary_field "$summary" status || true)"
    fallback="$(summary_field "$summary" fallback || true)"
    infra="$(summary_field "$summary" infra_fail || true)"
    product="$(summary_field "$summary" product_fail || true)"
    missing="$(summary_field "$summary" coverage_missing || true)"

    [[ "$scope" == "$expected_scope" ]] || reasons+=("summary scope=${scope:-<missing>}, expected $expected_scope")
    [[ "$summary_mode" == "$MODE" ]] || reasons+=("summary mode=${summary_mode:-<missing>}, expected $MODE")
    [[ "$summary_status" == "$expected_status" ]] || reasons+=("summary status=${summary_status:-<missing>}, expected $expected_status")

    if [[ "$MODE" == "run" ]]; then
      [[ "$fallback" == "0" ]] || reasons+=("summary fallback=${fallback:-<missing>}, expected numeric 0")
      [[ "$infra" == "0" ]] || reasons+=("summary infra_fail=${infra:-<missing>}, expected 0")
      [[ "$product" == "0" ]] || reasons+=("summary product_fail=${product:-<missing>}, expected 0")
      if [[ "$label" == "T6_T8" ]]; then
        [[ "$missing" == "0" ]] || reasons+=("summary coverage_missing=${missing:-<missing>}, expected 0")
        [[ "$(summary_field "$summary" source_strict || true)" == "$STRICT_SOURCE" ]] || reasons+=("source strictness does not match the requested run")
        if [[ "$STRICT_SOURCE" == 1 ]]; then
          [[ "$(summary_field "$summary" source_dirty || true)" == 0 ]] || reasons+=("final acceptance requires source_dirty=0")
        fi
      fi
    fi
  fi

  printf -v "${label}_FALLBACK" '%s' "${fallback:-unknown}"
  printf -v "${label}_INFRA" '%s' "${infra:-unknown}"
  printf -v "${label}_PRODUCT" '%s' "${product:-unknown}"
  [[ "$label" == "T6_T8" ]] && T6_T8_MISSING="${missing:-unknown}"

  if [[ ${#reasons[@]} -eq 0 ]]; then
    STAGE_PASS=$((STAGE_PASS + 1))
    printf -v "${label}_STATUS" '%s' PASS
    printf 'STAGE_RESULT name=%s status=PASS command_exit=0 tee_exit=0 summary_count=1 log=%s\n' "$label" "$logfile"
  else
    STAGE_FAIL=$((STAGE_FAIL + 1))
    printf -v "${label}_STATUS" '%s' FAIL
    printf 'STAGE_RESULT name=%s status=FAIL command_exit=%s tee_exit=%s summary_count=%d log=%s\n' \
      "$label" "$command_status" "$tee_status" "${#summary_lines[@]}" "$logfile"
    local reason
    for reason in "${reasons[@]}"; do
      printf 'STAGE_DETAIL name=%s message=%s\n' "$label" "$reason"
    done
  fi
}

KERNEL_SYNC_STARTED=$SECONDS
if prepare_development_chain_kernel; then
  record_timing KERNEL_SYNC "$KERNEL_SYNC_STARTED" 0
  run_stage FOUNDATION "T1-T5 Foundation" "$FOUNDATION_SCRIPT" "$TARGET_DIR/foundation.log" t1-t5
  run_stage T6_T8 "T6-T8 Stable V1" "$T6_T8_SCRIPT" "$TARGET_DIR/t6-t8.log" "$T6_T8_SCOPE"
else
  record_timing KERNEL_SYNC "$KERNEL_SYNC_STARTED" "$?"
  printf 'TXPLANE_E2E_SUMMARY scope=%s mode=%s status=FAIL stages_pass=0 stages_fail=0 reason=kernel-asset-sync\n' \
    "$SUMMARY_SCOPE" "$MODE"
  exit 1
fi

printf '\n=== T1-T8 serial run summary ===\n'
printf 'mode=%s\n' "$MODE"
printf 'stages_total=%d\n' "$STAGE_TOTAL"
printf 'stages_pass=%d\n' "$STAGE_PASS"
printf 'stages_fail=%d\n' "$STAGE_FAIL"
printf 'foundation_status=%s\n' "$FOUNDATION_STATUS"
printf 'foundation_fallback=%s\n' "$FOUNDATION_FALLBACK"
printf 'foundation_infra_fail=%s\n' "$FOUNDATION_INFRA"
printf 'foundation_product_fail=%s\n' "$FOUNDATION_PRODUCT"
printf 't6_t8_status=%s\n' "$T6_T8_STATUS"
printf 't6_t8_fallback=%s\n' "$T6_T8_FALLBACK"
printf 't6_t8_infra_fail=%s\n' "$T6_T8_INFRA"
printf 't6_t8_product_fail=%s\n' "$T6_T8_PRODUCT"
printf 't6_t8_coverage_missing=%s\n' "$T6_T8_MISSING"
printf 'foundation_log=%s\n' "$TARGET_DIR/foundation.log"
printf 't6_t8_log=%s\n' "$TARGET_DIR/t6-t8.log"

if [[ $STAGE_FAIL -ne 0 ]]; then
  printf 'TXPLANE_E2E_SUMMARY scope=%s mode=%s status=FAIL stages_pass=%d stages_fail=%d\n' "$SUMMARY_SCOPE" "$MODE" "$STAGE_PASS" "$STAGE_FAIL"
  exit 1
fi
printf 'TXPLANE_E2E_SUMMARY scope=%s mode=%s status=%s stages_pass=%d stages_fail=0\n' "$SUMMARY_SCOPE" "$MODE" "$SUCCESS_STATUS" "$STAGE_PASS"
