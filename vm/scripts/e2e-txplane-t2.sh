#!/usr/bin/env bash
# T2 VM acceptance runs TC-01 through TC-18 and summarizes results by Rust method.
#
# Usage:
#   vm/scripts/e2e-txplane-t2.sh
#   vm/scripts/e2e-txplane-t2.sh --list
#   PROFILE=release OFFLINE=1 vm/scripts/e2e-txplane-t2.sh
#   TXPLANE_KERNEL_ELF=... TXPLANE_CONTRACT_ELF=... vm/scripts/e2e-txplane-t2.sh

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="$ROOT/tests/Cargo.toml"
PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$ROOT/../scripts/configure.py" value --field build.host_profile)}" || exit 2
OFFLINE="${OFFLINE:-1}"
LIST_ONLY=0
[[ "${1:-}" == "--list" ]] && LIST_ONLY=1

DESIGN_CASES=18
EXPECTED_METHODS=(
  t2_profile_and_slot_boundary_matrix
  t2_canonical_layout_and_permission_matrix
  t2_all_layout_consumers_are_consistent
  t2_deployment_verifier_basic_matrix
  t2_domain_image_hash_and_validation_detect_tampering
  t2_pic_two_slot_instantiation_shares_only_immutable_pages
  t2_memory_view_access_and_slot_isolation_matrix
  t2_physical_alias_wx_and_page_owner_are_enforced
  t2_kernel_projection_and_fetch_boundary_matrix
  t2_user_control_flow_stays_in_current_slot
  t2_memory_batch_wire_and_local_refs_match_kernel
  t2_memory_transaction_failure_is_atomic
  t2_context_wire_validation_and_fresh_registers
  t2_bootstrap_publishes_complete_dlt_before_kernel_runs
  t2_backing_lifecycle_restores_only_allowed_state
  t2_reclaim_cache_and_residency_preserve_determinism
  t2_object_arena_address_and_projection_basics
  t2_real_kernel_pic_round_trip_is_mandatory
)
TARGETS=(address_space_vm address_space_e2e)

TOTAL=0
PASSED=0
FAILED=0
IGNORED=0
INFRA_FAILED=0
LIST_MISMATCH=0
FAILED_METHODS=()
INFRA_REASONS=()
declare -A DISCOVERED=()

log() { printf '%s\n' "$*"; }

cargo_args() {
  CARGO_ARGS=(test --manifest-path "$MANIFEST" --test "$1")
  [[ "$PROFILE" == "release" ]] && CARGO_ARGS+=(--release)
  [[ "$OFFLINE" == "1" ]] && CARGO_ARGS+=(--offline)
}

list_target() {
  local target="$1" output status=0 name
  cargo_args "$target"
  output="$(CARGO_TERM_COLOR=never LC_ALL=C python3 -B "$ROOT/../scripts/txplane-build.py" run cargo "${CARGO_ARGS[@]}" -- --list --format terse 2>&1)" || status=$?
  if [[ $status -ne 0 ]]; then
    INFRA_FAILED=$((INFRA_FAILED + 1))
    INFRA_REASONS+=("$target: --list/compile failed (cargo exit=$status)")
    log "$output"
    return
  fi
  while IFS= read -r name; do
    [[ -z "$name" ]] && continue
    DISCOVERED["$name"]=$(( ${DISCOVERED["$name"]:-0} + 1 ))
    if [[ $LIST_ONLY -eq 1 ]]; then
      log "  - $target::$name"
    fi
  done < <(printf '%s\n' "$output" | awk '/: test$/ { sub(/: test$/, ""); print }')
}

validate_inventory() {
  local expected name count
  declare -A EXPECTED=()
  for expected in "${EXPECTED_METHODS[@]}"; do EXPECTED["$expected"]=1; done
  for expected in "${EXPECTED_METHODS[@]}"; do
    count=${DISCOVERED["$expected"]:-0}
    if [[ $count -eq 0 ]]; then
      LIST_MISMATCH=$((LIST_MISMATCH + 1))
      INFRA_REASONS+=("missing required method: $expected")
    elif [[ $count -ne 1 ]]; then
      LIST_MISMATCH=$((LIST_MISMATCH + 1))
      INFRA_REASONS+=("required method appears $count times: $expected")
    fi
  done
  for name in "${!DISCOVERED[@]}"; do
    if [[ -z "${EXPECTED[$name]:-}" ]]; then
      LIST_MISMATCH=$((LIST_MISMATCH + 1))
      INFRA_REASONS+=("unexpected T2 method: $name")
    fi
  done
}

print_failure_details() {
  local target="$1" output="$2" method details
  while IFS= read -r method; do
    [[ -z "$method" ]] && continue
    FAILED_METHODS+=("$target::$method")
  done < <(
    printf '%s\n' "$output" | awk '
      /^test .* \.\.\. FAILED$/ {
        line=$0; sub(/^test /, "", line); sub(/ \.\.\. FAILED$/, "", line); print line
      }
    '
  )
  details="$(
    printf '%s\n' "$output" | awk '
      /^---- .* stdout ----$/ { capture=1; print; next }
      capture && /^failures:$/ { capture=0; next }
      capture && /^test result: / { capture=0 }
      capture { print }
    '
  )"
  if [[ -n "$details" ]]; then
    log "  Failure details:"
    printf '%s\n' "$details" | sed 's/^/    /'
  else
    log "  No libtest failure block. Log tail:"
    printf '%s\n' "$output" | tail -n 60 | sed 's/^/    | /'
  fi
}

run_target() {
  local target="$1" output status=0 passed failed ignored summaries cases
  cargo_args "$target"
  log ""
  log "── $target"
  output="$(
    CARGO_TERM_COLOR=never LC_ALL=C TXPLANE_REQUIRE_ARTIFACTS=1 \
      python3 -B "$ROOT/../scripts/txplane-build.py" run cargo "${CARGO_ARGS[@]}" -- --test-threads=1 2>&1
  )" || status=$?
  printf '%s\n' "$output"
  read -r passed failed ignored summaries <<<"$(
    printf '%s\n' "$output" | awk '
      /^test result: (ok|FAILED)\./ {
        summaries++
        for (i=1; i<=NF; i++) {
          if ($i == "passed;") passed += $(i-1)
          if ($i == "failed;") failed += $(i-1)
          if ($i == "ignored;") ignored += $(i-1)
        }
      }
      END { printf "%d %d %d %d\n", passed, failed, ignored, summaries }
    '
  )"
  cases=$((passed + failed + ignored))
  TOTAL=$((TOTAL + cases))
  PASSED=$((PASSED + passed))
  FAILED=$((FAILED + failed))
  IGNORED=$((IGNORED + ignored))

  if [[ $summaries -eq 0 || $cases -eq 0 ]]; then
    INFRA_FAILED=$((INFRA_FAILED + 1))
    INFRA_REASONS+=("$target: no usable libtest summary (cargo exit=$status)")
    log "  INFRA FAIL: missing or empty libtest summary"
    printf '%s\n' "$output" | tail -n 60 | sed 's/^/    | /'
  elif [[ $failed -gt 0 ]]; then
    print_failure_details "$target" "$output"
  elif [[ $status -ne 0 ]]; then
    INFRA_FAILED=$((INFRA_FAILED + 1))
    INFRA_REASONS+=("$target: cargo exit=$status without method failure")
  fi
  if [[ $ignored -gt 0 ]]; then
    INFRA_FAILED=$((INFRA_FAILED + ignored))
    INFRA_REASONS+=("$target: $ignored required method(s) ignored")
  fi
  log "  Target summary: $passed PASS / $failed FAIL / $ignored IGNORED"
}

cd "$ROOT"
log "=== T2 VM acceptance (profile=$PROFILE, commit=$(git rev-parse --short HEAD 2>/dev/null || printf unknown)) ==="
log "Kernel: ${TXPLANE_KERNEL_ELF:-$ROOT/../kernel/kernel.elf}"
pic_default="$ROOT/../contract-examples/txplane_fib_entry/modules/fib/out/fib.so"
[[ -z "${TXPLANE_CONTRACT_DIR:-}" ]] || pic_default="$TXPLANE_CONTRACT_DIR/basic_fibonacci.txplane.elf"
log "PIC: ${TXPLANE_CONTRACT_ELF:-$pic_default}"

if [[ $LIST_ONLY -eq 1 ]]; then
  log "Rust test inventory:"
fi
for target in "${TARGETS[@]}"; do list_target "$target"; done
validate_inventory

if [[ $LIST_ONLY -eq 0 ]]; then
  for target in "${TARGETS[@]}"; do run_target "$target"; done
fi

log ""
log "=== Summary ==="
log "Design cases: $DESIGN_CASES"
log "Tests discovered: ${#DISCOVERED[@]}"
if [[ $LIST_ONLY -eq 0 ]]; then
  log "Tests run: $TOTAL"
  log "PASS: $PASSED"
  log "FAIL: $FAILED"
  log "IGNORED: $IGNORED"
fi
log "Infrastructure failures: $INFRA_FAILED"
log "Inventory mismatches: $LIST_MISMATCH"

if [[ ${#FAILED_METHODS[@]} -gt 0 ]]; then
  log "Failed tests:"
  printf '  - %s\n' "${FAILED_METHODS[@]}"
fi
if [[ ${#INFRA_REASONS[@]} -gt 0 ]]; then
  log "Infrastructure and inventory errors:"
  printf '  - %s\n' "${INFRA_REASONS[@]}"
fi

if [[ $LIST_ONLY -eq 1 ]]; then
  [[ $INFRA_FAILED -eq 0 && $LIST_MISMATCH -eq 0 && ${#DISCOVERED[@]} -eq $DESIGN_CASES ]]
  exit $?
fi

if [[ $TOTAL -ne $DESIGN_CASES ]]; then
  log "Acceptance failed: tests run $TOTAL != design cases $DESIGN_CASES"
  LIST_MISMATCH=$((LIST_MISMATCH + 1))
fi
if [[ $FAILED -eq 0 && $IGNORED -eq 0 && $INFRA_FAILED -eq 0 && $LIST_MISMATCH -eq 0 && $PASSED -eq $DESIGN_CASES ]]; then
  log "Acceptance: PASS (18/18, 0 ignored)"
  exit 0
fi
log "Acceptance: FAIL (see individual test assertions for product failures)"
exit 1
