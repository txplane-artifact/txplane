#!/usr/bin/env bash
# T3 VM acceptance runs TC-01 through TC-18 and summarizes results by Rust test method.
#
# Usage:
#   vm/scripts/e2e-txplane-t3.sh
#   vm/scripts/e2e-txplane-t3.sh --list
#   PROFILE=release OFFLINE=1 vm/scripts/e2e-txplane-t3.sh
#
# TC-01 through TC-17 use cross_domain_calls. TC-18 reuses Foundation's real cross-domain, nested reentry,
# termination and reclamation tests. Both stages are required. Either failure returns nonzero.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="$ROOT/tests/Cargo.toml"
PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$ROOT/../scripts/configure.py" value --field build.host_profile)}" || exit 2
OFFLINE="${OFFLINE:-1}"
LIST_ONLY=0
[[ "${1:-}" == "--list" ]] && LIST_ONLY=1

DESIGN_CASES=18
VM_METHODS=17
EXPECTED_METHODS=(
  t3_user_trap_record_and_kernel_entry_matrix
  t3_context_wire_validation_and_atomic_switch
  t3_vm_private_state_and_global_gas_are_frame_agnostic
  t3_memory_view_owner_and_activation_state_are_enforced
  t3_memory_batch_lifecycle_flags_and_commit_are_atomic
  t3_backing_retire_restore_replace_and_dirty_basics
  t3_root_frame_zero_enters_slot_zero_through_real_context
  t3_cross_domain_call_resolves_and_activates_candidate_once
  t3_cross_domain_return_restores_only_parent_context
  t3_call_and_return_payload_boundary_matrix
  t3_nested_calls_keep_one_running_view_and_distinct_activations
  t3_affinity_slot_selection_is_deterministic
  t3_candidate_failure_before_context_leaks_no_state
  t3_all_terminal_failures_close_the_transaction
  t3_root_finalizing_result_handoff_and_reclaim_order
  t3_resource_limits_are_checked_before_side_effects
  t3_cache_residency_and_engine_reuse_preserve_determinism
)
TARGETS=(cross_domain_calls)

TOTAL=0
PASSED=0
FAILED=0
IGNORED=0
INFRA_FAILED=0
LIST_MISMATCH=0
DISCOVERED_TOTAL=0
FAILED_METHODS=()
IGNORED_METHODS=()
INFRA_REASONS=()
declare -A DISCOVERED=()
declare -A EXPECTED_TARGET=()

for method in "${EXPECTED_METHODS[@]:0:17}"; do
  EXPECTED_TARGET["$method"]="cross_domain_calls"
done

log() { printf '%s\n' "$*"; }

cargo_args() {
  CARGO_ARGS=(test --manifest-path "$MANIFEST" --test "$1")
  [[ "$PROFILE" == "release" ]] && CARGO_ARGS+=(--release)
  [[ "$OFFLINE" == "1" ]] && CARGO_ARGS+=(--offline)
}

list_target() {
  local target="$1" output status=0 name key
  cargo_args "$target"
  output="$(
    CARGO_TERM_COLOR=never LC_ALL=C TXPLANE_REQUIRE_ARTIFACTS=1 \
      python3 -B "$ROOT/../scripts/txplane-build.py" run cargo "${CARGO_ARGS[@]}" -- --list --format terse 2>&1
  )" || status=$?

  if [[ $status -ne 0 ]]; then
    INFRA_FAILED=$((INFRA_FAILED + 1))
    INFRA_REASONS+=("$target: --list/compile failed (cargo exit=$status)")
    log "  $target: could not read test inventory"
    printf '%s\n' "$output" | tail -n 60 | sed 's/^/    | /'
    return
  fi

  while IFS= read -r name; do
    [[ -z "$name" ]] && continue
    key="$target::$name"
    DISCOVERED["$key"]=$(( ${DISCOVERED["$key"]:-0} + 1 ))
    DISCOVERED_TOTAL=$((DISCOVERED_TOTAL + 1))
    if [[ $LIST_ONLY -eq 1 ]]; then
      log "  - $key"
    fi
  done < <(
    printf '%s\n' "$output" | awk '/: test$/ { sub(/: test$/, ""); print }'
  )
}

validate_inventory() {
  local method target key count discovered_key discovered_method expected
  declare -A EXPECTED_KEYS=()

  for method in "${EXPECTED_METHODS[@]}"; do
    target="${EXPECTED_TARGET[$method]}"
    key="$target::$method"
    EXPECTED_KEYS["$key"]=1
    count=${DISCOVERED["$key"]:-0}
    if [[ $count -eq 0 ]]; then
      LIST_MISMATCH=$((LIST_MISMATCH + 1))
      INFRA_REASONS+=("missing required method: $key")
    elif [[ $count -ne 1 ]]; then
      LIST_MISMATCH=$((LIST_MISMATCH + 1))
      INFRA_REASONS+=("required method appears $count times: $key")
    fi
  done

  for discovered_key in "${!DISCOVERED[@]}"; do
    if [[ -z "${EXPECTED_KEYS[$discovered_key]:-}" ]]; then
      discovered_method="${discovered_key#*::}"
      expected="${EXPECTED_TARGET[$discovered_method]:-not part of T3 design}"
      LIST_MISMATCH=$((LIST_MISMATCH + 1))
      INFRA_REASONS+=("unexpected/wrong-target method: $discovered_key (expected: $expected)")
    fi
  done

  if [[ $DISCOVERED_TOTAL -ne $VM_METHODS ]]; then
    LIST_MISMATCH=$((LIST_MISMATCH + 1))
    INFRA_REASONS+=("discovered method count $DISCOVERED_TOTAL != VM method count $VM_METHODS")
  fi
}

failure_reason_for() {
  local method="$1" output="$2" details
  details="$(
    printf '%s\n' "$output" | awk -v wanted="$method" '
      /^---- .* stdout ----$/ {
        header=$0
        sub(/^---- /, "", header)
        sub(/ stdout ----$/, "", header)
        capture=(header == wanted)
        next
      }
      capture && /^failures:$/ { exit }
      capture && /^test result: / { exit }
      capture { print }
    '
  )"

  if [[ -n "$details" ]]; then
    printf '%s\n' "$details" | sed 's/^/      /'
  else
    log "      No libtest failure block for this test. Target log tail:"
    printf '%s\n' "$output" | tail -n 40 | sed 's/^/      | /'
  fi
}

print_failure_details() {
  local target="$1" output="$2" method parsed=0
  log "  Failed tests and reasons:"
  while IFS= read -r method; do
    [[ -z "$method" ]] && continue
    parsed=$((parsed + 1))
    FAILED_METHODS+=("$target::$method")
    log "    - $target::$method"
    failure_reason_for "$method" "$output"
  done < <(
    printf '%s\n' "$output" | awk '
      /^test .* \.\.\. FAILED$/ {
        line=$0
        sub(/^test /, "", line)
        sub(/ \.\.\. FAILED$/, "", line)
        print line
      }
    '
  )
  PARSED_FAILED_METHODS=$parsed
}

record_ignored_methods() {
  local target="$1" output="$2" method
  while IFS= read -r method; do
    [[ -z "$method" ]] && continue
    IGNORED_METHODS+=("$target::$method")
  done < <(
    printf '%s\n' "$output" | awk '
      /^test .* \.\.\. ignored/ {
        line=$0
        sub(/^test /, "", line)
        sub(/ \.\.\. ignored.*/, "", line)
        print line
      }
    '
  )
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
    INFRA_REASONS+=("$target: no usable non-empty libtest summary (cargo exit=$status)")
    log "  INFRA FAIL: missing or empty libtest summary"
    printf '%s\n' "$output" | tail -n 60 | sed 's/^/    | /'
  else
    if [[ $failed -gt 0 ]]; then
      PARSED_FAILED_METHODS=0
      print_failure_details "$target" "$output"
      if [[ $PARSED_FAILED_METHODS -ne $failed ]]; then
        INFRA_FAILED=$((INFRA_FAILED + 1))
        INFRA_REASONS+=("$target: summary reports $failed failures but parsed $PARSED_FAILED_METHODS method names")
      fi
    fi
    if [[ $ignored -gt 0 ]]; then
      record_ignored_methods "$target" "$output"
    fi
    if [[ $status -ne 0 && $failed -eq 0 ]]; then
      INFRA_FAILED=$((INFRA_FAILED + 1))
      INFRA_REASONS+=("$target: cargo exit=$status without a method assertion failure")
    fi
  fi

  log "  Target summary: $passed PASS / $failed FAIL / $ignored IGNORED"
}

cd "$ROOT"
log "=== T3 VM and Foundation acceptance (profile=$PROFILE) ==="
if [[ $LIST_ONLY -eq 1 ]]; then
  log "Rust test inventory:"
fi
for target in "${TARGETS[@]}"; do
  list_target "$target"
done
validate_inventory

if [[ $LIST_ONLY -eq 0 ]]; then
  # Omit set -e so a product assertion failure in the first target does not prevent the next target from running.
  for target in "${TARGETS[@]}"; do
    run_target "$target"
  done
fi

log ""
FOUNDATION_STATUS=0
FOUNDATION_ARGS=()
[[ $LIST_ONLY -eq 1 ]] && FOUNDATION_ARGS=(--list)
log "TC-18: real Foundation cross-domain calls, nested reentry, termination and reclamation"
PROFILE="$PROFILE" OFFLINE="$OFFLINE" bash "$ROOT/scripts/e2e-txplane-foundation.sh" "${FOUNDATION_ARGS[@]}" || FOUNDATION_STATUS=$?
log "Foundation exit=$FOUNDATION_STATUS (see the separate summary above for test and scenario counts)"
log "=== Summary ==="
log "Design cases: $DESIGN_CASES"
log "Tests discovered: $DISCOVERED_TOTAL"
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
if [[ ${#IGNORED_METHODS[@]} -gt 0 ]]; then
  log "IGNORED tests (required acceptance cases must run):"
  printf '  - %s\n' "${IGNORED_METHODS[@]}"
fi
if [[ ${#INFRA_REASONS[@]} -gt 0 ]]; then
  log "Infrastructure and inventory errors:"
  printf '  - %s\n' "${INFRA_REASONS[@]}"
fi

if [[ $LIST_ONLY -eq 1 ]]; then
  [[ $INFRA_FAILED -eq 0 && $LIST_MISMATCH -eq 0 && $DISCOVERED_TOTAL -eq $VM_METHODS && $FOUNDATION_STATUS -eq 0 ]]
  exit $?
fi

if [[ $TOTAL -ne $VM_METHODS ]]; then
  LIST_MISMATCH=$((LIST_MISMATCH + 1))
  log "Acceptance failed: tests run $TOTAL != VM tests $VM_METHODS"
fi

if [[ $FAILED -eq 0 && $IGNORED -eq 0 && $INFRA_FAILED -eq 0 && $LIST_MISMATCH -eq 0 && $PASSED -eq $VM_METHODS && $FOUNDATION_STATUS -eq 0 ]]; then
  log "Acceptance: PASS (VM 17/17 and Foundation PASS, 0 ignored)"
  exit 0
fi

log "Acceptance: FAIL (see individual test assertions for product failures)"
exit 1
