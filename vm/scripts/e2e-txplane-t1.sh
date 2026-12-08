#!/usr/bin/env bash
# Run all T1 end-to-end tests with one command.
#
# End-to-end runs exercise the real execution loop and call gate with a real Kernel in KERNEL mode. Run the six
# original suites, the independent execution_boundary target and the chain's real-engine target.
# regression-callgate.sh covers other general regressions.
#
# T1 covers the gate: mode, dispatch, traps and top-level buffers. T4 covers transaction input, effect material,
# object pages and ledger protocol ordering. L5 input import, L7 effect material ABI and L8 synchronous borrows now
# run in scripts/e2e-txplane-t4.sh under their T4 criteria.
#
# Two groups serve both suites. L6 checks per-class gas charging (T1 §10.5) and the fee formula (T4 §8.1). L10 runs
# the real Kernel loop that exercises both sets of invariants.
#
# L1–L9 match tests/txplane_l{1..9}_*.rs across scripts. L10 is the real Kernel loop in
# tests/txplane_real_kernel.rs. Its former L5 label overlapped with T4's trusted boot input import.
#
# Each group label names the acceptance criterion, test purpose and key call path.
#
#   Usage:
#     scripts/e2e-txplane-t1.sh          Run all tests
#     scripts/e2e-txplane-t1.sh --list   List cases without running
#     PROFILE=debug scripts/e2e-txplane-t1.sh
#     TXPLANE_KERNEL_ELF=... scripts/e2e-txplane-t1.sh   Select a real Kernel image

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TESTS_MANIFEST="$ROOT/tests/Cargo.toml"
cd "$ROOT"

PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$ROOT/../scripts/configure.py" value --field build.host_profile)}" || exit 2
USE_OFFLINE="${OFFLINE:-1}"
LIST_ONLY=0
[[ "${1:-}" == "--list" ]] && LIST_ONLY=1

# The design specifies 18 foundation cases. Multiple Rust methods and matrix rows can cover one design case.
DESIGN_CASES=18
TOTAL=0
PASSED=0
FAILED=0
IGNORED=0
INFRA_FAILED=0
TARGET_TOTAL=0
TARGET_PASSED=0
TARGET_FAILED=0
FAILED_METHODS=()
IGNORED_METHODS=()
INFRA_REPORTS=()

log() { printf '%s\n' "$*"; }

record_infrastructure_failure() {
  local message="$1"
  INFRA_FAILED=$((INFRA_FAILED + 1))
  INFRA_REPORTS+=("$message")
  log "  FAIL  $message"
}

run_cargo_for_suite() {
  local suite_id="$1"
  shift
  if [[ "$suite_id" == "txplane_chain_real_engine" ]]; then
    # Every chain target case is required. Honor explicit artifact variables or use the source-built guest artifacts. Missing artifacts must fail the case.
    CARGO_TERM_COLOR=never LC_ALL=C TXPLANE_REQUIRE_ARTIFACTS=1 python3 -B "$ROOT/../scripts/txplane-build.py" run cargo "$@"
  else
    CARGO_TERM_COLOR=never LC_ALL=C python3 -B "$ROOT/../scripts/txplane-build.py" run cargo "$@"
  fi
}

# libtest puts each failed method's panic and stdout in a separate ---- method stdout ---- block. Keep the name and
# full cause. If the process crashes first, the caller reports an infrastructure failure and prints the log tail.
print_failure_details() {
  local title="$1" output="$2"
  local method details

  log "  Failed tests:"
  while IFS= read -r method; do
    [[ -z "$method" ]] && continue
    FAILED_METHODS+=("$title::$method")
    log "    - $method"
  done < <(
    printf '%s\n' "$output" | awk '
      /^test .* \.\.\. FAILED$/ {
        line = $0
        sub(/^test /, "", line)
        sub(/ \.\.\. FAILED$/, "", line)
        print line
      }
    '
  )

  details="$({
    printf '%s\n' "$output" | awk '
      /^---- .* stdout ----$/ {
        capture = 1
        print "    " $0
        next
      }
      capture && /^failures:$/ {
        capture = 0
        next
      }
      capture && /^test result: / {
        capture = 0
      }
      capture {
        print "    " $0
      }
    '
  })"
  if [[ -n "$details" ]]; then
    log "  Failure details:"
    printf '%s\n' "$details"
  else
    log "  No separate libtest failure block. Log tail:"
    printf '%s\n' "$output" | tail -n 60 | sed 's/^/    | /'
  fi
}

# Common Cargo suite: the first five arguments provide display fields and a stable suite ID. Pass remaining
# arguments unchanged to cargo. VM integration and chain workspace targets share method counts, failure attribution
# and continuation behavior.
cargo_suite() {
  local title="$1" basis="$2" purpose="$3" path="$4" suite_id="$5" expected="$6"
  shift 6
  TARGET_TOTAL=$((TARGET_TOTAL + 1))

  log ""
  log "── $title"
  log "   Acceptance criteria: $basis"
  log "   Purpose: $purpose"
  log "   Execution path: $path"

  local -a args=("$@" --no-fail-fast)
  [[ "$PROFILE" == "release" ]] && args+=(--release)
  [[ "$USE_OFFLINE" == "1" ]] && args+=(--offline)
  local -a harness_args=(--test-threads=1)
  if [[ "$suite_id" == "txplane_real_kernel" ]]; then
    # The real Kernel is required. Force execution by default even for a residual #[ignore], so missing artifacts or
    # cross-layer failures surface.
    harness_args+=(--include-ignored)
  fi

  if [[ "$LIST_ONLY" == "1" ]]; then
    local list_output list_status=0 test_names count
    list_output="$(
      run_cargo_for_suite \
        "$suite_id" "${args[@]}" -- --list --format terse "${harness_args[@]}" 2>&1
    )" || list_status=$?
    printf '%s\n' "$list_output"

    if [[ "$list_status" -ne 0 ]]; then
      TARGET_FAILED=$((TARGET_FAILED + 1))
      record_infrastructure_failure "$title: libtest --list failed (cargo exit=$list_status)"
      log "  Failure details (log tail):"
      printf '%s\n' "$list_output" | tail -n 60 | sed 's/^/    | /'
      return 0
    fi

    test_names="$(
      printf '%s\n' "$list_output" | awk '
        /: test$/ {
          sub(/: test$/, "")
          print
        }
      '
    )"
    count="$(printf '%s\n' "$test_names" | awk 'NF { count++ } END { print count + 0 }')"
    TOTAL=$((TOTAL + count))
    if [[ "$count" -eq 0 ]]; then
      TARGET_FAILED=$((TARGET_FAILED + 1))
      record_infrastructure_failure "$title: 0 matching tests (check target and filter)"
      return 0
    fi
    if [[ "$count" -ne "$expected" ]]; then
      TARGET_FAILED=$((TARGET_FAILED + 1))
      record_infrastructure_failure "$title: test inventory mismatch (expected $expected, found $count)"
      return 0
    fi

    TARGET_PASSED=$((TARGET_PASSED + 1))
    log "   Tests listed: $count (libtest --list)"
    while IFS= read -r method; do
      [[ -n "$method" ]] && log "     - $method"
    done <<<"$test_names"
    return 0
  fi

  if [[ "$suite_id" == "txplane_real_kernel" && -n "${TXPLANE_KERNEL_ELF:-}" && ! -f "$TXPLANE_KERNEL_ELF" ]]; then
    TARGET_FAILED=$((TARGET_FAILED + 1))
    record_infrastructure_failure "$title: TXPLANE_KERNEL_ELF does not exist: $TXPLANE_KERNEL_ELF"
    return 0
  fi

  # --test-threads=1 keeps failure output readable. These suites run in memory.
  #
  # Capture failure in the OR branch with status=$?. Under set -e a failing command substitution used in a
  # standalone assignment can terminate the script before it records FAIL.
  local output status=0
  output="$(
    run_cargo_for_suite "$suite_id" "${args[@]}" -- "${harness_args[@]}" 2>&1
  )" || status=$?
  printf '%s\n' "$output"

  # Parse the summary regardless of cargo's exit status. A panic returns nonzero, but other methods in the same
  # target may already have passed or failed.
  local passed failed ignored result_lines target_case_count target_is_failed=0
  read -r passed failed ignored result_lines <<<"$(
    printf '%s\n' "$output" | awk '
      /^test result: (ok|FAILED)\./ {
        result_lines++
        for (field = 1; field <= NF; field++) {
          if ($field == "passed;")  passed += $(field - 1)
          if ($field == "failed;")  failed += $(field - 1)
          if ($field == "ignored;") ignored += $(field - 1)
        }
      }
      END { printf "%d %d %d %d\n", passed, failed, ignored, result_lines }
    '
  )"

  target_case_count=$((passed + failed + ignored))
  TOTAL=$((TOTAL + target_case_count))
  PASSED=$((PASSED + passed))
  FAILED=$((FAILED + failed))
  IGNORED=$((IGNORED + ignored))

  if [[ "$result_lines" -eq 0 ]]; then
    target_is_failed=1
    record_infrastructure_failure "$title: no libtest summary (cargo exit=$status)"
    log "  Failure details (log tail):"
    printf '%s\n' "$output" | tail -n 60 | sed 's/^/    | /'
  elif [[ "$target_case_count" -eq 0 ]]; then
    target_is_failed=1
    record_infrastructure_failure "$title: ran 0 tests (check target and filter)"
  elif [[ "$target_case_count" -ne "$expected" ]]; then
    target_is_failed=1
    record_infrastructure_failure "$title: test count mismatch (expected $expected, ran $target_case_count)"
  fi

  if [[ "$failed" -gt 0 ]]; then
    target_is_failed=1
    print_failure_details "$title" "$output"
  fi

  if [[ "$ignored" -gt 0 ]]; then
    target_is_failed=1
    log "  IGNORED tests (required acceptance cases must run):"
    while IFS= read -r method; do
      [[ -z "$method" ]] && continue
      IGNORED_METHODS+=("$title::$method")
      log "    - $method"
    done < <(
      printf '%s\n' "$output" | awk '
        /^test .* \.\.\. ignored/ {
          line = $0
          sub(/^test /, "", line)
          print line
        }
      '
    )
  fi

  # A failed method explains cargo's nonzero status. Otherwise report an infrastructure failure for compilation,
  # linking, a test process crash or Cargo itself.
  if [[ "$status" -ne 0 && "$failed" -eq 0 && "$result_lines" -gt 0 ]]; then
    target_is_failed=1
    record_infrastructure_failure "$title: cargo exit=$status without a failed test in the output"
  elif [[ "$status" -eq 0 && "$failed" -gt 0 ]]; then
    target_is_failed=1
    record_infrastructure_failure "$title: cargo exited 0 but libtest reported $failed failures"
  fi

  if [[ "$target_is_failed" -eq 0 ]]; then
    TARGET_PASSED=$((TARGET_PASSED + 1))
    log "  PASS  $title ($passed tests)"
  else
    TARGET_FAILED=$((TARGET_FAILED + 1))
    log "  FAIL  $title ($passed passed / $failed failed / $ignored ignored)"
  fi

  # Continue running the remaining targets after this one fails.
  return 0
}

# VM integration wrapper arguments: title, criterion, purpose, key path and test target.
suite() {
  local title="$1" basis="$2" purpose="$3" path="$4" target="$5" expected="$6"
  cargo_suite \
    "$title" "$basis" "$purpose" "$path" "$target" "$expected" \
    test --manifest-path "$TESTS_MANIFEST" --test "$target"
}

log "=== T1 end-to-end tests (profile=$PROFILE) ==="
if [[ "$LIST_ONLY" == "1" ]]; then
  log "(--list: inventory only)"
fi

suite \
  "L1 Dispatch matrix" \
  "§10.1 and §4 (unified ecall dispatch state machine)" \
  "Check all six dispatch rows for USER/KERNEL and KCALL/HCALL/zero/undefined numbers. A runtime-computed HCALL in user mode must still yield UserPrivilegedEcall. Initialization failure must prevent entry to user mode. Only the three non-returning operations in §4.4 may change the execution path." \
  "Contract ecall -> CallGate::handle_ecall -> classify by A7 and current mode -> enter_kernel writes TrapRecordV1 -> common entry_pc -> probe kernel copies the record to the observation page -> HCALL_EFFECT_STAGE" \
  "txplane_l1_dispatch_matrix" \
  16

suite \
  "L2 Buffers and contexts" \
  "§3.2 (top-level arguments), §6.2 (HCALL_CONTEXT) and §10.2" \
  "Check all top-level ValidRange rejections (zero length, address wraparound, inconsistent page permissions, read-only output, overlapping input/output and kernel pages used as user buffers) and all ContextRecordV1 rejections. Ordinary access, top-level KCALL checks and HCALL access to the same user page must agree." \
  "Contract or kernel ecall -> gate checks ValidRange page by page against the current MemoryView -> invalid USER buffer raises TRAP_INVALID_BUFFER, invalid KERNEL buffer yields KernelFault. CONTEXT validates each field in install_user_context before switching atomically." \
  "txplane_l2_buffers_and_context" \
  22

suite \
  "L3 Physical faults and fail-closed behavior" \
  "§7.1 / §7.3 + §10.3" \
  "Illegal user instructions, non-executable fetches, cross-slot jumps and unauthorized memory accesses must reach the same entry_pc with distinct causes. Kernel-mode faults must stop execution without committable effects. Faults during trap handling must not re-enter the kernel." \
  "Interpreter preflight or decode failure -> CallGate::enter_kernel(cause, trap_value) -> write the control page via the backend -> enter KERNEL with its stack. A kernel-mode fault terminates directly with KernelFault." \
  "txplane_l3_faults" \
  6

suite \
  "L4 Versions and extensions" \
  "§8 invariant 11 and §10.4" \
  "The kernel owns KCALL numbers. The interpreter classifies A7[31] only. Replacing KCallTable must preserve the HCALL surface discovered by scanning. Old and unknown numbers must have deterministic outcomes." \
  "Contract issues a KCALL -> gate classifies and delivers it -> kernel KCallTable assigns meaning. Inject two tables into the probe trap handler and compare hcall_surface byte for byte." \
  "txplane_l4_versioning" \
  7

suite \
  "L6 Gas metering and a single authoritative balance" \
  "§4.2, §5, §7.2, §8 invariant 8 and §10.5. Also covers T4 §8.1 fee accounting and runs in both suites." \
  "Charge user instructions, kernel instructions and each HCALL family according to the frozen schedule and actual work. Check exact exhaustion and one-unit shortfalls. Unaffordable operations must leave no partial host effects, including HCALL_CONTEXT mode switches. OutOfGas is a resource failure with no kernel cleanup re-entry. The ledger returns a cursor to one authoritative balance. Repeating a transaction must cost the same." \
  "Instruction -> execute_instruction -> CallGate::charge_instruction before execution. HCALL -> validate buffers -> CallGate::charge_hcall before any host effect -> dispatch. Effect HCALL passes Waterline(gas_left) to the ledger, which returns GasCursor. settle_ledger_gas charges the same balance. On exhaustion zero the balance, notify interpreter_out_of_gas() and halt with OutOfGas." \
  "txplane_l6_gas_metering" \
  15

suite \
  "G1 Independent T1 acceptance checks" \
  "T1 TC-01 through TC-18: additional VM and cross-module checks" \
  "Independently check failure atomicity, permanent page classes, the common wire format, context charging and fail-closed termination." \
  "Create the initial snapshot in an independent fixture -> exercise production CallGate/MemoryView/loader/exit paths -> compare the complete security state after success or failure" \
  "execution_boundary" \
  18

suite \
  "L10 Real kernel round trip" \
  "§8 invariants 1-7 with production artifacts" \
  "Use a real mini-kernel and compiled contract. Verify input receipt, root-slot setup (view ownership, W^X and stack window), byte-for-byte identity with the deployment image, KCALL delivery (control page cause=Kcall and a7=99), and an EFFECT that can be sealed." \
  "bootstrap_txplane (same in-process entry as the CLI) -> kernel IMPORT_TX -> CREATE_VIEW+MAP_IMAGE batch -> HCALL_CONTEXT enters USER -> contract KCALL_EXIT -> kernel terminate_root -> HCALL_EFFECT_STAGE -> halt" \
  "txplane_real_kernel" \
  11

cargo_suite \
  "C1 Chain termination matrix with the real engine" \
  "T1 TC-13, TC-15 and TC-18: real engine and commit guard" \
  "The chain must consume the actual riscv32-vm termination result. Only a real Stage terminal can commit. Resource failures, faults and missing terminals must not report success." \
  "Chain TransactionRunner -> TxPlaneRv32Factory -> real Kernel and contract artifacts -> structured VM exit -> receipt status and effect commit decision. Inherit explicit TXPLANE_KERNEL_ELF/TXPLANE_CONTRACT_ELF settings or use source-built artifacts." \
  "txplane_chain_real_engine" \
  3 \
  test -p txplane-chain --features riscv32-vm --test txplane_interpreter

log ""
log "=== Summary ==="
if [[ "$LIST_ONLY" == "1" ]]; then
  log "Design cases: $DESIGN_CASES (TC-01 through TC-18)"
  log "Targets: $TARGET_TOTAL"
  log "Rust tests: $TOTAL"
  log "Inventories passed: $TARGET_PASSED"
  log "Inventories failed: $TARGET_FAILED"
  log "Infrastructure failures: $INFRA_FAILED"
  if [[ "$INFRA_FAILED" -gt 0 ]]; then
    log "Failure details:"
    for report in "${INFRA_REPORTS[@]}"; do
      log "  - $report"
    done
    exit 1
  fi
  log "Omit --list to run. Transaction input/output cases are in scripts/e2e-txplane-t4.sh."
  exit 0
fi

log "Design cases: $DESIGN_CASES (TC-01 through TC-18)"
log "Targets: $TARGET_TOTAL"
log "target PASS: $TARGET_PASSED"
log "target FAIL: $TARGET_FAILED"
log "Rust tests: $TOTAL"
log "PASS: $PASSED"
log "FAIL: $FAILED"
log "IGNORED: $IGNORED"
log "Infrastructure failures: $INFRA_FAILED"

if [[ "${#FAILED_METHODS[@]}" -gt 0 ]]; then
  log "Failed tests:"
  for method in "${FAILED_METHODS[@]}"; do
    log "  - $method"
  done
fi
if [[ "${#IGNORED_METHODS[@]}" -gt 0 ]]; then
  log "IGNORED tests (counted as acceptance failures):"
  for method in "${IGNORED_METHODS[@]}"; do
    log "  - $method"
  done
fi
if [[ "$INFRA_FAILED" -gt 0 ]]; then
  log "Infrastructure failure summary:"
  for report in "${INFRA_REPORTS[@]}"; do
    log "  - $report"
  done
fi

if [[ "$FAILED" -gt 0 || "$IGNORED" -gt 0 || "$INFRA_FAILED" -gt 0 ]]; then
  log "T1 acceptance has failed or unexecuted tests."
  exit 1
fi
log "All T1 tests passed."
