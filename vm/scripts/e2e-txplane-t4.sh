#!/usr/bin/env bash
# Run all T4 end-to-end tests for ledger adaptation and the transaction effects protocol.
#
# T1 covers call gate modes, dispatch, traps and top-level buffers. T4 exercises transaction input, effect material
# output, gas accounting, object-page materialization and ledger port ordering.
#
# L5 transaction input import, L7 effect material ABI and L8 synchronous borrowing moved here from the original T1
# script to match their T4 acceptance criteria.
#
# Both scripts run L6 gas metering: T1 §10.5 requires charging by class, and T4 §8.1 requires GasUsed = GasLimit −
# gas_left. Removing it from either suite would leave its acceptance incomplete.
#
# As in T1, end-to-end runs exercise the real loop and call gate, resolving material through real memory views. Two
# exceptions appear in the labels: the ledger port suite first checks protocol ordering without a Guest, and the
# last two Host unit groups execute no Guest instructions.
#
# T1 runs the required L10 real Kernel loop for both suites and reports missing artifacts or execution failure
# through scripts/e2e-txplane-t1.sh.
#
# L1–L9 match tests/src/txplane_l{1..9}_*.rs across both scripts. The L5–L9 labels here and L1–L4/L6 in T1 share
# that numbering. The final two Host unit groups are --lib filters and have no independent integration binaries or L
# numbers.
#
# Each group label names the acceptance criterion, test purpose and key call path.
#
#   Usage:
#     scripts/e2e-txplane-t4.sh          Run all tests
#     scripts/e2e-txplane-t4.sh --list   List cases without running
#     PROFILE=debug scripts/e2e-txplane-t4.sh
#     TXPLANE_ABI_VECTORS=... scripts/e2e-txplane-t4.sh   Select the neutral vector file

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TESTS_MANIFEST="$ROOT/tests/Cargo.toml"
cd "$ROOT"

PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$ROOT/../scripts/configure.py" value --field build.host_profile)}" || exit 2
USE_OFFLINE="${OFFLINE:-1}"
LIST_ONLY=0
[[ "${1:-}" == "--list" ]] && LIST_ONLY=1

PASS=0
FAIL=0
SKIP=0
FAILURES=()
SKIPPED=()

log()  { printf '%s\n' "$*"; }
ok()   { PASS=$((PASS + 1)); log "  PASS  $*"; }
bad()  { FAIL=$((FAIL + 1)); FAILURES+=("$*"); log "  FAIL  $*"; }
skip() { SKIP=$((SKIP + 1)); SKIPPED+=("$*"); log "  SKIP  $*"; }

# Run a group of cargo test targets. Passing requires the expected number of tests to actually run.
#
# Cargo exits successfully when filters match nothing or all tests are ignored. A wrong artifact path once hid five
# skipped cases. Read Cargo's own summary to check the actual count.
run_target() {
  local title="$1" expected="$2"
  shift 2

  # Capture failure in the OR branch with status=$?. Under set -e a failing command substitution used in a
  # standalone assignment can terminate the script before it records FAIL.
  local output status=0
  output="$(python3 -B "$ROOT/../scripts/txplane-build.py" run cargo "$@" 2>&1)" || status=$?
  printf '%s\n' "$output"

  if [[ "$status" -ne 0 ]]; then
    bad "$title"
    return
  fi

  local ran ignored
  read -r ran ignored <<<"$(
    printf '%s\n' "$output" | awk '
      /^test result: / {
        # Parse libtest counts by label: ok., FAILED. and additional statistics can shift the columns. For example,
        # column 8 can hold the failed count and 10 the ignored count. Read the value immediately before each label.
        for (field = 1; field <= NF; field++) {
          if ($field == "passed;")  passed += $(field - 1)
          if ($field == "ignored;") ignored += $(field - 1)
        }
      }
      END { printf "%d %d\n", passed, ignored }
    '
  )"
  if [[ "$ran" -eq "$expected" && "$ignored" -eq 0 ]]; then
    ok "$title ($ran tests)"
  elif [[ "$ignored" -gt 0 ]]; then
    skip "$title ($ran passed, $ignored ignored)"
  elif [[ "$ran" -ne "$expected" ]]; then
    bad "$title (test count mismatch: expected $expected, passed $ran)"
  else
    bad "$title (0 tests run: check target and filter)"
  fi
}

list_target() {
  local title="$1" expected="$2"
  shift 2

  local output status=0 count
  output="$(python3 -B "$ROOT/../scripts/txplane-build.py" run cargo "$@" -- --list --format terse 2>&1)" || status=$?
  printf '%s\n' "$output"
  if [[ "$status" -ne 0 ]]; then
    bad "$title (--list or compilation failed, cargo exit=$status)"
    return
  fi
  count="$(
    printf '%s\n' "$output" | awk '/: test$/ { count++ } END { print count + 0 }'
  )"
  if [[ "$count" -eq "$expected" ]]; then
    ok "$title ($count tests listed)"
  else
    bad "$title (inventory mismatch: expected $expected, found $count)"
  fi
}

# Suite arguments: title, criterion, purpose and key path, followed by cargo arguments.
suite() {
  local title="$1" basis="$2" purpose="$3" path="$4" expected="$5"
  shift 5

  log ""
  log "── $title"
  log "   Acceptance criteria: $basis"
  log "   Purpose: $purpose"
  log "   Execution path: $path"

  local -a args=("$@")
  [[ "$PROFILE" == "release" ]] && args+=(--release)
  [[ "$USE_OFFLINE" == "1" ]] && args+=(--offline)
  if [[ "$LIST_ONLY" == "1" ]]; then
    list_target "$title" "$expected" "${args[@]}"
    return
  fi
  # --test-threads=1 keeps failure output readable. These suites run in memory.
  run_target "$title" "$expected" "${args[@]}" -- --test-threads=1
}

log "=== T4 end-to-end tests (profile=$PROFILE) ==="
if [[ "$LIST_ONLY" == "1" ]]; then
  log "(--list: inventory only)"
fi

# This target runs both crates: ledger_interface has 3 direct tests and
# ledger_mock has 11 tests; contract scenarios are not separate libtest methods.
suite \
  "P0 Ledger port protocol ordering (contract suite)" \
  "§7.3 and §7.4 (import once, charge before reading material, terminate on success, defer reclamation while borrowed) and §4.3 (block import until objects are bound)" \
  "Check 16 cases across both implementations: one-shot import, short buffer without consuming the import, no transaction, one permit each for stage and abort, fault on a second effect call, termination without a permit on insufficient gas, no success on unreadable material, direct reclamation on interpreter OutOfGas or fault, no direct reclamation after staging, no reuse before reclamation completes, and a cursor for each outcome. Object cases cover describing and binding once, blocking import while unbound and faulting on an out-of-range index." \
  "ledger_interface::contract::verify -> ledger_mock lifecycle (Running -> Terminated -> Reclaiming -> Reclaimed). The same suite applies to the chain adapter." \
  14 \
  test -p ledger_interface -p ledger_mock

suite \
  "L5 Import transaction input at trusted boot" \
  "The chain adapter encodes deployment data for the kernel to import." \
  "HCALL_STATE_IMPORT_TX delivers the host-encoded TxExecutionInputV1 once. A short buffer reports the required length without consuming the import. A second import reports a conflict. Distinguish no transaction from empty input and validate imported bytes with the shared ABI." \
  "Host build_tx_execution_input -> ledger -> kernel HCALL_STATE_IMPORT_TX -> TransactionImport::import_tx -> interpreter writes the kernel buffer and returns (a0,a1)" \
  7 \
  test --manifest-path "$TESTS_MANIFEST" --test txplane_l5_state_import

suite \
  "L6 Gas metering and a single authoritative balance (shared with T1)" \
  "§8.1 (GasUsed = GasLimit - gas_left), §7.4 (charge first and skip staging on insufficient gas), T1 §8 invariant 8 and §10.5" \
  "Check user and kernel instruction charges, per-family HCALL fees, exact exhaustion, one-unit shortfalls and 64-bit balances. Unaffordable calls leave no partial effects or early HCALL_CONTEXT switch. OutOfGas avoids KernelFault and kernel re-entry, notifies the ledger and triggers direct reclamation. Repeated transactions cost the same." \
  "CallGate::charge_instruction before execution or charge_hcall after buffer validation and before dispatch -> VmPrivateStateV1::charge updates the single balance -> effect HCALL passes Waterline -> ledger returns GasCursor -> settle_ledger_gas charges the same balance" \
  15 \
  test --manifest-path "$TESTS_MANIFEST" --test txplane_l6_gas_metering

suite \
  "L7 First-hop effect material ABI (cross-check)" \
  "The kernel produces the effect records checked against the external compatibility vectors." \
  "Read the frozen implementation-independent vectors (6 valid and 29 malformed): a 48-byte Stage with an ownership section and a 32-byte Failure. All four tests must run. The old 40-byte Stage is a rejection case." \
  "common/txplane_abi/test-vectors/effect-stable-v1.vectors (override with TXPLANE_ABI_VECTORS) -> txplane_abi::suite::stable_v1::effect validate_effect_stage_request / validate_failure_material" \
  4 \
  test --manifest-path "$TESTS_MANIFEST" --test txplane_l7_effect_abi_vectors

suite \
  "L8 Synchronous borrowing of effect material" \
  "§5.4 (time-limited root result borrow), §7.1 (ledger receives exactly LogicalLength bytes, excluding tail padding) and §7.3" \
  "Short and long results use a fixed 72-byte descriptor (48-byte header and 24-byte root result). The borrowed size varies with the result. Resolve borrows through the specified MemoryViewID and reject the wrong view. Borrow object bodies through page spans because after §4.2 step 4 the pages have no view mapping. Any unavailable borrow must fail closed without staging." \
  "Kernel HCALL_EFFECT_STAGE -> interpreter validate_effect_stage_request -> GuestMaterial::resolve by view or resolve_span by span registry -> ledger charges per byte and records TransactionTerminationV1" \
  8 \
  test --manifest-path "$TESTS_MANIFEST" --test txplane_l8_effect_borrows

suite \
  "L9 Object plane: host allocates pages and kernel chooses sharing or cloning" \
  "§4.2 steps 1, 2 and 4 (share read-only host spans, clone writable spans, grant no user view permissions at bind), §4.3 (pin source handles before the root call) and §3.3 (zero tail padding)" \
  "Read-only objects share host backing pages. Writable clones and separate private materializations must not share pages. Guest DROP_SPAN cannot drop host-retained spans. A missing span prevents transaction startup. The probe kernel reads the handle from its imported ObjectImportV1 with an ordinary lw." \
  "Host materialize_objects (alloc_zero_span -> write full pages with zero tails -> retain_span -> bind_object_span) -> ledger fills page_span_handle -> kernel IMPORT_TX reads handle -> HCALL_MEMORY_BATCH runs MEM_CLONE_SPAN and MEM_BIND_GLOBAL" \
  5 \
  test --manifest-path "$TESTS_MANIFEST" --test txplane_l9_object_plane

suite \
  "Host: materialize objects as canonical pages" \
  "§3.3 (zero bytes beyond LogicalLength on the final canonical page) and §11.2 (per-transaction source spans)" \
  "Allocate spans for the frozen type's full execution capacity and zero the tail and spare capacity. Cover multiple pages, types above 64 KiB, no partial publication on preflight failure and replacement of stale shared tail-page data. Verify host_retained protection." \
  "Direct host-only unit test of core::object_plane::materialize_objects" \
  8 \
  test -p riscv32_vm --lib object_plane

suite \
  "Host: transaction execution input encoder" \
  "The chain adapter uses canonical physical ordering, empty-array rules and bounded input encoding." \
  "Check physical order (root call, imports, environment, variable-length bytes), canonical empty arrays (offset and count both zero), host-cache handles on every import and agreement of each import result code with ledger_interface." \
  "Round trip through core::tx_input::{build_tx_execution_input, encode} and txplane_abi validate_tx_execution_input" \
  10 \
  test -p riscv32_vm --lib tx_input

log ""
log "=== Summary ==="
if [[ "$LIST_ONLY" == "1" ]]; then
  log "Inventories passed: $PASS"
  log "Inventories failed: $FAIL"
  if [[ "$FAIL" -gt 0 ]]; then
    exit 1
  fi
  log "All eight suite inventories are complete. Omit --list to run. For the real kernel round trip, see scripts/e2e-txplane-t1.sh."
  exit 0
fi
log "Passed: $PASS"
log "Failed: $FAIL"
log "Skipped: $SKIP"
if [[ "$FAIL" -gt 0 ]]; then
  for failure in "${FAILURES[@]}"; do
    log "  - $failure"
  done
  log "T4 end-to-end tests failed."
  exit 1
fi
if [[ "$SKIP" -gt 0 ]]; then
  for skipped in "${SKIPPED[@]}"; do
    log "  - $skipped"
  done
  log "T4 acceptance incomplete: required suites contain ignored tests."
  exit 1
fi
log "All runnable T4 end-to-end tests passed."
