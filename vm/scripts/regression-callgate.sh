#!/usr/bin/env bash
# TxPlane CallGate regression suite.
#
# This script exercises the current CallGate without a legacy ECALL profile.
# It exercises the default fail-closed policy, mode × call-id routing,
# authoritative memory views, context switching, and physical trap delivery.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TESTS_MANIFEST="$ROOT/tests/Cargo.toml"
cd "$ROOT"

PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$ROOT/../scripts/configure.py" value --field build.host_profile)}" || exit 2
USE_OFFLINE="${OFFLINE:-1}"

PASS=0
FAIL=0
SKIP=0
FAILURES=()
SKIPPED=()

log() { printf '%s\n' "$*"; }
ok()  { PASS=$((PASS + 1)); log "  PASS  $*"; }
bad() { FAIL=$((FAIL + 1)); FAILURES+=("$*"); log "  FAIL  $*"; }
skip() { SKIP=$((SKIP + 1)); SKIPPED+=("$*"); log "  SKIP  $*"; }

run_filter() {
  local label="$1"
  local filter="$2"
  shift 2
  local -a args=(test "$@")
  if [[ -n "$filter" ]]; then
    args+=("$filter")
  fi
  if [[ "$PROFILE" == "release" ]]; then
    args+=(--release)
  fi
  if [[ "$USE_OFFLINE" == "1" ]]; then
    args+=(--offline)
  fi

  local output status
  if output="$(python3 -B "$ROOT/../scripts/txplane-build.py" run cargo "${args[@]}" -- --test-threads=1 2>&1)"; then
    status=0
  else
    status=$?
  fi
  printf '%s\n' "$output"

  if [[ "$status" -ne 0 ]]; then
    bad "$label"
    return
  fi

  # Cargo exits successfully when a filter matches no tests or every test is ignored.
  # Neither situation is a passing regression group, so aggregate Cargo's own result
  # lines and report the distinction explicitly.
  local passed ignored
  read -r passed ignored <<<"$(
    printf '%s\n' "$output" | awk '
      /^test result: / {
        passed += $4
        ignored += $8
      }
      END { printf "%d %d\n", passed, ignored }
    '
  )"
  if [[ "$passed" -gt 0 ]]; then
    ok "$label ($passed tests)"
  elif [[ "$ignored" -gt 0 ]]; then
    skip "$label ($ignored ignored)"
  else
    bad "$label (0 tests actually ran: target/filter matched nothing)"
  fi
}

log "=== TxPlane CallGate regression ($PROFILE, offline=$USE_OFFLINE) ==="
log "Legacy ECALL profile is intentionally unavailable in this suite."

# The shared ABI crate is the single source of truth for records and call ids.
# Compatibility facades have been removed, so run the complete library suite instead
# of filtering on the retired `gate::` module name.
run_filter \
  "shared ABI: sizes, field offsets, little-endian golden bytes" \
  "" -p txplane_abi --lib

run_filter \
  "CallGate state machine and authoritative views" \
  "core::call_gate::tests" -p riscv32_vm --lib

run_filter \
  "default-on fail-closed lifecycle" \
  "default_executor_fails_closed_until_txplane_is_configured" -p riscv32_vm --lib

run_filter \
  "mode × call-id routing; optimized SoftTrap bypass disabled" \
  "ecall_uses_txplane_gate_when_enabled" -p riscv32_vm --lib

run_filter \
  "HCALL family windows, provisional probes, unified return convention" \
  "core::ecall::tests" -p riscv32_vm --lib

run_filter \
  "PageSpan / GlobalMap / view projection authority" \
  "core::memory_view::tests" -p riscv32_vm --lib

run_filter \
  "HCALL_MEMORY_* family and atomic batch publication" \
  "core::ecall::memory_family_tests" -p riscv32_vm --lib

run_filter \
  "generic memory transaction executor" \
  "memory::tests" -p host_call

run_filter \
  "structured termination: only a completed run may commit" \
  "core::exit_status" -p riscv32_vm --lib

# L1 of the end-to-end plan: a probe kernel and probe contracts drive the whole
# round trip through the real execution loop, not the gate API.
run_filter \
  "L1 mode × call-id matrix end to end (probe kernel + contracts)" \
  "" --manifest-path "$TESTS_MANIFEST" --test txplane_l1_dispatch_matrix

# L2: ValidRange boundaries, ContextRecordV1 rejection classes, and one page
# vector judged identically by all three permission paths.
run_filter \
  "L2 top-level buffers and trusted context handoff end to end" \
  "" --manifest-path "$TESTS_MANIFEST" --test txplane_l2_buffers_and_context

# L3: every USER physical exception to one entry, KERNEL fail-stop, no recursion.
run_filter \
  "L3 physical exceptions and kernel fail-stop end to end" \
  "" --manifest-path "$TESTS_MANIFEST" --test txplane_l3_faults

# L4: the KCALL space is kernel-owned, so replacing the table changes no host bytes.
run_filter \
  "L4 KCallTable replacement and deterministic unknown ids" \
  "" --manifest-path "$TESTS_MANIFEST" --test txplane_l4_versioning

# L5: trusted boot claims the transaction execution input, so the kernel learns
# what is deployed through the documented channel rather than a planted header.
run_filter \
  "L5 HCALL_STATE_IMPORT_TX one-shot claim and canonical input" \
  "" --manifest-path "$TESTS_MANIFEST" --test txplane_l5_state_import

# The deployment verifier that produces the artifacts, and the canonical input
# encoding that carries their handles.
run_filter \
  "Deployment verification: ELF to DomainImageV1" \
  "core::domain_image" -p riscv32_vm --lib

run_filter \
  "Final linked code and generated entry admission" \
  "core::prelink::final_code" -p riscv32_vm --lib

run_filter \
  "Guest mapping operations preserve installed code" \
  "guest_mapping_operations_cannot_change_installed_code" -p riscv32_vm --lib

run_filter \
  "Admitted USER direct execution agrees with step semantics" \
  "user_static_direct_edges_agree_with_steps" -p riscv32_vm --lib

run_filter \
  "Authorization, KCALL, cross-slot return and reuse never rescan USER code" \
  "do_not_rescan_user_code" -p riscv32_vm --lib

run_filter \
  "Canonical TxExecutionInputV1 encoding" \
  "core::tx_input" -p riscv32_vm --lib

# The image-level operator: shared read-only pages, private writable ones, and
# per-slot relocation, all inside one atomic page-table transaction.
run_filter \
  "MEM_MAP_IMAGE slot installation" \
  "core::ecall::map_image_tests" -p riscv32_vm --lib

# The real mini-kernel and a real contract, end to end. Asserted in-process against
# the structured VmExitStatus rather than by matching what the binary printed: the
# bring-up is library code, so a test raises the same surface the CLI does.
run_filter \
  "Real kernel + contract: transaction completes in-process" \
  "" --manifest-path "$TESTS_MANIFEST" --test txplane_real_kernel

# Host service contracts: deterministic bytes, capacity handling and real
# Ed25519 verification with independently sourced positive/negative inputs.
run_filter \
  "Host service contracts and real Ed25519 verification" \
  "" -p host_call

run_filter \
  "USER physical faults, slot-level CFI and BadJump" \
  "core::instruction_executor::txplane_physical_trap_tests" -p riscv32_vm --lib

log ""
log ""
log "To run the six T1 end-to-end suites alone, use scripts/e2e-txplane-t1.sh."
log "     Add --list to see the acceptance criteria, purpose and execution path for each suite."
log ""
log "=== Summary ==="
log "passed groups: $PASS"
log "failed groups: $FAIL"
log "skipped groups: $SKIP"
if [[ "$FAIL" -ne 0 ]]; then
  log "failures:"
  for failure in "${FAILURES[@]}"; do
    log "  - $failure"
  done
  exit 1
fi
if [[ "$SKIP" -ne 0 ]]; then
  log "skipped:"
  for skipped in "${SKIPPED[@]}"; do
    log "  - $skipped"
  done
fi

log "All runnable CallGate regression checks passed."
