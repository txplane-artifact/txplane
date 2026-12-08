#!/usr/bin/env bash
# VM-layer regression only. Cross-layer kernel/chain acceptance lives in the
# dedicated e2e-txplane-* scripts; retired Legacy ELF compatibility is not run.
set -euo pipefail

VM_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKSPACE_ROOT="$(cd "$VM_ROOT/.." && pwd)"
cd "$WORKSPACE_ROOT"

PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$WORKSPACE_ROOT/scripts/configure.py" value --field build.host_profile)}" || exit 2
USE_OFFLINE="${OFFLINE:-1}"
VM_CARGO_PACKAGES=(
  -p txplane_abi
  -p ledger_interface
  -p ledger_mock
  -p host_call
  -p riscv32_vm
)

run_vm_tests() {
  local -a args=(test --no-fail-fast "${VM_CARGO_PACKAGES[@]}")
  if [[ "$PROFILE" == "release" ]]; then
    args+=(--release)
  fi
  if [[ "$USE_OFFLINE" == "1" ]]; then
    args+=(--offline)
  fi
  python3 -B "$WORKSPACE_ROOT/scripts/txplane-build.py" run cargo "${args[@]}"
}

printf '=== VM-layer regression (%s, offline=%s) ===\n' "$PROFILE" "$USE_OFFLINE"
set +e
OUTPUT="$(run_vm_tests 2>&1)"
RC=$?
set -e
printf '%s\n' "$OUTPUT"

read -r PASSED FAILED IGNORED <<<"$(
  printf '%s\n' "$OUTPUT" | awk '
    /^test result: / {
      passed += $4
      failed += $6
      ignored += $8
    }
    END { printf "%d %d %d\n", passed, failed, ignored }
  '
)"

printf '\n=== Summary ===\n'
printf 'VM-layer cargo tests: %d passed, %d failed, %d ignored\n' \
  "$PASSED" "$FAILED" "$IGNORED"
if [[ "$RC" -ne 0 ]]; then
  printf 'VM-layer regression failed (cargo exit=%d).\n' "$RC"
  exit "$RC"
fi
printf 'VM-layer regression passed.\n'
