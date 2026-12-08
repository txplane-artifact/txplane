#!/usr/bin/env bash
# Fast contract checks for the repository-local verification entry points. No
# product compilation or execution occurs here.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SOURCE_TREES=("$REPO_ROOT/vm" "$REPO_ROOT/chain")

scripts=(
  verify.sh verify-quick.sh verify-e2e.sh run-all-test.sh prune-test-targets.sh
  verify-host-mmu-components.sh verify-host-mmu-smoke.sh
  verify-regression-workspace.sh verify-regression-vm.sh
  verify-regression-sdk.sh verify-regression-all.sh
  verify-special-script-contracts.sh
  verify-special-lazy-restore.sh verify-special-all.sh
)

for script in "${scripts[@]}"; do
  [[ -x "$SCRIPT_DIR/$script" ]] || {
    printf 'entry point is not executable: %s\n' "$script" >&2
    exit 1
  }
  bash -n "$SCRIPT_DIR/$script"
done

# The scheduler records PROFILE in run-metadata.txt. The Host component job
# must pass its derived Cargo profile to all 26 non-zero test groups and the
# runner/node compile; this is a static contract check and executes no job.
VERIFY_SCHEDULER="$SCRIPT_DIR/verify.sh"
grep -Fq '[[ "$PROFILE" == release ]] && profile_args+=(--release)' "$VERIFY_SCHEDULER"
[[ "$(grep -Fc 'test --locked "${offline_args[@]}" "${profile_args[@]}"' "$VERIFY_SCHEDULER")" == 26 ]]
grep -Fq 'cargo check --locked "${offline_args[@]}" "${profile_args[@]}" -p txplane-chain' "$VERIFY_SCHEDULER"
grep -Fq 'write-verification-manifest.py' "$VERIFY_SCHEDULER"
grep -Fq 'verification-manifest.json' "$VERIFY_SCHEDULER"
grep -Fq 'inventory_tests\trequired_test\tpassed\tfailed\tignored\traw_log' "$VERIFY_SCHEDULER"
grep -Fq 'TXPLANE_T1_T8_RESULTS="$RUN_DIR/evidence/t1-t8-e2e"' "$VERIFY_SCHEDULER"
grep -Fq 'TXPLANE_FOUNDATION_RESULTS="$RUN_DIR/evidence/foundation"' "$VERIFY_SCHEDULER"
grep -Fq 'TXPLANE_T6_T8_RESULTS="$RUN_DIR/evidence/t6-t8-e2e"' "$VERIFY_SCHEDULER"
! grep -Fq 'cp -a "$TEST_REPO/target/t1-t8-e2e"' "$VERIFY_SCHEDULER"
! grep -Fq 'cp -a "$TEST_REPO/target/t6-t8-e2e"' "$VERIFY_SCHEDULER"
python3 -B -m unittest discover -v -s "$SCRIPT_DIR/../tests" -p 'test_verification_manifest.py'
python3 -B -m unittest discover -v -s "$SCRIPT_DIR/../tests" -p 'test_host_mmu_component_inventory.py'
python3 -B "$SCRIPT_DIR/../tests/test_host_mmu_p.py" p0 -v

COMPONENT_CONTRACT="$SCRIPT_DIR/host-mmu-component-contract.tsv"
[[ -f "$COMPONENT_CONTRACT" ]]
[[ "$(awk -F $'\t' '$1 !~ /^#/ && NF { count++ } END { print count + 0 }' "$COMPONENT_CONTRACT")" == 26 ]]
[[ -z "$(awk -F $'\t' '$1 !~ /^#/ && NF { if (seen[$1]++) print $1 }' "$COMPONENT_CONTRACT")" ]]
for label in \
  host-resources host-write-evidence host-bootstrap host-transaction host-material \
  material-ports host-lifecycle host-hcall-boundary host-callgate-boundary \
  backend-selector access-classification chain-selector chain-material \
  chain-host-lifecycle chain-host-effects \
  host-window-exact host-window-backing host-window-permission host-window-rebind host-loop-accounting host-loop-proof host-loop-transition software-isolation host-h4-material-reuse host-compact-fetch host-compact-data; do
  awk -F $'\t' -v expected="$label" '$1 == expected && $2 != "" { found = 1 } END { exit !found }' \
    "$COMPONENT_CONTRACT"
done
while IFS=$'\t' read -r label required_test _coverage; do
  [[ -z "$label" || "$label" == \#* ]] && continue
  grep -R --include='*.rs' -Fq "fn $required_test" "${SOURCE_TREES[@]}" || {
    printf 'Host-MMU component contract anchor is absent: %s (%s)\n' \
      "$label" "$required_test" >&2
    exit 1
  }
done <"$COMPONENT_CONTRACT"
COMPACT_FETCH_TESTS="$SCRIPT_DIR/host-mmu-compact-fetch-tests.txt"
[[ "$(wc -l <"$COMPACT_FETCH_TESTS")" == 16 ]]
LC_ALL=C sort -c -u "$COMPACT_FETCH_TESTS"
compact_digest="$(sha256sum "$COMPACT_FETCH_TESTS" | awk '{print $1}')"
grep -Fqx "HOST_MMU_COMPACT_FETCH_SHA256=$compact_digest" "$VERIFY_SCHEDULER"
grep -Fqx 'HOST_MMU_COMPACT_FETCH_COUNT=16' "$VERIFY_SCHEDULER"
while IFS= read -r required_test; do
  [[ "$required_test" == core::host_mmu::*::compact_fetch_* ]]
  grep -R --include='*.rs' -Fq "fn ${required_test##*::}(" "$REPO_ROOT/vm/riscv32_vm/src/core/host_mmu"
done <"$COMPACT_FETCH_TESTS"
grep -Fq 'cmp -s "$HOST_MMU_COMPACT_FETCH_TESTS" "$actual_names"' "$VERIFY_SCHEDULER"
COMPACT_DATA_TESTS="$SCRIPT_DIR/host-mmu-compact-data-tests.txt"
[[ "$(wc -l <"$COMPACT_DATA_TESTS")" == 13 ]]
LC_ALL=C sort -c -u "$COMPACT_DATA_TESTS"
compact_digest="$(sha256sum "$COMPACT_DATA_TESTS" | awk '{print $1}')"
grep -Fqx "HOST_MMU_COMPACT_DATA_SHA256=$compact_digest" "$VERIFY_SCHEDULER"
grep -Fqx 'HOST_MMU_COMPACT_DATA_COUNT=13' "$VERIFY_SCHEDULER"
while IFS= read -r required_test; do
  [[ "$required_test" == core::host_mmu::*::compact_data_* ]]
  grep -R --include='*.rs' -Fq "fn ${required_test##*::}(" "$REPO_ROOT/vm/riscv32_vm/src/core/host_mmu"
done <"$COMPACT_DATA_TESTS"
grep -Fq 'cmp -s "$HOST_MMU_COMPACT_DATA_TESTS" "$actual_names"' "$VERIFY_SCHEDULER"
grep -Fq 'load_host_mmu_component_contract || return' "$VERIFY_SCHEDULER"
grep -Fq 'verify_host_mmu_component_contract_complete || return' "$VERIFY_SCHEDULER"

PLAN="$($REPO_ROOT/scripts/test.sh group trust-group-composition security-hooks versioned-configuration --list)"
[[ "$(grep -Fxc '  Composition, security hooks and configuration integration' <<<"$PLAN")" == 1 ]] || {
  printf '%s\n' 'Shared composition job was not de-duplicated' >&2
  exit 1
}

PLAN="$($SCRIPT_DIR/verify.sh --job e2e-foundation --job e2e-composition --job e2e-final --list)"
grep -q '^  e2e-final ' <<<"$PLAN"
! grep -q '^  e2e-core-runtime ' <<<"$PLAN"
! grep -q '^  e2e-foundation ' <<<"$PLAN"
! grep -q '^  e2e-composition ' <<<"$PLAN"

PLAN="$($SCRIPT_DIR/verify-regression-all.sh --list)"
[[ "$(grep -c '^  regression-' <<<"$PLAN")" == 4 ]]
[[ "$(grep -c '^  regression-resource-limits ' <<<"$PLAN")" == 1 ]]
[[ "$(grep -c '^  quick-perf ' <<<"$PLAN")" == 1 ]]
PLAN="$($SCRIPT_DIR/verify.sh --set full --set regression-all --job quick-perf --list)"
[[ "$(grep -c '^  quick-perf ' <<<"$PLAN")" == 1 ]]
[[ "$(grep -c '^  regression-resource-limits ' <<<"$PLAN")" == 1 ]]
[[ "$(tail -n 1 <<<"$PLAN")" == *quick-perf* ]]

bash -n "$REPO_ROOT/scripts/regression/regression-resource-limits.sh"
PLAN="$(env -u VERIFY_RESULTS "$SCRIPT_DIR/verify.sh" --job regression-resource-limits --list)"
grep -Fxq "Result root: $REPO_ROOT/target/Txplane-perf-record/$(TZ=Asia/Shanghai date +%F)/verify" <<<"$PLAN"
PLAN="$(VERIFY_RESULTS="$REPO_ROOT/target/explicit-review-evidence" "$SCRIPT_DIR/verify.sh" --job regression-resource-limits --list)"
grep -Fxq "Result root: $REPO_ROOT/target/explicit-review-evidence" <<<"$PLAN"
PLAN="$(env -u VERIFY_RESULTS "$SCRIPT_DIR/verify.sh" --job quick-perf --list)"
grep -Fxq "Result root: $REPO_ROOT/target/verify" <<<"$PLAN"

PLAN="$($SCRIPT_DIR/verify-special-all.sh --list)"
[[ "$(grep -c '^  special-' <<<"$PLAN")" == 2 ]]

PLAN="$($SCRIPT_DIR/verify-e2e.sh --final --list)"
grep -q '^  e2e-final ' <<<"$PLAN"
! grep -q '^  e2e-core-runtime ' <<<"$PLAN"

PLAN="$($SCRIPT_DIR/verify-quick.sh --list)"
[[ "$(grep -c '^  special-script-contracts ' <<<"$PLAN")" == 1 ]]
[[ "$(grep -c '^  special-functional-orchestration ' <<<"$PLAN")" == 1 ]]
[[ "$(grep -c '^  quick-workspace-lib ' <<<"$PLAN")" == 1 ]]
[[ "$(grep -c '^  ' <<<"$PLAN")" == 3 ]]
! grep -q '^  e2e-' <<<"$PLAN"
! grep -q '^  regression-workspace ' <<<"$PLAN"
! grep -q '^  regression-vm ' <<<"$PLAN"
! grep -q '^  regression-sdk ' <<<"$PLAN"

PLAN="$($SCRIPT_DIR/verify-host-mmu-components.sh --list)"
[[ "$(grep -c '^  host-mmu-components ' <<<"$PLAN")" == 1 ]]
[[ "$(grep -c '^  ' <<<"$PLAN")" == 1 ]]

PLAN="$($SCRIPT_DIR/verify-host-mmu-smoke.sh --list)"
[[ "$(grep -c '^  host-mmu-smoke ' <<<"$PLAN")" == 1 ]]
[[ "$(grep -c '^  ' <<<"$PLAN")" == 1 ]]

PLAN="$($SCRIPT_DIR/verify.sh --job e2e-core-runtime --job e2e-foundation --job e2e-composition --list)"
[[ "$(grep -c '^  e2e-core-runtime ' <<<"$PLAN")" == 1 ]]
! grep -q '^  e2e-foundation ' <<<"$PLAN"
! grep -q '^  e2e-composition ' <<<"$PLAN"

printf '%s\n' 'verification entry-point contracts: PASS'
