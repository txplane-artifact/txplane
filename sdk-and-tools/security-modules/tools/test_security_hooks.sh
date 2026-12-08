#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd -- "$script_dir/../../.." && pwd)
kernel=${TXPLANE_RISCV32_KERNEL:-$repo_root/kernel/kernel.elf}
fib_bpa=${TXPLANE_FIB_BPA:-$repo_root/contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa}
manifest=$repo_root/chain/txplane-chain/Cargo.toml
test_target=security_hook_profile

if [[ ! -f "$kernel" ]]; then
    echo "ERROR: Stable ABI V1 kernel ELF is missing: $kernel" >&2
    echo "Build it first with: make -C $repo_root/kernel ABI_SUITE=7" >&2
    exit 1
fi
if [[ ! -f "$fib_bpa" ]]; then
    echo "ERROR: Fib BPA test dependency is missing: $fib_bpa" >&2
    echo "Build it first with: make -C $repo_root/contract-examples/txplane_fib_entry" >&2
    exit 1
fi

tests=(
    tech_point_7_suite4_hook_payloads_have_golden_bytes
    tech_point_7_entryprobe_decision_guard_allow_allows_effect_probe
    tech_point_7_entryprobe_argument_constraint_guard_enforces_u32_boundaries
    tech_point_7_callback_topology_guard_rejects_unauthorized_callback_path
    tech_point_7_kcall_caller_guard_checks_selected_kcall_and_caller_identity
    tech_point_7_no_reentry_entry_scope
    tech_point_7_grant_shape_guard_rejects_extra_mutable_grant
    tech_point_7_call_enter_deny_prevents_target_execution_and_effects
    tech_point_7_combined_hook_deny_short_circuits_later_module
    tech_point_7_entryprobe_decision_guard_deny_blocks_effect_probe
)

mkdir -p "$repo_root/target/security-hook-smoke"
run_dir=$(mktemp -d "$repo_root/target/security-hook-smoke/run-XXXXXX")
for test_name in "${tests[@]}"; do
    echo "[security-hook] $test_name"
    TXPLANE_RISCV32_KERNEL="$kernel" \
        TXPLANE_FIB_BPA="$fib_bpa" \
        python3 -B "$repo_root/scripts/txplane-build.py" run cargo test \
        --manifest-path "$manifest" \
        --features foundation-e2e --locked --offline \
        --test "$test_target" \
        "$test_name" \
        -- --exact --test-threads=1 2>&1 | tee "$run_dir/$test_name.log"
    grep -q '^test result: ok\. 1 passed; 0 failed; 0 ignored;' "$run_dir/$test_name.log" || {
        echo "ERROR: required Security test did not run exactly once: $test_name" >&2
        exit 1
    }
done

echo "Security-hook regression passed: ${#tests[@]} tests."
