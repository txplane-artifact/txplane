#!/usr/bin/env bash
# Check rustc warnings in supported chain configurations, including test targets.
# Keep mutually exclusive Software-only and Host-only backends in separate builds.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

export RUSTFLAGS="${RUSTFLAGS:-} -D warnings"
if [[ -v CARGO_ENCODED_RUSTFLAGS ]]; then
    export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS:+${CARGO_ENCODED_RUSTFLAGS}$'\x1f'}-Dwarnings"
fi

CHAIN=(-p txplane-chain -p chain-types -p chain-vm-api -p chain-vm-mock)

check() {
    cargo check --offline --locked "${CHAIN[@]}" --all-targets "$@"
}

check
check --features riscv32-vm
check --features software-mmu,host-mmu
check --features software-mmu,host-mmu-lifecycle-counts,host-mmu-lifecycle-profile
check --features software-mmu-only
check --features host-mmu-only
check --features software-mmu-only,foundation-e2e
check --features host-mmu-only,foundation-e2e
check --features software-mmu-only,workload-measurement,foundation-e2e
check --features host-mmu-only,workload-measurement,foundation-e2e
check --features software-mmu-only,e06-transport
check --features host-mmu-only-flow-profile,host-mmu-lifecycle-profile,foundation-e2e,workload-measurement
