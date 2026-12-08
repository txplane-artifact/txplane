#!/usr/bin/env bash
# Everything that must pass before a change to this crate is considered good.
#
# This exists because the crate has two build configurations and only one of them
# used to get exercised. Most of the ledger work lives behind `riscv32-vm`, and that
# feature stopped compiling for a while without anyone noticing — the default build
# stayed green the whole time, and the tests gated on the feature simply vanished from
# every run. Checking only the default configuration cannot catch that class of
# breakage, so both are built and tested here.
#
# ARTIFACTS: the interpreter tests need source-compatible kernel/contract artifacts.
# The strict E2E entrypoints under vm/scripts prepare their own inputs. Here
# TXPLANE_REQUIRE_ARTIFACTS is set, so a missing artifact fails instead: a skip that CI
# accepts is how a covered path rots while the run stays green.
#
# IGNORED TESTS: some cases are ignored with a stated reason in their test source.
# They are not run here, on purpose — each is blocked on a decision or an upstream merge,
# not on a fix in this crate.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# ledger_abi_vectors.rs embeds the workspace's effect-stable-v1.vectors with
# include_str!: missing vectors fail compilation, and row counts/error classes
# are checked by the tests. No external Effect V1 checkout is consumed.

export TXPLANE_REQUIRE_ARTIFACTS=1

# T1 reads the terminal capacity snapshot. Foundation builds that diagnostic,
# while the T7/T8 kernels use security-evidence. An explicit T1 ELF wins.
if [[ -n "${TXPLANE_FOUNDATION_RESULTS:-}" && -z "${TXPLANE_KERNEL_ELF:-}" ]]; then
    export TXPLANE_KERNEL_ELF="$TXPLANE_FOUNDATION_RESULTS/kernel-stable-v1.elf"
fi
# T7 repackages the ELF with its locally built provenance sidecar. Select the
# matching Fib package for source-strict runs when the caller did not select one.
if [[ "${TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL:-}" == 1 && -z "${TXPLANE_FIB_BPA:-}" ]]; then
    export TXPLANE_FIB_BPA="$ROOT_DIR/../../contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa"
fi

run() {
    echo
    echo "==> $*"
    python3 -B "$ROOT_DIR/../../scripts/txplane-build.py" run "$@"
}

run cargo fmt --check

# Not `-D warnings`: the workspace sets clippy::pedantic to `warn` on purpose, and
# escalating that here would fail on a backlog this script has no business gating. The
# lints stay visible; a hard clippy error still fails the run.
# The chain group's crates, not the whole workspace: the interpreter under `vm/` belongs
# to another group and carries its own regression script.
CHAIN=(-p txplane-chain -p chain-types -p chain-vm-api -p chain-vm-mock)

run cargo clippy "${CHAIN[@]}" --all-targets
run cargo clippy -p txplane-chain --features riscv32-vm --all-targets

run cargo test "${CHAIN[@]}"
run cargo test -p txplane-chain --features riscv32-vm

echo
echo "all checks passed"
