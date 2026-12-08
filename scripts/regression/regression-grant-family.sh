#!/usr/bin/env bash
# Source Kernel, real guest fixture, and both production MMU implementations.
# Includes unkeyed ownership RETURN, borrow rejection, duplicate outputs,
# callback-family revocation, continued object use, persistence and rollback.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"
RESULT_DIR="${1:-$REPO_ROOT/target/grant-family-regression/$(date +%Y%m%dT%H%M%S)}"
mkdir -p "$RESULT_DIR"
RESULT_DIR="$(cd "$RESULT_DIR" && pwd)"
KERNEL_TOOLCHAIN="$(sed -n 's/^channel = "\(.*\)"/\1/p' kernel/rust-toolchain.toml)"
HOST_TARGET="$(rustc +"$KERNEL_TOOLCHAIN" --print host-tuple)"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
make -C kernel all check-layout > "$RESULT_DIR/kernel-build.log" 2>&1
python3 -B scripts/txplane-build.py run cargo +"$KERNEL_TOOLCHAIN" test \
  --manifest-path kernel/Cargo.toml --lib --target "$HOST_TARGET" --locked --offline \
  -- --test-threads=1 > "$RESULT_DIR/kernel-unit.log" 2>&1
rustc +"$KERNEL_TOOLCHAIN" --edition=2024 --test kernel/tests/call_frame.rs \
  --target "$HOST_TARGET" -o "$RESULT_DIR/call-frame-tests"
"$RESULT_DIR/call-frame-tests" > "$RESULT_DIR/call-frame.log" 2>&1
python3 -B scripts/fixtures/build-grant-family-fixture.py --output "$RESULT_DIR/fixture" \
  > "$RESULT_DIR/fixture-build.log" 2>&1
export TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1
export TXPLANE_RISCV32_KERNEL="$REPO_ROOT/kernel/kernel.elf"
export TXPLANE_GRANT_FAMILY_BPA="$RESULT_DIR/fixture/grant-family.bpa"
sha256sum "$TXPLANE_RISCV32_KERNEL" "$TXPLANE_GRANT_FAMILY_BPA" > "$RESULT_DIR/artifacts.sha256"
for backend in software-mmu host-mmu; do
  python3 -B scripts/txplane-build.py run cargo test --locked --offline \
    -p txplane-chain --no-default-features --features "$backend-only,foundation-e2e" \
    --test toolchain_roundtrip grant_family:: -- --test-threads=1 --nocapture \
    > "$RESULT_DIR/$backend.log" 2>&1
  printf '%s: PASS\n' "$backend"
done
printf 'Grant-family regression PASS; evidence: %s\n' "$RESULT_DIR"
