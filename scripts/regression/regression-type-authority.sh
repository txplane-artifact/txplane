#!/usr/bin/env bash
# D01: A -> B -> A forwarding, real faults/rollback on both MMUs. B declaring
# the same local number still cannot write A's type; B can create only its own.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"
RESULT_DIR="${1:-$REPO_ROOT/target/type-authority-regression/$(date +%Y%m%dT%H%M%S)}"
mkdir -p "$RESULT_DIR"
RESULT_DIR="$(cd "$RESULT_DIR" && pwd)"
KERNEL_TOOLCHAIN="$(sed -n 's/^channel = "\(.*\)"/\1/p' kernel/rust-toolchain.toml)"
HOST_TARGET="$(rustc +"$KERNEL_TOOLCHAIN" --print host-tuple)"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
make -C kernel all check-layout > "$RESULT_DIR/kernel-build.log" 2>&1
python3 -B scripts/txplane-build.py run cargo +"$KERNEL_TOOLCHAIN" test \
  --manifest-path kernel/Cargo.toml --lib --target "$HOST_TARGET" --locked --offline \
  -- --test-threads=1 > "$RESULT_DIR/kernel-unit.log" 2>&1
python3 -B scripts/fixtures/build-type-authority-fixture.py --output "$RESULT_DIR/readonly" > "$RESULT_DIR/readonly-build.log" 2>&1
python3 -B scripts/fixtures/build-type-authority-fixture.py --output "$RESULT_DIR/writer" --relay-writer > "$RESULT_DIR/writer-build.log" 2>&1
export TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1
export TXPLANE_RISCV32_KERNEL="$REPO_ROOT/kernel/kernel.elf"
export TXPLANE_TYPE_AUTHORITY_BPA="$RESULT_DIR/readonly/type-authority.bpa"
export TXPLANE_TYPE_AUTHORITY_WRITER_BPA="$RESULT_DIR/writer/type-authority.bpa"
sha256sum "$TXPLANE_RISCV32_KERNEL" "$TXPLANE_TYPE_AUTHORITY_BPA" "$TXPLANE_TYPE_AUTHORITY_WRITER_BPA" > "$RESULT_DIR/artifacts.sha256"
for backend in software-mmu host-mmu; do
  python3 -B scripts/txplane-build.py run cargo test --locked --offline \
    -p txplane-chain --no-default-features --features "$backend-only,foundation-e2e" \
    --test toolchain_roundtrip type_authority:: -- --test-threads=1 --nocapture \
    > "$RESULT_DIR/$backend.log" 2>&1
  printf '%s: PASS\n' "$backend"
done
printf 'Type-authority regression PASS; evidence: %s\n' "$RESULT_DIR"
