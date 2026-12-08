#!/usr/bin/env bash
# Deployment identities, real CREATE binding, and deployment rollback on both MMUs.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"
RESULT_DIR="${1:-$REPO_ROOT/target/type-registration-regression/$(date +%Y%m%dT%H%M%S)}"
mkdir -p "$RESULT_DIR"
RESULT_DIR="$(cd "$RESULT_DIR" && pwd)"
make -C kernel KERNEL_ELF="$RESULT_DIR/kernel.elf" all check-layout > "$RESULT_DIR/kernel-build.log" 2>&1
make -C contract-examples/txplane_object_handler MODULES=modules/counter \
  RUST_BPA_PACK="$REPO_ROOT/sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh" \
  verify-bpa > "$RESULT_DIR/guest-build.log" 2>&1
export TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1
export TXPLANE_RISCV32_KERNEL="$RESULT_DIR/kernel.elf"
export TXPLANE_TYPE_REGISTRATION_BPA="$REPO_ROOT/contract-examples/txplane_object_handler/out/txplane_object_handler.bpa"
sha256sum "$TXPLANE_RISCV32_KERNEL" "$TXPLANE_TYPE_REGISTRATION_BPA" > "$RESULT_DIR/artifacts.sha256"
for backend in software-mmu host-mmu; do
  python3 -B scripts/txplane-build.py run cargo test --locked --offline \
    -p txplane-chain --no-default-features --features "$backend-only" \
    --lib > "$RESULT_DIR/$backend-unit.log" 2>&1
  python3 -B scripts/txplane-build.py run cargo test --locked --offline \
    -p txplane-chain --no-default-features --features "$backend-only" \
    --test toolchain_roundtrip deployed_type_identity_and_create_cells_roundtrip \
    -- --ignored --nocapture > "$RESULT_DIR/$backend-e2e.log" 2>&1
  printf '%s: PASS\n' "$backend"
done
printf 'Type-registration regression PASS; evidence: %s\n' "$RESULT_DIR"
