#!/usr/bin/env bash
# Build a deployable Host-MMU-only host artifact and its identity manifest.
#
# This is deliberately separate from the dual-backend TPS/flow-profile builds:
# the artifact is compiled with `host-mmu-only`, rejects Software-MMU before
# guest execution, and records its own source, toolchain and binary identity.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: build-host-mmu-only-artifact.sh [--allow-dirty] [--vm-pgo|--no-vm-pgo] [--pgo-build DIR] OUT_DIR

Builds txplane-node-host-mmu, txplane-ledger-loadgen-host-mmu and
txplane-contract-runner-host-mmu, then writes host-mmu-only-manifest.json.

The default refuses a dirty source tree. --allow-dirty is for local diagnosis
only; its manifest records dirty=true and is not a release archive.
VM PGO is enabled by default and requires a matching Host-MMU PGO build.
The default is target/vm-pgo/panel/host-mmu/builds/pgo-self; --pgo-build DIR
overrides it. Use --no-vm-pgo to explicitly disable PGO.
Train with pgo_panel.py or pgo_refine.py; see scripts/performance/README.md#vm-pgo-build.

Optional evidence inputs are read from TXPLANE_RISCV32_KERNEL and
TXPLANE_FIB_BPA when those paths are supplied. They are not built or copied.
EOF
}

allow_dirty=0
vm_pgo=1
pgo_build=
while [[ $# -gt 0 ]]; do
    case "$1" in
        --allow-dirty) allow_dirty=1; shift ;;
        --vm-pgo) vm_pgo=1; shift ;;
        --no-vm-pgo) vm_pgo=0; shift ;;
        --pgo-build)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            pgo_build=$2; shift 2 ;;
        --help|-h) usage; exit 0 ;;
        --*) usage >&2; exit 2 ;;
        *) break ;;
    esac
done
[[ $# -eq 1 ]] || { usage >&2; exit 2; }
if [[ "$vm_pgo" -eq 0 && -n "$pgo_build" ]]; then
    echo '--pgo-build conflicts with --no-vm-pgo' >&2
    exit 2
fi

out_dir=$1
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
workspace=$(cd -- "$script_dir/../.." && pwd)

if [[ "$allow_dirty" -eq 0 ]] && ! git -C "$workspace" diff --quiet --ignore-submodules --; then
    echo "refusing a dirty source tree; commit/stash first or use --allow-dirty for non-release diagnosis" >&2
    exit 2
fi
if [[ "$allow_dirty" -eq 0 ]] && ! git -C "$workspace" diff --cached --quiet --ignore-submodules --; then
    echo "refusing staged but uncommitted source changes" >&2
    exit 2
fi

mkdir -p -- "$out_dir"
out_dir=$(cd -- "$out_dir" && pwd)
target_dir=${CARGO_TARGET_DIR:-"$workspace/target/host-mmu-only-artifact"}

for artifact in \
    txplane-node-host-mmu \
    txplane-ledger-loadgen-host-mmu \
    txplane-contract-runner-host-mmu \
    host-mmu-only-manifest.json; do
    if [[ -e "$out_dir/$artifact" ]]; then
        echo "refusing to overwrite existing artifact: $out_dir/$artifact" >&2
        exit 2
    fi
done

if [[ "$vm_pgo" -eq 1 ]]; then
    pgo_args=(--vm-pgo)
    if [[ -n "$pgo_build" ]]; then pgo_args+=(--pgo-build "$pgo_build"); fi
    "$workspace/scripts/build_tools/build-vm.sh" --release --memory-backend host-mmu \
        "${pgo_args[@]}" --output "$out_dir/pgo-build" \
        --bin txplane-node --bin txplane-ledger-loadgen --bin txplane-contract-runner
    artifact_dir="$out_dir/pgo-build/bin"
else
    python3 "$workspace/scripts/txplane-build.py" run cargo build --manifest-path "$workspace/Cargo.toml" --locked --release \
        --no-default-features --features host-mmu-only -p txplane-chain \
        --bin txplane-node --bin txplane-ledger-loadgen --bin txplane-contract-runner \
        --target-dir "$target_dir"
    artifact_dir="$target_dir/release"
fi

install -m 0755 "$artifact_dir/txplane-node" "$out_dir/txplane-node-host-mmu"
install -m 0755 "$artifact_dir/txplane-ledger-loadgen" "$out_dir/txplane-ledger-loadgen-host-mmu"
install -m 0755 "$artifact_dir/txplane-contract-runner" "$out_dir/txplane-contract-runner-host-mmu"

source_sha=$(git -C "$workspace" rev-parse HEAD)
source_dirty=false
if ! git -C "$workspace" diff --quiet --ignore-submodules -- \
    || ! git -C "$workspace" diff --cached --quiet --ignore-submodules --; then
    source_dirty=true
fi
rustc_version=$(rustc --version)
cargo_version=$(cargo --version)
target_triple=$(rustc -vV | sed -n 's/^host: //p')

hash_or_null() {
    local path=${1:-}
    if [[ -n "$path" && -f "$path" ]]; then
        sha256sum "$path" | awk '{print $1}'
    else
        printf '%s' null
    fi
}

node_hash=$(sha256sum "$out_dir/txplane-node-host-mmu" | awk '{print $1}')
loadgen_hash=$(sha256sum "$out_dir/txplane-ledger-loadgen-host-mmu" | awk '{print $1}')
runner_hash=$(sha256sum "$out_dir/txplane-contract-runner-host-mmu" | awk '{print $1}')
kernel_hash=$(hash_or_null "${TXPLANE_RISCV32_KERNEL:-}")
fib_hash=$(hash_or_null "${TXPLANE_FIB_BPA:-}")

python3 - \
    "$out_dir/host-mmu-only-manifest.json" \
    "$source_sha" \
    "$source_dirty" \
    "$target_triple" \
    "$rustc_version" \
    "$cargo_version" \
    "$node_hash" \
    "$loadgen_hash" \
    "$runner_hash" \
    "$kernel_hash" \
    "$fib_hash" "$vm_pgo" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

(
    output_path,
    source_sha,
    source_dirty,
    target_triple,
    rustc_version,
    cargo_version,
    node_hash,
    loadgen_hash,
    runner_hash,
    kernel_hash,
    fib_hash,
    vm_pgo,
) = sys.argv[1:]

manifest = {
    "schema": "txplane-host-mmu-only-artifact-v1",
    "compiled_memory_policy": "host-mmu-only",
    "compiled_memory_backend": "host-mmu",
    "source_sha": source_sha,
    "source_dirty": source_dirty == "true",
    "cargo_features": ["host-mmu-only"],
    "target_triple": target_triple,
    "rustc": rustc_version,
    "cargo": cargo_version,
    "binaries": {
        "txplane-node-host-mmu": node_hash,
        "txplane-ledger-loadgen-host-mmu": loadgen_hash,
        "txplane-contract-runner-host-mmu": runner_hash,
    },
    "kernel_sha256": None if kernel_hash == "null" else kernel_hash,
    "fib_bpa_sha256": None if fib_hash == "null" else fib_hash,
    "vm_pgo": {"enabled": False},
}
if vm_pgo == "1":
    build_manifest = Path(output_path).parent / "pgo-build/manifest.json"
    build = json.loads(build_manifest.read_text())
    if not (build["status"] == "PASS" and build["vm_pgo"]["enabled"] is True
            and build["memory_backend"] == "host-mmu"):
        raise ValueError("PGO build manifest does not identify a successful Host-MMU build")
    for name, expected in (("txplane-node", node_hash), ("txplane-ledger-loadgen", loadgen_hash),
                           ("txplane-contract-runner", runner_hash)):
        if build["binaries"][name]["sha256"] != expected:
            raise ValueError("packaged binary differs from PGO build: " + name)
    manifest["vm_pgo"] = {"enabled": True, "profile_sha256": build["vm_pgo"]["profile_sha256"],
                          "variant": build["vm_pgo"]["variant"],
                          "build_manifest": "pgo-build/manifest.json",
                          "build_manifest_sha256": hashlib.sha256(build_manifest.read_bytes()).hexdigest()}
with open(output_path, "w", encoding="utf-8") as output:
    json.dump(manifest, output, indent=2, sort_keys=True)
    output.write("\n")
PY

echo "TXPLANE_HOST_MMU_ONLY_ARTIFACT status=PASS out=$out_dir manifest=$out_dir/host-mmu-only-manifest.json source_sha=$source_sha dirty=$source_dirty"
