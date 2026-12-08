#!/usr/bin/env bash
# Compatibility entry for the consolidated TxPlaneRv32 Call-Gate benchmark.
#
# `--minikernel` is accepted because the mini-kernel is now mandatory. There is
# no direct/host-collected prelink mode and no retired VM-kind selection here.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKSPACE_DIR="$(cd "${ROOT_DIR}/../.." && pwd)"
KERNEL_DIR="${WORKSPACE_DIR}/kernel"
args=()
seen_minikernel=false
seen_guest=false
seen_redeploy=false
clean_kernel=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        clean|--clean)
            clean_kernel=true
            shift
            ;;
        --minikernel)
            seen_minikernel=true
            shift
            ;;
        --guest)
            seen_guest=true
            args+=("$1" "$2")
            shift 2
            ;;
        --redeploy-every)
            seen_redeploy=true
            args+=("$1" "$2")
            shift 2
            ;;
        *)
            args+=("$1")
            shift
            ;;
    esac
done

if [[ "${seen_minikernel}" != true ]]; then
    echo "error: prelink execution requires --minikernel on the Call-Gate-only backend" >&2
    exit 2
fi

echo "mode=txplane-rv32-call-gate (mini-kernel mandatory)"
if [[ "${clean_kernel}" == true ]]; then
    args+=(--rebuild)
    echo "clean=kernel rebuild requested"
    echo "kernel: building ${KERNEL_DIR}/kernel.elf"
    make -C "${KERNEL_DIR}" clean all
    [[ -s "${KERNEL_DIR}/kernel.elf" ]]
fi
if [[ "${seen_guest}" != true ]]; then
    args=(--guest fib "${args[@]}")
fi
if [[ "${seen_redeploy}" != true ]]; then
    args=(--redeploy-every 0 "${args[@]}")
fi
echo "note=real RV32 mini-kernel prelink throughput; use --guest fixture for ledger-boundary-only mode"
exec "${ROOT_DIR}/scripts/e2e-ledger-benchmark.sh" "${args[@]}"
