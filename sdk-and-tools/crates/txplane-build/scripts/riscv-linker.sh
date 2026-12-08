#!/usr/bin/env bash
# Keep each contract's linker flags; replace only the selected toolchain sysroot.
set -euo pipefail
toolchain="${RISCV_TOOLCHAIN:-/opt/riscv32g-musl-new}"
args=()
while (($#)); do
    case "$1" in
        --sysroot=*) shift ;;
        --sysroot)
            (($# >= 2)) || { echo 'missing --sysroot value' >&2; exit 2; }
            shift 2 ;;
        *) args+=("$1"); shift ;;
    esac
done
exec "$toolchain/bin/riscv32-linux-musl-gcc" "${args[@]}" "--sysroot=$toolchain/riscv32-linux-musl"
