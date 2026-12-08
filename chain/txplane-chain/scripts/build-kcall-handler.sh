#!/usr/bin/env bash
# Assemble the RV32 KCALL test service with the same binutils used for the security hooks.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/programs/kcall_handler"
OUT="${1:-$ROOT/../../target/chain-fixtures}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
TMP="$(mktemp -d "$OUT/.kcall.XXXXXXXX")"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"
"${RISCV32_AS:-riscv64-unknown-elf-as}" -march=rv32im -mabi=ilp32 -o handler.o "$SRC/handler.S"
"${RISCV32_LD:-riscv64-unknown-elf-ld}" -m elf32lriscv -T "$SRC/linker.ld" -o handler.elf handler.o
mv -- handler.elf "$OUT/kcall_handler.elf"
