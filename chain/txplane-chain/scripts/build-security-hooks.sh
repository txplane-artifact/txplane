#!/usr/bin/env bash
# Build origin-zero RV32 ELF security modules for T7/T8.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${ROOT}/programs/security_hook"
OUT="${1:-$ROOT/../../target/chain-fixtures}"
mkdir -p "$OUT"
AS="${RISCV32_AS:-riscv64-unknown-elf-as}"
LD="${RISCV32_LD:-riscv64-unknown-elf-ld}"

if ! command -v "$AS" >/dev/null 2>&1; then
  echo "missing RISC-V assembler (set RISCV32_AS)" >&2
  exit 1
fi
if ! command -v "$LD" >/dev/null 2>&1; then
  echo "missing RISC-V linker (set RISCV32_LD)" >&2
  exit 1
fi

TMP="$(mktemp -d "$OUT/.hooks.XXXXXXXX")"
trap 'rm -rf "$TMP"' EXIT

build_elf() {
  local name="$1"
  local asm="${SRC}/${name}.S"
  local elf_out="$OUT/security_hook_${name}.elf"

  "$AS" -march=rv32im -mabi=ilp32 -o "${TMP}/${name}.o" "${asm}"
  "$LD" -m elf32lriscv -nostdlib --entry="security_hook_${name}" -Ttext=0 \
    -o "${TMP}/${name}.elf" "${TMP}/${name}.o"
  mv -- "${TMP}/${name}.elf" "$elf_out"
  echo "wrote ${elf_out} ($(wc -c <"${elf_out}") bytes)"
}

build_elf allow_all
build_elf fib_n_max_20
build_elf invalid_decision
build_elf invalid_error_code
build_elf stack_overflow
