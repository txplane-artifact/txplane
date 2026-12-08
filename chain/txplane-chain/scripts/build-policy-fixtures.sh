#!/usr/bin/env bash
# Build real RV32 POLICY and user ELFs into an ignored task-specific directory.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:-$root/../../target/suite4-policy}"
mkdir -p "$out"
assembler="${RISCV32_AS:-riscv64-unknown-elf-as}"
toolchain_root="$(cd "$root/../.." && rustc --print sysroot)"
host="$(cd "$root/../.." && rustc -vV | sed -n 's/^host: //p')"
linker="${RISCV32_LD:-$toolchain_root/lib/rustlib/$host/bin/rust-lld}"
for mode in 0 1 2; do
  "$assembler" -march=rv32im -mabi=ilp32 --defsym "MODE=$mode" \
    -o "$out/policy-$mode.o" "$root/programs/policy/grant.S"
  "$linker" -flavor gnu -m elf32lriscv -shared -Bsymbolic --no-relax --entry=policy_entry \
    -T "$root/programs/policy/module.ld" -o "$out/policy-$mode.elf" "$out/policy-$mode.o"
done
for call in 0 1; do
  "$assembler" -march=rv32im -mabi=ilp32 --defsym "CROSS_DOMAIN=$call" \
    -o "$out/root-$call.o" "$root/programs/policy/root.S"
  "$linker" -flavor gnu -m elf32lriscv -shared -Bsymbolic --no-relax --entry=_start -T "$root/programs/policy/member.ld" \
    -o "$out/root-$call.elf" "$out/root-$call.o"
done
echo "Stable V1 POLICY fixtures: $out"
