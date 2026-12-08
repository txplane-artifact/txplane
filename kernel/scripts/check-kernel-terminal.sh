#!/usr/bin/env bash
# Verify the linked GK terminates trusted implementation failures through the
# VM-owned KernelFault path, never through a Host/Linux exit convention.
set -euo pipefail

ELF="${1:?usage: check-kernel-terminal.sh <kernel-elf>}"
OBJDUMP="$(command -v llvm-objdump 2>/dev/null || command -v riscv32-unknown-elf-objdump 2>/dev/null || true)"

if [[ -z "${OBJDUMP}" ]]; then
  echo "ERROR: llvm-objdump or riscv32-unknown-elf-objdump is required" >&2
  exit 1
fi

dump="$(mktemp)"
trap 'rm -f "${dump}"' EXIT
"${OBJDUMP}" -d --no-show-raw-insn "${ELF}" >"${dump}"

terminal_body="$(awk '
  /<kernel_fault>:/ { capture=1; found=1; next }
  capture && /^[[:xdigit:]]+[[:space:]]+<[^>]+>:/ { exit }
  capture { print }
  END { if (!found) exit 2 }
' "${dump}")" || {
  echo "ERROR: linked gkostd kernel_fault symbol is missing" >&2
  exit 1
}

if ! grep -Eiq '[[:space:]]li[[:space:]]+a7,[[:space:]]*(0|0x0+)([[:space:]]|$)' <<<"${terminal_body}"; then
  echo "ERROR: KernelFault terminal does not set a7=0" >&2
  exit 1
fi
if ! grep -Eq '[[:space:]]ecall([[:space:]]|$)' <<<"${terminal_body}"; then
  echo "ERROR: KernelFault terminal does not execute ecall" >&2
  exit 1
fi
if ! grep -Eq '[[:space:]]unimp([[:space:]]|$)' <<<"${terminal_body}"; then
  echo "ERROR: KernelFault terminal lacks fail-stop after ecall" >&2
  exit 1
fi

if rg -qi '[[:space:]]li[[:space:]]+a7,[[:space:]]*(93|3850|0x0*5d|0x0*f0a)([[:space:]]|$)' "${dump}"; then
  echo "ERROR: linked GK contains a retired Linux/Host exit selector" >&2
  exit 1
fi

echo "OK: linked KernelFault terminal is a7=0 ecall + fail-stop; no Host/Linux exit selector"
