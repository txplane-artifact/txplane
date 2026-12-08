#!/usr/bin/env bash
# Verify that the unstripped artifact contains exactly the requested compile-time Suite marker.
set -euo pipefail

ELF="${1:?usage: check-kernel-suite.sh <kernel-elf> <7>}"
EXPECTED="${2:?usage: check-kernel-suite.sh <kernel-elf> <7>}"

case "${EXPECTED}" in
  7) ;;
  *)
    echo "ERROR: Stable ABI V1 requires Suite 7" >&2
    exit 1
    ;;
esac

NM="$(command -v llvm-nm || command -v riscv32-unknown-elf-nm || true)"
if [[ -z "${NM}" ]]; then
  echo "ERROR: llvm-nm or riscv32-unknown-elf-nm is required" >&2
  exit 1
fi

SYMBOLS="$(${NM} --defined-only "${ELF}")"
for suite in 1 2 3 4 5 6 7; do
  marker="TXPLANE_ABI_SUITE_${suite}"
  if [[ "${suite}" == "${EXPECTED}" ]]; then
    if ! grep -Eq "[[:space:]]${marker}$" <<<"${SYMBOLS}"; then
      echo "ERROR: ${ELF} does not contain ${marker}" >&2
      exit 1
    fi
  elif grep -Eq "[[:space:]]${marker}$" <<<"${SYMBOLS}"; then
    echo "ERROR: ${ELF} contains foreign marker ${marker}" >&2
    exit 1
  fi
done

echo "OK: ${ELF} contains exactly TxPlane ABI Suite ${EXPECTED}"
