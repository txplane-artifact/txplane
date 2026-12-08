#!/usr/bin/env bash
# Verify that an ELF contains exactly the selected Suite-neutral Kernel release note.
set -euo pipefail

ELF="${1:?usage: check-kernel-release.sh <kernel-elf> <1|2>}"
EXPECTED="${2:?usage: check-kernel-release.sh <kernel-elf> <1|2>}"

case "${EXPECTED}" in
  1|2) ;;
  *)
    echo "ERROR: expected Kernel release must be 1 or 2" >&2
    exit 1
    ;;
esac

if [[ ! -s "${ELF}" ]]; then
  echo "ERROR: Kernel ELF is missing or empty: ${ELF}" >&2
  exit 1
fi

NOTES="$(LC_ALL=C grep -aoE 'TXPLANE_KERNEL_RELEASE_[12]' "${ELF}" || true)"
for release in 1 2; do
  marker="TXPLANE_KERNEL_RELEASE_${release}"
  if [[ "${release}" == "${EXPECTED}" ]]; then
    if ! grep -Fxq "${marker}" <<<"${NOTES}"; then
      echo "ERROR: ${ELF} does not contain ${marker}" >&2
      exit 1
    fi
  elif grep -Fxq "${marker}" <<<"${NOTES}"; then
    echo "ERROR: ${ELF} contains foreign marker ${marker}" >&2
    exit 1
  fi
done

echo "OK: ${ELF} contains exactly TxPlane Kernel Release ${EXPECTED}"
