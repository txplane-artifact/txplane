#!/usr/bin/env bash
# T1-B1 / T1 §2.2: kernel must build with static relocation (no PIC/pie), no TLS reliance.
# SoftTrap entry zeros gp/tp; rustc must not require a live gp for addressing.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CFG="${ROOT}/.cargo/config.toml"

if [[ ! -f "${CFG}" ]]; then
  echo "ERROR: missing ${CFG}" >&2
  exit 1
fi

if ! grep -q 'relocation-model=static' "${CFG}"; then
  echo "ERROR: ${CFG} must pin -C relocation-model=static (T1-B1)" >&2
  exit 1
fi

# Refuse accidental PIC/pie overrides in the same flags blocks.
if grep -E 'relocation-model=(pic|pie)' "${CFG}"; then
  echo "ERROR: PIC/pie relocation-model forbidden for TxPlane kernel (T1-B1)" >&2
  exit 1
fi

echo "OK: rustflags pin relocation-model=static (no PIC/pie; SoftTrap zeros gp/tp)"
