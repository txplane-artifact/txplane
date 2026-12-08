#!/usr/bin/env bash
# Compatibility name: TxPlaneRv32 always boots the mini-kernel and Call Gate.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec "${ROOT}/scripts/start-node.sh" --txplane-rv32 "$@"
