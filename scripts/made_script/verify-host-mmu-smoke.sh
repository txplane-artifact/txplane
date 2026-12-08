#!/usr/bin/env bash
# Source-built, real Suite 5 Kernel / contract / security-module differential.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$SCRIPT_DIR/../../scripts/configure.py" value --field build.host_profile)}" || exit 2
export PROFILE
exec bash "$SCRIPT_DIR/verify.sh" --set host-mmu-smoke "$@"
