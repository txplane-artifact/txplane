#!/usr/bin/env bash
# Fast isolated Host-MMU component gate. This does not claim that the staged
# Host backend is ready for RV32 execution or replace differential/E2E tests.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/verify.sh" --set host-mmu-components "$@"
