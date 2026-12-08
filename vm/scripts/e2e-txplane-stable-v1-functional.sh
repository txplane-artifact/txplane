#!/usr/bin/env bash
# Functional Stable ABI V1 wrapper: T1-T10 checks without T9 P01-P07 timing.
#
# This is intentionally not an alias for the release gate.  The delegated
# orchestrator emits FUNCTIONAL_PASS plus t9_performance=NOT_RUN and
# stable_final=NOT_RUN, so callers cannot mistake it for a full Stable PASS.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$SCRIPT_DIR/e2e-txplane-stable-v1.sh" --functional "$@"
