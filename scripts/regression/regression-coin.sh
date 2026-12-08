#!/usr/bin/env bash
# Candidate ABI Coin gate. Deferred extension probes are not basic Coin coverage.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$SCRIPT_DIR/regression-basic-coin.sh" "$@"
