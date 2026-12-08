#!/usr/bin/env bash
# Thin P0 entry point. Boundary/unit/regression and performance evidence are separate.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec python3 -B "$ROOT/experiments/support/runner/g7_capacity.py" "$@"
