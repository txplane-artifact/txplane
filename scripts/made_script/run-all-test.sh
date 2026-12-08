#!/usr/bin/env bash
# Full/nightly TxPlane verification. This is intentionally broader and slower
# than the point-specific and final-E2E entry points.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export VERIFY_RESULTS="${RUN_ALL_RESULTS:-$REPO_ROOT/target/run-all-test}"
# Full verification is normally a one-shot release gate.  Avoid retaining a
# second multi-GiB incremental cache; developers can explicitly override it.
export VERIFY_CARGO_INCREMENTAL="${VERIFY_CARGO_INCREMENTAL:-0}"

exec "$SCRIPT_DIR/verify.sh" --set full "$@"
