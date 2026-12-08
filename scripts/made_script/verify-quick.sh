#!/usr/bin/env bash
# Fast pre-commit verification. This is a broad developer feedback gate, not
# formal T1-T10 acceptance or a replacement for release/nightly verification.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
export VERIFY_RESULTS="${VERIFY_QUICK_RESULTS:-$REPO_ROOT/target/verify-quick}"

exec "$SCRIPT_DIR/verify.sh" --set quick "$@"
