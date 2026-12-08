#!/usr/bin/env bash
# Stable numeric entry point; keep the historical T10 script name compatible.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -x /usr/lib/llvm-14/bin/llvm-nm ]]; then
  export PATH="/usr/lib/llvm-14/bin:$PATH"
fi
exec "$SCRIPT_DIR/e2e-txplane-t10.sh" "$@"
