#!/usr/bin/env bash
# E2E selector. --final runs Stable V1 functional acceptance, excluding performance.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'EOF'
Usage: scripts/made_script/verify-e2e.sh --core-runtime|--final [verify options]

  --core-runtime  Verify the Stable V1 core runtime.
  --final   Run Stable V1 functional acceptance; excludes formal performance.

Full acceptance, including formal performance:
  ./vm/scripts/e2e-txplane-stable-v1.sh [host-mmu]
The --final job invokes that entry with --functional and reports FUNCTIONAL_PASS.
EOF
}

[[ $# -ge 1 ]] || { usage >&2; exit 2; }
case "$1" in
  --core-runtime) selector=e2e-core-runtime ;;
  --final) selector=e2e-final ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac
shift

exec "$SCRIPT_DIR/verify.sh" --job "$selector" "$@"
