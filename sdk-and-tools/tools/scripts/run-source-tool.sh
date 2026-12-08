#!/bin/sh
# Shared source-wrapper implementation. Invoked by the per-tool entry scripts.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
CALLER_DIR=$(pwd -P)
TOOL=$1
BUILD_TARGET_DIR=$2
shift 2
case "$TOOL" in
    gen_contract_meta|rust_bpa_pack) ;;
    *) echo "Unknown source tool: $TOOL" >&2; exit 2 ;;
esac
# Interpret explicit relative cache paths at the caller, before changing cwd.
case "$BUILD_TARGET_DIR" in
    /*) ;;
    *) BUILD_TARGET_DIR=$CALLER_DIR/$BUILD_TARGET_DIR ;;
esac

config_python=${TXPLANE_CONFIG_PYTHON:-python3}
TXPLANE_DEPEND_COMPILE_ID=$("$config_python" -B "$SCRIPT_DIR/../../../scripts/build_tools/txplane-compile-id.py" id)
export TXPLANE_DEPEND_COMPILE_ID CARGO_NET_OFFLINE=true
BUILD_MESSAGES=$(mktemp)
trap 'rm -f -- "$BUILD_MESSAGES"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

cd "$SCRIPT_DIR/../source/$TOOL"
"$config_python" -B "$SCRIPT_DIR/../../../scripts/txplane-build.py" run cargo build --offline --locked --quiet --bin "$TOOL" \
    --target-dir "$BUILD_TARGET_DIR" --message-format=json-render-diagnostics >"$BUILD_MESSAGES"
ARTIFACT=$("$config_python" - "$BUILD_MESSAGES" "$TOOL" <<'PY'
import json
from pathlib import Path
import sys

paths = set()
with open(sys.argv[1]) as messages:
    for line in messages:
        message = json.loads(line)
        target = message.get('target', {})
        if (message.get('reason') == 'compiler-artifact'
                and target.get('name') == sys.argv[2]
                and 'bin' in target.get('kind', []) and message.get('executable')):
            paths.add(message['executable'])
if len(paths) != 1:
    raise SystemExit(f"expected exactly one Cargo executable for {sys.argv[2]}, got {paths}")
path = Path(paths.pop())
if not path.is_file():
    raise SystemExit(f"Cargo executable is missing: {path}")
print(path.resolve())
PY
)
rm -f -- "$BUILD_MESSAGES"
trap - EXIT HUP INT TERM
cd "$CALLER_DIR"
exec "$ARTIFACT" "$@"
