#!/bin/sh

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
exec sh "$SCRIPT_DIR/../../scripts/run-source-tool.sh" rust_bpa_pack \
    "${RUST_BPA_PACK_BUILD_TARGET_DIR:-$SCRIPT_DIR/target}" "$@"
