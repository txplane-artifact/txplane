#!/bin/sh

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
exec sh "$SCRIPT_DIR/../../scripts/run-source-tool.sh" gen_contract_meta \
    "${GEN_CONTRACT_META_BUILD_TARGET_DIR:-$SCRIPT_DIR/target}" "$@"
