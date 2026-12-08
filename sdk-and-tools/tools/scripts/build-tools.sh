#!/bin/bash

# Build script for Txplane Rust host tools
# Usage: ./build-tools.sh [OPTIONS]
#
# Options:
#   --bin <name>      Build specific tool (or all)
#   --force-build     Force rebuild by cleaning first
#   -h, --help        Show this help message

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS_BIN="$SCRIPT_DIR/../bin"
TOOLS_SRC="$SCRIPT_DIR/../source"
INSTALL_BIN="${CARGO_INSTALL_ROOT:-${CARGO_HOME:-$HOME/.cargo}}/bin"

# Default values
BUILD_TARGET="all"
FORCE_BUILD=false

# Available tools
AVAILABLE_TOOLS=("rust_bpa_pack" "gen_contract_meta" )

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --bin)
            [[ $# -ge 2 && "$2" != --* ]] || { echo 'Missing tool name after --bin' >&2; exit 2; }
            BUILD_TARGET="$2"
            shift 2
            ;;
        --force-build)
            FORCE_BUILD=true
            shift
            ;;
        -h|--help)
            echo "Build script for Rust tools"
            echo ""
            echo "Usage: ./build-tools.sh [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --bin <name>      Build specific tool (${AVAILABLE_TOOLS[*]}, or all)"
            echo "  --force-build     Force rebuild by cleaning first"
            echo "  -h, --help        Show this help message"
            echo ""
            echo "Examples:"
            echo "  ./build-tools.sh                              # Build all tools"
            echo "  ./build-tools.sh --bin rust_bpa_pack          # Build only rust_bpa_pack"
            echo "  ./build-tools.sh --force-build                # Force rebuild all tools"
            echo "  ./build-tools.sh --bin gen_contract_meta --force-build"
            echo ""
            echo "Uses --locked --offline. Fetch dependencies separately if missing."
            echo "Respects CARGO_TARGET_DIR and per-tool *_BUILD_TARGET_DIR overrides."
            echo "Installs to tools/bin and CARGO_INSTALL_ROOT/bin (otherwise CARGO_HOME/bin)."
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            echo "Use -h or --help for usage information"
            exit 1
            ;;
    esac
done

# Validate build target
if [[ "$BUILD_TARGET" != "all" ]]; then
    valid=false
    for tool in "${AVAILABLE_TOOLS[@]}"; do
        if [[ "$BUILD_TARGET" == "$tool" ]]; then
            valid=true
            break
        fi
    done
    if [[ "$valid" == false ]]; then
        echo "Error: Unknown tool '$BUILD_TARGET'"
        echo "Available tools: ${AVAILABLE_TOOLS[*]}, all"
        exit 1
    fi
fi

config_python=${TXPLANE_CONFIG_PYTHON:-python3}
TXPLANE_DEPEND_COMPILE_ID=$("$config_python" -B "$SCRIPT_DIR/../../../scripts/build_tools/txplane-compile-id.py" id)
export TXPLANE_DEPEND_COMPILE_ID
BUILD_LOGS=$(mktemp -d)
trap 'rm -rf -- "$BUILD_LOGS"' EXIT

# Build function
build_tool() {
    local tool_name=$1
    local tool_src="$TOOLS_SRC/$tool_name"
    
    echo "📦 Building $tool_name..."
    cd "$tool_src"
    local target_override="" artifact
    local -a target_args=()
    case "$tool_name" in
        rust_bpa_pack) target_override="${RUST_BPA_PACK_BUILD_TARGET_DIR:-}" ;;
        gen_contract_meta) target_override="${GEN_CONTRACT_META_BUILD_TARGET_DIR:-}" ;;
    esac
    [[ -z "$target_override" ]] || target_args=(--target-dir "$target_override")
    
    if [[ "$FORCE_BUILD" == true ]]; then
        echo "   🧹 Cleaning (force build)..."
        cargo clean --release --package "$tool_name" --quiet "${target_args[@]}"
    fi
    
    "$config_python" -B "$SCRIPT_DIR/../../../scripts/txplane-build.py" run cargo build --release --quiet --locked --offline --bin "$tool_name" \
        "${target_args[@]}" --message-format=json-render-diagnostics >"$BUILD_LOGS/$tool_name.jsonl"
    # Cargo's artifact message accounts for target-dir overrides and target
    # triples. Never guess target/release and accidentally install an old file.
    artifact=$("$config_python" - "$BUILD_LOGS/$tool_name.jsonl" "$tool_name" <<'PY'
import json
from pathlib import Path
import sys
paths = set()
for line in Path(sys.argv[1]).read_text().splitlines():
    message = json.loads(line)
    target = message.get('target', {})
    if (message.get('reason') == 'compiler-artifact' and target.get('name') == sys.argv[2]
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
    cp -f -- "$artifact" "$TOOLS_BIN/$tool_name"
    cp -f -- "$artifact" "$INSTALL_BIN/$tool_name"
    echo "✓ $tool_name built and copied to tools/bin"
}

echo "========================================"
echo "Building Rust Tools"
echo "========================================"
echo "Target: $BUILD_TARGET"
if [[ "$FORCE_BUILD" == true ]]; then
    echo "Mode: Force rebuild"
fi
echo ""

# Ensure tools/bin directory exists
mkdir -p "$TOOLS_BIN" "$INSTALL_BIN"
# Resolve before build_tool changes directory (CARGO_INSTALL_ROOT may be relative).
INSTALL_BIN=$(cd "$INSTALL_BIN" && pwd)

# Build tools based on target
if [[ "$BUILD_TARGET" == "all" ]]; then
    for tool in "${AVAILABLE_TOOLS[@]}"; do
        build_tool "$tool"
    done
else
    build_tool "$BUILD_TARGET"
fi

echo ""
echo "========================================"
echo "Tool Versions"
echo "========================================"
echo ""

# Show versions for built tools
if [[ "$BUILD_TARGET" == "all" ]]; then
    for tool in "${AVAILABLE_TOOLS[@]}"; do
        "$TOOLS_BIN/$tool" -V
    done
else
    "$TOOLS_BIN/$BUILD_TARGET" -V
fi

echo ""
echo "✓ Build completed successfully!"
