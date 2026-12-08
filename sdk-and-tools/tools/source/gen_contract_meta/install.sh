#!/bin/sh

set -eu

PROGRAM_NAME=gen_contract_meta
DEFAULT_TOOLCHAIN_NAME=rustc_contract_meta

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
SDK_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd -P)
INSTALLER=$SDK_ROOT/tools/scripts/install_stage1_toolchain.sh

GEN_CONTRACT_META_SOURCE=${GEN_CONTRACT_META_SOURCE:-$SCRIPT_DIR}
TOOLCHAIN_NAME=${TOOLCHAIN_NAME:-$DEFAULT_TOOLCHAIN_NAME}
INSTALL_PARENT=${INSTALL_PARENT:-${HOME:?HOME is required}/opt}
if test "${GEN_CONTRACT_META+x}" = x; then
    : # Keep the caller-provided command or path.
elif test -n "${CARGO_INSTALL_ROOT:-}"; then
    GEN_CONTRACT_META=$CARGO_INSTALL_ROOT/bin/$PROGRAM_NAME
else
    GEN_CONTRACT_META=$PROGRAM_NAME
fi

usage() {
    cat <<EOF
Usage: $0 {check|ensure|install}

  check    Verify the CLI and rustup toolchain without changing anything.
  ensure   Install a missing CLI or stage1; preserve an incompatible existing CLI.
  install  Reinstall the CLI; force replacement of stage1 when unavailable.

Environment overrides:
  GEN_CONTRACT_META_SOURCE       CLI crate directory
                                 (default: $GEN_CONTRACT_META_SOURCE)
  GEN_CONTRACT_META              CLI command or absolute path
                                 (default: $GEN_CONTRACT_META)
  TOOLCHAIN_NAME                 rustup toolchain alias
                                 (default: $TOOLCHAIN_NAME)
  INSTALL_PARENT                 parent of the installed stage1
                                 (default: $INSTALL_PARENT)
  CARGO_INSTALL_ROOT             optional cargo install destination
  GEN_CONTRACT_META_TOOLCHAIN_TARBALL
                                 optional local stage1 archive
  TXPLANE_TOOLCHAIN_BASE_URL     fixed release asset directory (HTTPS or local file://)
  TXPLANE_TOOLCHAIN_CACHE        directory for verified downloads and matching notices
EOF
}

die() {
    echo "$0: error: $*" >&2
    exit 1
}

info() {
    echo "$0: $*"
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

cli_path() {
    command -v "$GEN_CONTRACT_META" 2>/dev/null
}

validate_source() {
    test -f "$GEN_CONTRACT_META_SOURCE/Cargo.toml" || \
        die "Cargo.toml not found under GEN_CONTRACT_META_SOURCE=$GEN_CONTRACT_META_SOURCE"
}

cli_supports_check() {
    "$1" --help 2>/dev/null | grep -q -- '--check'
}

install_cli() {
    require_command cargo
    validate_source
    info "installing $PROGRAM_NAME from $GEN_CONTRACT_META_SOURCE"
    (
        cd -- "$GEN_CONTRACT_META_SOURCE"
        builder=$SDK_ROOT/../scripts/txplane-build.py
        # A selected crate in another complete checkout uses its own configuration.
        if test -f ../../../../scripts/txplane-build.py; then
            builder=../../../../scripts/txplane-build.py
        fi
        python3 -B "$builder" run cargo install --path . --locked "$@"
    )
}

ensure_cli() {
    if found_cli=$(cli_path); then
        if cli_supports_check "$found_cli"; then
            info "CLI already installed: $found_cli"
            return
        fi
        die "$found_cli lacks --check; choose a separate CARGO_INSTALL_ROOT or explicitly run install"
    fi
    install_cli
}

verify_all() {
    require_command rustup
    found_cli=$(cli_path) || die "$GEN_CONTRACT_META not found in PATH"
    cli_supports_check "$found_cli" || \
        die "$found_cli does not support --check; reinstall it from $GEN_CONTRACT_META_SOURCE"
    rustup run "$TOOLCHAIN_NAME" rustc -vV >/dev/null
    rustup run "$TOOLCHAIN_NAME" cargo -V >/dev/null
    info "ready: CLI=$found_cli toolchain=$TOOLCHAIN_NAME"
}

ensure_toolchain() {
    found_cli=$(cli_path) || die "$GEN_CONTRACT_META not found in PATH"
    test -x "$INSTALLER" || die "stage1 installer is missing or not executable: $INSTALLER"
    "$found_cli" --check \
        --toolchain "$TOOLCHAIN_NAME" \
        --scripts-dir "$INSTALLER" \
        --install-parent "$INSTALL_PARENT" "$@"
}

case ${1:-} in
    check)
        test $# -eq 1 || die "check does not accept arguments"
        verify_all
        ;;
    ensure)
        test $# -eq 1 || die "ensure does not accept arguments"
        ensure_cli
        ensure_toolchain
        verify_all
        ;;
    install)
        test $# -eq 1 || die "install does not accept arguments"
        install_cli --force
        ensure_toolchain --force
        verify_all
        ;;
    -h|--help)
        usage
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
