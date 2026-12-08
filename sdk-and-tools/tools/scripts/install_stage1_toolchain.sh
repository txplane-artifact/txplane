#!/usr/bin/env bash
# Install a packaged stage1 and register it as a rustup custom toolchain.

set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }
log() { echo "$*"; }

usage() {
    cat <<'EOF'
Usage: install_stage1_toolchain.sh --channel NAME [options]

Options:
  --tarball FILE          Use a local archive; custom repacks must match the identity manifest
  --channel NAME          rustup custom toolchain/channel name (required)
  --install-parent PATH   Parent of the installed stage1 (default: $HOME/opt)
  --base-url URL          Fetch the pinned archive and its notices from a fixed asset directory
  --cache-dir PATH        Directory for verified downloads
  --manifest FILE         Expected identity (default: repository scripts/build-toolchains.json)
  --force                 Replace an existing stage1 without prompting
  -h, --help              Show this help
EOF
}

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SDK_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
REPO_ROOT=$(cd "$SDK_ROOT/.." && pwd)
MANIFEST=$REPO_ROOT/scripts/build-toolchains.json
IDENTITY_CHECK=$REPO_ROOT/scripts/build_tools/check-build-toolchains.py
ASSETS=$REPO_ROOT/scripts/environment/toolchain_assets.py
TARBALL=
CHANNEL=
INSTALL_PARENT=${HOME:?HOME is required}/opt
ASSET_ARGS=()
FORCE=0
RUSTUP=${RUSTUP:-rustup}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tarball|--channel|--install-parent|--base-url|--cache-dir|--manifest)
            [[ $# -ge 2 ]] || die "$1 requires a value"
            option=$1
            value=$2
            [[ -n "$value" ]] || die "$option requires a non-empty value"
            case "$option" in
                --tarball) TARBALL=$value ;;
                --channel) CHANNEL=$value ;;
                --install-parent) INSTALL_PARENT=$value ;;
                --base-url|--cache-dir) ASSET_ARGS+=("$option" "$value") ;;
                --manifest) MANIFEST=$value ;;
            esac
            shift 2
            ;;
        --repository) die "--repository is retired; use --base-url with a fixed asset directory" ;;
        --force)
            FORCE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*) die "unknown option: $1 (use --help)" ;;
        *) die "unexpected positional argument: $1 (use --help)" ;;
    esac
done

[[ -n "$CHANNEL" ]] || die "--channel is required (use --help)"
[[ "$CHANNEL" != "." && "$CHANNEL" != ".." && "$CHANNEL" != "none" && "$CHANNEL" != *'/'* && "$CHANNEL" != *'\'* ]] || \
    die "invalid rustup custom toolchain name: $CHANNEL"
command -v "$RUSTUP" >/dev/null 2>&1 || die "rustup not found: $RUSTUP"
command -v realpath >/dev/null 2>&1 || die "realpath is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required for the pinned identity check"
[[ -f "$MANIFEST" && -f "$IDENTITY_CHECK" && -f "$ASSETS" ]] || \
    die "missing toolchain identity manifest/checker; run the installer from a complete TxPlane checkout"

verify_identity() {
    TXPLANE_STRICT_SOURCE=1 python3 -B "$IDENTITY_CHECK" \
        --metadata-root "$1" --metadata-manifest "$MANIFEST"
}

mkdir -p "$INSTALL_PARENT" || die "cannot create install parent: $INSTALL_PARENT"
INSTALL_PARENT=$(realpath "$INSTALL_PARENT")
[[ -w "$INSTALL_PARENT" ]] || \
    die "install parent is not writable: $INSTALL_PARENT (choose a writable path or adjust permissions)"
INSTALL_DIR=$INSTALL_PARENT/stage1
exec {install_lock}<"$INSTALL_PARENT"
flock -x "$install_lock"
rustup_home=$("$RUSTUP" show home)
mkdir -p -- "$rustup_home"
if [[ $(realpath "$rustup_home") != "$INSTALL_PARENT" ]]; then
    exec {registry_lock}<"$rustup_home"
    flock -x "$registry_lock"
fi
registration=$rustup_home/toolchains/$CHANNEL
previous_link=
if [[ -L "$registration" ]]; then
    previous_link=$(readlink "$registration")
    if [[ $(realpath -m "$registration") != "$INSTALL_DIR" && "$FORCE" != 1 ]]; then
        die "channel $CHANNEL already points elsewhere; choose another channel or use --force to replace it"
    fi
elif [[ -e "$registration" ]]; then
    die "channel $CHANNEL has a managed installation; choose a different custom channel"
fi

restore_registration() {
    if [[ -n "$previous_link" ]]; then
        ln -sfnT -- "$previous_link" "$registration"
    elif [[ -L "$registration" && $(realpath -m "$registration") == "$INSTALL_DIR" ]]; then
        unlink -- "$registration"
    fi
}

# On Linux renameat2 exchanges both names in one filesystem transaction. A
# killed replacement always leaves a complete toolchain at the active path.
exchange_trees() {
    python3 - "$1" "$2" <<'PYTHON'
import ctypes
import os
import sys

libc = ctypes.CDLL(None, use_errno=True)
at_fdcwd, rename_exchange = -100, 2
if libc.renameat2(at_fdcwd, os.fsencode(sys.argv[1]), at_fdcwd,
                  os.fsencode(sys.argv[2]), rename_exchange) != 0:
    error = ctypes.get_errno()
    raise OSError(error, os.strerror(error))
PYTHON
}

# Running successfully is not enough: a healthy OLD compiler is still wrong.
# Check before changing the rustup link or reusing any existing installation.
if [[ $FORCE != 1 && -x "$INSTALL_DIR/bin/rustc" && -x "$INSTALL_DIR/bin/cargo" ]] &&
   compgen -G "$INSTALL_DIR/lib/librustc_driver-*.so" >/dev/null; then
    verify_identity "$INSTALL_DIR" || \
        die "existing stage1 does not match $MANIFEST; stop builds using it, then use --force (install-env.sh: --replace-stage1), or choose a new --install-parent. Existing installation and rustup link were not changed."
    linked_rustc=$("$RUSTUP" which --toolchain "$CHANNEL" rustc 2>/dev/null || true)
    linked_rustc_real=
    if [[ -n "$linked_rustc" ]]; then
        linked_rustc_real=$(realpath "$linked_rustc" 2>/dev/null || true)
    fi
    expected_rustc_real=$(realpath "$INSTALL_DIR/bin/rustc")
    if [[ "$linked_rustc_real" != "$expected_rustc_real" ]]; then
        log "Linking rustup toolchain '$CHANNEL' -> $INSTALL_DIR"
        trap restore_registration EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        "$RUSTUP" toolchain link "$CHANNEL" "$INSTALL_DIR"
    fi
    "$RUSTUP" run "$CHANNEL" rustc -vV
    trap - EXIT INT TERM
    log "Reused existing stage1: $INSTALL_DIR"
    exit 0
fi

if [[ -e "$INSTALL_DIR" || -L "$INSTALL_DIR" ]]; then
    if [[ $FORCE != 1 ]]; then
        printf '%s already exists. Replace it? Type yes to continue: ' "$INSTALL_DIR" >&2
        confirmation=
        IFS= read -r confirmation || die "replacement cancelled (no confirmation received)"
        [[ "$confirmation" == yes ]] || die "replacement cancelled (expected yes)"
    fi
fi

pinned_name=$(python3 -B "$ASSETS" name stage1)
if [[ -z "$TARBALL" ]]; then
    [[ -z "${TOOLCHAIN_REPOSITORY:-}" ]] || die "use TXPLANE_TOOLCHAIN_BASE_URL instead of TOOLCHAIN_REPOSITORY"
    TARBALL=$(python3 -B "$ASSETS" resolve stage1 "${ASSET_ARGS[@]}")
    log "Using verified stage1 archive: $TARBALL"
elif [[ $(basename -- "$TARBALL") == "$pinned_name" ]]; then
    TARBALL=$(python3 -B "$ASSETS" resolve stage1 --archive "$TARBALL")
else
    log "Checking explicitly supplied local repack against $MANIFEST: $TARBALL"
fi

[[ -f "$TARBALL" ]] || die "stage1 archive not found: $TARBALL"
[[ "$TARBALL" == *.tar.xz || "$TARBALL" == *.tar.gz || "$TARBALL" == *.tgz ]] || \
    die "expected a .tar.xz, .tar.gz or .tgz archive: $TARBALL"
TARBALL=$(realpath "$TARBALL")

ARCHIVE_ROOT=
ARCHIVE_FILES=0
while IFS= read -r entry; do
    while [[ "$entry" == ./* ]]; do entry=${entry#./}; done
    [[ -n "$entry" ]] || continue
    [[ "$entry" != /* ]] || die "archive contains an absolute path: $entry"
    case "/$entry/" in
        *'/../'*) die "archive contains parent traversal: $entry" ;;
    esac
    root=${entry%%/*}
    [[ -n "$root" && "$root" != "." && "$root" != ".." ]] || \
        die "invalid archive entry: $entry"
    if [[ -z "$ARCHIVE_ROOT" ]]; then
        ARCHIVE_ROOT=$root
    elif [[ "$root" != "$ARCHIVE_ROOT" ]]; then
        die "archive has multiple top-level entries: $ARCHIVE_ROOT and $root"
    fi
    [[ "$entry" == */* && "$entry" != */ ]] && ARCHIVE_FILES=$((ARCHIVE_FILES + 1))
done < <(tar -tf "$TARBALL")
[[ -n "$ARCHIVE_ROOT" && $ARCHIVE_FILES -gt 0 ]] || die "archive is empty or malformed"

STAGING=$(mktemp -d "$INSTALL_PARENT/.install-stage1.XXXXXX")
PROMOTING=0
REPLACING=0
cleanup() {
    local status=$?
    trap - EXIT HUP INT TERM
    if [[ $PROMOTING == 1 ]]; then
        if [[ -d "$INSTALL_DIR" && $(stat -c '%d:%i' "$INSTALL_DIR") == "$STAGED_INODE" ]]; then
            if [[ $REPLACING == 1 ]]; then
                exchange_trees "$INSTALL_DIR" "$EXTRACTED" || { log "Recovery staging: $STAGING" >&2; exit 1; }
            else
                mv -T -- "$INSTALL_DIR" "$EXTRACTED" || { log "Recovery staging: $STAGING" >&2; exit 1; }
            fi
        fi
        restore_registration || { log "Recovery staging: $STAGING" >&2; exit 1; }
    fi
    rm -rf -- "$STAGING"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
log "Extraction staging directory: $STAGING (removed automatically on exit)"

EXTRACTED=$STAGING/extracted
mkdir "$EXTRACTED"
log "Extracting $TARBALL -> $INSTALL_DIR"
tar -xf "$TARBALL" -C "$EXTRACTED" --strip-components=1 --no-same-owner

[[ -x "$EXTRACTED/bin/rustc" ]] || die "archive does not contain executable bin/rustc"
[[ -x "$EXTRACTED/bin/cargo" ]] || die "archive does not contain executable bin/cargo"
[[ -d "$EXTRACTED/lib" ]] || die "archive does not contain lib/"
compgen -G "$EXTRACTED/lib/librustc_driver-*.so" >/dev/null || \
    die "archive does not contain lib/librustc_driver-*.so"

while IFS= read -r -d '' link; do
    target=$(readlink "$link")
    if [[ "$target" == /* ]]; then
        resolved=$(realpath -m "$target")
    else
        resolved=$(realpath -m "$(dirname "$link")/$target")
    fi
    [[ -e "$resolved" ]] || \
        die "archive contains dangling symlink: ${link#"$EXTRACTED"/} -> $target"
    case "$resolved" in
        "$EXTRACTED"|"$EXTRACTED"/*) ;;
        *) die "archive contains outbound symlink: ${link#"$EXTRACTED"/} -> $target" ;;
    esac
done < <(find "$EXTRACTED" -type l -print0)

# Reject a wrong archive BEFORE moving the old installation or updating rustup.
# --force permits replacement; it never bypasses the repository identity pin.
verify_identity "$EXTRACTED" || die "archive identity mismatch; existing installation and rustup link were not changed"

STAGED_INODE=$(stat -c '%d:%i' "$EXTRACTED")
PROMOTING=1
if [[ -e "$INSTALL_DIR" || -L "$INSTALL_DIR" ]]; then
    REPLACING=1
    log "Replacing existing $INSTALL_DIR"
    exchange_trees "$INSTALL_DIR" "$EXTRACTED"
else
    mv -T -- "$EXTRACTED" "$INSTALL_DIR"
fi

log "Linking rustup toolchain '$CHANNEL' -> $INSTALL_DIR"
"$RUSTUP" toolchain link "$CHANNEL" "$INSTALL_DIR" || die "rustup toolchain link failed"
LINKED_RUSTC=$("$RUSTUP" which --toolchain "$CHANNEL" rustc)
[[ $(realpath "$LINKED_RUSTC") == $(realpath "$INSTALL_DIR/bin/rustc") ]] || \
    die "rustup linked an unexpected rustc: $LINKED_RUSTC"
LINKED_SYSROOT=$("$RUSTUP" run "$CHANNEL" rustc --print sysroot)
[[ $(realpath "$LINKED_SYSROOT") == $(realpath "$INSTALL_DIR") ]] || \
    die "rustc reported an unexpected sysroot: $LINKED_SYSROOT"

log ""
log "Installed: $INSTALL_DIR"
log "Channel:   $CHANNEL"
log "rustc link: $LINKED_RUSTC"
log "rustc real: $(realpath "$LINKED_RUSTC")"
log "sysroot link: $LINKED_SYSROOT"
log "sysroot real: $(realpath "$LINKED_SYSROOT")"
log "Verification:"
"$RUSTUP" run "$CHANNEL" rustc -vV
log ""
log "Use it with: rustc +$CHANNEL -vV"
PROMOTING=0
