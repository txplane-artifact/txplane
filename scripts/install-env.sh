#!/usr/bin/env bash
# Prepare Ubuntu/Debian x86-64 for TxPlane builds, T1–T10 and performance tests.
# As a regular user: bash scripts/install-env.sh
# bash scripts/install-env.sh --dry-run   # Preview installation.
#       bash scripts/install-env.sh --check     # Check without downloading or compiling.
# For administrator setup, run sudo bash scripts/install-env.sh --system-only, then run the regular user installation.
# See environment/install_env.py for implementation and full help. Test with python3 -B scripts/tests/test_install_env.py.
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)

# Minimal Ubuntu/Debian installations may need Python before the main installer can run.
if ! command -v python3 >/dev/null 2>&1; then
    system_only=0
    args=("$@")
    for ((i=0; i<${#args[@]}; i++)); do
        arg=${args[i]}
        case "$arg" in
            -h|--help|--dry-run)
                cat <<'EOF'
Usage: bash scripts/install-env.sh [--dry-run|--check|--system-only] [--skip-system]
Options: --install-prefix PATH --with-e10-host-control --with-perf --with-storage-tools --replace-stage1 --smoke
Order: system dependencies → Python virtual environment → pinned Rust/stage1 → RISC-V toolchain
       → Cargo dependency fetch → host tools → offline checks → environment report.
Python 3 is missing. A standard installation installs python3 with apt first, or exits on unsupported systems.
EOF
                exit 0 ;;
            --check|--skip-system)
                echo 'Missing python3. Ask an administrator to install python3 and python3-venv.' >&2
                exit 1 ;;
            --system-only) system_only=1 ;;
            --install-prefix)
                (( i + 1 < ${#args[@]} )) || { echo '--install-prefix requires a path' >&2; exit 2; }
                i=$((i+1)) ;;
            --install-prefix=*) ;;
            --with-e10-host-control|--with-perf|--with-storage-tools|--replace-stage1|--smoke) ;;
            *) echo "Unknown argument: $arg" >&2; exit 2 ;;
        esac
    done
    [[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || {
        echo 'This installer supports Linux x86-64 only.' >&2; exit 1;
    }
    command -v apt-get >/dev/null || { echo 'Ubuntu/Debian apt-get is required.' >&2; exit 1; }
    if (( EUID == 0 )); then
        (( system_only )) || { echo 'Run as a regular user, or use --system-only as an administrator.' >&2; exit 1; }
        privilege=()
    else
        command -v sudo >/dev/null && sudo -v || {
            echo 'Administrator privileges required. Ask an administrator to run: sudo bash scripts/install-env.sh --system-only' >&2
            exit 1
        }
        privilege=(sudo)
    fi
    "${privilege[@]}" apt-get update
    "${privilege[@]}" apt-get install -y python3 python3-venv
fi
# A plain check reopens the installation recorded for this checkout. An explicit
# prefix checks that installation using exactly the supplied environment.
check_install=0
explicit_prefix=0
for arg in "$@"; do
    case "$arg" in
        --check) check_install=1 ;;
        --install-prefix|--install-prefix=*) explicit_prefix=1 ;;
    esac
done
if (( check_install && ! explicit_prefix )); then
    source "$SCRIPT_DIR/environment/load-build-env.sh"
    load_txplane_build_env "$SCRIPT_DIR/.."
fi
exec python3 -B "$SCRIPT_DIR/environment/install_env.py" "$@"
