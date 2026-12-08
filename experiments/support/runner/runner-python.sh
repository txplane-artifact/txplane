# Shared by run.sh and reproduce-paper.sh.
source "${BASH_SOURCE[0]%/*}/../../../scripts/environment/load-build-env.sh"
toml_python() {
    local executable mode
    executable="$(type -P -- "$1")" || return 1
    # Keep the venv invocation path when a child changes its working directory.
    [[ "$executable" == /* ]] || executable="$PWD/$executable"
    # Ordinary builds inherit Python's environment; clean-checkout workers use -I.
    for mode in -Bc -IBc; do
        "$executable" "$mode" 'import sys
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib
sys.exit(sys.version_info < (3, 10) or tomllib.loads("ready = true")["ready"] is not True)' >/dev/null 2>&1 || return 1
    done
    printf '%s\n' "$executable"
}

bootstrap_experiment_venv() {
    # Only for a real experiments tree. Tests may point EXPERIMENTS_DIR at a stub.
    local venv="$EXPERIMENTS_DIR/.venv" requirements="$EXPERIMENTS_DIR/requirements.txt" py
    [[ -f "$requirements" ]] || return 1
    if [[ -x "$venv/bin/python" ]] && toml_python "$venv/bin/python" >/dev/null \
        && PATH="$venv/bin:$PATH" toml_python python3 >/dev/null; then
        return 0
    fi
    # System python3 often is 3.10 without an isolated (python -I) tomli install.
    if toml_python python3 >/dev/null && PATH="$(dirname -- "$(type -P python3)"):$PATH" toml_python python3 >/dev/null; then
        return 1
    fi
    for py in python3.12 python3.11; do
        command -v "$py" >/dev/null 2>&1 || continue
        "$py" -IBc 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' || continue
        echo "Preparing experiments/.venv with $py because bare python3 lacks isolated TOML support." >&2
        rm -rf "$venv"
        "$py" -m venv "$venv" || return 1
        # Keep JSON/CLI stdout clean: pip progress belongs on stderr only.
        "$venv/bin/python" -m pip install -r "$requirements" >&2 || return 1
        toml_python "$venv/bin/python" >/dev/null || return 1
        PATH="$venv/bin:$PATH" toml_python python3 >/dev/null || return 1
        return 0
    done
    return 1
}

prepare_runner_python() {
    load_txplane_build_env "$EXPERIMENTS_DIR/.." || return 1
    local candidate runner='' configured bindirs child
    if [[ -z "${TXPLANE_EXPERIMENT_PYTHON:-}" ]]; then
        bootstrap_experiment_venv || true
    fi
    for candidate in "${TXPLANE_EXPERIMENT_PYTHON:-}" "$EXPERIMENTS_DIR/.venv/bin/python" \
            "${TXPLANE_CONFIG_PYTHON:-}" python3 "$EXPERIMENTS_DIR/../target/quick-perf-venv/bin/python" python3.12 python3.11; do
        [[ -n "$candidate" ]] || continue
        candidate="$(toml_python "$candidate")" || continue
        bindirs="${candidate%/*}"
        # Cargo and Make also invoke python3 by name in this environment.
        child="$(PATH="$bindirs:$PATH" toml_python python3)" || continue
        [[ "${child%/*}" == "$bindirs" ]] || bindirs="$bindirs:${child%/*}"
        runner="$candidate"
        break
    done
    if [[ -z "$runner" ]]; then
        echo 'Experiments need a Python environment whose python3 can read TOML (Python 3.11+ or 3.10 with tomli under python -I).' >&2
        echo "Prepare it with: python3.11 -m venv \"$EXPERIMENTS_DIR/.venv\" && \"$EXPERIMENTS_DIR/.venv/bin/python\" -m pip install -r \"$EXPERIMENTS_DIR/requirements.txt\"" >&2
        echo 'Or set TXPLANE_EXPERIMENT_PYTHON to that interpreter and keep the same bindir python3 on PATH.' >&2
        return 2
    fi
    configured="$runner"
    if [[ -n "${TXPLANE_CONFIG_PYTHON:-}" && "$TXPLANE_CONFIG_PYTHON" != "$runner" ]]; then
        configured="$(toml_python "$TXPLANE_CONFIG_PYTHON")" || {
            echo "TXPLANE_CONFIG_PYTHON is unavailable or lacks TOML support. Using $runner." >&2
            configured="$runner"
        }
    fi
    export TXPLANE_EXPERIMENT_PYTHON="$runner" TXPLANE_CONFIG_PYTHON="$configured"
    [[ "$PATH:" == "$bindirs:"* ]] || export PATH="$bindirs:$PATH"
}
