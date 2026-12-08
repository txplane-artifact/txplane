# Load this checkout's installation for native builds in login shells and automation.
load_txplane_build_env() {
    local root activation key dir rustup_bin
    root="$(cd -- "$1" && pwd -P)" || return 1
    activation="$root/target/txplane-env.sh"
    local -A explicit=()
    if [[ -f "$activation" && "${_TXPLANE_ACTIVE_ENV:-}" != "$activation" ]]; then
        # Older installers wrote unconditional exports. Keep explicit selections,
        # including a worker's private Cargo home and the caller's chosen Python.
        for key in CARGO_HOME RUSTUP_HOME RISCV_TOOLCHAIN TXPLANE_EXPERIMENT_PYTHON TXPLANE_CLOC_BIN; do
            [[ -z "${!key:-}" ]] || explicit[$key]="${!key}"
        done
        source "$activation" || return 1
        for key in "${!explicit[@]}"; do export "$key=${explicit[$key]}"; done
        export _TXPLANE_ACTIVE_ENV="$activation"
    fi

    # An existing rustup installation may provide the proxies for a separate
    # Cargo registry. Non-interactive shells do not read ~/.cargo/env.
    rustup_bin="$(type -P rustup || true)"
    for dir in "${CARGO_HOME:-${HOME:-}/.cargo}/bin" "${rustup_bin%/*}" "${HOME:-}/.cargo/bin"; do
        if [[ -n "$dir" && -x "$dir/cargo" && -x "$dir/rustc" && -x "$dir/rustup" ]]; then
            if [[ "$(type -P cargo)" != "$dir/cargo" || "$(type -P rustc)" != "$dir/rustc" || "$rustup_bin" != "$dir/rustup" ]]; then
                export PATH="$dir${PATH:+:$PATH}"
            fi
            break
        fi
    done
    dir="${RISCV_TOOLCHAIN:-/opt/riscv32g-musl-new}/bin"
    if [[ -x "$dir/riscv32-linux-musl-gcc" && "$(type -P riscv32-linux-musl-gcc)" != "$dir/riscv32-linux-musl-gcc" ]]; then
        export PATH="$dir${PATH:+:$PATH}"
    fi
}
