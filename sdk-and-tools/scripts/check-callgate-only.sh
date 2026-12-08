#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SDK_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
RUNTIME_SRC="${SDK_ROOT}/crates/txplane-runtime/src"

fail() {
    echo "ERROR: $*" >&2
    exit 1
}

if [[ -d "${RUNTIME_SRC}/runtime/arch" ]] && \
    [[ -n "$(find "${RUNTIME_SRC}/runtime/arch" -type f -print -quit)" ]]; then
    fail "legacy runtime/arch syscall implementation must not be restored"
fi
[[ ! -e "${SDK_ROOT}/kcall_handler/Cargo.toml" ]] || \
    fail "the retired external kcall_handler must not be part of sdk-and-tools"

if grep -RInE --include='*.rs' \
    'arch::syscalls|syscalls::|syscall_[[:alnum:]_]*|csr_native_call|POOL_SYSCALL|raw_ecall' \
    "${RUNTIME_SRC}" | awk -v source="${RUNTIME_SRC}/entry_adapter.rs:" '
        {
            # The collector uses this private native-glue namespace for the
            # current bounded Bytes codec. Only its exact facade exports are
            # allowed; other syscall paths and appended statements still fail.
            if (index($0, source) == 1) {
                statement = substr($0, length(source) + 1)
                sub(/^[0-9]+:/, "", statement)
                if (statement == "pub use syscalls::native_bounded_bytes_arguments as bounded_bytes_arguments;" ||
                    statement == "pub(crate) use syscalls::native_return_bounded_bytes;") next
            }
            print
        }
    ' | grep .; then
    fail "legacy Host/pool syscall API found in txplane-runtime"
fi

mapfile -t ecall_files < <(
    find "${RUNTIME_SRC}" -type f -name '*.rs' \
        -exec grep -l '"ecall"' {} + | sort
)
expected_ecall_file="${RUNTIME_SRC}/call.rs"
[[ "${#ecall_files[@]}" -eq 1 && "${ecall_files[0]}" == "${expected_ecall_file}" ]] || {
    printf 'unexpected runtime ecall source(s):\n' >&2
    printf '  %s\n' "${ecall_files[@]:-<none>}" >&2
    fail "all guest ecalls must go through txplane_runtime::call"
}

if grep -nE '^[[:space:]]*"kcall_handler",?[[:space:]]*$' "${SDK_ROOT}/Cargo.toml"; then
    fail "kcall_handler is still an SDK workspace member"
fi

echo "OK: txplane-runtime uses CallGate/KCALL as its only guest-to-kernel path"
