#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DIR="${ROOT_DIR}/runtime"
LOG_DIR="${ROOT_DIR}/logs"
PID_FILE="${RUNTIME_DIR}/txplane-node.pid"
STDIN_FIFO="${RUNTIME_DIR}/txplane-node.stdin"
LOG_FILE="${LOG_DIR}/txplane-node.log"
# This crate is a workspace member, so cargo puts binaries one level up.
BINARY="$(cd "${ROOT_DIR}/.." && pwd)/target/release/txplane-node"

cd "${ROOT_DIR}"

bootstrap=true
follow=false
features=()
for argument in "$@"; do
    case "${argument}" in
        --empty) bootstrap=false ;;
        --follow) follow=true ;;
        # Enables the production interpreter behind VmKind::TxPlaneRv32. The
        # pre-TxPlane embedded/pool/prelink execution kinds are retired.
        --txplane-rv32) features=(--features riscv32-vm) ;;
        -h|--help)
            echo "usage: scripts/start-node.sh [--empty] [--follow] [--txplane-rv32]"
            exit 0
            ;;
        *)
            echo "unknown argument: ${argument}" >&2
            exit 2
            ;;
    esac
done

mkdir -p "${RUNTIME_DIR}" "${LOG_DIR}"

if [[ -f "${PID_FILE}" ]]; then
    existing_pid="$(<"${PID_FILE}")"
    if [[ "${existing_pid}" =~ ^[0-9]+$ ]] && kill -0 "${existing_pid}" 2>/dev/null; then
        echo "txplane-node is already running (pid=${existing_pid})"
        echo "log: ${LOG_FILE}"
        exit 0
    fi
    rm -f "${PID_FILE}"
fi

rm -f "${STDIN_FIFO}"
mkfifo "${STDIN_FIFO}"

echo "building txplane-node (release)"
cargo build \
    --manifest-path "${ROOT_DIR}/Cargo.toml" \
    --release \
    "${features[@]}" \
    --bin txplane-node

if [[ -f "${LOG_FILE}" ]]; then
    mv -f "${LOG_FILE}" "${LOG_FILE}.previous"
fi
printf '[%s] starting txplane-node\n' "$(date -Iseconds)" >>"${LOG_FILE}"

nohup setsid "${BINARY}" serve "${STDIN_FIFO}" \
    </dev/null >>"${LOG_FILE}" 2>&1 &
node_pid=$!
echo "${node_pid}" >"${PID_FILE}"

for _ in {1..50}; do
    if ! kill -0 "${node_pid}" 2>/dev/null; then
        echo "txplane-node exited during startup" >&2
        tail -n 20 "${LOG_FILE}" >&2 || true
        exit 1
    fi
    if [[ "$(<"${LOG_FILE}")" == *"txplane-node ready"* ]]; then
        break
    fi
    sleep 0.1
done

if [[ "${bootstrap}" == true ]]; then
    printf '%s\n' "bootstrap" >"${STDIN_FIFO}"
fi

echo "txplane-node started (pid=${node_pid})"
echo "command: ${ROOT_DIR}/scripts/node-command.sh '<command>'"
echo "logs:    ${ROOT_DIR}/scripts/node-logs.sh"
echo "stop:    ${ROOT_DIR}/scripts/stop-node.sh"
tail -n 10 "${LOG_FILE}"

if [[ "${follow}" == true ]]; then
    exec tail -n 20 -F "${LOG_FILE}"
fi
