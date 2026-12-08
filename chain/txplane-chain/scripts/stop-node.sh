#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DIR="${ROOT_DIR}/runtime"
LOG_DIR="${ROOT_DIR}/logs"
PID_FILE="${RUNTIME_DIR}/txplane-node.pid"
STDIN_FIFO="${RUNTIME_DIR}/txplane-node.stdin"
LOG_FILE="${LOG_DIR}/txplane-node.log"

purge=false
case "${1:-}" in
    "") ;;
    --purge) purge=true ;;
    -h|--help)
        echo "usage: scripts/stop-node.sh [--purge]"
        exit 0
        ;;
    *)
        echo "unknown argument: ${1}" >&2
        exit 2
        ;;
esac

node_pid=""
if [[ -f "${PID_FILE}" ]]; then
    node_pid="$(<"${PID_FILE}")"
fi

if [[ "${node_pid}" =~ ^[0-9]+$ ]] && kill -0 "${node_pid}" 2>/dev/null; then
    if [[ -p "${STDIN_FIFO}" ]]; then
        printf 'exit\n' >"${STDIN_FIFO}" || true
    fi
    for _ in {1..30}; do
        if ! kill -0 "${node_pid}" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    if kill -0 "${node_pid}" 2>/dev/null; then
        kill "${node_pid}" 2>/dev/null || true
    fi
    echo "txplane-node stopped (pid=${node_pid})"
else
    echo "txplane-node is not running"
fi

rm -f "${PID_FILE}" "${STDIN_FIFO}"
rmdir "${RUNTIME_DIR}" 2>/dev/null || true

if [[ -f "${LOG_FILE}" ]]; then
    printf '[%s] txplane-node stopped\n' "$(date -Iseconds)" >>"${LOG_FILE}"
fi
if [[ "${purge}" == true ]]; then
    rm -f "${LOG_FILE}" "${LOG_FILE}.previous"
    rmdir "${LOG_DIR}" 2>/dev/null || true
    echo "runtime files and logs removed"
else
    echo "log preserved: ${LOG_FILE}"
fi
