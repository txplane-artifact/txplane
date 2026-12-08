#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PID_FILE="${ROOT_DIR}/runtime/txplane-node.pid"
STDIN_FIFO="${ROOT_DIR}/runtime/txplane-node.stdin"

if [[ $# -eq 0 ]]; then
    echo "usage: scripts/node-command.sh '<node command>'" >&2
    echo "example: scripts/node-command.sh 'pending'" >&2
    exit 2
fi

if [[ ! -f "${PID_FILE}" ]]; then
    echo "txplane-node is not running" >&2
    exit 1
fi

node_pid="$(<"${PID_FILE}")"
if [[ ! "${node_pid}" =~ ^[0-9]+$ ]] || ! kill -0 "${node_pid}" 2>/dev/null; then
    echo "txplane-node pid file is stale" >&2
    exit 1
fi
if [[ ! -p "${STDIN_FIFO}" ]]; then
    echo "txplane-node command pipe is missing" >&2
    exit 1
fi

printf '%s\n' "$*" >"${STDIN_FIFO}"
echo "sent: $*"
