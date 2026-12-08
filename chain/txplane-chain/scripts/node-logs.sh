#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_FILE="${ROOT_DIR}/logs/txplane-node.log"

if [[ ! -f "${LOG_FILE}" ]]; then
    echo "no txplane-node log exists yet: ${LOG_FILE}" >&2
    exit 1
fi

if [[ "${1:-}" == "--once" ]]; then
    tail -n 50 "${LOG_FILE}"
else
    echo "following ${LOG_FILE}; press Ctrl-C to stop following logs"
    tail -n 50 -F "${LOG_FILE}"
fi
