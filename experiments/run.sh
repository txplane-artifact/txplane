#!/usr/bin/env bash
set -euo pipefail
EXPERIMENTS_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${1:-}" == reproduce ]]; then
    shift
    exec "$EXPERIMENTS_DIR/reproduce-paper.sh" "$@"
fi
source "$EXPERIMENTS_DIR/support/runner/runner-python.sh"
prepare_runner_python
EXPERIMENT_PYTHON="$TXPLANE_EXPERIMENT_PYTHON"
if [[ "${1:-}" == "paper-figures" ]]; then
    shift
    PLOT_PYTHON="${TXPLANE_PLOT_PYTHON:-}"
    if [[ -z "$PLOT_PYTHON" ]]; then
        for candidate in "$EXPERIMENT_PYTHON" python3 python3.12 python3.11; do
            if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import matplotlib, numpy' >/dev/null 2>&1; then
                PLOT_PYTHON="$(command -v "$candidate")"
                break
            fi
        done
    fi
    if [[ -z "$PLOT_PYTHON" ]]; then
        echo 'paper-figures requires Python with matplotlib and numpy. Set TXPLANE_PLOT_PYTHON.' >&2
        exit 2
    fi
    exec "$PLOT_PYTHON" -B "$EXPERIMENTS_DIR/support/plot/render_paper_figures.py" "$@"
fi
if [[ "${1:-}" == "preflight" || "${1:-}" == "check" ]]; then
    EXPERIMENT_ACTION="$1"
    shift
    if [[ "$EXPERIMENT_ACTION" == "check" ]]; then
        exec "$EXPERIMENT_PYTHON" -B "$EXPERIMENTS_DIR/support/runner/runner_regression.py" "$@"
    fi
    exec "$EXPERIMENT_PYTHON" -B "$EXPERIMENTS_DIR/support/runner/experiment_preflight.py" "$@"
fi
if [[ "${1:-}" == "release" ]]; then
    shift
    exec "$EXPERIMENT_PYTHON" -B "$EXPERIMENTS_DIR/support/runner/release_index.py" "$@"
fi
if [[ "${1:-}" == "explain" && "${2:-}" == "E06" ]]; then
    shift 2
    exec "$EXPERIMENT_PYTHON" -B "$EXPERIMENTS_DIR/../scripts/e06/txplane-e06.py" "$@"
fi
exec "$EXPERIMENT_PYTHON" -B "$EXPERIMENTS_DIR/support/runner/main.py" "$@"
