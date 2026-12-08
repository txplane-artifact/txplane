#!/usr/bin/env bash
set -euo pipefail

# Render archived evaluation figures, tables and macros, or collect a new campaign.
#
# Usage:
#   ./experiments/reproduce-paper.sh [--from-archived | --quick | --full] [options]

EXPERIMENTS_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

MODE="archived"
DATASET=""
OUTPUT=""
SYNC_PAPER_DIR=""
CROSSOVER_CSV=""
CLOC_BIN=""
TARGETS=("all")
CPU=""
INCLUDE_COMPOSITES=0
VERIFY_REPRO=0
DRY_RUN=0
SUMMARY=0
CONTINUE_DIAGNOSTICS=0
SERIAL=0
FORCE_QUICK=0
RESUME=0
STATUS=0
QUALIFICATIONS=()

usage() {
    cat <<'EOF'
Usage: ./experiments/reproduce-paper.sh [MODE] [OPTIONS]

Modes (mutually exclusive; default: --from-archived):
  --from-archived          Render standalone per-experiment figures, 2 LaTeX tables,
                           per-experiment & merged macros, and SHA-256 manifest from
                           the frozen publication bundle (~5-10 s).
  --profile quick|full     Select a fresh collection profile (also available as --quick or --full).
  --quick                  Run the selected native engineering protocols, then export each
                           unit from its own new results. G3 quick provides semantic diagnostics.
  --full                   Run the complete registered protocol for each selected target, including admission,
                           collection and immediate per-unit paper export.

Options:
  --dataset DIR            Archived mode: select a publication bundle (default: December 8 round, e01-e10-fadbef80-20261208)
  --output DIR             New collection or archived render output directory
  --sync-paper-dir DIR     Also copy rendered figures/ and derived/*.tex into LaTeX dir
  --crossover-csv FILE     Plot an E08 crossover CSV. Keep its summary.json beside summary.csv
                           to identify formal measurements, quick pilots and scheduling controls.
  --cloc FILE              Local pinned cloc 2.04 for offline R13 (full all or standalone R13)
  --target NAME            Choose E01–E10, E07-G1 through E07-G7, E07 or all (repeatable), or R13 alone for source statistics.
  --force-quick            With --full, run a fresh E10 quick batch before its full matrix.
                           The default goes directly to the E10 full matrix.
  --serial                 Run one stage at a time; disable optional parallel timing lanes
  --resume                 Continue the same fresh campaign identified by --output DIR
  --status                 Read the campaign checkpoint and check whether its writer is still active
  --qualification FILE     Optional native timing qualification (repeatable; fresh modes)
  --include-composites     Also emit optional multi-experiment paper layout composites
  --cpu ID                 Isolated physical CPU ID for --quick / --full runs
  --verify-reproducible    Run two isolated processes (PYTHONHASHSEED=1 vs 2) and check bytes
  --summary                Preview a quick/full campaign in plain text without running it
  --dry-run                Print the detailed plan (JSON for native campaigns)
  --continue-diagnostics   Check all applicable strict inventories after a mismatch; any failure stops dispatch
  -h, --help               Show this help message
EOF
}

resolve_plot_python() {
    if [[ -n "${TXPLANE_PLOT_PYTHON:-}" ]]; then
        echo "$TXPLANE_PLOT_PYTHON"
        return 0
    fi
    for candidate in "${TXPLANE_EXPERIMENT_PYTHON:-}" "$EXPERIMENTS_DIR/.venv/bin/python" python3 python3.12 python3.11; do
        if [[ -n "$candidate" ]] && command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c \
            'import numpy, six; from matplotlib.backends.backend_agg import FigureCanvasAgg' >/dev/null 2>&1; then
            command -v "$candidate"
            return 0
        fi
    done
    echo "Error: Python with matplotlib and numpy is required (see experiments/requirements.txt)." >&2
    exit 2
}

source "$EXPERIMENTS_DIR/support/runner/runner-python.sh"

SELECTED_MODE=""
select_mode() {
    if [[ -n "$SELECTED_MODE" && "$SELECTED_MODE" != "$1" ]]; then
        echo "Choose one of --from-archived, --quick or --full." >&2
        exit 2
    fi
    SELECTED_MODE="$1"
    MODE="$1"
}
USER_SET_TARGET=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --from-archived) select_mode archived; shift ;;
        --quick|--full) select_mode "${1#--}"; shift ;;
        --profile|--profile=*)
            if [[ "$1" == --profile ]]; then
                if [[ $# -lt 2 ]]; then echo "Expected --profile quick or full." >&2; exit 2; fi
                profile="$2"; shift 2
            else
                profile="${1#*=}"; shift
            fi
            case "$profile" in
                quick) select_mode quick ;;
                full|paper) select_mode full ;;
                *) echo "Expected --profile quick or full." >&2; exit 2 ;;
            esac ;;
        --dataset) DATASET="$2"; shift 2 ;;
        --output) OUTPUT="${2:?expected output directory}"; shift 2 ;;
        --output=*) OUTPUT="${1#*=}"; [[ -n "$OUTPUT" ]] || { echo 'Expected output directory.' >&2; exit 2; }; shift ;;
        --sync-paper-dir) SYNC_PAPER_DIR="$2"; shift 2 ;;
        --crossover-csv) CROSSOVER_CSV="$2"; shift 2 ;;
        --cloc) CLOC_BIN="$2"; shift 2 ;;
        --target|--target=*)
            if [[ "$USER_SET_TARGET" -eq 0 ]]; then
                TARGETS=()
                USER_SET_TARGET=1
            fi
            if [[ "$1" == --target ]]; then
                TARGETS+=("${2:?expected experiment name}"); shift 2
            else
                TARGETS+=("${1#*=}"); shift
            fi
            ;;
        --serial) SERIAL=1; shift ;;
        --force-quick) FORCE_QUICK=1; shift ;;
        --resume) RESUME=1; shift ;;
        --status) STATUS=1; shift ;;
        --qualification) QUALIFICATIONS+=("${2:?expected qualification file}"); shift 2 ;;
        --cpu) CPU="$2"; shift 2 ;;
        --include-composites) INCLUDE_COMPOSITES=1; shift ;;
        --verify-reproducible) VERIFY_REPRO=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --summary) SUMMARY=1; DRY_RUN=1; shift ;;
        --continue-diagnostics) CONTINUE_DIAGNOSTICS=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ "$SUMMARY" == 1 && ( "$MODE" == archived || "$STATUS" == 1 || " ${TARGETS[*]^^} " == *" R13 "* ) ]]; then
    echo '--summary requires a --quick or --full experiment campaign.' >&2
    exit 2
fi

if [[ "$FORCE_QUICK" == 1 && ( "$MODE" != full || "$STATUS" == 1 ) ]]; then
    echo '--force-quick requires --full with E10 selected.' >&2
    exit 2
fi

if [[ "$MODE" != archived || "$STATUS" == 1 || "${TARGETS[*]}" == R13 || ( "$DRY_RUN" == 1 && -z "${TXPLANE_PLOT_PYTHON:-}" ) ]]; then
    prepare_runner_python
fi

if [[ "$STATUS" == 1 ]]; then
    [[ -n "$OUTPUT" && "$RESUME" == 0 ]] || { echo '--status needs --output and cannot resume a run.' >&2; exit 2; }
    exec "$TXPLANE_EXPERIMENT_PYTHON" -B "$EXPERIMENTS_DIR/support/runner/reviewer_checkpoint.py" "$OUTPUT"
fi

if [[ "$MODE" != archived && " ${TARGETS[*]^^} " == *" R13 "* ]]; then
    if [[ "$MODE" != full || ${#TARGETS[@]} != 1 || "$FORCE_QUICK" == 1 || "$RESUME$SERIAL$CONTINUE_DIAGNOSTICS$INCLUDE_COMPOSITES$VERIFY_REPRO" != 00000 || ${#QUALIFICATIONS[@]} != 0 || -n "$DATASET$CROSSOVER_CSV$SYNC_PAPER_DIR$CPU" ]]; then
        echo 'Use --full --target R13 alone, with --output, --cloc or --dry-run.' >&2
        exit 2
    fi
    OUTPUT="${OUTPUT:-$EXPERIMENTS_DIR/results/R13/publication-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
    args=("$TXPLANE_EXPERIMENT_PYTHON" -B "$EXPERIMENTS_DIR/support/runner/r13_production.py" publish "$OUTPUT")
    [[ -z "$CLOC_BIN" ]] || args+=(--cloc "$CLOC_BIN")
    if [[ "$DRY_RUN" == 1 ]]; then printf '%q ' "${args[@]}"; printf '\n'; exit 0; fi
    exec "${args[@]}"
fi

if [[ "$DRY_RUN" == 1 || ( "${TARGETS[*]}" == R13 && "$INCLUDE_COMPOSITES" == 0 ) ]]; then
    PLOT_PYTHON="${TXPLANE_PLOT_PYTHON:-$TXPLANE_EXPERIMENT_PYTHON}"
else
    PLOT_PYTHON="$(resolve_plot_python)"
    "$PLOT_PYTHON" -c 'import numpy, six; from matplotlib.backends.backend_agg import FigureCanvasAgg'
fi
export TXPLANE_PLOT_PYTHON="$PLOT_PYTHON"

if [[ "$MODE" == archived && -z "$OUTPUT" ]]; then
    OUTPUT="$EXPERIMENTS_DIR/results/paper-artifacts/$MODE"
fi

run_cmd() {
    echo "+ $*"
    if [[ "$DRY_RUN" -eq 0 ]]; then
        "$@"
    fi
}

render_paper_artifacts() {
    local args=("${TARGETS[@]}" "--output" "$OUTPUT")
    if [[ -n "$DATASET" ]]; then
        args+=(--dataset "$DATASET")
    fi
    if [[ -n "$CROSSOVER_CSV" ]]; then
        args+=("--crossover-csv" "$CROSSOVER_CSV")
    fi
    if [[ -n "$SYNC_PAPER_DIR" ]]; then
        args+=("--sync-paper-dir" "$SYNC_PAPER_DIR")
    fi
    if [[ "$INCLUDE_COMPOSITES" -eq 1 ]]; then
        args+=("--include-composites")
    fi
    if [[ "$VERIFY_REPRO" -eq 1 ]]; then
        args+=("--verify-reproducible")
    fi
    run_cmd "$PLOT_PYTHON" -B "$EXPERIMENTS_DIR/support/plot/render_paper_figures.py" "${args[@]}"
}

case "$MODE" in
    archived)
        if [[ "$RESUME" == 1 || "$SERIAL" == 1 || "$CONTINUE_DIAGNOSTICS" == 1 || ${#QUALIFICATIONS[@]} -ne 0 || -n "$CLOC_BIN" ]]; then
            echo "Scheduling options need --quick or --full." >&2
            exit 2
        fi
        render_paper_artifacts
        ;;
    quick|full)
        if [[ -n "$DATASET$CROSSOVER_CSV$SYNC_PAPER_DIR" || "$INCLUDE_COMPOSITES" == 1 || "$VERIFY_REPRO" == 1 ]]; then
            echo "Archive input overrides, manuscript sync, composites and archived byte verification use --from-archived." >&2
            exit 2
        fi
        RUNNER_PYTHON="$TXPLANE_EXPERIMENT_PYTHON"
        fresh=("$RUNNER_PYTHON" -B "$EXPERIMENTS_DIR/support/runner/reviewer_campaign.py" --profile "$MODE")
        if [[ "$USER_SET_TARGET" == 1 ]]; then
            for target in "${TARGETS[@]}"; do fresh+=(--target "$target"); done
        fi
        [[ "$RESUME" == 0 ]] || fresh+=(--resume)
        for proof in "${QUALIFICATIONS[@]}"; do fresh+=(--qualification "$proof"); done
        [[ -z "$OUTPUT" ]] || fresh+=(--output "$OUTPUT")
        [[ -z "$CPU" ]] || fresh+=(--cpu "$CPU")
        [[ "$SERIAL" == 0 ]] || fresh+=(--serial)
        [[ "$FORCE_QUICK" == 0 ]] || fresh+=(--force-quick)
        [[ "$DRY_RUN" == 0 ]] || fresh+=(--dry-run)
        [[ "$SUMMARY" == 0 ]] || fresh+=(--summary)
        [[ "$CONTINUE_DIAGNOSTICS" == 0 ]] || fresh+=(--continue-diagnostics)
        [[ -z "$CLOC_BIN" ]] || fresh+=(--cloc "$CLOC_BIN")
        exec "${fresh[@]}"
        ;;
esac
