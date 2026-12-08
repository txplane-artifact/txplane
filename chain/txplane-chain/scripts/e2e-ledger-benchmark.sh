#!/usr/bin/env bash
# Real Stable ABI V1 ledger benchmark. The load generator owns deployment,
# execution and receipt validation; scripted fake-kernel fixtures are retired.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKSPACE_DIR="$(cd "${ROOT_DIR}/../.." && pwd)"
COUNT=200
GUEST=fib
RATE=""
REDEPLOY_EVERY=0
LIMIT=50000000
IMPORTS=1
OBJECT_BYTES=256
OUT="${ROOT_DIR}/benchmark-results"
SKIP_BUILD=false
REBUILD=false
CACHE_PREPARED=false

usage() {
    cat <<'HELP'
Usage: scripts/e2e-ledger-benchmark.sh [options]

  --count N             invoke transactions (default: 200)
  --guest fib           real Stable ABI V1 Fib guest (default: fib)
  --rate N              maximum invokes per second
  --redeploy-every N    redeploy interval; 0 disables redeployment (default: 0)
  --limit N             per-transaction resource limit (default: 50000000)
  --imports N           genesis state objects (default: 1)
  --object-bytes N      bytes per genesis state object (default: 256)
  --out DIR             results directory (default: benchmark-results)
  --rebuild             run build recipes even when component cache exists
  --skip-build          reuse the existing load generator and source-built artifacts
  -h, --help            show this message

TXPLANE_RISCV32_KERNEL and TXPLANE_FIB_BPA select rebuilt Stable artifacts.
Without overrides, build and use kernel/kernel.elf and the Fib source BPA.
Scripted fixture guests, fabricated effects and --keep-node are retired.
HELP
}

while (( $# )); do
    case "$1" in
        --count|--guest|--rate|--redeploy-every|--limit|--imports|--object-bytes|--out)
            (( $# >= 2 )) || { echo "error: $1 requires a value" >&2; exit 2; }
            case "$1" in
                --count) COUNT="$2" ;; --guest) GUEST="$2" ;; --rate) RATE="$2" ;;
                --redeploy-every) REDEPLOY_EVERY="$2" ;; --limit) LIMIT="$2" ;;
                --imports) IMPORTS="$2" ;; --object-bytes) OBJECT_BYTES="$2" ;; --out) OUT="$2" ;;
            esac
            shift 2 ;;
        --skip-build) SKIP_BUILD=true; shift ;;
        --rebuild) REBUILD=true; shift ;;
        --events|--event-bytes|--result-bytes|--keep-node)
            echo "error: $1 belongs to the retired scripted fixture benchmark" >&2; exit 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done
[[ "$GUEST" == fib ]] || { echo 'error: only --guest fib is supported; scripted fixture guests are retired' >&2; exit 2; }
[[ "$COUNT" =~ ^[1-9][0-9]*$ ]] || { echo 'error: --count must be positive' >&2; exit 2; }

[[ "$SKIP_BUILD" != true || "$REBUILD" != true ]] || { echo 'error: --skip-build conflicts with --rebuild' >&2; exit 2; }
# Serialize mutable artifact delivery and execution with quick-perf builds/samples.
mkdir -p "$WORKSPACE_DIR/target"
exec 9>"$WORKSPACE_DIR/target/opt004-performance.lock"
flock -n 9 || { echo 'error: another recorded build/perf measurement is active' >&2; exit 1; }
mkdir -p "$OUT"
RUN_DIR=$(mktemp -d "$OUT/e2e-ledger-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
LOADGEN_BIN="${CARGO_TARGET_DIR:-${WORKSPACE_DIR}/target}/release/txplane-ledger-loadgen"
RUN_START=$SECONDS
printf 'guest: real RV32 mini-kernel Fibonacci throughput\nresults: %s\n' "$RUN_DIR"

printf '\n[1/4] Prepare Stable ABI V1 artifacts\n'
if [[ "$SKIP_BUILD" == false && -z "${TXPLANE_RISCV32_KERNEL:-}" && -z "${TXPLANE_FIB_BPA:-}" ]]; then
    cache_args=(--backend "${TXPLANE_MEMORY_BACKEND:-software-mmu}" --output "$RUN_DIR/build-cache.json")
    [[ "$REBUILD" != true ]] || cache_args+=(--rebuild)
    python3 -B "$WORKSPACE_DIR/scripts/build_tools/ledger_benchmark_build.py" "${cache_args[@]}"
    CACHE_PREPARED=true
else
    echo 'component-cache=disabled (explicit artifacts or --skip-build)'
fi
if [[ -z "${TXPLANE_RISCV32_KERNEL:-}" ]]; then
    if [[ "$SKIP_BUILD" == false && "$CACHE_PREPARED" == false ]]; then
        (unset CARGO_TARGET_DIR; make -C "$WORKSPACE_DIR/kernel" ABI_SUITE=7 FEATURES= PROFILE=release-lto all check-layout)
    fi
    export TXPLANE_RISCV32_KERNEL="$WORKSPACE_DIR/kernel/kernel.elf"
fi
if [[ -z "${TXPLANE_FIB_BPA:-}" ]]; then
    if [[ "$SKIP_BUILD" == false && "$CACHE_PREPARED" == false ]]; then
        (unset CARGO_TARGET_DIR; make -C "$WORKSPACE_DIR/contract-examples/txplane_fib_entry" all verify-bpa)
    fi
    export TXPLANE_FIB_BPA="$WORKSPACE_DIR/contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa"
fi
[[ -s "$TXPLANE_RISCV32_KERNEL" && -s "$TXPLANE_FIB_BPA" ]] || {
    echo 'error: Kernel or Fib BPA is missing; rebuild artifacts or set explicit paths' >&2; exit 1;
}
printf 'kernel: %s\nfib_bpa: %s\n' "$TXPLANE_RISCV32_KERNEL" "$TXPLANE_FIB_BPA"
printf '\n[2/4] Build release load generator\n'
if [[ "$SKIP_BUILD" == false && "$CACHE_PREPARED" == false ]]; then
    loadgen_features=riscv32-vm
    case "${TXPLANE_MEMORY_BACKEND:-software-mmu}" in
        software-mmu) ;;
        host-mmu) loadgen_features+=,host-mmu ;;
        *) echo 'error: invalid TXPLANE_MEMORY_BACKEND' >&2; exit 2 ;;
    esac
    cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --locked --release \
        --features "$loadgen_features" --bin txplane-ledger-loadgen
fi
[[ -x "$LOADGEN_BIN" ]] || { echo "error: missing load generator: $LOADGEN_BIN" >&2; exit 1; }

printf '\n[3/4] Deploy and execute real Fib transactions\n'
loadgen_args=(--guest fib --count "$COUNT" --redeploy-every "$REDEPLOY_EVERY"
    --limit "$LIMIT" --imports "$IMPORTS" --object-bytes "$OBJECT_BYTES"
    --samples "$RUN_DIR/samples.csv")
[[ -z "$RATE" ]] || loadgen_args+=(--rate "$RATE")
"$LOADGEN_BIN" "${loadgen_args[@]}" 2>&1 | tee "$RUN_DIR/throughput.txt"

printf '\n[4/4] Validate execution evidence\n'
python3 - "$RUN_DIR/throughput.txt" "$RUN_DIR/samples.csv" "$COUNT" <<'PY'
import csv
from pathlib import Path
import sys
text = Path(sys.argv[1]).read_text()
lines = [line for line in text.splitlines() if line.startswith('TXPLANE_LOADGEN_RESULT ')]
if len(lines) != 1:
    raise SystemExit('error: expected exactly one load-generator result')
fields = dict(item.split('=', 1) for item in lines[0].split()[1:])
for key, value in dict(status='PASS', backend='TxPlaneRv32', configured_backend_count='1',
                       fallback_count='0', source='single_backend_router').items():
    if fields.get(key) != value:
        raise SystemExit(f'error: invalid execution evidence: {key}')
with open(sys.argv[2], newline='') as source:
    rows = list(csv.DictReader(source))
if (sum(row['kind'] == 'invoke' for row in rows) != int(sys.argv[3])
        or any(row['status'] != 'committed' for row in rows)
        or int(fields['transactions']) != len(rows)
        or int(fields['committed']) != len(rows)
        or int(fields['native_instructions']) <= 0):
    raise SystemExit('error: incomplete or invalid committed RV32 samples')
PY
{
    printf 'guest: real RV32 mini-kernel Fibonacci throughput\n'
    grep -E '^(transactions|elapsed|gas consumed|hcalls|guest instructions|guest stdout sample|  minikernel|  Fibonacci|invoke latency|gas-object)' "$RUN_DIR/throughput.txt" || true
} >"$RUN_DIR/summary.txt"
printf '\nReal RV32 ledger benchmark passed in %s seconds\nresults: %s\n' "$((SECONDS - RUN_START))" "$RUN_DIR"
