#!/usr/bin/env bash
# Run full E10 strong-scaling and contention experiments for both backends using CPU topology detection, inner-first
# scheduling and hardware isolation.
#
# Freeze the available physical cores, NUMA nodes, sibling allocation, native frequency limits
# and housekeeping mask. Collect one quick block or ten formal blocks per registered cell.

set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"

PROFILE="full"
RUN_ID=""
STRICT_SW_ARG=""
STRICT_HOST_ARG=""
OWNER_ARG=""
QUICK_BATCH_ARG=""
QUICK_MODE=""
WITH_REFERENCE=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage:
  ./experiments/parallel/run-e10-full.sh [options]

Options:
  --profile <full|quick>        Default: full. Run the formal matrix after preparation and strict regression.
  --run-id <ID>                 Run identifier (default: e10-<commit8>-<UTC timestamp>)
  --strict-software <DIR>       Use a software-mmu strict-t1-t10/software-mmu/run-* receipt. If omitted, search for a reusable receipt, then build from source if needed.
  --strict-host <DIR>           Use a host-mmu strict-t1-t10/host-mmu/run-* receipt. If omitted, search for a reusable receipt, then build from source if needed.
  --resource-owner <FILE>       Use an existing resource-owner.json. Otherwise verify the local experiment lock and record a receipt.
  --quick-batch <DIR>           In full mode, verify and reuse this isolated quick batch. Verification failure stops the run.
  --skip-quick                  Explicitly skip quick discovery and sampling (the default for full).
  --force-quick                 Run a new isolated quick batch before the formal matrix and require it to pass.
  --with-historical-reference   After the formal matrix, run seven additional minimal-only PGO rounds for the historical reference curve (e10-reference.py).
  --dry-run                     Resolve the environment and CPU topology, check isolation privileges, and discover reusable inputs without starting a heavy task.
  -h, --help                    Show this help.

Native runs use the detected physical cores and require exclusive host control. To reproduce the published E10 figures and metrics from the archive on another machine:
  ./experiments/reproduce-paper.sh --from-archived --target E10
EOF
}

while (($# > 0)); do
  case "$1" in
    --profile)
      [[ $# -ge 2 && "$2" =~ ^(full|quick|paper)$ ]] || { echo "Error: --profile must be full or quick" >&2; exit 2; }
      PROFILE="$2"
      if [[ "$PROFILE" == paper ]]; then PROFILE=full; fi
      shift 2 ;;
    --run-id)
      [[ $# -ge 2 && -n "$2" ]] || { echo "Error: --run-id requires a nonempty argument" >&2; exit 2; }
      RUN_ID="$2"; shift 2 ;;
    --strict-software)
      [[ $# -ge 2 && -d "$2" ]] || { echo "Error: --strict-software directory does not exist: ${2:-}" >&2; exit 2; }
      STRICT_SW_ARG="$(realpath -e -- "$2")"; shift 2 ;;
    --strict-host)
      [[ $# -ge 2 && -d "$2" ]] || { echo "Error: --strict-host directory does not exist: ${2:-}" >&2; exit 2; }
      STRICT_HOST_ARG="$(realpath -e -- "$2")"; shift 2 ;;
    --resource-owner)
      [[ $# -ge 2 && -f "$2" ]] || { echo "Error: --resource-owner file does not exist: ${2:-}" >&2; exit 2; }
      OWNER_ARG="$(realpath -e -- "$2")"; shift 2 ;;
    --quick-batch)
      [[ $# -ge 2 && -d "$2" ]] || { echo "Error: --quick-batch directory does not exist: ${2:-}" >&2; exit 2; }
      QUICK_BATCH_ARG="$(realpath -e -- "$2")"; shift 2 ;;
    --skip-quick|--force-quick)
      mode="${1#--}"
      mode="${mode%-quick}"
      [[ -z "$QUICK_MODE" || "$QUICK_MODE" == "$mode" ]] || { echo '--skip-quick and --force-quick conflict' >&2; exit 2; }
      QUICK_MODE="$mode"; shift ;;
    --with-historical-reference)
      WITH_REFERENCE=1; shift ;;
    --dry-run)
      DRY_RUN=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2 ;;
  esac
done

if [[ -n "$QUICK_MODE" && ( "$PROFILE" != full || -n "$QUICK_BATCH_ARG" ) ]]; then
  echo '--skip-quick and --force-quick require full without --quick-batch' >&2
  exit 2
fi
if [[ -n "$QUICK_BATCH_ARG" ]]; then
  [[ "$PROFILE" == full ]] || { echo '--quick-batch requires full' >&2; exit 2; }
  QUICK_MODE=reuse
elif [[ -z "$QUICK_MODE" ]]; then
  if [[ "$PROFILE" == full ]]; then QUICK_MODE=skip; else QUICK_MODE=force; fi
fi

log() {
  printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

# Clear inherited library paths, global target overrides and unregistered TXPLANE_* variables.
unset LD_LIBRARY_PATH CARGO_TARGET_DIR
source "$REPO_ROOT/scripts/environment/load-build-env.sh"
load_txplane_build_env "$REPO_ROOT"
SAVED_EXP_PY="${TXPLANE_EXPERIMENT_PYTHON:-}"
SAVED_CACHE_ROOT="${TXPLANE_CACHE_ROOT:-${TXPLANE_BUILD_ROOT:+$TXPLANE_BUILD_ROOT/e04-compiler-cache}}"
SAVED_ACTIVITY_LOCK="${TXPLANE_ACTIVITY_LOCK:-}"
SAVED_REUSE_ROOTS="${TXPLANE_REUSE_ROOTS:-}"
while IFS='=' read -r var_name _; do
  if [[ "$var_name" == TXPLANE_* || "$var_name" == "RISCV_ITEXT" ]]; then
    unset "$var_name"
  fi
done < <(env)
[[ -n "$SAVED_EXP_PY" ]] && export TXPLANE_EXPERIMENT_PYTHON="$SAVED_EXP_PY"
[[ -n "$SAVED_ACTIVITY_LOCK" ]] && export TXPLANE_ACTIVITY_LOCK="$SAVED_ACTIVITY_LOCK"
[[ -n "$SAVED_REUSE_ROOTS" ]] && export TXPLANE_REUSE_ROOTS="$SAVED_REUSE_ROOTS"

# 1. Find a controlled Python with tomllib/tomli, numpy and matplotlib.
select_python() {
  local candidate
  local -a candidates=()
  [[ -n "${TXPLANE_EXPERIMENT_PYTHON:-}" ]] && candidates+=("$TXPLANE_EXPERIMENT_PYTHON")
  candidates+=(
    "$REPO_ROOT/experiments/.venv/bin/python"
    "$(command -v python3.12 2>/dev/null || true)"
    "$(command -v python3.11 2>/dev/null || true)"
    "$(command -v python3 2>/dev/null || true)"
  )
  for candidate in "${candidates[@]}"; do
    [[ -n "$candidate" && -x "$candidate" ]] || continue
    if "$candidate" -c 'import importlib.util as u; assert (u.find_spec("tomllib") or u.find_spec("tomli")) and u.find_spec("numpy") and u.find_spec("matplotlib")' >/dev/null 2>&1; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

EXPERIMENT_PYTHON="$(select_python)" || {
  echo "Error: E10 rendering and configuration require a Python interpreter with tomllib or tomli, numpy, and matplotlib." >&2
  exit 2
}
export TXPLANE_EXPERIMENT_PYTHON="$EXPERIMENT_PYTHON"
export TXPLANE_CONFIG_PYTHON="$EXPERIMENT_PYTHON"
export PATH="$(dirname -- "$EXPERIMENT_PYTHON"):$PATH"

# 2. Locate Rust, Cargo, RISC-V tools and a matching llvm-profdata.

# Use the installed toolchains configured for this checkout.
"$EXPERIMENT_PYTHON" -B "$REPO_ROOT/scripts/build_tools/check-build-toolchains.py" >/dev/null

KERNEL_CHANNEL="$(sed -n 's/^channel = "\([^"]*\)"/\1/p' "$REPO_ROOT/kernel/rust-toolchain.toml")"
if [[ -n "$KERNEL_CHANNEL" ]]; then
  KERNEL_SYSROOT="$(rustup run "$KERNEL_CHANNEL" rustc --print sysroot)"
  KERNEL_HOST="$(rustup run "$KERNEL_CHANNEL" rustc -vV | sed -n 's/^host: //p')"
  if [[ -d "$KERNEL_SYSROOT/lib/rustlib/$KERNEL_HOST/bin" ]]; then
    export PATH="$KERNEL_SYSROOT/lib/rustlib/$KERNEL_HOST/bin:$PATH"
  fi
fi

select_profdata() {
  "$EXPERIMENT_PYTHON" -B - "$REPO_ROOT" "${LLVM_PROFDATA:-}" <<'PY'
import re, shutil, subprocess, sys
from pathlib import Path
root, explicit = Path(sys.argv[1]), sys.argv[2]
compiler = subprocess.check_output(['rustc', '-vV'], cwd=root, text=True)
major = re.search(r'LLVM version:\s*(\d+)', compiler)
sysroot = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], cwd=root, text=True).strip()).resolve()
host = re.search(r'^host:\s*(.+)$', compiler, re.M).group(1).strip()
candidates = []
if explicit:
    candidates.append(Path(explicit))
candidates.append(sysroot / 'lib/rustlib' / host / 'bin/llvm-profdata')
found = shutil.which('llvm-profdata')
if found:
    candidates.append(Path(found))
for p in candidates:
    if p.is_file():
        ver = subprocess.check_output([str(p), '--version'], text=True)
        if major and re.search(r'(?:LLVM version|version)\s+' + major.group(1) + r'\.', ver, re.I):
            print(p.resolve())
            raise SystemExit(0)
raise SystemExit(1)
PY
}

LLVM_PROFDATA_BIN="$(select_profdata)" || {
  echo "Error: no llvm-profdata matches the pinned rustc LLVM major version. Check llvm-tools-preview or set LLVM_PROFDATA." >&2
  exit 2
}

export RUSTUP_AUTO_INSTALL=0
export CARGO_NET_OFFLINE=true
export GEN_CONTRACT_META_NO_INSTALL=1
export GEN_CONTRACT_META_LOCKED=1
export RISCV_TOOLCHAIN_MODE=check
export PYTHONDONTWRITEBYTECODE=1



HEAD_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)"
SHORT_SHA="${HEAD_COMMIT:0:8}"
if [[ -z "$RUN_ID" ]]; then
  RUN_ID="e10-${SHORT_SHA}-$(date -u +%Y%m%dT%H%M%SZ)"
fi

# 3. Use a short TMPDIR on the data disk to keep persistent HostMMU worker Unix socket paths well below 108 bytes at
# larger process pools.
WORKSPACE_PARENT="$(dirname -- "$(dirname -- "$REPO_ROOT")")"
if [[ -w "$WORKSPACE_PARENT" ]]; then
  SHORT_TMP_BASE="$WORKSPACE_PARENT/.e10t"
else
  SHORT_TMP_BASE="/tmp/e10t-${USER:-u}"
fi
SHORT_TMP_DIR="$SHORT_TMP_BASE/$$"
mkdir -p "$SHORT_TMP_DIR"
export TMPDIR="$SHORT_TMP_DIR"

export TXPLANE_CACHE_ROOT="${SAVED_CACHE_ROOT:-$REPO_ROOT/experiments/results/compiler-cache/e04-shared}"
mkdir -p "$TXPLANE_CACHE_ROOT"

META_DIR="$REPO_ROOT/experiments/results/validation/$RUN_ID"
mkdir -p "$META_DIR/mpl"
export MPLCONFIGDIR="$META_DIR/mpl"

cleanup_and_check_host() {
  if (( ! DRY_RUN )) && [[ -f /run/txplane-e10-host-rollback.json ]]; then
    log "Found an outstanding host-isolation rollback journal. Attempting recovery."
    "$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/support/runner/e10_host_access.py" recover >/dev/null 2>&1 || true
  fi
  if [[ -d "$SHORT_TMP_DIR" ]]; then
    find "$SHORT_TMP_DIR" -depth -delete 2>/dev/null || true
  fi
}
trap cleanup_and_check_host EXIT

log "Repository: $REPO_ROOT"
log "Branch/commit: $(git -C "$REPO_ROOT" rev-parse --abbrev-ref HEAD) @ $HEAD_COMMIT"
log "Run: profile=$PROFILE, run_id=$RUN_ID"
log "Short socket TMPDIR: $TMPDIR (length=${#TMPDIR})"
log "Build cache: $TXPLANE_CACHE_ROOT"
log "Python: $EXPERIMENT_PYTHON"
log "LLVM Profdata   : $LLVM_PROFDATA_BIN"

# 4. Stage 0: verify clean sources, preflight hardware isolation and plan the schedule from the current CPU
# topology.
log "========== [Stage 0/5] Check clean source and hardware isolation and bind the CPU topology =========="
DIRTY_OUTPUT="$(
  source "$REPO_ROOT/vm/scripts/e2e-txplane-t10.sh"
  source_changes
)"
if [[ -n "$DIRTY_OUTPUT" ]]; then
  echo "Error: formal E10 and strict regression require a clean source commit. Uncommitted files:" >&2
  printf '%s\n' "$DIRTY_OUTPUT" >&2
  exit 2
fi

"$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/support/runner/e10_host_access.py" \
  preflight >"$META_DIR/00-host-control-preflight.json"
if (( WITH_REFERENCE )); then
  "$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/support/runner/e10_host_access.py" historical-preflight \
    >"$META_DIR/00-historical-preflight.json"
fi
"$EXPERIMENT_PYTHON" -B - "$META_DIR/00-host-control-preflight.json" <<'PYHOST'
import json, sys
with open(sys.argv[1]) as stream:
    host = json.load(stream)['host']
print(f"Host isolation preflight: PASS; {len(host['inventory']['online'])} logical CPUs, "
      f"NUMA nodes {host['numa_nodes']}, physical-core sampling points {host['points']}")
PYHOST

"$REPO_ROOT/experiments/run.sh" preflight --toolchains --target E10 --output "$META_DIR/00-preflight.json"
"$EXPERIMENT_PYTHON" -B "$REPO_ROOT/scripts/acceptance/check-stable-lockfiles.py" \
  --root "$REPO_ROOT" --output "$META_DIR/00-lockfiles.json" >"$META_DIR/00-lockfiles.log" 2>&1
(cd "$REPO_ROOT" && "$EXPERIMENT_PYTHON" -B common/txplane_abi/tests/stable_release.py) \
  >"$META_DIR/00-abi-release.log" 2>&1

# Generate inner-first resource recommendations and one frozen schedule from CPU utilization, LLC topology and
# available memory.
"$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/support/runner/campaign_recommend.py" \
  --strategy inner-first --scope main --output "$META_DIR/scheduling/resources" >/dev/null

"$EXPERIMENT_PYTHON" -B - "$META_DIR/scheduling/e10-commands.json" "$RUN_ID" "$META_DIR" <<'PY'
import json, sys
from pathlib import Path
dest, run_id, meta = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
plan = {
    "schema": "txplane.branch-campaign.v1",
    "profile": "full",
    "environment": {},
    "jobs": [
        {
            "id": "e10-exclusive",
            "argv": [
                "./experiments/run.sh",
                "--profile", "full",
                "all", "E10",
                "--run-id", run_id,
                "--e10-config", str(meta / "e10-paper-inputs/configuration.json"),
            ],
            "depends_on": [],
            "timeout_seconds": 57600,
        }
    ],
}
dest.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + "\n")
PY

"$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/support/runner/branch_campaign.py" \
  --inspect-plan \
  --resource-proposal "$META_DIR/scheduling/resources/resource-proposal.json" \
  --plan "$META_DIR/scheduling/e10-commands.json" \
  --output "$META_DIR/scheduling/resolved" >/dev/null
log "Frozen CPU schedule: $META_DIR/scheduling/resolved/schedule-plan.json (bindings: cpu-bindings.svg)"

# 5. Look for reusable resource-owner.json and strict-t1-t10 results for both backends.
DISCOVERY_JSON="$META_DIR/01-reuse-discovery.json"
"$EXPERIMENT_PYTHON" -B - "$REPO_ROOT" "$DISCOVERY_JSON" "$OWNER_ARG" "$STRICT_SW_ARG" "$STRICT_HOST_ARG" "$QUICK_BATCH_ARG" "$PROFILE" "$QUICK_MODE" <<'PY'
import json, os, sys, tempfile
from pathlib import Path

root = Path(sys.argv[1]).resolve()
out_file = Path(sys.argv[2])
owner_arg, sw_arg, host_arg, quick_arg = sys.argv[3:7]
profile, quick_mode = sys.argv[7:9]
sys.path.insert(0, str(root / 'experiments/support/runner'))

from build_storage import record_source, verify_provenance
from control_strict import verify_build
from e07_g4_resource_gate import require_released
from e10_contract import native_plan as e10_plan
from e10_experiment import collect as e10_collect
from source_applicability import require_applicable

results_root = root / 'experiments/results'
found = {'owner': None, 'software-mmu': None, 'host-mmu': None, 'quick': None, 'notes': []}

with tempfile.TemporaryDirectory() as tmp:
    src_dir = Path(tmp) / 'src'
    current_src = record_source(root, src_dir)

    # 1) resource-owner.json
    owner_candidates = [Path(owner_arg)] if owner_arg else []
    for cand in owner_candidates:
        try:
            data = json.loads(cand.read_text())
            require_released(data)
            found['owner'] = str(cand.resolve())
            break
        except Exception as exc:
            found['notes'].append(f"owner {cand}: {exc}")

    # 2) strict-t1-t10 for software-mmu and host-mmu
    for backend, explicit in (('software-mmu', sw_arg), ('host-mmu', host_arg)):
        if explicit:
            cands = [Path(explicit)]
        else:
            cands = sorted(
                [*results_root.glob(f'strict/*/{backend}/run-*'),
                 *results_root.glob(f'*/*/*/strict-t1-t10/{backend}/run-*'),
                 *results_root.glob(f'validation/*/strict-t1-t10/{backend}/run-*')],
                key=lambda p: p.stat().st_mtime, reverse=True
            )
        for cand in cands:
            if not cand.is_dir() or cand.is_symlink():
                continue
            try:
                verdict = verify_build(cand, src_dir)
                if verdict.get('status') == 'PASS' and verdict.get('memory_backend') == backend:
                    found[backend] = str(cand.resolve())
                    break
            except Exception as exc:
                found['notes'].append(f"strict {backend} {cand}: {exc}")

    # 3) quick batch
    quick_cands = []
    if profile == 'full' and quick_mode == 'reuse':
        quick_cands = [Path(quick_arg)]
    for cand in quick_cands:
        if not cand.is_dir() or cand.is_symlink() or not (cand / 'summary.json').is_file():
            continue
        try:
            if json.loads((cand / 'protocol.json').read_text()) != e10_plan('quick'):
                continue
            old = verify_provenance(cand)
            if old.get('dirty'):
                continue
            require_applicable(old, current_src, 'E10', root=root)
            res = e10_collect(root, cand, persist=False)
            if res.get('status') == 'PASS' and res.get('profile') == 'quick':
                found['quick'] = str(cand.resolve())
                break
        except Exception as exc:
            found['notes'].append(f"quick {cand}: {exc}")

out_file.write_text(json.dumps(found, ensure_ascii=False, indent=2) + '\n')
print(json.dumps({k: found[k] for k in ('owner', 'software-mmu', 'host-mmu', 'quick')}, ensure_ascii=False))
PY

OWNER_JSON="$("$EXPERIMENT_PYTHON" -c 'import json,sys; v=json.load(open(sys.argv[1]))["owner"]; print(v or "")' "$DISCOVERY_JSON")"
STRICT_SW="$("$EXPERIMENT_PYTHON" -c 'import json,sys; v=json.load(open(sys.argv[1]))["software-mmu"]; print(v or "")' "$DISCOVERY_JSON")"
STRICT_HOST="$("$EXPERIMENT_PYTHON" -c 'import json,sys; v=json.load(open(sys.argv[1]))["host-mmu"]; print(v or "")' "$DISCOVERY_JSON")"
QUICK_BATCH_DIR="$("$EXPERIMENT_PYTHON" -c 'import json,sys; v=json.load(open(sys.argv[1]))["quick"]; print(v or "")' "$DISCOVERY_JSON")"

log "Reuse discovery: owner=${OWNER_JSON:-missing (to be generated)} | strict_sw=${STRICT_SW:-missing (to be generated)} | strict_host=${STRICT_HOST:-missing (to be generated)} | quick_mode=$QUICK_MODE"

if [[ "$QUICK_MODE" == reuse && -z "$QUICK_BATCH_DIR" ]]; then
  echo "Error: the specified quick batch failed verification. See $DISCOVERY_JSON. No replacement quick batch was scheduled." >&2
  exit 2
fi

if [[ "$DRY_RUN" == 1 ]]; then
  log "Dry run complete. Preflight, CPU assignment, and reuse discovery are recorded in $META_DIR."
  exit 0
fi

TOTAL_START=$SECONDS

# 6. Stage 1: fill missing strict regressions (software-mmu and host-mmu) and resource-owner.json.
log "========== [Stage 1/5] Verify or obtain T1–T10 strict receipts for both backends and the resource handoff =========="
run_strict_backend() {
  local backend="$1"
  local extra_arg=()
  [[ "$backend" == "host-mmu" ]] && extra_arg=("host-mmu")
  local strict_container="$META_DIR/strict-t1-t10"
  local strict_log="$META_DIR/01-strict-${backend}.log"
  mkdir -p "$strict_container"
  : >"$strict_log"

  log "Starting source-built T1–T10 strict regression ($backend)."
  (
    cd "$REPO_ROOT"
    env TXPLANE_STRICT_SOURCE=1 \
        TXPLANE_STABLE_RESULTS="$strict_container" \
        bash "$REPO_ROOT/vm/scripts/e2e-txplane-stable-v1.sh" "${extra_arg[@]}" --build-policy source
  ) >"$strict_log" 2>&1 &
  local spid=$!

  tail -n +1 -f --pid="$spid" "$strict_log" &
  local tpid=$!

  local src=0
  wait "$spid" || src=$?
  wait "$tpid" 2>/dev/null || true
  if [[ "$src" != 0 ]]; then
    echo "Error: strict regression for $backend failed (exit=$src). See $strict_log." >&2
    exit "$src"
  fi

  shopt -s nullglob
  local runs=("$strict_container/$backend"/run-*)
  shopt -u nullglob
  [[ ${#runs[@]} -eq 1 && -d "${runs[0]}" ]] || { echo "Error: expected exactly one strict regression output directory for $backend." >&2; exit 1; }
  STRICT_RESULT="${runs[0]}"
}

if [[ -z "$OWNER_JSON" ]]; then
  OWNER_JSON="$META_DIR/resource-owner.json"
  "$EXPERIMENT_PYTHON" -B - "$REPO_ROOT" "$OWNER_JSON" <<'PYOWNER'
from pathlib import Path
import sys
sys.path.insert(0, str(Path(sys.argv[1])/'experiments/support/runner'))
from e07_g4_resource_gate import standalone_resource
from e05_experiment import write
write(Path(sys.argv[2]), standalone_resource())
PYOWNER
fi
if [[ "$PROFILE" == full && -z "$STRICT_SW" ]]; then
  run_strict_backend software-mmu
  STRICT_SW="$STRICT_RESULT"
fi

if [[ "$PROFILE" == "full" && -z "$STRICT_HOST" ]]; then
  run_strict_backend host-mmu
  STRICT_HOST="$STRICT_RESULT"
fi

"$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/support/runner/e07_g4.py" \
  observe --owner "$OWNER_JSON" >"$META_DIR/01-resource-release.json"
export TXPLANE_ACTIVITY_LOCK="$("$EXPERIMENT_PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["activity_lock"])' "$OWNER_JSON")"
log "Resource handoff and strict regression are ready: owner=$OWNER_JSON"

# 7. Stage 2: prepare and run isolated E10 quick only when selected.
if [[ "$QUICK_MODE" == skip ]]; then
  log "[Stage 2/5] Skipping E10 quick. Preparing the full matrix."
elif [[ -n "$QUICK_BATCH_DIR" ]]; then
  log "Reusing the quick batch after checking same-source applicability and isolation: $QUICK_BATCH_DIR"
else
  log "========== [Stage 2/5] Prepare and run an isolated E10 quick batch =========="
  QUICK_PREP_DIR="$META_DIR/e10-quick-inputs"
  QUICK_RUN_ID="${RUN_ID}-quick"
  "$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/support/runner/e10_prepare.py" \
    --profile quick \
    --output "$QUICK_PREP_DIR" \
    --resource-owner "$OWNER_JSON" \
    --llvm-profdata "$LLVM_PROFDATA_BIN" 2>&1 | tee "$META_DIR/02-e10-quick-prepare.log"

  "$REPO_ROOT/experiments/run.sh" --profile quick all E10 \
    --run-id "$QUICK_RUN_ID" \
    --e10-config "$QUICK_PREP_DIR/configuration.json" 2>&1 | tee "$META_DIR/02-e10-quick-run.log"

  QUICK_BATCH_DIR="$REPO_ROOT/experiments/results/E10/quick/$QUICK_RUN_ID"
fi

if [[ "$PROFILE" == "quick" ]]; then
  FINAL_RUN_ID="$(basename -- "$QUICK_BATCH_DIR")"
  FINAL_BATCH_DIR="$QUICK_BATCH_DIR"
  FINAL_CONFIG="$QUICK_BATCH_DIR/configuration.json"
else
  # 8. Stage 3: prepare targeted tests, both PGO builds and 2,000-transaction full inputs; verify reusable artifacts by digest.
  log "========== [Stage 3/5] Prepare E10 full directed tests, PGO, and formal inputs =========="
  PAPER_PREP_DIR="$META_DIR/e10-paper-inputs"
  if [[ "$QUICK_MODE" == skip ]]; then
    quick_args=(--skip-quick)
  else
    quick_args=(--quick "$QUICK_BATCH_DIR")
  fi
  "$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/support/runner/e10_prepare.py" \
    --profile full \
    --output "$PAPER_PREP_DIR" \
    --resource-owner "$OWNER_JSON" \
    --llvm-profdata "$LLVM_PROFDATA_BIN" \
    --strict-software "$STRICT_SW" \
    --strict-host "$STRICT_HOST" \
    "${quick_args[@]}" 2>&1 | tee "$META_DIR/03-e10-paper-prepare.log"

  log "========== [Stage 4/5] E10 native full matrix (10 blocks × 2,000 transactions per cell) =========="
  "$REPO_ROOT/experiments/run.sh" --profile full all E10 \
    --run-id "$RUN_ID" \
    --e10-config "$PAPER_PREP_DIR/configuration.json" 2>&1 | tee "$META_DIR/04-e10-paper-run.log"

  FINAL_RUN_ID="$RUN_ID"
  FINAL_BATCH_DIR="$REPO_ROOT/experiments/results/E10/paper/$RUN_ID"
  FINAL_CONFIG="$PAPER_PREP_DIR/configuration.json"

  if [[ "$WITH_REFERENCE" == 1 ]]; then
    log "Running seven additional minimal-only PGO rounds for the historical reference curve (e10-reference.py)."
    MINIMAL_PGO_DIR="$META_DIR/minimal-dedicated-pgo"
    REFERENCE_DIR="$META_DIR/e10-historical-reference"
    "$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/parallel/build-process-pgo.py" \
      --input "$FINAL_BATCH_DIR/inputs/minimal-p0.json" \
      --output "$MINIMAL_PGO_DIR" \
      --memory-backend both \
      --llvm-profdata "$LLVM_PROFDATA_BIN" \
      --training-cores 4 --training-rounds 3 --offline 2>&1 | tee "$META_DIR/04b-minimal-pgo.log"
    "$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/parallel/e10-reference.py" run \
      --runtime-root "$REPO_ROOT" \
      --paper "$FINAL_BATCH_DIR" \
      --pgo "$MINIMAL_PGO_DIR" \
      --output "$REFERENCE_DIR" 2>&1 | tee "$META_DIR/04c-reference-run.log"
    "$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/parallel/e10-reference.py" verify \
      --output "$REFERENCE_DIR" >"$META_DIR/04d-reference-verify.json"
  fi
fi

# 10. Stage 5: run independent E10 verification, check host restoration and validate figure outputs.
log "========== [Stage 5/5] Independently verify results, host restoration, and figures =========="
"$REPO_ROOT/experiments/run.sh" --profile "$PROFILE" verify E10 \
  --run-id "$FINAL_RUN_ID" \
  --e10-config "$FINAL_CONFIG" 2>&1 | tee "$META_DIR/05-e10-verify.log"

"$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/support/runner/e10_host_access.py" \
  preflight >"$META_DIR/05-host-restored-check.json"

"$EXPERIMENT_PYTHON" -B - "$FINAL_BATCH_DIR" "$PROFILE" "$((SECONDS - TOTAL_START))" <<'PY'
import json, sys
from pathlib import Path

batch = Path(sys.argv[1])
profile = sys.argv[2]
elapsed = int(sys.argv[3])

summary = json.loads((batch / 'summary.json').read_text())
cells = {row['cell']: row for row in summary['cells']}

required_plots = [
    batch / 'scaling-minimal.png',
    batch / 'scaling-minimal.svg',
    batch / 'scaling-object-update.png',
    batch / 'scaling-object-update.svg',
    batch / 'contention.png',
    batch / 'contention.svg',
    batch / 'paper/figures/eval-e10-scaling.png',
    batch / 'paper/figures/eval-e10-scaling.pdf',
    batch / 'paper/derived/eval_numbers_e10.tex',
]

errors = []
if summary.get('status') != 'PASS':
    errors.append(f"summary.status={summary.get('status')!r} != 'PASS'")
if profile == 'full' and summary.get('science_pass') is not True:
    errors.append(f"science_pass={summary.get('science_pass')!r} != True")
protocol = json.loads((batch / 'protocol.json').read_text())
points = sorted({c['cores'] for c in protocol['cells'] if c['kind'] == 'scaling'})
endpoint = points[-1]
if set(cells) != {c['id'] for c in protocol['cells']}:
    errors.append("reported cells differ from this host's registered matrix")

peak_cell = cells[f'minimal-software-mmu-parallel-threads-n{endpoint:02d}-p0']
est_tps = float(peak_cell['tps']['estimate'])
block_tps = [float(x) for x in peak_cell.get('block_tps', [est_tps])]
max_block_tps = max(block_tps)
ci95 = peak_cell['tps'].get('ci95')

host_peak = cells[f'minimal-host-mmu-parallel-processes-n{endpoint:02d}-p0']['tps']['estimate']
obj_soft_peak = cells[f'object-update-software-mmu-parallel-threads-n{endpoint:02d}-p0']['tps']['estimate']
obj_host_peak = cells[f'object-update-host-mmu-parallel-processes-n{endpoint:02d}-p0']['tps']['estimate']

print("\n======================================================================")
print(f"  E10 dual-backend strong-scaling summary (profile={profile}, elapsed {elapsed}s / {elapsed/60:.1f} min)")
print("======================================================================")
print(f"  Batch directory: {batch}")
print(f"  Overall status: {summary.get('status')} (science_pass={summary.get('science_pass')}, formal_sampling={summary.get('formal_sampling')})")
print(f"  {endpoint}-core minimal SoftMMU median: {est_tps:,.2f} TPS (highest block {max_block_tps:,.2f} TPS, 95% CI={ci95})")
print(f"  {endpoint}-core minimal HostMMU median: {host_peak:,.2f} TPS")
print(f"  {endpoint}-core obj-upd SoftMMU median: {obj_soft_peak:,.2f} TPS")
print(f"  {endpoint}-core obj-upd HostMMU median: {obj_host_peak:,.2f} TPS")
print("----------------------------------------------------------------------")
print("  minimal scaling by core count (median TPS):")
for n in points:
    s_tps = cells[f'minimal-software-mmu-parallel-threads-n{n:02d}-p0']['tps']['estimate']
    h_tps = cells[f'minimal-host-mmu-parallel-processes-n{n:02d}-p0']['tps']['estimate']
    print(f"    {n:2d} cores: SoftMMU (threads) = {s_tps:10,.2f} TPS | HostMMU (processes) = {h_tps:9,.2f} TPS")
print("----------------------------------------------------------------------")
print("  Generated figures and paper macros:")
for plot in required_plots:
    size = plot.stat().st_size if plot.is_file() else 0
    if size:
        print(f"    - {plot.relative_to(batch)} ({size:,} bytes)")
    else:
        errors.append(f"missing or empty figure/macro output: {plot}")
print("======================================================================")

if errors:
    print("Failed assertions:", file=sys.stderr)
    for err in errors:
        print("  - " + err, file=sys.stderr)
    raise SystemExit(1)
PY

log "E10 execution, host-isolation restoration, and figure verification complete."
