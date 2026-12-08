#!/usr/bin/env bash
# Run the full E04 experiment, including same-source strict Stable ABI V1 T1-T10 and all 399 fixed acceptance
# targets.
#
# Workflow:
#   0. Discover tools, check the clean source tree and preflight toolchains, locks and ABI.
#   1. Prepare E04 safe artifacts, 26 same-source boundary tests and MIR/PATH closure.
#   2. Run or bind the full same-source Software-MMU strict T1-T10 suite and capture its resource lease.
#   3. Resume E04 with E01 H0, E04-FAMILY, engineering regressions, four counterfactual ablations and the frozen scientific matrix.
#   4. Verify natively, recompute offline, check integrity and require 399/399 with all gates passing.

set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"

PROFILE="full"
RUN_ID=""
JOBS="4"
STRICT_RUN_SRC=""
RESUME=0
DRY_RUN=0
SKIP_RELOCATED_CHECK=0

usage() {
  cat <<'EOF'
Usage:
  ./experiments/e04-control-security/run-e04-full.sh [options]

Options:
  --profile <full|quick>    Experiment profile (default: full, paper acceptance with seeds [0,1,2])
  --run-id <ID>             Batch identifier (default: e04-<commit8>-<UTC timestamp>)
  --jobs <1..4>             Number of E04 workers on physical cores (default: 4)
  --strict-run <DIR>        Copy an existing applicable strict-t1-t10/software-mmu/run-* receipt.
                            Otherwise run vm/scripts/e2e-txplane-stable-v1.sh from the clean source.
  --resume                  Resume --run-id, reusing sealed and verified prepare, strict, and subgroup results.
  --skip-relocated-check    Skip the final offline verification in a relocated directory (enabled by default).
  --dry-run                 Discover the environment, run preflight, and print the plan without building or sampling.
  -h, --help                Show this help.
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
    --jobs)
      [[ $# -ge 2 && "$2" =~ ^[1-4]$ ]] || { echo "Error: --jobs must be between 1 and 4" >&2; exit 2; }
      JOBS="$2"; shift 2 ;;
    --strict-run)
      [[ $# -ge 2 && -d "$2" ]] || { echo "Error: --strict-run directory does not exist: ${2:-}" >&2; exit 2; }
      STRICT_RUN_SRC="$(realpath -e -- "$2")"; shift 2 ;;
    --resume)
      RESUME=1; shift ;;
    --skip-relocated-check|--skip-tamper-check)
      SKIP_RELOCATED_CHECK=1; shift ;;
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

if [[ "$RESUME" == 1 && -z "$RUN_ID" ]]; then
  echo "Error: --resume requires the batch ID in --run-id" >&2
  exit 2
fi

log() {
  printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

# Clear inherited library paths, global target overrides and unregistered TXPLANE_* variables before
# txplane-control-driver checks its environment.
unset LD_LIBRARY_PATH CARGO_TARGET_DIR
source "$REPO_ROOT/scripts/environment/load-build-env.sh"
load_txplane_build_env "$REPO_ROOT"
SAVED_EXP_PY="${TXPLANE_EXPERIMENT_PYTHON:-}"
SAVED_CACHE_ROOT="${TXPLANE_CACHE_ROOT:-${TXPLANE_BUILD_ROOT:+$TXPLANE_BUILD_ROOT/e04-compiler-cache}}"
SAVED_REUSE_ROOTS="${TXPLANE_REUSE_ROOTS:-}"
SAVED_ACTIVITY_LOCK="${TXPLANE_ACTIVITY_LOCK:-}"
while IFS='=' read -r var_name _; do
  if [[ "$var_name" == TXPLANE_* || "$var_name" == "RISCV_ITEXT" ]]; then
    unset "$var_name"
  fi
done < <(env)
[[ -n "$SAVED_EXP_PY" ]] && export TXPLANE_EXPERIMENT_PYTHON="$SAVED_EXP_PY"
[[ -n "$SAVED_REUSE_ROOTS" ]] && export TXPLANE_REUSE_ROOTS="$SAVED_REUSE_ROOTS"
[[ -n "$SAVED_ACTIVITY_LOCK" ]] && export TXPLANE_ACTIVITY_LOCK="$SAVED_ACTIVITY_LOCK"

# 1. Find a Python outside the repository or in a virtual environment with tomllib/tomli. Prefer numpy and
# matplotlib as well.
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
  # Prefer an external interpreter with plotting dependencies for the offline relocation audit.
  for candidate in "${candidates[@]}"; do
    [[ -n "$candidate" && -x "$candidate" ]] || continue
    if "$candidate" -c 'import importlib.util as u; assert (u.find_spec("tomllib") or u.find_spec("tomli")) and u.find_spec("numpy") and u.find_spec("matplotlib")' >/dev/null 2>&1; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  for candidate in "${candidates[@]}"; do
    [[ -n "$candidate" && -x "$candidate" ]] || continue
    if "$candidate" -c 'import importlib.util as u; assert u.find_spec("tomllib") or u.find_spec("tomli")' >/dev/null 2>&1; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

EXPERIMENT_PYTHON="$(select_python)" || {
  echo "Error: no Python interpreter with tomllib or tomli. Activate the virtual environment or set TXPLANE_EXPERIMENT_PYTHON." >&2
  exit 2
}
export TXPLANE_EXPERIMENT_PYTHON="$EXPERIMENT_PYTHON"
export TXPLANE_CONFIG_PYTHON="$EXPERIMENT_PYTHON"
export PATH="$(dirname -- "$EXPERIMENT_PYTHON"):$PATH"

# 2. Locate Rust, Cargo, the RISC-V tools and the offline dependency store.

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

export RUSTUP_AUTO_INSTALL=0
export CARGO_NET_OFFLINE=true
export GEN_CONTRACT_META_NO_INSTALL=1
export GEN_CONTRACT_META_LOCKED=1
export RISCV_TOOLCHAIN_MODE=check
export PYTHONDONTWRITEBYTECODE=1

HEAD_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)"
SHORT_SHA="${HEAD_COMMIT:0:8}"
if [[ -z "$RUN_ID" ]]; then
  RUN_ID="e04-${SHORT_SHA}-$(date -u +%Y%m%dT%H%M%SZ)"
fi

# 3. Configure storage and temporary directories. Keep TMPDIR outside the repository for offline auditing and to
# avoid filling the system disk.
WORKSPACE_PARENT="$(dirname -- "$(dirname -- "$REPO_ROOT")")"
if [[ -w "$WORKSPACE_PARENT" ]]; then
  EXTERNAL_TMP_BASE="$WORKSPACE_PARENT/.txplane-e04-tmp"
else
  EXTERNAL_TMP_BASE="/tmp/txplane-e04-${USER:-user}"
fi
mkdir -p "$EXTERNAL_TMP_BASE/$RUN_ID"
export TMPDIR="$EXTERNAL_TMP_BASE/$RUN_ID"

export TXPLANE_CACHE_ROOT="${SAVED_CACHE_ROOT:-$REPO_ROOT/experiments/results/compiler-cache/e04-shared}"
mkdir -p "$TXPLANE_CACHE_ROOT"

# Native batches are keyed by their frozen protocol identifier.
BATCH_DIR="$REPO_ROOT/experiments/results/E04/${PROFILE/full/paper}/$RUN_ID"
META_DIR="$REPO_ROOT/experiments/results/validation/$RUN_ID"
mkdir -p "$META_DIR/mpl"
export MPLCONFIGDIR="$META_DIR/mpl"

cleanup_tmp() {
  if [[ -d "$EXTERNAL_TMP_BASE/$RUN_ID" ]]; then
    find "$EXTERNAL_TMP_BASE/$RUN_ID" -depth -delete 2>/dev/null || true
  fi
}
trap cleanup_tmp EXIT

log "Repository: $REPO_ROOT"
log "Branch/commit: $(git -C "$REPO_ROOT" rev-parse --abbrev-ref HEAD) @ $HEAD_COMMIT"
log "Experiment: profile=$PROFILE, jobs=$JOBS, run_id=$RUN_ID"
log "Batch directory: $BATCH_DIR"
log "Verification logs: $META_DIR"
log "Build cache: $TXPLANE_CACHE_ROOT"
log "Python: $EXPERIMENT_PYTHON"

# 4. Check for a clean source tree. strict-t1-t10 and control_strict.py both reject uncommitted or untracked source.
DIRTY_OUTPUT="$(
  source "$REPO_ROOT/vm/scripts/e2e-txplane-t10.sh"
  source_changes
)"
if [[ -n "$DIRTY_OUTPUT" ]]; then
  echo "Error: strict acceptance requires a clean commit. Uncommitted or untracked source changes:" >&2
  printf '%s\n' "$DIRTY_OUTPUT" >&2
  exit 2
fi

# 5. Stage 0: check the toolchain, all 27 workspace lockfiles and the Suite 7 ABI lock.
log "========== [Stage 0/4] Check the execution environment, dependency lockfiles, and ABI lock =========="
"$REPO_ROOT/experiments/run.sh" preflight --toolchains --target E04 --output "$META_DIR/00-preflight.json"
"$EXPERIMENT_PYTHON" -B "$REPO_ROOT/scripts/acceptance/check-stable-lockfiles.py" \
  --root "$REPO_ROOT" --output "$META_DIR/00-lockfiles.json" >"$META_DIR/00-lockfiles.log" 2>&1
(cd "$REPO_ROOT" && "$EXPERIMENT_PYTHON" -B common/txplane_abi/tests/stable_release.py) \
  >"$META_DIR/00-abi-release.log" 2>&1
log "All preflight checks passed."

if [[ "$DRY_RUN" == 1 ]]; then
  log "Dry run complete. No builds or experiments were started."
  "$REPO_ROOT/experiments/run.sh" --dry-run --profile "$PROFILE" all E04 >"$META_DIR/00-dry-run-plan.json"
  log "Plan preview: $META_DIR/00-dry-run-plan.json"
  exit 0
fi

TOTAL_START=$SECONDS

# 6. Stage 1: prepare E04 safe artifacts, the 26 targeted boundary tests and the MIR/PATH closure.
log "========== [Stage 1/4] Prepare E04 =========="
if [[ "$RESUME" == 1 && -f "$BATCH_DIR/prepare-seal.json" ]]; then
  log "Resuming from the sealed prepare-seal.json."
else
  "$REPO_ROOT/experiments/run.sh" --profile "$PROFILE" prepare E04 \
    --run-id "$RUN_ID" --jobs "$JOBS" 2>&1 | tee "$META_DIR/01-prepare.log"
fi

# 7. Stage 2: run same-source Stable V1 T1-T10 strict regression (e04-strict).
log "========== [Stage 2/4] Run or bind the same-source T1–T10 strict regression =========="
verify_existing_strict() {
  local candidates=("$BATCH_DIR"/strict-t1-t10/*/run-*)
  [[ ${#candidates[@]} -eq 1 && -d "${candidates[0]}" ]] || return 1
  "$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/support/runner/control_strict.py" \
    --strict-run "${candidates[0]}" \
    --e04-batch "$BATCH_DIR" >"$META_DIR/02-strict-verification.json"
}

shopt -s nullglob
if [[ "$RESUME" == 1 ]] && verify_existing_strict; then
  log "Reusing the verified strict-t1-t10 result in this batch."
elif [[ -n "$STRICT_RUN_SRC" ]]; then
  log "Copying and binding the specified strict regression receipt: $STRICT_RUN_SRC"
  [[ ! -e "$BATCH_DIR/strict-t1-t10" ]] || { echo "Error: $BATCH_DIR/strict-t1-t10 already exists. Use a new --run-id." >&2; exit 2; }
  mkdir -p "$BATCH_DIR/strict-t1-t10/software-mmu"
  cp -a -- "$STRICT_RUN_SRC" "$BATCH_DIR/strict-t1-t10/software-mmu/"
  verify_existing_strict || {
    echo "Error: control_strict.py rejected the source or applicability of --strict-run. See $META_DIR/02-strict-verification.json." >&2
    exit 1
  }
else
  [[ ! -e "$BATCH_DIR/strict-t1-t10" ]] || { echo "Error: $BATCH_DIR/strict-t1-t10 already exists. Use a new --run-id." >&2; exit 2; }
  mkdir -p "$BATCH_DIR/strict-t1-t10"
  STRICT_LOG="$META_DIR/02-strict-t1-t10.log"
  OWNER_JSON="$META_DIR/resource-owner.json"
  : >"$STRICT_LOG"

  (
    cd "$REPO_ROOT"
    env TXPLANE_STRICT_SOURCE=1 \
        TXPLANE_STABLE_RESULTS="$BATCH_DIR/strict-t1-t10" \
        bash "$REPO_ROOT/vm/scripts/e2e-txplane-stable-v1.sh" --build-policy source
  ) >"$STRICT_LOG" 2>&1 &
  STRICT_PID=$!

  tail -n +1 -f --pid="$STRICT_PID" "$STRICT_LOG" &
  TAIL_PID=$!

  # Capture the live lock and process identity during strict regression for the subsequent resource release audit.
  "$EXPERIMENT_PYTHON" -B - "$BATCH_DIR" "$STRICT_PID" "$OWNER_JSON" "$REPO_ROOT" <<'PY' || true
import json, sys, time
from pathlib import Path
batch, pid, output, repo = Path(sys.argv[1]), int(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4])
sys.path.insert(0, str(repo / 'experiments/support/runner'))
from e07_g4_resource_gate import capture, process
while True:
    active = process(pid)
    if active is None or active['state'] == 'Z':
        break
    paths = list(batch.glob('strict-t1-t10/software-mmu/run-*/coordination.txt'))
    if len(paths) == 1:
        try:
            record = capture(paths[0].parent, [pid])
        except (KeyError, ValueError, OSError):
            time.sleep(1)
            continue
        output.write_text(json.dumps(record, indent=2) + '\n')
        break
    time.sleep(1)
PY

  STRICT_RC=0
  wait "$STRICT_PID" || STRICT_RC=$?
  wait "$TAIL_PID" 2>/dev/null || true

  if [[ "$STRICT_RC" != 0 ]]; then
    echo "Error: T1–T10 strict regression failed (exit=$STRICT_RC). See $STRICT_LOG." >&2
    exit "$STRICT_RC"
  fi

  if [[ -f "$OWNER_JSON" ]]; then
    "$EXPERIMENT_PYTHON" -B "$REPO_ROOT/experiments/support/runner/e07_g4.py" \
      observe --owner "$OWNER_JSON" >"$META_DIR/02-resource-release.json"
  fi

  verify_existing_strict || {
    echo "Error: control_strict.py rejected the new strict regression receipt. See $META_DIR/02-strict-verification.json." >&2
    exit 1
  }
fi
shopt -u nullglob
log "Same-source T1–T10 strict regression verification: PASS."

# 8. Stage 3: run and summarize full E04 with H0, E04-FAMILY, the engineering matrix, four counterfactual ablations
# and the frozen scientific matrix.
log "========== [Stage 3/4] Run the full E04 matrix and collect results (all --resume) =========="
E04_ALL_RC=0
"$REPO_ROOT/experiments/run.sh" --resume --profile "$PROFILE" all E04 \
  --run-id "$RUN_ID" --jobs "$JOBS" 2>&1 | tee "$META_DIR/03-e04-all.log" || E04_ALL_RC=$?
if [[ "$E04_ALL_RC" != 0 ]]; then
  echo "Error: the E04 run or summary did not pass (exit=$E04_ALL_RC). See $BATCH_DIR/summary.json and $META_DIR/03-e04-all.log." >&2
  exit "$E04_ALL_RC"
fi

# 9. Stage 4: verify independently, recompute with the archived scripts and verify offline after relocation.
log "========== [Stage 4/4] Independently review, recompute offline, and check all 399 required targets =========="
"$REPO_ROOT/experiments/run.sh" --profile "$PROFILE" verify E04 \
  --run-id "$RUN_ID" >"$META_DIR/04-verify-summary.json"

"$EXPERIMENT_PYTHON" -B "$BATCH_DIR/replay/experiments/support/runner/control_closeout.py" \
  verify "$BATCH_DIR" >"$META_DIR/04-offline-verify.json"

if [[ "$SKIP_RELOCATED_CHECK" == 0 ]]; then
  log "Recomputing offline after relocation, retaining the batch directory name and isolating the original repository and cache."
  RELOCATED_DIR="$TMPDIR/relocated/$RUN_ID"
  mkdir -p "$(dirname -- "$RELOCATED_DIR")"
  cp -a -- "$BATCH_DIR" "$RELOCATED_DIR"
  (
    cd "$TMPDIR/relocated"
    "$EXPERIMENT_PYTHON" -B "$RELOCATED_DIR/replay/experiments/support/runner/control_closeout.py" \
      verify "$RELOCATED_DIR" >"$META_DIR/04-relocated-verify.json"
  )
fi

# 10. Check final assertions and report the results.
"$EXPERIMENT_PYTHON" -B - "$BATCH_DIR/summary.json" "$((SECONDS - TOTAL_START))" <<'PY'
import json, sys
from pathlib import Path

summary_path = Path(sys.argv[1])
elapsed = int(sys.argv[2])
s = json.loads(summary_path.read_text())

expected_cases = {
    'E04-PATH': 151,
    'E04-COVER': 144,
    'E04-ATTACK': 51,
    'E04-EFFECT': 20,
    'E04-ATTACK-APP-SWAP': 15,
    'E04-ATTACK-APP-LIQUIDATION': 18,
}

errors = []
if s.get('status') != 'PASS':
    errors.append(f"top-level status={s.get('status')!r} != 'PASS'")
if s.get('science_pass') is not True:
    errors.append(f"science_pass={s.get('science_pass')!r} != True")
if s.get('engineering_status') != 'PASS':
    errors.append(f"engineering_status={s.get('engineering_status')!r} != 'PASS'")
if s.get('strict_t1_t10', {}).get('status') != 'PASS':
    errors.append(f"strict_t1_t10.status={s.get('strict_t1_t10', {}).get('status')!r} != 'PASS'")
if s.get('h0') is not True:
    errors.append(f"h0={s.get('h0')!r} != True")
if s.get('counterfactual', {}).get('status') != 'PASS':
    errors.append(f"counterfactual.status={s.get('counterfactual', {}).get('status')!r} != 'PASS'")
if s.get('directed', {}).get('status') != 'PASS':
    errors.append(f"directed.status={s.get('directed', {}).get('status')!r} != 'PASS'")
if s.get('authorization_family', {}).get('status') != 'PASS':
    errors.append(f"authorization_family.status={s.get('authorization_family', {}).get('status')!r} != 'PASS'")
if s.get('pending'):
    errors.append(f"pending non-empty: {s.get('pending')!r}")

total_cov = 0
total_req = 0
cases = s.get('cases', {})
for cid, req in expected_cases.items():
    row = cases.get(cid, {})
    cov = row.get('covered')
    actual_req = row.get('required')
    st = row.get('status')
    total_cov += cov or 0
    total_req += actual_req or 0
    if (cov, actual_req, st) != (req, req, 'PASS'):
        errors.append(f"{cid}: covered={cov}, required={actual_req}, status={st}")

if (total_cov, total_req) != (399, 399):
    errors.append(f"total targets {total_cov}/{total_req} != 399/399")

paper_outputs = [
    summary_path.parent / 'paper/derived/table-e04-security.tex',
    summary_path.parent / 'paper/derived/eval_numbers_e04.tex',
    summary_path.parent / 'paper/figures_manifest.json',
]
for p in paper_outputs:
    if not p.is_file() or p.stat().st_size == 0:
        errors.append(f"missing or empty E04 paper output: {p}")

print("\n============================================================")
print(f"  E04 full acceptance summary ({elapsed}s / {elapsed/60:.1f} min)")
print("============================================================")
print(f"  Batch directory: {summary_path.parent}")
print(f"  Source commit: {s.get('source_base_commit')}")
print(f"  Overall status: {s.get('status')} (science_pass={s.get('science_pass')}, push_ready={s.get('push_ready')})")
print(f"  T1–T10 strict regression: {s.get('strict_t1_t10', {}).get('status')} ({s.get('strict_t1_t10', {}).get('memory_backend')})")
print(f"  Same-source H0 (9 classes): {'PASS' if s.get('h0') else 'FAIL'}")
print(f"  Directed boundary tests: {s.get('directed', {}).get('status')}")
print(f"  Four counterfactual ablations: {s.get('counterfactual', {}).get('status')}")
print(f"  Additional authorization cases (FAMILY): {s.get('authorization_family', {}).get('status')}")
print("------------------------------------------------------------")
for cid in expected_cases:
    r = cases.get(cid, {})
    print(f"  {cid:<28} {r.get('covered')}/{r.get('required')}  [{r.get('status')}]")
print("------------------------------------------------------------")
print(f"  Covered / required targets: {total_cov}/{total_req}")
print(f"  Summary: {summary_path}")
print(f"  Paper table and macros: {summary_path.parent / 'paper/derived/table-e04-security.tex'}")
print("============================================================")

if errors:
    print("Failed assertions:", file=sys.stderr)
    for err in errors:
        print("  - " + err, file=sys.stderr)
    raise SystemExit(1)
PY

log "All 399/399 E04 targets and the same-source T1–T10 strict regression passed."
