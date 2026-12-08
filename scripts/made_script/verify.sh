#!/usr/bin/env bash
# Central TxPlane verification scheduler.
#
# Public entry points under scripts/made_script/ select logical points or named
# sets. This scheduler resolves them to physical jobs, de-duplicates shared
# gates, creates one isolated source snapshot, and writes one auditable run
# summary.

# Parse the complete scheduler before executing it. A developer may edit this
# checkout during a long run; the remaining stages must keep their original code.
{
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MATRIX="$SCRIPT_DIR/verification-matrix.tsv"
HOST_MMU_COMPONENT_CONTRACT="$SCRIPT_DIR/host-mmu-component-contract.tsv"
HOST_MMU_COMPACT_FETCH_TESTS="$SCRIPT_DIR/host-mmu-compact-fetch-tests.txt"
HOST_MMU_COMPACT_FETCH_COUNT=16
HOST_MMU_COMPACT_FETCH_SHA256=dd6ccbd3076ba4f64dbdb2a11f251ecc408dbade167cb13eb92ba6a12797cacd
HOST_MMU_COMPACT_DATA_TESTS="$SCRIPT_DIR/host-mmu-compact-data-tests.txt"
HOST_MMU_COMPACT_DATA_COUNT=13
HOST_MMU_COMPACT_DATA_SHA256=397b01ed1c05aba38ce8923e3e41ece4d54441a0ae0fb7f9e1d0fd3468e7ccb5
SOURCE_REPO="${TXPLANE_REPO:-$REPO_ROOT}"
RESULT_ROOT="${VERIFY_RESULTS:-$REPO_ROOT/target/verify}"
CARGO_CACHE="${VERIFY_CARGO_TARGET_DIR:-$REPO_ROOT/target/verify-cargo}"
# Propagate a stable compiler-only cache through all disposable checkouts.
export TXPLANE_ACCEPTANCE_CACHE_ROOT="${TXPLANE_ACCEPTANCE_CACHE_ROOT:-$REPO_ROOT/target/acceptance-build-cache}"
PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$REPO_ROOT/scripts/configure.py" value --field build.host_profile)}" || exit 2
OFFLINE="${OFFLINE:-1}"
KEEP_WORKTREE=0
LIST_MODE=
PUBLIC_PLAN=0

declare -A SELECTED=()
declare -A HOST_MMU_REQUIRED_TEST=()
declare -A HOST_MMU_COMPONENT_SEEN=()
SELECTOR_COUNT=0

EXECUTION_ORDER=(
  toolchain-contracts
  abi-unit
  reviewer-runner
  spec-consumers
  fib-invoke
  build-software-mmu
  build-host-mmu
  build-software-mmu-pgo
  build-host-mmu-pgo
  special-script-contracts
  special-functional-orchestration
  quick-workspace-lib
  host-mmu-components
  host-mmu-smoke
  e2e-final
  e2e-host-functional
  e2e-core-runtime
  e2e-foundation
  e2e-composition
  e2e-execution-boundary
  e2e-address-space
  e2e-cross-domain-calls
  e2e-transaction-effects
  regression-workspace
  regression-vm
  regression-sdk
  regression-resource-limits
  special-lazy-restore
  quick-perf
)

usage() {
  cat <<'EOF'
Usage:
  scripts/made_script/verify.sh --job JOB [--job JOB ...] [options]
  scripts/made_script/verify.sh --set quick|host-mmu-components|host-mmu-smoke|full|regression-all|special-all|e2e-final|e2e-core-runtime
  scripts/made_script/verify.sh --list

Options:
  --job JOB         Select one physical job; may be repeated.
  --set NAME        Select a maintained job set; may be repeated.
  --list            Print the resolved plan without cloning or testing.
  --list-ids        Print the selected physical job IDs, one per line in execution order.
  --keep-worktree   Preserve the isolated checkout in the result directory.
  -h, --help        Show this help.

Environment:
  TXPLANE_REPO              Product repository (default: repository root).
  VERIFY_RESULTS            Explicit result root; OPT-010 defaults to the dated performance-record directory.
  VERIFY_CARGO_TARGET_DIR   Shared external Cargo target directory.
  VERIFY_CARGO_INCREMENTAL  Set 0 or 1 for this verification cache only.
  VERIFY_PERF_PYTHON        Python with quick-perf requirements (default: source target/quick-perf-venv/bin/python).
  VERIFY_PERF_REPETITIONS   Repeats per scenario and backend (default: 3).
  VERIFY_PERF_CPU           Optional allowed CPU for both surveys.
  PROFILE                   debug or release (default: release).
  OFFLINE                   1 or 0 for non-T10 Cargo commands (default: 1).

Functional T1-T10 E2E is e2e-final. It invokes the Stable V1 --functional
orchestrator: T1-T8, components, T9 correctness, T10; performance is excluded.
EOF
}

set_list_mode() {
  [[ -z "$LIST_MODE" || "$LIST_MODE" == "$1" ]] || {
    echo 'Choose either --list or --list-ids.' >&2
    exit 2
  }
  LIST_MODE="$1"
}

known_job() {
  local job
  for job in "${EXECUTION_ORDER[@]}"; do
    [[ "$1" == "$job" ]] && return 0
  done
  return 1
}

job_title() {
  case "$1" in
    toolchain-contracts) printf '%s' 'Toolchain assets and installation contracts' ;;
    abi-unit) printf '%s' 'Shared ABI crate tests (Cargo test profile)' ;;
    reviewer-runner) printf '%s' 'Experiment runner regression' ;;
    spec-consumers) printf '%s' 'Public documentation and serial callback case consumers' ;;
    fib-invoke) printf '%s' 'Build, verify, deploy and invoke Fib(10) with an on-chain assertion' ;;
    build-*) printf 'Release VM build: %s' "${1#build-}" ;;
    e2e-host-functional) printf '%s' 'Host MMU functional acceptance' ;;
    special-script-contracts) printf '%s' 'Acceptance-script contract tests' ;;
    special-functional-orchestration) printf '%s' 'Functional acceptance orchestration self-test' ;;
    quick-workspace-lib) printf '%s' 'Root workspace library tests' ;;
    host-mmu-components) printf '%s' 'Host-MMU fail-closed and resource components' ;;
    host-mmu-smoke) printf '%s' 'Real Stable V1 software/Host differential smoke' ;;
    e2e-final) printf '%s' 'Stable V1 functional acceptance' ;;
    e2e-core-runtime) printf '%s' 'Core runtime acceptance' ;;
    e2e-foundation) printf '%s' 'Execution, memory and data authorization integration' ;;
    e2e-composition) printf '%s' 'Composition, security hooks and configuration integration' ;;
    e2e-execution-boundary) printf '%s' 'Execution boundary verification' ;;
    e2e-address-space) printf '%s' 'Address space verification' ;;
    e2e-cross-domain-calls) printf '%s' 'Cross-domain call verification' ;;
    e2e-transaction-effects) printf '%s' 'Transaction effect verification' ;;
    regression-workspace) printf '%s' 'Root Cargo workspace regression' ;;
    regression-vm) printf '%s' 'Standalone VM integration workspace' ;;
    regression-sdk) printf '%s' 'SDK and contract regression' ;;
    regression-resource-limits) printf '%s' 'OPT-010 round 1 real capacity and recovery checks' ;;
    special-lazy-restore) printf '%s' 'Lazy restore gate selftest' ;;
    quick-perf) printf '%s' 'Software/Host MMU quick performance survey and reports' ;;
  esac
}

add_job() {
  local job="$1"
  known_job "$job" || {
    printf 'unknown verification job: %s\n' "$job" >&2
    exit 2
  }
  SELECTED["$job"]=1
  SELECTOR_COUNT=$((SELECTOR_COUNT + 1))
}

add_public_selector() {
  local wanted="$1" job evidence coverage selector found=0
  while IFS=$'\t' read -r job evidence coverage selector; do
    [[ "$selector" == "$wanted" && "$job" != job_id && "$job" != \#* ]] || continue
    add_job "$job"
    found=1
  done <"$MATRIX"
  if [[ "$found" == 0 ]]; then
    printf 'Unknown or empty public selection: %s\nSee scripts/test.sh --list.\n' "$wanted" >&2
    exit 2
  fi
}

public_select() {
  PUBLIC_PLAN=1
  local arg item matrix
  local -a args=() items=()
  for arg in "$@"; do
    case "$arg" in
      --list|--list-ids) set_list_mode "$arg" ;;
      -h|--help)
        printf '%s\n' 'Usage: scripts/test.sh [--list | --list-ids] SELECTOR' \
          '       scripts/test.sh group NAME [NAME ...]' \
          '       scripts/test.sh matrix "SELECTOR,SELECTOR" [--list | --list-ids]' \
          'Use --list-ids with a selection to print one physical job ID per line in execution order.' \
          'Use --list alone for all selectors. Dedicated checks require a reserved machine.' \
          'Listing works in a source archive. Running a group requires a Git checkout.'
        exit 0 ;;
      *) args+=("$arg") ;;
    esac
  done
  if (( ${#args[@]} == 0 )); then
    [[ "$LIST_MODE" == --list ]] || { echo 'Select a test group or use --list.' >&2; exit 2; }
    awk -F '\t' 'NF == 4 && $1 !~ /^#/ && $1 != "job_id" && !seen[$4]++ {print $4; count++} END {exit !count}' "$MATRIX"
    exit $?
  fi
  case "${args[0]}" in
    matrix)
      (( ${#args[@]} == 2 )) || { echo 'matrix requires a comma-separated selection' >&2; exit 2; }
      matrix=${args[1]}
      if [[ ! "$matrix" =~ ^[a-z0-9][a-z0-9,\ -]*$ || "$matrix" == *, ]]; then
        echo 'Empty or invalid candidate matrix' >&2; exit 2
      fi
      IFS=, read -ra items <<<"$matrix"
      for item in "${items[@]}"; do
        item="${item#"${item%%[! ]*}"}"
        item="${item%"${item##*[! ]}"}"
        [[ "$item" != dedicated\ * ]] || { echo 'Dedicated jobs require a reserved machine' >&2; exit 2; }
        add_public_selector "$item"
      done ;;
    group)
      (( ${#args[@]} > 1 )) || { echo 'group requires at least one capability name' >&2; exit 2; }
      for item in "${args[@]:1}"; do add_public_selector "group $item"; done ;;
    *) add_public_selector "${args[*]}" ;;
  esac
}

add_set() {
  case "$1" in
    quick) add_public_selector quick ;;
    host-mmu-components) add_job host-mmu-components ;;
    host-mmu-smoke) add_job host-mmu-smoke ;;
    full)
      add_job special-script-contracts
      add_job e2e-final
      add_job regression-workspace
      add_job regression-vm
      add_job regression-sdk
      add_job regression-resource-limits
      add_job special-lazy-restore
      add_job quick-perf
      ;;
    regression-all)
      add_job regression-workspace
      add_job regression-vm
      add_job regression-sdk
      add_job regression-resource-limits
      add_job quick-perf
      ;;
    special-all)
      add_job special-script-contracts
      add_job special-lazy-restore
      ;;
    e2e-final) add_job e2e-final ;;
    e2e-core-runtime) add_job e2e-core-runtime ;;
    *)
      printf 'unknown verification set: %s\n' "$1" >&2
      exit 2
      ;;
  esac
}

print_catalog() {
  printf '%s\n' 'Capability groups:'
  awk -F '\t' '$4 ~ /^group / {printf "  %-32s %s\n", $4, $1}' "$MATRIX"
  printf '%s\n' '' 'Independent regression entry points:'
  printf '  %s\n' \
    'verify-regression-workspace.sh' \
    'verify-regression-vm.sh' \
    'verify-regression-sdk.sh' \
    'verify-regression-all.sh'
  printf '%s\n' '' 'Independent special-test entry points:'
  printf '  %s\n' \
    'verify-special-script-contracts.sh' \
    'verify-special-lazy-restore.sh' \
    'verify-special-all.sh'
  printf '%s\n' '' 'E2E entry point:'
  printf '  %s\n' 'verify-e2e.sh --core-runtime|--final'
  printf '%s\n' '' 'Fast pre-commit entry point:'
  printf '  %s\n' 'verify-quick.sh'
  printf '%s\n' '' 'Host-MMU component entry point:'
  printf '  %s\n' 'verify-host-mmu-components.sh' 'verify-host-mmu-smoke.sh'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --public) shift; public_select "$@"; break ;;
    --job)
      [[ $# -ge 2 ]] || { printf '%s\n' '--job requires a value' >&2; exit 2; }
      add_job "$2"
      shift 2
      ;;
    --set)
      [[ $# -ge 2 ]] || { printf '%s\n' '--set requires a value' >&2; exit 2; }
      add_set "$2"
      shift 2
      ;;
    --list|--list-ids) set_list_mode "$1"; shift ;;
    --keep-worktree) KEEP_WORKTREE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      printf 'unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

[[ -f "$MATRIX" ]] || { printf 'verification matrix is missing: %s\n' "$MATRIX" >&2; exit 2; }
case "$PROFILE" in debug|release) ;; *) printf 'PROFILE must be debug or release: %s\n' "$PROFILE" >&2; exit 2 ;; esac
case "$OFFLINE" in 0|1) ;; *) printf 'OFFLINE must be 0 or 1: %s\n' "$OFFLINE" >&2; exit 2 ;; esac
if [[ -n "${VERIFY_CARGO_INCREMENTAL:-}" ]]; then
  [[ "$VERIFY_CARGO_INCREMENTAL" =~ ^[01]$ ]] || {
    printf 'VERIFY_CARGO_INCREMENTAL must be 0 or 1: %s\n' "$VERIFY_CARGO_INCREMENTAL" >&2
    exit 2
  }
  export CARGO_INCREMENTAL="$VERIFY_CARGO_INCREMENTAL"
fi

if [[ "$SELECTOR_COUNT" == 0 ]]; then
  if [[ "$LIST_MODE" == --list ]]; then
    print_catalog
    exit 0
  fi
  printf '%s\n' 'no job or set selected' >&2
  usage >&2
  exit 2
fi

# Apply only exact umbrella relationships. Dedicated T1-T4 developer suites
# are different inventories and remain selected when explicitly requested.
if [[ -n "${SELECTED[special-script-contracts]:-}" ]]; then
  unset 'SELECTED[reviewer-runner]'
fi
if [[ -n "${SELECTED[e2e-final]:-}" ]]; then
  unset 'SELECTED[e2e-foundation]'
  unset 'SELECTED[e2e-core-runtime]'
  unset 'SELECTED[e2e-composition]'
elif [[ -n "${SELECTED[e2e-core-runtime]:-}" ]]; then
  unset 'SELECTED[e2e-foundation]'
  unset 'SELECTED[e2e-composition]'
fi

RESOLVED_JOBS=()
for job in "${EXECUTION_ORDER[@]}"; do
  [[ -n "${SELECTED[$job]:-}" ]] && RESOLVED_JOBS+=("$job")
done
SELECTED_COUNT=${#RESOLVED_JOBS[@]}
(( SELECTED_COUNT > 0 )) || { echo 'No physical verification jobs resolved.' >&2; exit 2; }

if [[ "$LIST_MODE" == --list-ids ]]; then
  printf '%s\n' "${RESOLVED_JOBS[@]}"
  exit 0
fi

# Capacity traces are diagnostics. Keep them in the dated evidence tree when
# this job is selected, while preserving every explicit caller destination.
if [[ -n "${SELECTED[regression-resource-limits]:-}" && -z "${VERIFY_RESULTS+x}" ]]; then
  RESULT_ROOT="$REPO_ROOT/target/Txplane-perf-record/$(TZ=Asia/Shanghai date +%F)/verify"
fi

if [[ "$LIST_MODE" == --list ]]; then
  printf 'Result root: %s\n' "$RESULT_ROOT"
  printf 'Resolved verification plan (%d physical jobs):\n' "$SELECTED_COUNT"
  for job in "${RESOLVED_JOBS[@]}"; do
    if (( PUBLIC_PLAN )); then
      printf '  %s\n' "$(job_title "$job")"
    else
      printf '  %-28s %s\n' "$job" "$(job_title "$job")"
    fi
  done
  exit 0
fi

for command in git cargo python3 tee; do
  command -v "$command" >/dev/null 2>&1 || {
    printf 'required command is unavailable: %s\n' "$command" >&2
    exit 2
  }
done

if [[ "$(cd "$SOURCE_REPO" && pwd -P)" != "$(git -C "$SOURCE_REPO" rev-parse --show-toplevel 2>/dev/null)" ]]; then
  printf 'Running verification requires a Git checkout rooted at %s\n' "$SOURCE_REPO" >&2
  exit 2
fi
[[ -d "$SOURCE_REPO/vm/scripts" && -d "$SOURCE_REPO/scripts/made_script" ]] || {
  printf 'expected test directories are missing under %s\n' "$SOURCE_REPO" >&2
  exit 2
}
SOURCE_REPO="$(cd "$SOURCE_REPO" && pwd)"

mkdir -p "$RESULT_ROOT" "$CARGO_CACHE"
RESULT_ROOT="$(cd "$RESULT_ROOT" && pwd)"
CARGO_CACHE="$(cd "$CARGO_CACHE" && pwd)"

UNMERGED="$(git -C "$SOURCE_REPO" diff --name-only --diff-filter=U)"
if [[ -n "$UNMERGED" ]]; then
  printf 'cannot snapshot a working tree with unresolved conflicts:\n%s\n' "$UNMERGED" >&2
  exit 2
fi

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
RUN_DIR="$RESULT_ROOT/$RUN_ID"
mkdir -p "$RUN_DIR/evidence"

TEMP_ROOT=""
if [[ "$KEEP_WORKTREE" == 1 ]]; then
  TEMP_ROOT="$RUN_DIR/isolated"
  mkdir -p "$TEMP_ROOT"
else
  # Build trees belong on the repository filesystem, not the system /tmp disk.
  TEMP_ROOT="$(mktemp -d "$RUN_DIR/isolated.XXXXXX")"
fi
TEST_REPO="$TEMP_ROOT/txplane"
touch "$TEMP_ROOT/.txplane-verify-owned"

cleanup() {
  if [[ "$KEEP_WORKTREE" == 1 ]]; then
    printf 'isolated checkout kept at %s\n' "$TEST_REPO"
    return
  fi
  if [[ -n "$TEMP_ROOT" && -f "$TEMP_ROOT/.txplane-verify-owned" && "$TEMP_ROOT" != / ]]; then
    rm -rf -- "$TEMP_ROOT"
  fi
}
trap cleanup EXIT
trap 'printf "\nverification interrupted; partial logs: %s\n" "$RUN_DIR" >&2; exit 130' INT TERM

SOURCE_HEAD="$(git -C "$SOURCE_REPO" rev-parse HEAD)" || exit 2
SOURCE_BRANCH="$(git -C "$SOURCE_REPO" branch --show-current)"
git -C "$SOURCE_REPO" status --porcelain --untracked-files=all >"$RUN_DIR/source-status.txt" || exit 2
if [[ -n "${VERIFY_CANDIDATE_SHA:-}" && ( "$SOURCE_HEAD" != "$VERIFY_CANDIDATE_SHA" || -s "$RUN_DIR/source-status.txt" ) ]]; then
  echo 'Candidate verification requires the clean, exact requested Git commit.' >&2
  exit 2
fi
git -C "$SOURCE_REPO" diff --binary --full-index --no-ext-diff HEAD -- >"$RUN_DIR/source.patch" || exit 2
git -C "$SOURCE_REPO" ls-files --others --exclude-standard -z >"$RUN_DIR/untracked-files.zlist" || exit 2

printf 'Creating one isolated snapshot from %s (%s)...\n' "$SOURCE_HEAD" "${SOURCE_BRANCH:-detached}"
git clone --quiet --shared --no-checkout -- "$SOURCE_REPO" "$TEST_REPO" || exit 2
git -C "$TEST_REPO" checkout --quiet --detach "$SOURCE_HEAD" || exit 2

if [[ -s "$RUN_DIR/source.patch" ]]; then
  git -C "$TEST_REPO" apply --index --binary "$RUN_DIR/source.patch" || exit 2
fi
if [[ -s "$RUN_DIR/untracked-files.zlist" ]]; then
  while IFS= read -r -d '' path; do
    mkdir -p "$TEST_REPO/$(dirname "$path")"
    cp -a -- "$SOURCE_REPO/$path" "$TEST_REPO/$path" || exit 2
  done <"$RUN_DIR/untracked-files.zlist"
fi

git -C "$TEST_REPO" add -A || exit 2
SNAPSHOT_KIND=committed
if ! git -C "$TEST_REPO" diff --cached --quiet; then
  SNAPSHOT_KIND=working-tree
  git -C "$TEST_REPO" config user.name 'TxPlane Verification Runner'
  git -C "$TEST_REPO" config user.email 'txplane-verification@example.invalid'
  git -C "$TEST_REPO" commit --quiet -m "test: isolated verification snapshot $RUN_ID" || exit 2
fi
SNAPSHOT_COMMIT="$(git -C "$TEST_REPO" rev-parse HEAD)" || exit 2
if [[ -n "${VERIFY_CANDIDATE_SHA:-}" && ( "$SNAPSHOT_KIND" != committed ||
    "$SOURCE_HEAD" != "$VERIFY_CANDIDATE_SHA" || "$SNAPSHOT_COMMIT" != "$SOURCE_HEAD" ) ]]; then
  echo 'Candidate verification requires the clean, exact requested Git commit.' >&2
  exit 2
fi

cat >"$RUN_DIR/run-metadata.txt" <<EOF
run_id=$RUN_ID
source_repo=$SOURCE_REPO
source_branch=${SOURCE_BRANCH:-detached}
source_head=$SOURCE_HEAD
snapshot_kind=$SNAPSHOT_KIND
snapshot_commit=$SNAPSHOT_COMMIT
profile=$PROFILE
offline=$OFFLINE
cargo_target_dir=$CARGO_CACHE
jobs=$SELECTED_COUNT
EOF

if [[ "$SNAPSHOT_KIND" == working-tree ]]; then
  git -C "$TEST_REPO" diff-tree --no-commit-id --name-status -r HEAD >"$RUN_DIR/snapshot-files.txt"
else
  : >"$RUN_DIR/snapshot-files.txt"
fi

export CARGO_TERM_COLOR=never

# Post-build inspectors also invoke LLVM from outside the Kernel Makefile.
# Expose the tools from its pinned llvm-tools-preview component to all stages.
verify_kernel_channel="$(awk -F '"' '/^[[:space:]]*channel[[:space:]]*=/ { print $2; exit }' "$TEST_REPO/kernel/rust-toolchain.toml")"
if verify_kernel_rustc="$(rustup which --toolchain "$verify_kernel_channel" rustc 2>/dev/null)"; then
  verify_kernel_sysroot="$("$verify_kernel_rustc" --print sysroot)"
  verify_kernel_host="$("$verify_kernel_rustc" -vV | sed -n 's/^host: //p')"
  verify_kernel_tools="$verify_kernel_sysroot/lib/rustlib/$verify_kernel_host/bin"
  [[ ! -d "$verify_kernel_tools" ]] || export PATH="$verify_kernel_tools:$PATH"
fi

STAGE_TOTAL=0
STAGE_PASS=0
STAGE_FAIL=0
STAGE_NAMES=()
STAGE_RESULTS=()
STAGE_SECONDS=()
: >"$RUN_DIR/stages.tsv"

check_stage_receipt() {
  local name="$1" log="$2"
  case "$name" in
    abi-unit)
      grep -Eq '^test .*stable_manifest_matches_the_complete_composition \.\.\. ok$' "$log" ;;
    spec-consumers)
      grep -Eq '^test .*planned_cases_have_versioned_inputs_and_no_unearned_passes \.\.\. ok$' "$log" ;;
    reviewer-runner|toolchain-contracts)
      grep -Eq '^Ran [1-9][0-9]* tests? in ' "$log" && grep -Eq ' \.\.\. ok$' "$log" ;;
    fib-invoke)
      grep -Eq '^4\. deploy .*: PASS status=Committed ' "$log" &&
        grep -Eq '^5\. invoke .*: PASS status=Committed ' "$log" ;;
    *) return 0 ;;
  esac
}

run_stage() {
  local name="$1" title="$2"
  shift 2
  local logfile="$RUN_DIR/$name.log"
  local started=$SECONDS command_status tee_status elapsed status

  STAGE_TOTAL=$((STAGE_TOTAL + 1))
  printf '\n=== [%d/%d] %s ===\n' "$STAGE_TOTAL" "$SELECTED_COUNT" "$title"
  (
    cd "$TEST_REPO"
    "$@"
  ) 2>&1 | tee "$logfile"
  local -a pipeline_status=("${PIPESTATUS[@]}")
  command_status="${pipeline_status[0]:-125}"
  tee_status="${pipeline_status[1]:-125}"
  elapsed=$((SECONDS - started))

  if [[ "$command_status" == 0 && "$tee_status" == 0 ]] && check_stage_receipt "$name" "$logfile"; then
    status=PASS
    STAGE_PASS=$((STAGE_PASS + 1))
  else
    if [[ "$command_status" == 0 && "$tee_status" == 0 ]]; then
      printf 'Missing required test or transaction receipt for %s\n' "$name" | tee -a "$logfile" >&2
    fi
    status=FAIL
    STAGE_FAIL=$((STAGE_FAIL + 1))
  fi
  STAGE_NAMES+=("$name")
  STAGE_RESULTS+=("$status")
  STAGE_SECONDS+=("$elapsed")
  printf 'VERIFY_STAGE name=%s status=%s command_exit=%s tee_exit=%s seconds=%s log=%s\n' \
    "$name" "$status" "$command_status" "$tee_status" "$elapsed" "$logfile"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$name" "$status" "$command_status" "$tee_status" "$elapsed" "$logfile" \
    >>"$RUN_DIR/stages.tsv"
  return 0
}

run_script_contract_tests() {
  local failed=0
  local runner_log="$RUN_DIR/evidence/runner-check.log"
  "$TEST_REPO/scripts/made_script/test-verification-entrypoints.sh" || failed=1
  python3 -B -m unittest discover -v -s scripts/tests -p 'test_build_toolchains.py' || failed=1
  PYTHONPATH="$TEST_REPO/scripts/tests${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m unittest \
    test_build_vm test_pgo_panel test_pgo_refine || failed=1
  python3 -B -m unittest discover -v -s vm/scripts -p 'test_*.py' || failed=1
  "$TEST_REPO/experiments/run.sh" check 2>&1 | tee "$runner_log" || failed=1
  check_stage_receipt reviewer-runner "$runner_log" || failed=1
  return "$failed"
}

run_quick_workspace_lib_tests() {
  local root_channel root_toolchain_bin
  local -a args=(test --workspace --locked --lib --no-fail-fast)
  [[ "$OFFLINE" == 1 ]] && args+=(--offline)
  root_channel="$(toolchain_channel "$TEST_REPO/rust-toolchain.toml")"
  root_toolchain_bin="$(toolchain_bin_dir "$root_channel")" || return
  env PATH="$root_toolchain_bin:$PATH" CARGO_TARGET_DIR="$CARGO_CACHE" \
    python3 -B "$TEST_REPO/scripts/txplane-build.py" run cargo "${args[@]}"
}

run_toolchain_contracts() {
  python3 -B scripts/environment/toolchain_assets.py resolve stage1 || return
  python3 -B scripts/environment/toolchain_assets.py resolve musl || return
  PYTHONPATH="$TEST_REPO/scripts/tests" python3 -B -m unittest -v \
    test_install_stage1_toolchain test_repack_stage1_toolchain test_install_musl_toolchain test_install_env \
    test_build_toolchains test_toolchain_assets test_public_verification || return
  bash scripts/install-env.sh --dry-run
}

run_vm_build() {
  local variant="$1" backend="${1%-pgo}"
  local -a mode=(--no-vm-pgo)
  if [[ "$backend" != "$variant" ]]; then
    mode=(--vm-pgo)
    if [[ -n "${VERIFY_PGO_PROFILE_ROOT:-}" ]]; then
      mode+=(--pgo-build "$VERIFY_PGO_PROFILE_ROOT/$backend/builds/pgo-self")
    fi
  fi
  bash scripts/build_tools/build-vm.sh --memory-backend "$backend" "${mode[@]}" --offline \
    --output "$RUN_DIR/evidence/build-$variant"
}

run_spec_consumers() {
  python3 -B scripts/acceptance/check-public-docs.py || return
  python3 -B scripts/check-release-inputs.py || return
  CARGO_TARGET_DIR="$CARGO_CACHE" python3 -B scripts/txplane-build.py run cargo test --locked --offline \
    --manifest-path contract-examples/txplane_t9_serial_callback/security-tests/Cargo.toml --test case_manifest
}

run_nonzero_cargo_tests() {
  local label="$1"
  shift
  local inventory count required_test inventory_log test_log test_summary
  local passed failed ignored
  required_test="${HOST_MMU_REQUIRED_TEST[$label]:-}"
  if [[ -z "$required_test" ]]; then
    printf 'Host-MMU component contract has no required test for: %s\n' "$label" >&2
    return 2
  fi
  mkdir -p "$RUN_DIR/evidence/host-mmu-components" || return
  inventory_log="$RUN_DIR/evidence/host-mmu-components/$label.inventory.log"
  test_log="$RUN_DIR/evidence/host-mmu-components/$label.test.log"
  if ! inventory="$(python3 -B "$TEST_REPO/scripts/txplane-build.py" run cargo "$@" -- --list 2>&1)"; then
    printf '%s\n' "$inventory" >"$inventory_log"
    return 1
  fi
  printf '%s\n' "$inventory" >"$inventory_log"
  count="$(awk '/: test$/ { count++ } END { print count + 0 }' <<<"$inventory")"
  if [[ "$count" -eq 0 ]]; then
    printf 'Host-MMU component filter selected zero tests: %s\n' "$label" >&2
    return 1
  fi
  if ! grep -Fq "${required_test}: test" <<<"$inventory"; then
    printf 'Host-MMU component contract test is absent: label=%s required=%s\n' \
      "$label" "$required_test" >&2
    return 1
  fi
  if [[ "$label" == host-compact-fetch ]]; then
    local actual_names="$RUN_DIR/evidence/host-mmu-components/$label.names.txt"
    local expected_sha actual_sha
    awk '/: test$/ { sub(/: test$/, ""); print }' <<<"$inventory" | LC_ALL=C sort >"$actual_names"
    expected_sha="$(sha256sum "$HOST_MMU_COMPACT_FETCH_TESTS" | awk '{print $1}')"
    actual_sha="$(sha256sum "$actual_names" | awk '{print $1}')"
    if [[ "$count" != "$HOST_MMU_COMPACT_FETCH_COUNT" || "$expected_sha" != "$HOST_MMU_COMPACT_FETCH_SHA256" ]] ||
        ! cmp -s "$HOST_MMU_COMPACT_FETCH_TESTS" "$actual_names"; then
      printf 'Host compact-fetch inventory differs: count=%s sha256=%s\n' "$count" "$actual_sha" >&2
      diff -u "$HOST_MMU_COMPACT_FETCH_TESTS" "$actual_names" >&2 || true
      return 1
    fi
    printf 'HOST_MMU_COMPACT_FETCH_INVENTORY count=%s sha256=%s\n' "$count" "$actual_sha"
  fi
  if [[ "$label" == host-compact-data ]]; then
    local actual_names="$RUN_DIR/evidence/host-mmu-components/$label.names.txt"
    local expected_sha actual_sha
    awk '/: test$/ { sub(/: test$/, ""); print }' <<<"$inventory" | LC_ALL=C sort >"$actual_names"
    expected_sha="$(sha256sum "$HOST_MMU_COMPACT_DATA_TESTS" | awk '{print $1}')"
    actual_sha="$(sha256sum "$actual_names" | awk '{print $1}')"
    if [[ "$count" != "$HOST_MMU_COMPACT_DATA_COUNT" || "$expected_sha" != "$HOST_MMU_COMPACT_DATA_SHA256" ]] ||
        ! cmp -s "$HOST_MMU_COMPACT_DATA_TESTS" "$actual_names"; then
      printf 'Host compact-data inventory differs: count=%s sha256=%s\n' "$count" "$actual_sha" >&2
      diff -u "$HOST_MMU_COMPACT_DATA_TESTS" "$actual_names" >&2 || true
      return 1
    fi
    printf 'HOST_MMU_COMPACT_DATA_INVENTORY count=%s sha256=%s\n' "$count" "$actual_sha"
  fi
  printf 'HOST_MMU_COMPONENT_INVENTORY label=%s tests=%s required=%s\n' \
    "$label" "$count" "$required_test"
  python3 -B "$TEST_REPO/scripts/txplane-build.py" run cargo "$@" 2>&1 | tee "$test_log"
  local -a pipeline_status=("${PIPESTATUS[@]}")
  [[ "${pipeline_status[0]:-125}" == 0 && "${pipeline_status[1]:-125}" == 0 ]] || return 1
  test_summary="$(awk '/test result: / { summary=$0 } END { print summary }' "$test_log")"
  if [[ "$test_summary" =~ ([0-9]+)\ passed\;\ ([0-9]+)\ failed\;\ ([0-9]+)\ ignored\; ]]; then
    passed="${BASH_REMATCH[1]}"
    failed="${BASH_REMATCH[2]}"
    ignored="${BASH_REMATCH[3]}"
  else
    printf 'Host-MMU component test has no final case/ignored summary: %s\n' "$label" >&2
    return 1
  fi
  if [[ ( "$label" == host-compact-fetch || "$label" == host-compact-data ) && ( "$passed" != "$count" || "$failed" != 0 || "$ignored" != 0 ) ]]; then
    printf '%s requires every mandatory test to pass: %s\n' "$label" "$test_summary" >&2
    return 1
  fi
  HOST_MMU_COMPONENT_SEEN["$label"]=1
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$label" "$PROFILE" "$count" "$required_test" "$passed" "$failed" "$ignored" \
    "evidence/host-mmu-components/$label.test.log" \
    >>"$RUN_DIR/evidence/host-mmu-components-inventory.tsv"
}

load_host_mmu_component_contract() {
  local label required_test _coverage extra count=0
  [[ -f "$HOST_MMU_COMPONENT_CONTRACT" ]] || {
    printf 'Host-MMU component contract is missing: %s\n' "$HOST_MMU_COMPONENT_CONTRACT" >&2
    return 2
  }
  while IFS=$'\t' read -r label required_test _coverage extra; do
    [[ -z "$label" || "$label" == \#* ]] && continue
    [[ -n "$required_test" && -z "$extra" ]] || {
      printf 'invalid Host-MMU component contract row for %s\n' "$label" >&2
      return 2
    }
    [[ -z "${HOST_MMU_REQUIRED_TEST[$label]:-}" ]] || {
      printf 'duplicate Host-MMU component contract label: %s\n' "$label" >&2
      return 2
    }
    HOST_MMU_REQUIRED_TEST["$label"]="$required_test"
    count=$((count + 1))
  done <"$HOST_MMU_COMPONENT_CONTRACT"
  [[ "$count" == 26 ]] || {
    printf 'Host-MMU component contract must define 26 groups, found %s\n' "$count" >&2
    return 2
  }
  printf 'label\tprofile\tinventory_tests\trequired_test\tpassed\tfailed\tignored\traw_log\n' \
    >"$RUN_DIR/evidence/host-mmu-components-inventory.tsv"
}

verify_host_mmu_component_contract_complete() {
  local label
  for label in "${!HOST_MMU_REQUIRED_TEST[@]}"; do
    [[ -n "${HOST_MMU_COMPONENT_SEEN[$label]:-}" ]] || {
      printf 'Host-MMU component group was not executed: %s\n' "$label" >&2
      return 1
    }
  done
}

run_host_mmu_components() {
  local root_channel root_toolchain_bin
  local -a offline_args=() profile_args=()
  load_host_mmu_component_contract || return
  root_channel="$(toolchain_channel "$TEST_REPO/rust-toolchain.toml")"
  root_toolchain_bin="$(toolchain_bin_dir "$root_channel")" || return
  export PATH="$root_toolchain_bin:$PATH"
  export CARGO_TARGET_DIR="$CARGO_CACHE"
  # Resource counters are process-wide; run component cases serially.
  export RUST_TEST_THREADS=1
  [[ "$OFFLINE" == 1 ]] && offline_args+=(--offline)
  # run-metadata.txt records PROFILE. Every Host component inventory, test and
  # runner/node check must therefore use that same Cargo profile.
  [[ "$PROFILE" == release ]] && profile_args+=(--release)

  run_nonzero_cargo_tests host-resources \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --features host-mmu host_mmu:: --lib || return
  run_nonzero_cargo_tests host-compact-fetch \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --features host-mmu \
    compact_fetch_ --lib || return
  run_nonzero_cargo_tests host-compact-data \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --features host-mmu \
    compact_data_ --lib || return
  run_nonzero_cargo_tests host-write-evidence \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --features host-mmu \
    host_write_evidence_ --lib || return
  run_nonzero_cargo_tests host-bootstrap \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --features host-mmu \
    host_bootstrap_guard_ --lib || return
  run_nonzero_cargo_tests host-transaction \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --features host-mmu \
    core::memory_txn::tests:: --lib || return
  run_nonzero_cargo_tests host-material \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --features host-mmu \
    host_material_ --lib || return
  run_nonzero_cargo_tests material-ports \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p ledger_interface -p ledger_mock --lib || return
  run_nonzero_cargo_tests host-lifecycle \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --features host-mmu \
    host_runtime_lifecycle_ --lib || return
  run_nonzero_cargo_tests host-hcall-boundary \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --features host-mmu \
    host_memory_hcall_ --lib || return
  run_nonzero_cargo_tests host-callgate-boundary \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --features host-mmu \
    host_runtime_boundary_ --lib || return
  run_nonzero_cargo_tests backend-selector \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --features host-mmu memory_backend --lib || return
  run_nonzero_cargo_tests access-classification \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --features host-mmu memory_access --lib || return
  run_nonzero_cargo_tests chain-selector \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p txplane-chain --features 'riscv32-vm host-mmu' memory_backend_tests --lib || return
  run_nonzero_cargo_tests chain-material \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p txplane-chain --features 'riscv32-vm host-mmu' ledger_bridge --lib || return
  run_nonzero_cargo_tests chain-host-lifecycle \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p txplane-chain --features 'host-mmu foundation-e2e' \
    host_mmu_chain_lifecycle_tests --lib || return
  run_nonzero_cargo_tests chain-host-effects \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p txplane-chain --features 'host-mmu foundation-e2e' \
    host_mmu_effect_tests --lib || return
  run_nonzero_cargo_tests host-window-exact \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --no-default-features --features host-mmu \
    equivalent_candidate_retains_published_execution_windows --lib || return
  run_nonzero_cargo_tests host-window-backing \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --no-default-features --features host-mmu \
    changed_backing_reuses_reservation_but_replaces_only_affected_alias --lib || return
  run_nonzero_cargo_tests host-window-permission \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --no-default-features --features host-mmu \
    permission_only_candidate_reuses_alias_and_publishes_new_protection --lib || return
  run_nonzero_cargo_tests host-window-rebind \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --no-default-features --features host-mmu \
    retired_view_reservation_rebinds_to_new_identity_without_extra_aliases --lib || return
  run_nonzero_cargo_tests host-loop-accounting \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --no-default-features --features host-mmu \
    host_quiet_segment_batching_matches_eager_metrics_and_csr_visibility --lib || return
  run_nonzero_cargo_tests host-loop-proof \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --no-default-features --features host-mmu \
    bound_fetch_proof_is_pc_vm_and_liveness_scoped --lib || return
  run_nonzero_cargo_tests host-loop-transition \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --no-default-features --features host-mmu \
    instruction_binding_does_not_survive_user_to_kernel_execution_transition --lib || return
  run_nonzero_cargo_tests software-isolation \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --no-default-features --features host-mmu \
    software_dispatch_never_enters_host_routing_for_scalar_accesses --lib || return
  run_nonzero_cargo_tests host-h4-material-reuse \
    test --locked "${offline_args[@]}" "${profile_args[@]}" -p riscv32_vm --no-default-features --features host-mmu \
    h4_ --lib || return
  python3 -B "$TEST_REPO/scripts/txplane-build.py" run cargo check --locked "${offline_args[@]}" "${profile_args[@]}" -p txplane-chain \
    --features 'riscv32-vm host-mmu' \
    --bin txplane-contract-runner --bin txplane-node || return
  verify_host_mmu_component_contract_complete || return
  printf 'HOST_MMU_COMPONENT_SUMMARY status=PASS groups=26\n'
}

run_host_mmu_smoke() {
  local artifacts="$RUN_DIR/evidence/host-smoke-artifacts"
  local root_channel root_toolchain_bin
  root_channel="$(toolchain_channel "$TEST_REPO/rust-toolchain.toml")"
  root_toolchain_bin="$(toolchain_bin_dir "$root_channel")" || return
  export CARGO_TARGET_DIR="$CARGO_CACHE"
  local -a args=(test --offline --locked -p txplane-chain --features 'host-mmu foundation-e2e'
    --test functional_acceptance host_mmu_real_smoke_differential -- --exact --nocapture --test-threads=1)
  [[ "$PROFILE" == release ]] && args=(test --release "${args[@]:1}")
  mkdir -p "$artifacts" || return
  env -u PROFILE bash "$TEST_REPO/vm/scripts/build-stable-t10-artifacts.sh" \
    --source-root "$TEST_REPO" --output-dir "$artifacts" --suite-id 7 || return
  TXPLANE_T10_ARTIFACT_MANIFEST="$artifacts/manifest.json" \
    TXPLANE_HOST_SMOKE_EVIDENCE="$RUN_DIR/evidence/host-smoke.json" \
    env PATH="$root_toolchain_bin:$PATH" python3 -B "$TEST_REPO/scripts/txplane-build.py" run cargo "${args[@]}" || return
  [[ -s "$RUN_DIR/evidence/host-smoke.json" ]] || {
    printf 'Missing real Host smoke evidence (zero-test or unfinished run)\n' >&2; return 1;
  }
}

run_vm_standalone_tests() {
  local root_channel guest_channel root_toolchain_bin guest_toolchain_bin
  local -a args=(test --manifest-path vm/tests/Cargo.toml --no-fail-fast)
  [[ "$PROFILE" == release ]] && args+=(--release)
  [[ "$OFFLINE" == 1 ]] && args+=(--offline)

  root_channel="$(toolchain_channel "$TEST_REPO/rust-toolchain.toml")"
  guest_channel="$(toolchain_channel "$TEST_REPO/kernel/rust-toolchain.toml")"
  root_toolchain_bin="$(toolchain_bin_dir "$root_channel")" || return
  guest_toolchain_bin="$(toolchain_bin_dir "$guest_channel")" || return

  printf '%s\n' 'Building current Kernel and canonical Fib PIC fixture...'
  env PATH="$(dirname "$(command -v rustup)"):$guest_toolchain_bin:$PATH" \
    make -C "$TEST_REPO/kernel" CARGO="$guest_toolchain_bin/cargo" \
      FEATURES= STRIP= all check-layout || return
  env PATH="$(dirname "$(command -v rustup)"):$PATH" \
    make -C "$TEST_REPO/contract-examples/txplane_fib_entry" all verify-bpa || return

  env -u TXPLANE_CONTRACT_DIR PATH="$root_toolchain_bin:$PATH" CARGO_TARGET_DIR="$CARGO_CACHE" \
    TXPLANE_KERNEL_ELF="$TEST_REPO/kernel/kernel.elf" \
    TXPLANE_CONTRACT_ELF="$TEST_REPO/contract-examples/txplane_fib_entry/modules/fib/out/fib.so" \
    python3 -B "$TEST_REPO/scripts/txplane-build.py" run cargo "${args[@]}"
}

# Reuse only fixtures built from this run's immutable functional source.
# The Stable orchestrator keeps its source until these later regressions finish.
seed_workspace_fixtures_from_t10() {
  local suite4_root=""
  local fixture source destination candidate
  local -a candidates=()
  while IFS= read -r -d '' candidate; do candidates+=("$candidate"); done < <(
    find "$RUN_DIR/evidence/stable-functional" -type d -path '*/.work/source' -prune -print0 2>/dev/null)
  [[ "${#candidates[@]}" == 1 ]] && suite4_root="${candidates[0]}"
  if [[ ! -d "$suite4_root" ]]; then
    printf 'workspace fixture seed skipped: functional source unavailable\n' >&2
    return 0
  fi
  for fixture in \
    txplane_t7_call_router \
    txplane_t7_kcall_probe \
    txplane_t7_object_effect_probe \
    txplane_t7_reentry_pair \
    txplane_t7_trust_group_pair; do
    source="$suite4_root/contract-examples/$fixture/out/$fixture.bpa"
    destination="$TEST_REPO/contract-examples/$fixture/out/$fixture.bpa"
    if [[ ! -f "$source" ]]; then
      printf 'workspace fixture seed missing: %s\n' "$source" >&2
      continue
    fi
    mkdir -p "$(dirname "$destination")"
    cp -a -- "$source" "$destination"
  done
}

workspace_fixtures_ready() {
  local fixture
  for fixture in \
    txplane_t7_call_router \
    txplane_t7_kcall_probe \
    txplane_t7_object_effect_probe \
    txplane_t7_reentry_pair \
    txplane_t7_trust_group_pair; do
    [[ -s "$TEST_REPO/contract-examples/$fixture/out/$fixture.bpa" ]] || return 1
  done
}

toolchain_channel() {
  local file="$1"
  awk -F '"' '/^[[:space:]]*channel[[:space:]]*=/ { print $2; exit }' "$file"
}

toolchain_bin_dir() {
  local channel="$1" cargo_path
  cargo_path="$(rustup which --toolchain "$channel" cargo)" || return
  dirname "$cargo_path"
}

prepare_workspace_fixtures() {
  workspace_fixtures_ready && return 0

  # A standalone workspace regression has no preceding T10 checkout to reuse.
  # Build only the five compile-time fixtures required by the root workspace;
  # do not expand this developer regression into the full T6-T8 acceptance.
  local packer_manifest="$TEST_REPO/sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml"
  local packer_bin="$CARGO_CACHE/release/rust_bpa_pack"
  local root_channel contract_channel root_toolchain_bin contract_toolchain_bin fixture
  local -a cargo_args=(build --manifest-path "$packer_manifest" --release --locked)
  [[ "$OFFLINE" == 1 ]] && cargo_args+=(--offline)

  root_channel="$(toolchain_channel "$TEST_REPO/rust-toolchain.toml")"
  contract_channel="$(toolchain_channel \
    "$TEST_REPO/contract-examples/txplane_t7_call_router/rust-toolchain.toml")"
  root_toolchain_bin="$(toolchain_bin_dir "$root_channel")" || return
  contract_toolchain_bin="$(toolchain_bin_dir "$contract_channel")" || return

  printf '%s\n' 'Building the five root-workspace T7 fixtures (no reusable T10 evidence found)...'
  env PATH="$root_toolchain_bin:$PATH" CARGO_TARGET_DIR="$CARGO_CACHE" \
    python3 -B "$TEST_REPO/scripts/txplane-build.py" run cargo "${cargo_args[@]}" || return
  [[ -x "$packer_bin" ]] || {
    printf 'workspace fixture packer is missing after build: %s\n' "$packer_bin" >&2
    return 1
  }
  for fixture in \
    txplane_t7_call_router \
    txplane_t7_kcall_probe \
    txplane_t7_object_effect_probe \
    txplane_t7_reentry_pair \
    txplane_t7_trust_group_pair; do
    env PATH="$contract_toolchain_bin:$PATH" \
      make -C "$TEST_REPO/contract-examples/$fixture" \
      RUST_BPA_PACK="$packer_bin" all verify-bpa || return
  done
  workspace_fixtures_ready
}

run_workspace_regression() {
  local root_channel root_toolchain_bin
  prepare_workspace_fixtures || return
  root_channel="$(toolchain_channel "$TEST_REPO/rust-toolchain.toml")"
  root_toolchain_bin="$(toolchain_bin_dir "$root_channel")" || return
  env PATH="$root_toolchain_bin:$PATH" CARGO_TARGET_DIR="$CARGO_CACHE" \
    PROFILE="$PROFILE" OFFLINE="$OFFLINE" \
    "$TEST_REPO/scripts/regression/regression.sh"
}

run_quick_perf() {
  local perf_python="${VERIFY_PERF_PYTHON:-$SOURCE_REPO/target/quick-perf-venv/bin/python}"
  local -a args=(--output "$RUN_DIR/performance" --repetitions "${VERIFY_PERF_REPETITIONS:-3}")
  if [[ ! -x "$perf_python" ]]; then
    printf 'quick-perf Python is unavailable: %s; install scripts/performance/quick-perf-requirements.txt or set VERIFY_PERF_PYTHON.\n' "$perf_python" >&2
    return 2
  fi
  [[ -z "${VERIFY_PERF_CPU:-}" ]] || args+=(--cpu "$VERIFY_PERF_CPU")
  "$perf_python" -B "$TEST_REPO/scripts/quick-perf.py" --memory-backend both "${args[@]}"
}

run_named_job() {
  local job="$1"
  case "$job" in
    toolchain-contracts)
      run_stage "$job" "$(job_title "$job")" run_toolchain_contracts ;;
    abi-unit)
      run_stage "$job" "$(job_title "$job")" env CARGO_TARGET_DIR="$CARGO_CACHE" \
        python3 -B scripts/txplane-build.py run cargo test --locked --offline -p txplane_abi ;;
    reviewer-runner)
      run_stage "$job" "$(job_title "$job")" bash experiments/run.sh check ;;
    spec-consumers)
      run_stage "$job" "$(job_title "$job")" run_spec_consumers ;;
    fib-invoke)
      run_stage "$job" "$(job_title "$job")" bash scripts/regression/regression.sh --offline \
        --contract contract-examples/txplane_fib_entry --module fib --function fib_boot_v1 ;;
    build-*)
      run_stage "$job" "$(job_title "$job")" run_vm_build "${job#build-}" ;;
    e2e-host-functional)
      run_stage "$job" "$(job_title "$job")" \
        env -u CARGO_TARGET_DIR TXPLANE_STRICT_SOURCE=1 TXPLANE_STABLE_RESULTS="$RUN_DIR/evidence/host-functional" \
          "$TEST_REPO/vm/scripts/e2e-txplane-stable-v1.sh" --functional host-mmu ;;
    quick-perf)
      run_stage "$job" "$(job_title "$job")" run_quick_perf
      ;;
    special-script-contracts)
      run_stage "$job" "$(job_title "$job")" run_script_contract_tests
      ;;
    special-functional-orchestration)
      run_stage "$job" "$(job_title "$job")" \
        "$TEST_REPO/vm/scripts/e2e-txplane-t10.sh" --orchestration-self-test
      ;;
    quick-workspace-lib)
      run_stage "$job" "$(job_title "$job")" run_quick_workspace_lib_tests
      ;;
    host-mmu-components)
      run_stage "$job" "$(job_title "$job")" run_host_mmu_components
      ;;
    host-mmu-smoke)
      run_stage "$job" "$(job_title "$job")" run_host_mmu_smoke
      ;;
    e2e-final)
      run_stage "$job" "$(job_title "$job")" \
        env -u CARGO_TARGET_DIR TXPLANE_STRICT_SOURCE=1 \
          TXPLANE_STABLE_RESULTS="$RUN_DIR/evidence/stable-functional" \
          TXPLANE_STABLE_KEEP_WORKTREE=1 \
          "$TEST_REPO/vm/scripts/e2e-txplane-stable-v1.sh" --functional
      seed_workspace_fixtures_from_t10
      ;;
    e2e-core-runtime)
      run_stage "$job" "$(job_title "$job")" \
        env PROFILE="$PROFILE" OFFLINE="$OFFLINE" TXPLANE_STRICT_SOURCE=1 \
          TXPLANE_SYNC_CHAIN_KERNEL=0 \
          TXPLANE_T1_T8_RESULTS="$RUN_DIR/evidence/t1-t8-e2e" \
          TXPLANE_FOUNDATION_RESULTS="$RUN_DIR/evidence/t1-t8-e2e/foundation" \
          TXPLANE_T6_T8_RESULTS="$RUN_DIR/evidence/t1-t8-e2e/t6-t8" \
          "$TEST_REPO/vm/scripts/e2e-txplane-t1-t8.sh"
      ;;
    e2e-foundation)
      run_stage "$job" "$(job_title "$job")" \
        env PROFILE="$PROFILE" OFFLINE="$OFFLINE" TXPLANE_STRICT_SOURCE=1 \
          TXPLANE_FOUNDATION_RESULTS="$RUN_DIR/evidence/foundation" \
          "$TEST_REPO/vm/scripts/e2e-txplane-foundation.sh"
      ;;
    e2e-composition)
      run_stage "$job" "$(job_title "$job")" \
        env PROFILE="$PROFILE" OFFLINE="$OFFLINE" TXPLANE_STRICT_SOURCE=1 \
          TXPLANE_T6_T8_RESULTS="$RUN_DIR/evidence/t6-t8-e2e" \
          "$TEST_REPO/vm/scripts/e2e-txplane-t6-t8.sh"
      ;;
    e2e-execution-boundary|e2e-address-space|e2e-cross-domain-calls|e2e-transaction-effects)
      local entry
      case "$job" in
        e2e-execution-boundary) entry=t1 ;;
        e2e-address-space) entry=t2 ;;
        e2e-cross-domain-calls) entry=t3 ;;
        e2e-transaction-effects) entry=t4 ;;
      esac
      run_stage "$job" "$(job_title "$job")" \
        env PROFILE="$PROFILE" OFFLINE="$OFFLINE" \
          "$TEST_REPO/vm/scripts/e2e-txplane-$entry.sh"
      ;;
    regression-workspace)
      run_stage "$job" "$(job_title "$job")" run_workspace_regression
      ;;
    regression-vm)
      run_stage "$job" "$(job_title "$job")" run_vm_standalone_tests
      ;;
    regression-sdk)
      run_stage "$job" "$(job_title "$job")" \
        env PROFILE="$PROFILE" OFFLINE="$OFFLINE" \
          "$TEST_REPO/scripts/regression-sdk-contracts.sh"
      if [[ -d "$TEST_REPO/target/sdk-contract-regression" ]]; then
        cp -a "$TEST_REPO/target/sdk-contract-regression" \
          "$RUN_DIR/evidence/sdk-contract-regression"
      fi
      ;;
    regression-resource-limits)
      run_stage "$job" "$(job_title "$job")" \
        bash "$TEST_REPO/scripts/regression/regression-resource-limits.sh" \
          --output "$RUN_DIR/evidence/resource-limits" --memory-backend both
      ;;
    special-lazy-restore)
      run_stage "$job" "$(job_title "$job")" \
        env PROFILE="$PROFILE" OFFLINE="$OFFLINE" \
          "$TEST_REPO/vm/scripts/e2e-txplane-lazy-restore-selftest.sh"
      ;;
  esac
}

write_verification_manifest() {
  python3 -B "$SCRIPT_DIR/write-verification-manifest.py" --run-dir "$RUN_DIR"
}

for job in "${RESOLVED_JOBS[@]}"; do
  run_named_job "$job"
done

MANIFEST_STATUS=PASS
if ! write_verification_manifest; then
  MANIFEST_STATUS=FAIL
  printf 'verification manifest generation failed; raw stage logs remain at %s\n' "$RUN_DIR" >&2
fi

printf '\n=== Verification summary ===\n'
printf 'source_head=%s\n' "$SOURCE_HEAD"
printf 'snapshot_commit=%s\n' "$SNAPSHOT_COMMIT"
printf 'snapshot_kind=%s\n' "$SNAPSHOT_KIND"
for ((index = 0; index < ${#STAGE_NAMES[@]}; index++)); do
  printf '  %-28s %-4s %ss\n' \
    "${STAGE_NAMES[$index]}" "${STAGE_RESULTS[$index]}" "${STAGE_SECONDS[$index]}"
done
printf 'stages_total=%d stages_pass=%d stages_fail=%d\n' \
  "$STAGE_TOTAL" "$STAGE_PASS" "$STAGE_FAIL"
printf 'results=%s\n' "$RUN_DIR"
printf 'verification_manifest=%s\n' "$RUN_DIR/verification-manifest.json"
if [[ -f "$RUN_DIR/performance/analysis.html" ]]; then
  printf 'performance_analysis=%s\nperformance_png=%s\nperformance_package=%s\n' \
    "$RUN_DIR/performance/analysis.html" "$RUN_DIR/performance/overview.png" "$RUN_DIR/performance/performance-report.zip"
fi

source "$TEST_REPO/vm/scripts/build-toolchain-preflight.sh"
result_scope="SELECTED CHECKS ONLY (not full acceptance)"
[[ -n "${SELECTED[e2e-final]:-}" ]] && result_scope="T1-T10 FUNCTIONAL E2E (performance excluded)"
if [[ -n "${SELECTED[e2e-final]:-}" && -n "${SELECTED[regression-workspace]:-}" &&
      -n "${SELECTED[regression-vm]:-}" && -n "${SELECTED[regression-sdk]:-}" &&
      -n "${SELECTED[special-lazy-restore]:-}" &&
      -n "${SELECTED[special-script-contracts]:-}" ]]; then
  result_scope="FULL JOB SET (performance excluded)"
fi

if [[ "$STAGE_TOTAL" -ne "$SELECTED_COUNT" || "$STAGE_FAIL" -ne 0 || "$MANIFEST_STATUS" != PASS ]]; then
  acceptance_banner "$result_scope" FAIL "$SECONDS"
  printf 'TXPLANE_VERIFY_SUMMARY status=FAIL stages_total=%d stages_pass=%d stages_fail=%d manifest=%s snapshot=%s\n' \
    "$STAGE_TOTAL" "$STAGE_PASS" "$STAGE_FAIL" "$MANIFEST_STATUS" "$SNAPSHOT_COMMIT"
  exit 1
fi
acceptance_banner "$result_scope" PASS "$SECONDS"
printf 'TXPLANE_VERIFY_SUMMARY status=PASS stages_total=%d stages_pass=%d stages_fail=0 manifest=PASS snapshot=%s\n' \
  "$STAGE_TOTAL" "$STAGE_PASS" "$SNAPSHOT_COMMIT"
exit 0
}
