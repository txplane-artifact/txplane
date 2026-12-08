#!/usr/bin/env bash
# One source identity, one Suite, non-overlapping T1-T10 acceptance scopes.
set -uo pipefail
# Stable acceptance must isolate Host dynamic linker overrides. The toolchain checker still rejects overrides on
# direct invocation. Isolate this entry and its acceptance subprocesses.
unset LD_LIBRARY_PATH
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE=run
BUILD_POLICY=source
STABLE_ENTRY_STARTED=$SECONDS
MEMORY_BACKEND=software-mmu
# `final` includes T9 P01-P07 formal performance. `functional` deliberately
# keeps every functional T1-T10 check but records those samples as NOT_RUN.
# It must never use the final Stable scope or status.
STABLE_KIND=final
STABLE_KEEP_WORKTREE="${TXPLANE_STABLE_KEEP_WORKTREE:-0}"
RUN_WORK_ROOT=""

cleanup_stable_worktree() {
  local resolved_run resolved_work
  [[ "$STABLE_KEEP_WORKTREE" == 0 && -n "$RUN_WORK_ROOT" && -d "$RUN_WORK_ROOT" ]] || return 0
  [[ -f "$RUN_WORK_ROOT/.txplane-stable-worktree-owned" && ! -L "$RUN_WORK_ROOT" ]] || return 0
  resolved_run="$(realpath "$RUN_DIR")" || return 0
  resolved_work="$(realpath "$RUN_WORK_ROOT")" || return 0
  [[ "$resolved_work" == "$resolved_run/.work" ]] || {
    printf 'Refusing to clean an unexpected Stable worktree: %s\n' "$RUN_WORK_ROOT" >&2
    return 0
  }
  rm -rf -- "$resolved_work" || printf 'warning: unable to remove Stable worktree: %s\n' "$resolved_work" >&2
}

acquire_activity_lease() {
  # Use the same origin/worktree resolution as recorded experiment runners.
  # Different cache roots must not let local clones overlap on the same host.
  local activity_started=$SECONDS coordination_root activity_lock inherited_descriptors
  coordination_root="$(python3 -B "$REPO_ROOT/experiments/support/runner/performance_host.py" \
    --coordination-root "$REPO_ROOT")" || return 2
  mkdir -p "$TXPLANE_CACHE_ROOT/locks" "$coordination_root/target" || return 2
  activity_lock="${TXPLANE_ACTIVITY_LOCK:-$TXPLANE_CACHE_ROOT/locks/activity.lock}"
  [[ ! -L "$activity_lock" ]] || { echo 'activity lock cannot be a symlink' >&2; return 2; }
  if [[ -n "${TXPLANE_EXPERIMENT_LEASE:-}" ]]; then
    inherited_descriptors="$(python3 -B "$REPO_ROOT/experiments/support/runner/performance_host.py" \
      --validate-inherited-lease)" || return 2
    read -r STABLE_SHARED_ACTIVITY_FD STABLE_ACTIVITY_FD <<<"$inherited_descriptors"
  elif [[ -n "${TXPLANE_ACTIVITY_LOCK:-}" ]]; then
    [[ "$activity_lock" == /* && -f "$activity_lock" ]] || {
      echo 'explicit activity lock must be an existing absolute regular file' >&2; return 2;
    }
    # Cooperate with another checkout without creating, truncating or replacing
    # its lock. Linux flock supports the read-only descriptor used by Python.
    exec {STABLE_SHARED_ACTIVITY_FD}<"$activity_lock" || return 2
  else
    exec {STABLE_SHARED_ACTIVITY_FD}>"$activity_lock" || return 2
  fi
  if [[ -z "${TXPLANE_EXPERIMENT_LEASE:-}" ]]; then
    flock "$STABLE_SHARED_ACTIVITY_FD" || return 2
    [[ ! -L "$coordination_root/target/opt004-performance.lock" ]] || { echo 'performance lock cannot be a symlink' >&2; return 2; }
    exec {STABLE_ACTIVITY_FD}>"$coordination_root/target/opt004-performance.lock" || return 2
    flock "$STABLE_ACTIVITY_FD" || return 2
  fi
  printf 'activity_wait_seconds=%s\n' "$((SECONDS-activity_started))" >"$RUN_DIR/coordination.txt"
  printf 'activity_lock=%s\n' "$activity_lock" >>"$RUN_DIR/coordination.txt"
  printf 'checkout_activity_lock=%s\n' "$coordination_root/target/opt004-performance.lock" >>"$RUN_DIR/coordination.txt"
}

usage() {
  printf '%s\n' \
    'Usage: e2e-txplane-stable-v1.sh [host-mmu] [--functional] [--build-policy source|reuse|cold] [--list|--self-test]' \
    'TXPLANE_TEST_JOBS=1..4 sets parallel T9/T10 functional test processes (default: available CPUs, up to 4).' \
    'TXPLANE_COMPONENT_JOBS=1..4 sets parallel component groups (default: available CPUs, up to 4).' \
    '--build-policy defaults to source. reuse accepts verified T10 artifacts. cold uses a fresh build directory.' \
    'Transactions use software-mmu by default. Select host-mmu for Host-MMU. Missing capabilities or a failed switch cause an error.' \
    'Full Stable ABI V1 / Suite 7 acceptance runs T1-T8, the T9 P01-P07 performance suite and all 46 T10 cases.' \
    '--functional runs T1-T8 functional checks, 14 component groups, 38 T9 correctness cases, 10 invariants and 46 T10 cases. It skips three T6-T8 performance samples and T9 P01-P07, checks cold/warm cache equivalence and activation barriers, and reports FUNCTIONAL_PASS.' \
    'Runs use an isolated snapshot on the data disk and share build caches only. Builds pause during performance sampling.' \
    'Before building, check each Cargo.lock listed in scripts/stable-build-workspaces.json, offline dependencies and the ABI candidate lock. Find failure logs in the results directory.' \
    '--list checks the inventory. --self-test checks that the orchestrator rejects invalid summaries. Run the suite for product acceptance.' \
    'TXPLANE_STABLE_RESULTS sets the results directory on the data disk (default: target/stable-v1-e2e).' \
    'TXPLANE_STRICT_SOURCE defaults to 1 (clean source required). Set it to 0 to snapshot the working tree and report DEV_PASS on success.' \
    'Set TXPLANE_STABLE_KEEP_WORKTREE=1 for troubleshooting. By default the private source checkout is removed at the end.' \
    'Both modes use the same inventory, including fixed-backend component and fault-injection tests.' \
    'All modes require PROFILE=release. Development results do not qualify for strict acceptance or release freeze approval.'
}

parse_options() {
  MODE=run MEMORY_BACKEND=software-mmu STABLE_KIND=final BUILD_POLICY=source
  local backend_seen=0 mode_seen=0 kind_seen=0 policy_seen=0
  while (($#)); do
    case "$1" in
      --build-policy)
        [[ $policy_seen == 0 && $# -ge 2 && "$2" =~ ^(source|reuse|cold)$ ]] || { usage >&2; return 2; }
        policy_seen=1 BUILD_POLICY="$2"; shift ;;
      host-mmu)
        ((backend_seen == 0)) || { usage >&2; return 2; }
        backend_seen=1 MEMORY_BACKEND=host-mmu ;;
      --functional)
        ((kind_seen == 0)) || { usage >&2; return 2; }
        kind_seen=1 STABLE_KIND=functional ;;
      --list|--self-test|-h|--help)
        ((mode_seen == 0)) || { usage >&2; return 2; }
        mode_seen=1
        case "$1" in --list) MODE=list ;; --self-test) MODE=self-test ;; *) MODE=help ;; esac ;;
      *) usage >&2; return 2 ;;
    esac
    shift
  done
}

prepare_kernel_llvm_path() {
  local channel sysroot host llvm_bin tool
  channel="$(sed -n 's/^channel = "\([^"]*\)"/\1/p' "$REPO_ROOT/kernel/rust-toolchain.toml")"
  [[ -n "$channel" ]] || return 2
  sysroot="$(rustup run "$channel" rustc --print sysroot)" || return 2
  host="$(rustup run "$channel" rustc -vV | sed -n 's/^host: //p')" || return 2
  [[ -n "$host" ]] || return 2
  llvm_bin="$sysroot/lib/rustlib/$host/bin"
  for tool in llvm-nm llvm-strip llvm-objdump; do
    [[ -x "$llvm_bin/$tool" ]] || { printf 'Missing pinned Kernel tool: %s\n' "$llvm_bin/$tool" >&2; return 2; }
  done
  export PATH="$llvm_bin:$PATH"
}

preflight_stable_inputs() {
  [[ "$MODE" == run ]] || return 0
  local started=$SECONDS
  # Resolve from the exact snapshot used by every child, before any compilation.
  # --locked does not repair inputs; all failures and their stages are retained.
  if ! python3 -B "$SOURCE_ROOT/scripts/acceptance/check-stable-lockfiles.py" --root "$SOURCE_ROOT" \
      --output "$RUN_DIR/lockfile-preflight.json" 2>&1 | tee "$RUN_DIR/lockfile-preflight.log"; then
    printf 'Stable dependency preflight failed. Fix the reported lockfiles or offline dependencies before running acceptance: %s/lockfile-preflight.log\n' "$RUN_DIR" >&2
    return 2
  fi
  if ! (cd "$SOURCE_ROOT" && python3 -B common/txplane_abi/tests/stable_release.py) \
      2>&1 | tee "$RUN_DIR/abi-preflight.log"; then
    printf 'Stable ABI candidate lock preflight failed: %s/abi-preflight.log\n' "$RUN_DIR" >&2
    return 2
  fi
  printf 'input_preflight_seconds=%s\n' "$((SECONDS-started))" >>"$RUN_DIR/coordination.txt"
}

# Final summary fields must describe collected evidence, including failed runs.
stable_result_flags() {
  python3 -B - "$1" "$2" "$3" "$4" "$5" <<'PY'
import sys
from pathlib import Path
mode, kind, status, strict, logfile = sys.argv[1:]
performance = final = 'NOT_RUN'
if mode == 'run' and kind == 'final':
    path = Path(logfile)
    rows = [dict(word.split('=', 1) for word in line.split()[1:] if '=' in word)
            for line in path.read_text().splitlines()
            if line.startswith('TXPLANE_E2E_SUMMARY scope=t9-final-acceptance ')] if path.is_file() else []
    performance = 'PASS' if len(rows) == 1 and rows[0].get('performance_rc') == '0' else 'FAIL'
    t9_passed = len(rows) == 1 and all(rows[0].get(key) == value for key, value in
        (('status', 'PASS'), ('performance_rc', '0'), ('acceptance_rc', '0')))
    if status == 'FAIL':
        final = 'FAIL'
    elif status == 'PASS' and strict == '1':
        final = 'PASS' if t9_passed else 'FAIL'
print(performance, final)
PY
}

check_stage_backend() {
  local stage="$1"
  local -a roots=()
  case "$stage" in
    t1-t8) roots=("$TXPLANE_FOUNDATION_RESULTS" "$TXPLANE_T6_T8_RESULTS") ;;
    t9) roots=("$TXPLANE_T9_RESULTS") ;;
    t10) roots=("$TXPLANE_T10_RESULTS") ;;
    components) return 0 ;; # Explicit dual-backend unit fixtures are intentional.
    *) return 2 ;;
  esac
  python3 -B "$REPO_ROOT/vm/scripts/check-memory-backend-evidence.py" \
    --backend "$MEMORY_BACKEND" "${roots[@]}" >"$RUN_DIR/$stage-memory-backend.json"
}

# Accept exactly one complete child result, not its last PASS line. The child
# remains responsible for artifact hashes and every semantic evidence row.
check_stage_summary() {
  # `final` is the historical source-able helper contract.  The explicit
  # functional caller passes its kind, while existing gate probes retain the
  # four-argument form.
  local stage="$1" logfile="$2" rc="$3" mode="$4" kind="${5:-final}"
  python3 -IB - "$stage" "$logfile" "$rc" "$mode" "${TXPLANE_STRICT_SOURCE:-1}" "$kind" <<'PY'
import sys
from pathlib import Path
stage, path, rc, mode, strict, kind = sys.argv[1:]
assert strict in ('0', '1'), 'invalid source strictness'
development = strict == '0'
success = 'DEV_PASS' if development else 'PASS'
assert rc == '0', 'stage command failed'
rows = {}
for line in Path(path).read_text().splitlines():
    if not line.startswith('TXPLANE_E2E_SUMMARY '):
        continue
    fields = dict(word.split('=', 1) for word in line.split()[1:] if '=' in word)
    scope = fields.get('scope')
    assert scope and scope not in rows, 'duplicate or missing scope'
    rows[scope] = fields
def row(scope, counters=(), status='PASS'):
    item = rows[scope]
    assert item.get('mode') == mode and item.get('status') == status, 'not an actual successful run'
    for field in counters:
        assert item.get(field) == '0', 'missing or nonzero ' + field
    return item
if stage == 'components':
    result = row('stable-v1-components', ('failed',))
    assert result.get('checks_pass') == '14', 'component coverage changed'
elif stage == 't1-t8':
    row('t1-t5', ('product_fail', 'infra_fail', 'fallback'))
    functional = kind == 'functional' and mode == 'run'
    t6_scope = ('t6-t8-functional-development' if development else 't6-t8-functional-acceptance') if functional else ('t6-t8-development-integration' if development else 't6-t8-final-acceptance')
    t6 = row(t6_scope,
        ('product_fail', 'infra_fail', 'coverage_missing', 'fallback'), success)
    if functional:
        assert t6.get('performance') == 'NOT_RUN'
        assert (t6.get('cases_total'), t6.get('cases_pass'), t6.get('cases_skipped')) == ('25', '22', '3')
    t1_scope = ('t1-t8-functional-development' if development else 't1-t8-functional') if functional else ('t1-t8-development-integration' if development else 't1-t8')
    result = row(t1_scope, ('stages_fail',), success)
    assert result.get('stages_pass') == '2'
elif stage == 't9':
    def unique(prefix):
        values = [dict(word.split('=', 1) for word in line.split()[1:] if '=' in word)
                  for line in Path(path).read_text().splitlines() if line.startswith(prefix)]
        assert len(values) == 1, 'missing or duplicate T9 evidence summary'
        return values[0]
    acceptance = unique('TXPLANE_T9_ACCEPTANCE_SUMMARY ')
    invariants = unique('TXPLANE_T9_INVARIANT_SUMMARY ')
    if kind == 'functional':
        result = rows['t9-correctness-regression']
        assert result.get('mode') == 'correctness' and result.get('status') == 'PASS'
        assert result.get('performance') == 'SKIPPED_BY_MODE'
        assert result.get('acceptance_rc') == result.get('source_dirty') == '0'
        assert acceptance.get('mode') == 'correctness'
        assert acceptance.get('performance') == 'SKIPPED_BY_MODE'
        # P01-P07 are the only allowed omissions in functional mode.
        assert acceptance.get('not_run') == '7'
    else:
        result = row('t9-final-acceptance', ('performance_rc', 'acceptance_rc', 'source_dirty'))
        assert acceptance.get('mode') == 'full' and acceptance.get('performance') == 'PASS'
        assert acceptance.get('not_run') == '0'
        assert acceptance.get('pass') == '45'
    if kind == 'functional':
        assert acceptance.get('pass') == '38'
    assert acceptance.get('overall') == 'PASS'
    assert invariants.get('pass') == '10'
    for field in ('fail', 'blocked'):
        assert acceptance.get(field) == invariants.get(field) == '0'
    assert invariants.get('not_run') == '0'
    assert invariants.get('partial') == '0'
elif stage == 't10':
    result = row('t10-development-integration' if development else 't10-final-acceptance',
                 ('product_fail', 'infra_fail', 'coverage_missing', 'fallback'), success)
    assert result.get('suite_id') == '7' and result.get('source_strict') == strict
else:
    raise AssertionError('unknown stage')
PY
}

component_command() {
  local kind="$1" label="$2" logfile rc started=$SECONDS
  shift 2
  logfile="$RUN_DIR/component-$label.log"
  "$@" >"$logfile" 2>&1
  rc=$?
  if [[ "$rc" == 0 && "$kind" == tests ]]; then
    # A successful Cargo exit with only filtered/ignored tests is not evidence.
    # Explicit non-acceptance microprofiles may remain ignored alongside a
    # non-empty passing suite; their presence must not erase those real passes.
    awk '/^test result: ok\./ {p += $4; f += $6}
         END {exit !(p > 0 && f == 0)}' "$logfile" || rc=1
  fi
  if [[ "$rc" == 0 && "$kind" == oracles ]]; then
    # Run all four script regression groups. Keep the count in sync with the commands in components_checks.
    awk '/^Ran [0-9]+ tests?/ {runs++; if ($2 == 0) bad++}
         END {exit !(runs == 4 && bad == 0)}' "$logfile" || rc=1
  fi
  printf '%s\n' "$rc" >"$RUN_DIR/component-$label.status"
  printf '%s\n' "$((SECONDS-started))" >"$RUN_DIR/component-$label.seconds"
  if [[ "$rc" != 0 ]]; then
    printf 'FAIL component=%s log=%s\n' "$label" "$logfile"
    tail -50 "$logfile"
    return 1
  fi
  printf 'PASS component=%s log=%s\n' "$label" "$logfile"
}

# The range gates own real T1–T10 scenarios. These checks add the independent
# component surfaces they do not fully execute; no mock replaces guest builds.
run_components() (
  local failed=0 passed=0
  local -a host=(python3 -B "$SOURCE_ROOT/scripts/txplane-build.py" run cargo test --release --locked --offline --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$SOURCE_ROOT/target}")
  local -a chain_runtime_test_args=()
  if [[ "$MEMORY_BACKEND" == host-mmu ]]; then
    # Host resource assertions observe process-global VMA/FD/window counters.
    # Independent libtest workers would make those before/after snapshots overlap.
    chain_runtime_test_args=(-- --test-threads=1)
  fi
  local -a chain_default=(-p txplane-chain --features "$(acceptance_memory_features riscv32-vm)" --lib)
  local -a chain_tests
  local test
  mapfile -t chain_tests <"$SOURCE_ROOT/vm/scripts/stable-chain-tests.txt" || return 1
  (( ${#chain_tests[@]} > 0 )) || { echo 'empty Stable chain test inventory' >&2; return 1; }
  for test in "${chain_tests[@]}"; do chain_default+=(--test "$test"); done
  cd "$SOURCE_ROOT" || return 1
  if [[ "$MODE" == list ]]; then
    printf 'LISTED component=%s\n' abi-identity gate-oracles chain-default vm-library vm-contracts host-call \
      chain-runtime ledger-interface kernel-abi kernel-unit sdk-host sdk-runtime workspace-default workspace-runtime
    return 0
  fi
  # T6 builds Fib with a per-run BPA_OUTPUT. Bind that BPA, not the old
  # committed out/ package, to the freshly built ELF used by VM component tests.
  export TXPLANE_FIB_BPA="$TXPLANE_T6_T8_RESULTS/runs/$TXPLANE_T6_T8_RUN_ID/txplane_fib_entry.bpa"
  # Both chain feature graphs execute candidate fixtures. The private source
  # snapshot has no kernel/kernel.elf; never fall back to an inherited build.
  export TXPLANE_RISCV32_KERNEL="$TXPLANE_T6_T8_RESULTS/runs/$TXPLANE_T6_T8_RUN_ID/kernel-stable-v1.elf"
  export TXPLANE_RISCV32_KERNEL_V2="$TXPLANE_T6_T8_RESULTS/runs/$TXPLANE_T6_T8_RUN_ID/kernel-stable-v2.elf"
  export TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1
  # Separate mutable Cargo targets per lane; shared-target commands stay serial.
  # All lanes read the already-verified T1-T8 fixtures. Join before T9 measurement.
  local component_cache="$SOURCE_ROOT/target/components"
  [[ -z "${TXPLANE_ACCEPTANCE_HOST_TARGET:-}" ]] || component_cache="$(dirname "$TXPLANE_ACCEPTANCE_HOST_TARGET")/components"
  local kernel_toolchain
  kernel_toolchain="$(sed -n 's/^channel = "\(.*\)"/\1/p' kernel/rust-toolchain.toml)"
  component_host_runtime() {
    # One Cargo graph for identical features/profile; independent integration
    # executables can link concurrently. Their actual tests still run in T9/T10.
    "${host[@]}" -p txplane-chain --features "$(acceptance_memory_features foundation-e2e)" \
      --lib --test serial_callbacks --test functional_acceptance --no-run || return
    "${host[@]}" -p txplane-chain --features "$(acceptance_memory_features foundation-e2e)" \
      --lib "${chain_runtime_test_args[@]}"
  }
  components_host() {
    component_command tests abi-identity "${host[@]}" -p txplane_abi --test stable_v1 || true
    component_command tests chain-default "${host[@]}" "${chain_default[@]}" || true
    component_command tests chain-runtime component_host_runtime || true
    component_command tests vm-library "${host[@]}" -p riscv32_vm --features "$(acceptance_memory_features test-support)" --lib || true
    component_command tests host-call "${host[@]}" -p host_call -p ledger_mock --lib || true
  }
  components_sdk() {
    component_command tests sdk-host python3 -B "$SOURCE_ROOT/scripts/txplane-build.py" run cargo test --target-dir "$component_cache/sdk" --manifest-path sdk-and-tools/Cargo.toml --workspace \
      --exclude txplane-runtime --exclude reference-build --lib --bins --tests --release --locked --offline -- --include-ignored || true
    component_command tests sdk-runtime python3 -B "$SOURCE_ROOT/scripts/txplane-build.py" run cargo test --target-dir "$component_cache/sdk" --manifest-path sdk-and-tools/Cargo.toml -p txplane-runtime \
      --lib --no-default-features --features governance,t6-group --release --locked --offline || true
  }
  components_kernel() {
    component_command tests kernel-abi python3 -B "$SOURCE_ROOT/scripts/txplane-build.py" run cargo test --target-dir "$component_cache/kernel-abi" --manifest-path kernel/kernel_abi/Cargo.toml --release --locked --offline --all-targets || true
    # Kernel unit tests reset shared single-hart state.
    component_command tests kernel-unit python3 -B "$SOURCE_ROOT/scripts/txplane-build.py" run cargo +"$kernel_toolchain" test --target-dir "$component_cache/kernel-host" --manifest-path kernel/Cargo.toml \
      -p minikernel --lib --release --locked --offline -- --test-threads=1 || true
  }
  components_checks() {
    component_command oracles gate-oracles env TXPLANE_STRICT_SOURCE=1 bash -c \
      'python3 -B vm/scripts/test_stable_v1_gate.py && python3 -B vm/scripts/test_t6_t8_gate_integrity.py && python3 -B vm/scripts/test_t10_acceptance.py && python3 -B vm/scripts/test_acceptance_build_jobs.py' \
      || true
    # Legacy protocol-negative fixtures write GuestMemory directly and require
    # Software MMU. Host real execution is covered by the backend-strict gates.
    component_command tests vm-contracts env \
      TXPLANE_MEMORY_BACKEND=software-mmu \
      TXPLANE_KERNEL_ELF="$TXPLANE_FOUNDATION_RESULTS/kernel-stable-v1.elf" \
      python3 -B "$SOURCE_ROOT/scripts/txplane-build.py" run cargo test --target-dir "${TXPLANE_ACCEPTANCE_VM_TARGET:-$SOURCE_ROOT/vm/tests/target}" --manifest-path vm/tests/Cargo.toml --release --locked --offline \
      --features riscv32_vm/software-mmu-only \
      -- --test-threads=1 --skip k20_ || true
    component_command check ledger-interface python3 -B "$SOURCE_ROOT/scripts/txplane-build.py" run cargo check --target-dir "$component_cache/checks" -p ledger_interface --locked --offline || true
    component_command check workspace-default python3 -B "$SOURCE_ROOT/scripts/txplane-build.py" run cargo check --target-dir "$component_cache/checks" --workspace --locked --offline || true
    component_command check workspace-runtime python3 -B "$SOURCE_ROOT/scripts/txplane-build.py" run cargo check --target-dir "$component_cache/checks" --workspace --features "$(acceptance_memory_features txplane-chain/foundation-e2e txplane-chain/host-mmu-only txplane-chain/software-mmu-only)" --locked --offline || true
  }
  acceptance_build_batch --components \
    "$RUN_DIR/component-groups" components_host components_sdk components_kernel components_checks || true
  for group_log in "$RUN_DIR/component-groups/"*.log; do [[ ! -f "$group_log" ]] || cat "$group_log"; done
  printf 'component\tseconds\texit\n' >"$RUN_DIR/component-timings.tsv"
  local label code seconds
  for label in abi-identity gate-oracles chain-default chain-runtime vm-library vm-contracts host-call ledger-interface kernel-abi kernel-unit sdk-host sdk-runtime workspace-default workspace-runtime; do
    code=125 seconds=0
    read -r code <"$RUN_DIR/component-$label.status" || code=125
    read -r seconds <"$RUN_DIR/component-$label.seconds" || seconds=0
    printf '%s\t%s\t%s\n' "$label" "$seconds" "$code" >>"$RUN_DIR/component-timings.tsv"
    if [[ "$code" == 0 ]]; then ((passed+=1)); else ((failed+=1)); fi
  done
  local status=PASS
  ((failed == 0)) || status=FAIL
  printf 'TXPLANE_E2E_SUMMARY scope=stable-v1-components mode=run status=%s checks_pass=%s failed=%s\n' "$status" "$passed" "$failed"
  ((failed == 0))
)

self_test() {
  local TXPLANE_STRICT_SOURCE=1
  local directory="$REPO_ROOT/target/stable-v1-oracle" log functional_log
  mkdir -p "$directory" || return 1
  log="$directory/summary.log"
  printf '%s\n' 'TXPLANE_E2E_SUMMARY scope=t10-final-acceptance mode=run status=PASS suite_id=7 source_strict=1 product_fail=0 infra_fail=0 coverage_missing=0 fallback=0' >"$log"
  check_stage_summary t10 "$log" 0 run final || return 1
  local mutation
  for mutation in 'coverage_missing=1' 'fallback=1' 'infra_fail=1' 'product_fail=1' 'suite_id=6' 'status=DEV_PASS' 'mode=list' 'source_strict=0'; do
    sed "s/${mutation%%=*}=[^ ]*/$mutation/" "$log" >"$directory/bad.log"
    if check_stage_summary t10 "$directory/bad.log" 0 run final 2>/dev/null; then return 1; fi
  done
  if check_stage_summary t10 "$log" 1 run final 2>/dev/null; then return 1; fi
  : >"$directory/empty.log"
  if check_stage_summary t10 "$directory/empty.log" 0 run final 2>/dev/null; then return 1; fi
  { read -r line <"$log"; printf '%s\n%s\n' "$line" "$line"; } >"$directory/duplicate.log"
  if check_stage_summary t10 "$directory/duplicate.log" 0 run final 2>/dev/null; then return 1; fi
  functional_log="$directory/t9-functional.log"
  cat >"$functional_log" <<'EOF'
TXPLANE_T9_INVARIANT_SUMMARY pass=10 fail=0 blocked=0 not_run=0 partial=0
TXPLANE_T9_ACCEPTANCE_SUMMARY mode=correctness performance=SKIPPED_BY_MODE overall=PASS pass=38 fail=0 blocked=0 not_run=7 output=/tmp/t9.json
TXPLANE_E2E_SUMMARY scope=t9-correctness-regression mode=correctness status=PASS performance=SKIPPED_BY_MODE acceptance_rc=0 source_dirty=0 result_dir=/tmp/t9
EOF
  check_stage_summary t9 "$functional_log" 0 run functional || return 1
  sed 's/performance=SKIPPED_BY_MODE/performance=PASS/g' "$functional_log" >"$directory/t9-functional-bad.log"
  if check_stage_summary t9 "$directory/t9-functional-bad.log" 0 run functional 2>/dev/null; then return 1; fi
  # A log containing only zero tests must never satisfy component coverage.
  if printf 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out\n' | \
    awk '/^test result: ok\./ {p += $4; f += $6; i += $8} END {exit !(p > 0 && f == 0 && i == 0)}'; then return 1; fi
  printf '%s\n' 'Stable orchestration self-test: final and functional summary boundaries rejected when malformed; no product tests run.'
}

main() {
  unset PYTHONOPTIMIZE
  parse_options "$@" || return $?
  case "$MODE" in help) usage; return 0 ;; self-test) self_test; return $? ;; esac
  [[ "$STABLE_KEEP_WORKTREE" =~ ^[01]$ ]] || {
    printf 'TXPLANE_STABLE_KEEP_WORKTREE must be 0 or 1\n' >&2
    return 2
  }
  # The command line is authoritative, even if the invoking shell selected Host.
  export TXPLANE_MEMORY_BACKEND="$MEMORY_BACKEND"
  export TXPLANE_STRICT_SOURCE="${TXPLANE_STRICT_SOURCE:-1}"
  [[ "$TXPLANE_STRICT_SOURCE" == 0 || "$TXPLANE_STRICT_SOURCE" == 1 ]] || {
    printf 'TXPLANE_STRICT_SOURCE must be 0 or 1\n' >&2
    return 2
  }
  [[ "${PROFILE:-release}" == release ]] || {
    printf 'Stable acceptance requires PROFILE=release.\n' >&2
    return 2
  }
  prepare_kernel_llvm_path || return 2
  local root ancestor source_commit result_default run_scope
  if [[ "$STABLE_KIND" == functional ]]; then
    result_default="$REPO_ROOT/target/stable-v1-functional-e2e"
    run_scope=stable-v1-t1-t10-functional
  else
    result_default="$REPO_ROOT/target/stable-v1-e2e"
    run_scope=stable-v1-t1-t10
  fi
  root="$(realpath -m -- "${TXPLANE_STABLE_RESULTS:-$result_default}")" || return 2
  root="$root/$MEMORY_BACKEND"
  ancestor="$root"
  while [[ ! -d "$ancestor" ]]; do ancestor="$(dirname "$ancestor")"; done
  [[ -n "${TXPLANE_STABLE_RESULTS:-}" || "$(stat -c %d "$ancestor")" != "$(stat -c %d /)" ]] || {
    printf 'Cannot create an acceptance directory on the system disk: %s. Set TXPLANE_STABLE_RESULTS to a directory on the data disk.\n' "$root" >&2
    return 2
  }
  mkdir -p "$root" || return 2
  RUN_DIR="$(mktemp -d "$root/run-XXXXXX")" || return 2
  mkdir -p "$RUN_DIR/tmp" || return 2
  RUN_WORK_ROOT="$RUN_DIR/.work"
  mkdir -p "$RUN_WORK_ROOT" || return 2
  : >"$RUN_WORK_ROOT/.txplane-stable-worktree-owned"
  # Keep backend evidence attributable to this run, not historical external roots.
  export TXPLANE_T1_T8_RESULTS="$RUN_DIR/t1-t8-results"
  export TXPLANE_FOUNDATION_RESULTS="$RUN_DIR/foundation-results"
  export TXPLANE_T6_T8_RESULTS="$RUN_DIR/t6-t8-results"
  export TXPLANE_T9_RESULTS="$RUN_DIR/t9-results" TXPLANE_T10_RESULTS="$RUN_DIR/t10-results"
  export TMPDIR="$RUN_DIR/tmp" PROFILE=release ABI_SUITE=7
  local -a build_settings=()
  python3 -B "$REPO_ROOT/vm/scripts/acceptance-build-policy.py" --source "$REPO_ROOT" \
    --run "$RUN_DIR" --policy "$BUILD_POLICY" --backend "$MEMORY_BACKEND" \
    --output "$RUN_DIR/build-policy.json" >"$RUN_DIR/build-policy.env" || return 2
  mapfile -t build_settings <"$RUN_DIR/build-policy.env"
  [[ ${#build_settings[@]} == 6 ]] || return 2
  export TXPLANE_ARTIFACT_CACHE="${build_settings[0]}" TXPLANE_ARTIFACT_CACHE_DIR="${build_settings[1]}"
  export TXPLANE_ACCEPTANCE_CACHE_ROOT="${build_settings[2]}" TXPLANE_KERNEL_BUILD_CACHE="${build_settings[3]}"
  export TXPLANE_T10_DEV_CACHE="${build_settings[4]}"
  export TXPLANE_CACHE_ROOT="${build_settings[5]}"
  if [[ "$BUILD_POLICY" == cold ]]; then
    # Even when the compiler-cache helper is disabled, inherited tool targets
    # must not turn the cold run back into a warm build.
    unset TXPLANE_ACCEPTANCE_HOST_TARGET TXPLANE_ACCEPTANCE_VM_TARGET \
      RUST_BPA_PACK_BUILD_TARGET_DIR GEN_CONTRACT_META_BUILD_TARGET_DIR
    export CARGO_TARGET_DIR="$RUN_DIR/cold-cargo"
  fi
  TXPLANE_TEST_JOBS="$(python3 -B "$REPO_ROOT/scripts/configure.py" value --field build.parallelism.test_jobs)" || return 2
  TXPLANE_COMPONENT_JOBS="$(python3 -B "$REPO_ROOT/scripts/configure.py" value --field build.parallelism.component_jobs)" || return 2
  TXPLANE_BUILD_JOBS="$(python3 -B "$REPO_ROOT/scripts/configure.py" value --field build.parallelism.build_jobs)" || return 2
  export TXPLANE_CONFIG_RECIPES="${TXPLANE_CONFIG_RECIPES:-} $(case "$MEMORY_BACKEND" in host-mmu) echo host ;; *) echo software ;; esac)"
  export TXPLANE_TEST_JOBS TXPLANE_COMPONENT_JOBS TXPLANE_BUILD_JOBS
  export TXPLANE_ACCEPTANCE_BUILD_JOBS="$TXPLANE_BUILD_JOBS"
  # Shared activity lease precedes the legacy checkout lock and compiler/key locks.
  # Keep the legacy lock too, so older same-checkout experiment runners cooperate.
  # Conservative whole-run exclusivity leaves no build beside formal T9 sampling.
  acquire_activity_lease || return 2
  export RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
  source_commit="$(git -C "$REPO_ROOT" rev-parse HEAD)" || return 2
  # Reuse the exact generated-output policy of the existing strict scope.
  (
    source "$REPO_ROOT/vm/scripts/e2e-txplane-t10.sh"
    source_changes
  ) >"$RUN_DIR/source-changes.txt" || return 2
  if [[ "$TXPLANE_STRICT_SOURCE" == 1 && -s "$RUN_DIR/source-changes.txt" ]]; then
    printf 'Strict acceptance requires committed sources. See %s/source-changes.txt\n' "$RUN_DIR" >&2
    return 2
  fi
  local source_head="$source_commit" release_state=candidate
  if [[ "$TXPLANE_STRICT_SOURCE" == 0 ]]; then
    # Include working-tree edits without modifying the caller's HEAD or index.
    # The private commit also gives T9 its required clean, immutable input.
    python3 -B "$REPO_ROOT/vm/scripts/prepare-t10-development-source.py" \
      --source-root "$REPO_ROOT" --destination "$RUN_WORK_ROOT/source" \
      --report "$RUN_DIR/development-source.json" || return 2
    source_commit="$(git -C "$RUN_WORK_ROOT/source" rev-parse HEAD)" || return 2
    release_state=development
  else
    git clone --quiet --shared --no-checkout "$REPO_ROOT" "$RUN_WORK_ROOT/source" &&
      git -C "$RUN_WORK_ROOT/source" checkout --quiet --detach "$source_commit" || return 2
  fi
  SOURCE_ROOT="$RUN_WORK_ROOT/source"
  # Children consume this already-frozen checkout, not another clone whose
  # absolute source paths would invalidate the host compiler cache again.
  export TXPLANE_RUN_SOURCE_ROOT="$SOURCE_ROOT" TXPLANE_RUN_SOURCE_COMMIT="$source_commit"
  export TXPLANE_RUN_SOURCE_REPORT="$RUN_DIR/development-source.json"
  export TXPLANE_T6_T8_RUN_ID="stable-$STABLE_KIND"
  printf 'source_head=%s\nsource_commit=%s\nsource_strict=%s\nsuite_id=7\nrelease_state=%s\nmemory_backend=%s\nstable_kind=%s\nt9_performance=%s\n' \
    "$source_head" "$source_commit" "$TXPLANE_STRICT_SOURCE" "$release_state" \
    "$MEMORY_BACKEND" "$STABLE_KIND" \
    "$([[ "$STABLE_KIND" == functional ]] && printf NOT_RUN || printf REQUIRED)" >"$RUN_DIR/provenance.txt"
  printf 'build_jobs=%s\ncomponent_jobs=%s\ntest_jobs=%s\n' \
    "$TXPLANE_BUILD_JOBS" "$TXPLANE_COMPONENT_JOBS" "$TXPLANE_TEST_JOBS" >>"$RUN_DIR/provenance.txt"
  preflight_stable_inputs || return 2
  source "$REPO_ROOT/vm/scripts/build-toolchain-preflight.sh"
  local compiler_started=$SECONDS
  prepare_acceptance_build_cache 7 || return 2
  printf 'compiler_wait_and_setup_seconds=%s\n' "$((SECONDS-compiler_started))" >>"$RUN_DIR/coordination.txt"
  mkdir "$RUN_DIR/kernels" || return 2
  export TXPLANE_RUN_KERNEL_STORE="$RUN_DIR/kernels"
  printf 'stage\tseconds\texit\n' >"$RUN_DIR/timings.tsv"
  printf 'prepare\t%s\t0\n' "$((SECONDS-STABLE_ENTRY_STARTED))" >>"$RUN_DIR/timings.tsv"
  local failed=0 stage rc started args
  export TXPLANE_ACCEPTANCE_FUNCTIONAL_ONLY="$([[ "$STABLE_KIND" == functional ]] && printf 1 || printf 0)"
  local all_started=$STABLE_ENTRY_STARTED
  # T1–T8 builds and verifies the real T7 BPA fixtures also consumed by the
  # ordinary chain integration tests. Run components after that prerequisite;
  # do not skip those tests or let them consume unbuilt/committed old artifacts.
  for stage in t1-t8 components t9 t10; do
    args=()
    [[ "$MODE" == list ]] && args+=(--list)
    [[ "$MODE" == run && "$stage" == t10 ]] && args+=(--t10-only)
    [[ "$MODE" == run && "$STABLE_KIND" == functional && "$stage" == t9 ]] && args+=(--correctness-only)
    local script="e2e-txplane-$stage.sh"
    [[ "$stage" == t9 ]] && script=e2e-txplane-9.sh
    printf '\n========== Stable V1 / %s / %s / %s ==========\n' "$stage" "$MODE" "$MEMORY_BACKEND"
    started=$SECONDS
    rc=0
    if [[ "$stage" == components ]]; then
      run_components 2>&1 | tee "$RUN_DIR/$stage.log"
      rc=${PIPESTATUS[0]}
    else
      (cd "$SOURCE_ROOT" && bash "vm/scripts/$script" "${args[@]}") 2>&1 | tee "$RUN_DIR/$stage.log"
      rc=${PIPESTATUS[0]}
    fi
    printf '%s\t%s\t%s\n' "$stage" "$((SECONDS - started))" "$rc" >>"$RUN_DIR/timings.tsv"
    if [[ "$MODE" == run ]]; then
      check_stage_summary "$stage" "$RUN_DIR/$stage.log" "$rc" run "$STABLE_KIND" || failed=$((failed + 1))
      check_stage_backend "$stage" || {
        printf 'FAIL: missing/mismatched backend evidence for %s (%s)\n' "$stage" "$MEMORY_BACKEND" >&2
        failed=$((failed + 1))
      }
    elif [[ "$rc" != 0 ]]; then
      failed=$((failed + 1))
    fi
    # Preserve stage-owned artifacts before T10 replaces Kernel output and
    # the final cleanup removes the private checkout. No native work occurs.
    if [[ "$MODE" == run && "$STABLE_KIND" == final && "$stage" == t9 && "$failed" == 0 ]]; then
      if ! python3 -IB "$SOURCE_ROOT/experiments/support/runner/strict_artifacts.py" "$RUN_DIR" \
          >"$RUN_DIR/artifact-retention.log" 2>&1; then
        printf 'FAIL: incomplete native artifact retention; see %s/artifact-retention.log\n' "$RUN_DIR" >&2
        failed=$((failed + 1))
      fi
    fi
    # No next stage may consume a different code revision.
    if ! (source "$SOURCE_ROOT/vm/scripts/e2e-txplane-t10.sh"; source_changes) >"$RUN_DIR/source-after-$stage.txt" ||
      [[ "$(git -C "$SOURCE_ROOT" rev-parse HEAD)" != "$source_commit" || -s "$RUN_DIR/source-after-$stage.txt" ]]; then
      printf 'FAIL: source identity or contents changed during %s\n' "$stage" >&2
      failed=$((failed + 1))
      break
    fi
    if [[ "$MODE" == run && "$failed" != 0 ]]; then
      printf 'FAIL: stopping after %s; later stages and performance sampling were not admitted\n' "$stage" >&2
      break
    fi
  done
  local status=PASS scope=stable-v1-t1-t10 candidate=1
  if [[ "$TXPLANE_STRICT_SOURCE" == 0 ]]; then
    status=DEV_PASS
    scope=stable-v1-development-integration
    candidate=0
  fi
  if (( failed != 0 )); then
    status=FAIL
  elif [[ "$MODE" == list ]]; then
    status=LISTED
  elif [[ "$STABLE_KIND" == functional && "$TXPLANE_STRICT_SOURCE" == 1 ]]; then
    status=FUNCTIONAL_PASS
  fi
  printf '\n============================================================\n'
  printf '  Stage durations (including builds, execution and waits within each stage):\n'
  local timing_stage timing_seconds timing_rc
  while IFS=$'\t' read -r timing_stage timing_seconds timing_rc; do
    [[ "$timing_stage" == stage ]] || printf '  %-12s %6s s (exit=%s)\n' "$timing_stage" "$timing_seconds" "$timing_rc"
  done <"$RUN_DIR/timings.tsv"
  printf '  TxPlane Stable ABI V1 (%s) — %s\n' "$STABLE_KIND" "$status"
  printf '  T1–T10 / Suite 7 / %s seconds / results: %s\n' "$((SECONDS - all_started))" "$RUN_DIR"
  printf '============================================================\n'
  [[ "$TXPLANE_STRICT_SOURCE" == 1 ]] && scope="$run_scope"
  local performance_status final_status
  read -r performance_status final_status < <(stable_result_flags "$MODE" "$STABLE_KIND" "$status" "$TXPLANE_STRICT_SOURCE" "$RUN_DIR/t9.log")
  printf 'TXPLANE_E2E_SUMMARY scope=%s mode=%s status=%s suite_id=7 source_strict=%s candidate=%s suite_frozen=0 stages_fail=%s memory_backend=%s stable_kind=%s t9_performance=%s stable_final=%s result_dir=%s build_policy=%s test_jobs=%s\n' \
    "$scope" "$MODE" "$status" "$TXPLANE_STRICT_SOURCE" "$candidate" "$failed" "$MEMORY_BACKEND" "$STABLE_KIND" \
    "$performance_status" "$final_status" "$RUN_DIR" "$BUILD_POLICY" "$TXPLANE_TEST_JOBS" | tee "$RUN_DIR/summary.txt"
  FINAL_SUMMARY=1
  (( failed == 0 ))
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  source "$REPO_ROOT/scripts/environment/load-build-env.sh" || exit 2
  load_txplane_build_env "$REPO_ROOT" || exit 2
  main "$@"
  rc=$?
  if [[ "$rc" != 0 && "${FINAL_SUMMARY:-0}" == 0 ]]; then
    printf '\n========== TxPlane Stable ABI V1 — FAIL ==========\n'
    failure_scope=stable-v1-t1-t10
    [[ "${TXPLANE_STRICT_SOURCE:-1}" == 0 ]] && failure_scope=stable-v1-development-integration
    [[ "$STABLE_KIND" == functional && "${TXPLANE_STRICT_SOURCE:-1}" == 1 ]] && failure_scope=stable-v1-t1-t10-functional
    printf 'TXPLANE_E2E_SUMMARY scope=%s mode=%s status=FAIL suite_id=7 infra_fail=1 reason=preflight_or_orchestration_failed memory_backend=%s stable_kind=%s t9_performance=%s stable_final=%s\n' \
      "$failure_scope" "$MODE" "$MEMORY_BACKEND" "$STABLE_KIND" \
      "$([[ "$STABLE_KIND" == functional ]] && printf NOT_RUN || printf REQUIRED)" \
      "$([[ "$STABLE_KIND" == functional ]] && printf NOT_RUN || printf UNKNOWN)"
  fi
  cleanup_stable_worktree
  if [[ "$STABLE_KEEP_WORKTREE" == 1 && -n "$RUN_WORK_ROOT" && -d "$RUN_WORK_ROOT" ]]; then
    printf 'STABLE_WORKTREE retained=%s\n' "$RUN_WORK_ROOT"
  fi
  exit "$rc"
fi
