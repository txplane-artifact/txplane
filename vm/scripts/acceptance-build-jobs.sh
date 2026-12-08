# Bounded build workers. Execution/validation and result counters stay in the parent.
# Logs, exit codes and all children are retained even when another build fails.
declare -A ACCEPTANCE_BUILD_PID=() ACCEPTANCE_BUILD_STATUS=() ACCEPTANCE_BUILD_STARTED=()
ACCEPTANCE_BUILD_OWNER=$BASHPID
HOST_CARGO_ENV=()

configure_acceptance_build_jobs() {
  local config_root
  config_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$config_root/scripts/configure.py" value --field build.host_profile)}" || return
  ACCEPTANCE_BUILD_JOBS="$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$config_root/scripts/configure.py" value --field build.parallelism.build_jobs)" || return
  [[ "$ACCEPTANCE_BUILD_JOBS" =~ ^[1-4]$ ]] || {
    printf 'TXPLANE_BUILD_JOBS must be 1 through 4\n' >&2; return 2;
  }
  FAST_HOST_BUILD="${TXPLANE_FAST_HOST_BUILD:-$((1 - ${STRICT_SOURCE:-1}))}"
  [[ "$FAST_HOST_BUILD" == 0 || "$FAST_HOST_BUILD" == 1 ]] || {
    printf 'TXPLANE_FAST_HOST_BUILD must be 0 or 1\n' >&2; return 2;
  }
  HOST_CARGO_ENV=()
  if [[ "${STRICT_SOURCE:-1}" == 0 && "$PROFILE" == release && "$FAST_HOST_BUILD" == 1 ]]; then
    HOST_CARGO_ENV=(env "CARGO_PROFILE_RELEASE_LTO=${CARGO_PROFILE_RELEASE_LTO:-false}"
      "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CARGO_PROFILE_RELEASE_CODEGEN_UNITS:-16}")
  fi
  # Strictness governs provenance and coverage, not independent build scheduling.
  # Only disjoint workspaces are submitted; all workers join before real tests.
  # Keep guest compiler flags unchanged and bound nested rustc parallelism.
  export CARGO_BUILD_JOBS="$ACCEPTANCE_BUILD_JOBS"
}

acceptance_build_wait() {
  local logfile="$1" status=0
  if [[ -n "${ACCEPTANCE_BUILD_PID[$logfile]:-}" ]]; then
    wait "${ACCEPTANCE_BUILD_PID[$logfile]}" || status=$?
    ACCEPTANCE_BUILD_STATUS["$logfile"]=$status
    unset 'ACCEPTANCE_BUILD_PID[$logfile]'
  fi
  return "${ACCEPTANCE_BUILD_STATUS[$logfile]:-125}"
}

acceptance_build_slot() {
  local logfile finished status pid
  while (( ${#ACCEPTANCE_BUILD_PID[@]} >= ACCEPTANCE_BUILD_JOBS )); do
    if (( BASH_VERSINFO[0] > 5 || (BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1) )); then
      status=0
      # -p lets the parent retain the actual failed worker's exit code.
      wait -n -p finished "${ACCEPTANCE_BUILD_PID[@]}" 2>/dev/null || status=$?
      # wait -n may see only already-reaped jobs; fall back to an explicit wait.
      if [[ -n "${finished:-}" ]]; then
        for logfile in "${!ACCEPTANCE_BUILD_PID[@]}"; do
          if [[ "${ACCEPTANCE_BUILD_PID[$logfile]}" == "$finished" ]]; then
            ACCEPTANCE_BUILD_STATUS["$logfile"]=$status
            unset 'ACCEPTANCE_BUILD_PID[$logfile]'
            break
          fi
        done
        continue
      fi
    fi
    for logfile in "${!ACCEPTANCE_BUILD_PID[@]}"; do
      acceptance_build_wait "$logfile" || true
      break
    done
  done
}

acceptance_build_submit() {
  local logfile="$1"
  shift
  [[ -z "${ACCEPTANCE_BUILD_PID[$logfile]:-}" && -z "${ACCEPTANCE_BUILD_STATUS[$logfile]:-}" ]] || return 2
  acceptance_build_slot
  ACCEPTANCE_BUILD_STARTED["$logfile"]=$SECONDS
  "$@" >"$logfile" 2>&1 &
  ACCEPTANCE_BUILD_PID["$logfile"]=$!
}

acceptance_build_execute() {
  local logfile="$1"
  shift
  if [[ -n "${ACCEPTANCE_BUILD_PID[$logfile]:-}" || -n "${ACCEPTANCE_BUILD_STATUS[$logfile]:-}" ]]; then
    acceptance_build_wait "$logfile"
  else
    # The parent also occupies a slot, but retains function side effects such
    # as Kernel watchpoints, status variables and evidence counters.
    acceptance_build_slot
    ACCEPTANCE_BUILD_STARTED["$logfile"]=$SECONDS
    "$@" >"$logfile" 2>&1
  fi
}

acceptance_build_drain() {
  [[ "$BASHPID" == "$ACCEPTANCE_BUILD_OWNER" ]] || return 0
  local logfile
  for logfile in "${!ACCEPTANCE_BUILD_PID[@]}"; do
    acceptance_build_wait "$logfile" || true
  done
}

acceptance_build_tools() {
  local packer_manifest="$1" packer_bin="$2"
  local meta_dir="$REPO_ROOT/sdk-and-tools/tools/source/gen_contract_meta"
  local packer_target="${packer_bin%/release/rust_bpa_pack}"
  local meta_target="${GEN_CONTRACT_META_BUILD_TARGET_DIR:-$meta_dir/target}"
  local -a offline=()
  [[ "${OFFLINE:-1}" == 1 ]] && offline=(--offline)
  "${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo build --manifest-path "$packer_manifest" --target-dir "$packer_target" --release --locked "${offline[@]}" || return
  python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo build --manifest-path "$meta_dir/Cargo.toml" --target-dir "$meta_target" --locked "${offline[@]}" || return
  [[ -x "$packer_bin" && -x "$meta_target/debug/gen_contract_meta" ]]
}

acceptance_build_configuration() {
  printf 'HOST_BUILD profile=%s fast_host=%s lto=%s codegen_units=%s build_workers=%s cargo_jobs=%s\n' \
    "$PROFILE" "$FAST_HOST_BUILD" \
    "${HOST_CARGO_ENV[1]:-manifest-default}" "${HOST_CARGO_ENV[2]:-manifest-default}" \
    "$ACCEPTANCE_BUILD_JOBS" "${CARGO_BUILD_JOBS:-cargo-default}"
}
