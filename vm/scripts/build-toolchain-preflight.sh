# Select the deployable host artifact at build time. The resulting product is
# single-backend; TXPLANE_MEMORY_BACKEND is retained only as orchestration and
# evidence input and cannot switch the built artifact while it is running.
acceptance_memory_features() {
  local base="$1" host_feature="${2:-host-mmu-only}" software_feature="${3:-software-mmu-only}"
  case "${TXPLANE_MEMORY_BACKEND:-software-mmu}" in
    software-mmu) printf '%s%s%s' "$base" "${base:+,}" "$software_feature" ;;
    host-mmu) printf '%s%s%s' "$base" "${base:+,}" "$host_feature" ;;
    *) printf 'invalid TXPLANE_MEMORY_BACKEND\n' >&2; return 2 ;;
  esac
}

# Shared by Foundation, T6-T8 and T10.
# Build each Kernel configuration once in a full acceptance run. The parent
# creates a NEW store per run: this is delivery of this run's source build,
# never reuse of an earlier run's artifacts or results. Standalone scopes build
# normally. A configured but corrupt store fails closed instead of rebuilding.
acceptance_build_kernel() (
  local source_root="$1" target="$2" output="$3" profile="$4" features="$5" command_file="$6"
  local identity key entry store="${TXPLANE_RUN_KERNEL_STORE:-}" lease
  [[ "$profile" == release-lto ]] || { echo 'noncanonical acceptance Kernel profile' >&2; return 2; }
  case "$features" in
    ''|kernel-release-v2|security-evidence|kernel-release-v2,security-evidence|capacity-observation|security-evidence,capacity-observation|kernel-release-v2,security-evidence,capacity-observation) ;;
    *) echo 'unknown acceptance Kernel features' >&2; return 2 ;;
  esac
  identity="$(
    git -C "$source_root" rev-parse HEAD || exit
    python3 -B "$source_root/scripts/configure.py" check || exit
    printf 'suite=7\nprofile=%s\nfeatures=%s\nstrip=none\n' "$profile" "$features"
    printf 'RUSTFLAGS=%s\nCARGO_ENCODED_RUSTFLAGS=%s\n' "${RUSTFLAGS:-}" "${CARGO_ENCODED_RUSTFLAGS:-}"
    make --no-print-directory -s -C "$source_root/kernel" check-toolchain || exit
  )" || return
  key="$(printf '%s\n' "$identity" | sha256sum | cut -d' ' -f1)" || return
  mkdir -p "$(dirname "$output")" "$(dirname "$command_file")" || return
  if [[ -n "$store" ]]; then
    [[ -d "$store" && ! -L "$store" ]] || { echo 'invalid per-run Kernel store' >&2; return 1; }
    exec {lease}>"$store/$key.lock" || return
    flock "$lease" || return
    entry="$store/$key"
    if [[ -e "$entry" ]]; then
      [[ "$(cat "$entry/identity.txt")" == "$identity" &&
         "$(cd "$entry" && sha256sum kernel.elf identity.txt build-command.txt)" == "$(cat "$entry/SHA256SUMS")" ]] &&
        (cd "$entry" && sha256sum --strict -c SHA256SUMS) || return 1
      cp "$entry/kernel.elf" "$output" && cp "$entry/build-command.txt" "$command_file" || return
      cmp -s "$entry/kernel.elf" "$output" || return
      printf 'KERNEL_BUILD action=deliver suite=7 key=%s origin=%s output=%s\n' "$key" "$entry" "$output"
      return 0
    fi
  fi
  local -a command=(make -C "$source_root/kernel" CARGO_TARGET_DIR="$target"
    KERNEL_ELF="$output" ABI_SUITE=7 PROFILE="$profile" FEATURES="$features" STRIP= all check-layout)
  printf '%q ' "${command[@]}" >"$command_file"
  printf '\n' >>"$command_file"
  "${command[@]}" || return
  [[ -s "$output" ]] || return 1
  if [[ -n "$store" ]]; then
    # Publication happens only after the build and all Kernel gates succeeded.
    local staging
    staging="$(mktemp -d "$store/build-XXXXXX")" || return
    cp "$output" "$staging/kernel.elf" && cp "$command_file" "$staging/build-command.txt" || return
    printf '%s\n' "$identity" >"$staging/identity.txt"
    (cd "$staging" && sha256sum kernel.elf identity.txt build-command.txt >SHA256SUMS) || return
    mv "$staging" "$entry" || return
  fi
  printf 'KERNEL_BUILD action=build suite=7 key=%s output=%s\n' "$key" "$output"
)

# Reuse compiler outputs, never test results, manifests or guest out/ files.
# Cargo still checks inputs on every invocation. Suite/toolchain/flags separate
# incompatible builds; Cargo itself fingerprints features and build profiles.
prepare_acceptance_build_cache() {
  local suite="$1" key root lock_path inherited_fd
  case "${TXPLANE_ACCEPTANCE_BUILD_CACHE:-1}" in
    0) return 0 ;;
    1) ;;
    *) printf 'TXPLANE_ACCEPTANCE_BUILD_CACHE must be 0 or 1\n' >&2; return 2 ;;
  esac
  root="$(realpath -m -- "${TXPLANE_ACCEPTANCE_CACHE_ROOT:-$REPO_ROOT/target/acceptance-build-cache}")" || return
  mkdir -p "$root" || return
  lock_path="$root/compiler.lock"
  inherited_fd="${TXPLANE_ACCEPTANCE_CACHE_FD:-}"
  # ponytail: one run owns this cache through execution, not just compilation.
  # Cargo drops its own lock before Make copies/executes tools. Independent runs
  # can use different cache roots; nested gates inherit this live lease.
  if [[ ! "$inherited_fd" =~ ^[0-9]+$ ]] ||
     [[ "$(readlink "/proc/$$/fd/$inherited_fd" 2>/dev/null)" != "$lock_path" ]]; then
    exec {TXPLANE_ACCEPTANCE_CACHE_FD}>"$lock_path" || return
    printf 'BUILD_CACHE waiting for compiler lease: %s\n' "$root"
    flock "$TXPLANE_ACCEPTANCE_CACHE_FD" || return
  fi
  key="$(
    export RUSTUP_AUTO_INSTALL=0
    cd "$REPO_ROOT" || exit
    rustc -vV || exit
    cargo -V || exit
    sha256sum rust-toolchain.toml scripts/build-toolchains.json || exit
    printf '%s\n' "${RUSTFLAGS:-}" "${CARGO_ENCODED_RUSTFLAGS:-}" "${RUSTDOCFLAGS:-}"
  )" || return
  key="$(printf '%s' "$key" | sha256sum | cut -d' ' -f1)" || return
  export TXPLANE_ACCEPTANCE_CACHE_ROOT="$root" TXPLANE_ACCEPTANCE_CACHE_FD
  export TXPLANE_ACCEPTANCE_HOST_TARGET="$root/$key/suite-$suite/host"
  export TXPLANE_ACCEPTANCE_VM_TARGET="$root/$key/suite-$suite/vm-tests"
  export RUST_BPA_PACK_BUILD_TARGET_DIR="$root/$key/tools/packer"
  export GEN_CONTRACT_META_BUILD_TARGET_DIR="$root/$key/tools/metadata"
  printf 'BUILD_CACHE suite=%s host=%s tools=%s/%s/tools checks=unchanged\n' \
    "$suite" "$TXPLANE_ACCEPTANCE_HOST_TARGET" "$root" "$key"
}

# Keep result labels explicit even when only the last lines are forwarded.
acceptance_banner() {
  local scope="$1" status="$2" seconds="$3"
  printf '\n============================================================\n'
  printf '  %s : %s (%ss)\n' "$scope" "$status" "$seconds"
  printf '============================================================\n'
}

# Only independent build functions belong here: separate guest target/out trees,
# read-only shared SDK inputs. Join every child before running any real probe.
# Logs/status are fresh per invocation, never a persistent acceptance cache.
acceptance_build_batch() (
  local field=build.parallelism.build_jobs
  if [[ "${1:-}" == --components ]]; then field=build.parallelism.component_jobs; shift; fi
  local directory="$1" job failed=0 jobs cargo_jobs config_root
  config_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  jobs="$(python3 -B "$config_root/scripts/configure.py" value --field "$field")" || return
  cargo_jobs="$(python3 -B "$config_root/scripts/configure.py" value --field build.parallelism.build_jobs)" || return
  shift
  [[ "$jobs" =~ ^[1-4]$ ]] || {
    printf 'TXPLANE_ACCEPTANCE_BUILD_JOBS must be 1 through 4\n' >&2; return 2;
  }
  local -A seen=()
  for job in "$@"; do
    [[ "$job" =~ ^[a-z][a-z0-9_]*$ && -z "${seen[$job]:-}" ]] &&
      declare -F "$job" >/dev/null || return 2
    seen[$job]=1
  done
  mkdir "$directory" || return
  # Fill a slot as soon as any task finishes; slow tasks no longer hold up a wave.
  local -a saved_host_env=("${HOST_CARGO_ENV[@]}")
  source "$(dirname "${BASH_SOURCE[0]}")/acceptance-build-jobs.sh"
  HOST_CARGO_ENV=("${saved_host_env[@]}")
  ACCEPTANCE_BUILD_JOBS="$jobs"
  local -a inventory=("$@")
  batch_worker() {
    local name="$1" started=$SECONDS rc=0
    export CARGO_BUILD_JOBS="$cargo_jobs"
    mkdir -p "$directory/$name.tmp" || return
    export TMPDIR="$(cd "$directory/$name.tmp" && pwd)"
    "$name" || rc=$?
    printf 'BUILD_TIMING task=%s seconds=%s exit=%s\n' "$name" "$((SECONDS-started))" "$rc"
    printf '%s\n' "$rc" >"$directory/$name.status"
    return "$rc"
  }
  trap 'acceptance_build_drain; exit 130' INT TERM
  for job in "${inventory[@]}"; do
    acceptance_build_submit "$directory/$job.log" batch_worker "$job" || failed=1
  done
  for job in "${inventory[@]}"; do
    acceptance_build_execute "$directory/$job.log" false || failed=1
  done
  acceptance_build_drain
  return "$failed"
)

acceptance_build_result() {
  local directory="$1" job="$2" rc
  cat "$directory/$job.log" || return
  read -r rc <"$directory/$job.status" || return
  [[ "$rc" =~ ^(0|[1-9][0-9]{0,2})$ && "$rc" -le 255 ]] || return 2
  return "$rc"
}

# Cache only Cargo intermediates in development; every invocation still builds,
# checks and copies its own ELF. Strict acceptance always uses fresh targets.
configure_kernel_build_cache() {
  KERNEL_BUILD_CACHE="${TXPLANE_KERNEL_BUILD_CACHE:-$((1 - STRICT_SOURCE))}"
  if [[ "$KERNEL_BUILD_CACHE" != 0 && "$KERNEL_BUILD_CACHE" != 1 ]]; then
    printf 'TXPLANE_KERNEL_BUILD_CACHE must be 0 or 1\n' >&2
    return 2
  fi
  if [[ "$STRICT_SOURCE" == 1 && "$KERNEL_BUILD_CACHE" == 1 ]]; then
    printf 'TXPLANE_KERNEL_BUILD_CACHE=1 requires TXPLANE_STRICT_SOURCE=0\n' >&2
    return 2
  fi
}

# Call after creating this run's evidence directory.
check_build_toolchains() {
  local configuration_exports
  configuration_exports="$(python3 -B "$REPO_ROOT/scripts/txplane-build.py" \
    --recipe "$(case "${TXPLANE_MEMORY_BACKEND:-software-mmu}" in host-mmu) echo host ;; *) echo software ;; esac)" env)" || {
      record_infra 'configuration preparation failed before build toolchain preflight'
      return 1
    }
  eval "$configuration_exports"
  # rustc and shell heredocs must use this run's filesystem, not a small /tmp.
  # This also covers direct Foundation/T6-T8 invocations outside the T10 gate.
  mkdir -p "$TARGET_DIR/tmp" || {
    record_infra "cannot create build temporary directory: $TARGET_DIR/tmp"
    return 1
  }
  export TMPDIR="$TARGET_DIR/tmp"
  local -a args=() paths=()
  local prefix=build-toolchains
  if [[ "$LIST_ONLY" == 1 ]]; then
    args+=(--host-only)
    prefix=list-build-toolchains
  else
    # Foundation reuses a directory: do not leave an older PASS on early failure.
    : >"$TARGET_DIR/build-toolchains-final.json"
    : >"$TARGET_DIR/build-toolchain-evidence.json"
  fi
  BUILD_TOOLCHAINS_REPORT="$TARGET_DIR/$prefix.json"
  export RUSTUP_AUTO_INSTALL=0
  python3 -B "$REPO_ROOT/scripts/build_tools/check-build-toolchains.py" "${args[@]}" \
    --output "$BUILD_TOOLCHAINS_REPORT" >"$TARGET_DIR/$prefix.log" 2>&1 || {
      cat "$TARGET_DIR/$prefix.log"
      record_infra "build toolchain preflight failed; see $TARGET_DIR/$prefix.log"
      return 1
    }
  if [[ "$LIST_ONLY" == 0 ]]; then
    mapfile -t paths < <(python3 - "$BUILD_TOOLCHAINS_REPORT" <<'PY'
import json, sys
record = json.load(open(sys.argv[1]))["toolchains"]["metadata"]
print(record["rustc"]["path"])
print(record["cargo"]["path"])
PY
    )
    [[ ${#paths[@]} == 2 && -x "${paths[0]}" && -x "${paths[1]}" ]] || {
      record_infra "cannot resolve checked metadata compiler/Cargo"
      return 1
    }
    export GEN_CONTRACT_META_RUSTC="${paths[0]}" GEN_CONTRACT_META_CARGO="${paths[1]}"
    export GEN_CONTRACT_META_NO_INSTALL=1
  fi
  log "  PASS  build toolchain preflight ($BUILD_TOOLCHAINS_REPORT)"
}

verify_build_toolchains_stable() {
  : >"$TARGET_DIR/build-toolchain-evidence.json"
  python3 -B "$REPO_ROOT/scripts/build_tools/check-build-toolchains.py" \
    --output "$TARGET_DIR/build-toolchains-final.json" >"$TARGET_DIR/build-toolchains-final.log" 2>&1 && \
    cmp -s "$BUILD_TOOLCHAINS_REPORT" "$TARGET_DIR/build-toolchains-final.json" || {
      record_infra "build toolchain or build inputs changed during acceptance; see $TARGET_DIR/build-toolchains-final.log"
      return 1
    }
  # Foundation's artifact manifest is a closed schema. Bind the unchanged
  # manifest to toolchain evidence in a sidecar instead of adding wire fields.
  python3 - "$BUILD_TOOLCHAINS_REPORT" "$TARGET_DIR/build-toolchains-final.json" "$MANIFEST" \
    >"$TARGET_DIR/build-toolchain-evidence.json" <<'PY'
import hashlib, json, pathlib, sys
def item(value):
    path = pathlib.Path(value)
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
print(json.dumps({"schema": 1, "scope": "build-provenance", "status": "PASS",
                  "initial": item(sys.argv[1]), "final": item(sys.argv[2]),
                  "artifact_manifest": item(sys.argv[3])}, indent=2))
PY
  if [[ $? != 0 ]]; then
    record_infra "cannot bind artifact manifest to build toolchain evidence"
    return 1
  fi
}

# Formal measurement and verification must compile at the same source-copy
# path even when the per-run delivery store is disabled. Outputs stay separate.
acceptance_build_workspace_kernel() {
  local root="$1" output="$2" features="$3" command_file="$4"
  acceptance_build_kernel "$root" "$root/target/acceptance-kernel" \
    "$output" release-lto "$features" "$command_file"
}

# Makefile entry point; the function above is also used directly by Bash gates.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  [[ ( $# == 2 || ( $# == 4 && "$3" == --features ) ) && "$1" == --kernel ]] || exit 2
  root="$(realpath "$2")" || exit 2
  acceptance_build_workspace_kernel "$root" "$root/kernel/kernel.elf" "${4:-}" "$root/target/kernel-build-command.txt"
fi
