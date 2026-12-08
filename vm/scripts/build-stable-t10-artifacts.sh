#!/usr/bin/env bash
# Stable V1 / Suite 7: isolated source builds or verified artifact-cache reuse.
set -euo pipefail
# Cache/preflight helpers import source-local Python modules. Keep their reads
# from creating __pycache__ in the clean identity checkout; retain the strict
# source-change checks below for real modifications (including untracked files).
export PYTHONDONTWRITEBYTECODE=1
source_root= output_dir= suite_id=
while (($#)); do
  case "$1" in
    --source-root) source_root="$2"; shift 2 ;;
    --output-dir) output_dir="$2"; shift 2 ;;
    --suite-id) suite_id="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$source_root" && -n "$output_dir" && "$suite_id" == 7 ]] || exit 2
source_root=$(realpath "$source_root")
output_dir=$(realpath "$output_dir")
keep_build_worktree="${TXPLANE_KEEP_BUILD_WORKTREE:-0}"
[[ "$keep_build_worktree" =~ ^[01]$ ]] || {
  echo 'TXPLANE_KEEP_BUILD_WORKTREE must be 0 or 1' >&2
  exit 2
}

# The result directory is evidence.  Generated source checkouts and their
# nested Cargo targets are private build state and must never be retained just
# because the selected ELF/BPA outputs are retained.  Keep the two trees
# structurally separate so the final manifest can continue to use stable,
# relative artifact paths.
work_root="$output_dir/.artifact-work"
work_marker="$work_root/.txplane-artifact-worktree-owned"

cleanup_worktree() {
  local resolved_output resolved_work
  [[ "$keep_build_worktree" == 0 && -d "$work_root" && -f "$work_marker" ]] || return 0
  resolved_output="$(realpath "$output_dir")" || return 0
  resolved_work="$(realpath "$work_root")" || return 0
  [[ "$resolved_work" == "$resolved_output/.artifact-work" && ! -L "$work_root" ]] || {
    printf 'Refusing to clean an unexpected artifact worktree: %s\n' "$work_root" >&2
    return 0
  }
  rm -rf -- "$resolved_work" || printf 'warning: unable to remove artifact worktree: %s\n' "$resolved_work" >&2
}

finish() {
  local status=$?
  trap - EXIT
  cleanup_worktree
  if [[ "$keep_build_worktree" == 1 && -d "$work_root" ]]; then
    printf 'ARTIFACT_WORKTREE retained=%s\n' "$work_root"
  fi
  exit "$status"
}
trap finish EXIT

source_changes() {
  python3 -B "$1/experiments/support/runner/workspace_paths.py" --status "$1" --acceptance
}

changes=$(source_changes "$source_root") && [[ -d "$output_dir" && -z "$changes" ]] || {
  echo 'Stable ABI V1 artifact build requires an existing output directory and no uncommitted source changes.' >&2
  exit 1
}
build_jobs="$(python3 -B "$source_root/scripts/configure.py" value --field build.parallelism.build_jobs)"
[[ "$build_jobs" =~ ^[1-9][0-9]*$ ]] || { echo 'TXPLANE_BUILD_JOBS must be positive' >&2; exit 2; }
[[ "${TXPLANE_ARTIFACT_CACHE:-1}" =~ ^[01]$ ]] || { echo 'TXPLANE_ARTIFACT_CACHE must be 0 or 1' >&2; exit 2; }
export TXPLANE_BUILD_JOBS="$build_jobs"
# Bound nested Cargo workers as independent workspaces compile concurrently.
export CARGO_BUILD_JOBS="$build_jobs"
source_commit=$(git -C "$source_root" rev-parse HEAD)
build_root="$work_root/source"
[[ ! -e "$work_root" && ! -e "$output_dir/manifest.json" ]] || {
  echo 'Refusing to reuse an existing artifact build.' >&2; exit 1
}
# Probe/cache lookup uses the clean source snapshot; a HIT needs no checkout.
identity_root="$source_root"

# Target paths are part of the component Makefiles' contracts. Inherited
# workspace-wide overrides would move tools away from their expected locations.
unset CARGO_TARGET_DIR
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 GEN_CONTRACT_META_NO_INSTALL=1
python3 -B "$identity_root/scripts/build_tools/check-build-toolchains.py" --output "$output_dir/toolchains.json"
mapfile -t metadata_tools < <(python3 - "$output_dir/toolchains.json" <<'PY'
import json, sys
metadata = json.load(open(sys.argv[1]))['toolchains']['metadata']
print(metadata['rustc']['path'])
print(metadata['cargo']['path'])
PY
)
[[ ${#metadata_tools[@]} == 2 ]] || exit 1
export GEN_CONTRACT_META_RUSTC="${metadata_tools[0]}" GEN_CONTRACT_META_CARGO="${metadata_tools[1]}"
# Acquire compiler lease before artifact locks, matching the parent T10 gate.
# The clean identity checkout exists even when artifacts can be restored.
source "$identity_root/vm/scripts/build-toolchain-preflight.sh"
REPO_ROOT="$identity_root"
prepare_acceptance_build_cache 7
cache_helper="$source_root/vm/scripts/acceptance-artifact-cache.py"
cache_enabled="${TXPLANE_ARTIFACT_CACHE:-1}"
# External build-input overrides are not part of the isolated Git closure.
# Keep their existing build behavior but never reuse/publish cached artifacts.
# Native tool *_BUILD_TARGET_DIR variables only select compiler cache locations;
# they are already covered by the cache key and must not disable artifact reuse.
for override in SDK_ROOT RUST_BPA_PACK ABI_DEPS_0X1 RUNTIME_OUT \
    TARGET_JSON WORKSPACE_ROOT MODULE_ABI_PREREQS; do
  if [[ -n "${!override:-}" ]]; then
    echo "ARTIFACT_CACHE bypass=external-build-override variable=$override"
    cache_enabled=0
  fi
done
if [[ "$cache_enabled" == 1 ]]; then
  cache_root="${TXPLANE_ARTIFACT_CACHE_DIR:-$source_root/target/acceptance-artifact-cache}"
  mkdir -p "$cache_root"
  cache_root=$(realpath "$cache_root")
  cache_key=$(python3 "$cache_helper" key --source-root "$identity_root" --output-dir "$output_dir")
  exec {cache_lock}>"$cache_root/$cache_key.lock"
  flock "$cache_lock"
  if python3 "$cache_helper" restore --source-root "$identity_root" --output-dir "$output_dir" \
      --entry "$cache_root/$cache_key" --key "$cache_key"; then
    changes=$(source_changes "$source_root") && [[ "$(git -C "$source_root" rev-parse HEAD)" == "$source_commit" && \
       -z "$changes" ]] || { echo 'Source changed during cache restore' >&2; exit 1; }
    echo "ARTIFACT_CACHE status=HIT key=$cache_key"
    exit 0
  else
    restore_rc=$?
    [[ "$restore_rc" == 1 ]] || { echo 'ARTIFACT_CACHE status=CACHE_INVALID; refusing rebuild' >&2; exit "$restore_rc"; }
  fi
  echo "ARTIFACT_CACHE status=MISS key=$cache_key"
else
  echo 'ARTIFACT_CACHE status=DISABLED'
fi

mkdir -p "$work_root" || exit 1
: >"$work_marker"
kernel_target="$work_root/kernel-target"
if [[ -n "${TXPLANE_RUN_SOURCE_ROOT:-}" ]]; then
  [[ "$(realpath "$TXPLANE_RUN_SOURCE_ROOT")" == "$source_root" &&
     "${TXPLANE_RUN_SOURCE_COMMIT:-}" == "$source_commit" ]] || {
    echo 'invalid inherited artifact source snapshot' >&2; exit 2;
  }
  # The parent owns this private checkout for the whole run. T1-T8 already
  # built Fib/TrustGroup here; their normal input/hash gates decide reuse.
  # Always repack/verify and deliver a new manifest and fresh T10 evidence.
  build_root="$source_root"
  echo "ARTIFACT_BUILD source=same-run-snapshot root=$build_root"
elif [[ "${TXPLANE_STRICT_SOURCE:-1}" == 0 && -n "${TXPLANE_T10_DEV_CACHE:-}" ]]; then
  # A separate lock also protects standalone builder invocations.
  mkdir -p "$TXPLANE_T10_DEV_CACHE"
  exec {builder_lock}>"$TXPLANE_T10_DEV_CACHE/builder.lock"
  flock "$builder_lock"
  build_root="$TXPLANE_T10_DEV_CACHE/stable-source"
  python3 -B "$source_root/vm/scripts/prepare-t10-development-source.py" \
    --source-root "$source_root" --destination "$build_root" --checkout-commit "$source_commit"
  if [[ "${TXPLANE_KERNEL_BUILD_CACHE:-1}" == 1 ]]; then
    kernel_target="$build_root/kernel/target"
  fi
else
  git clone --quiet --shared --no-checkout "$source_root" "$build_root"
  git -C "$build_root" checkout --quiet --detach "$source_commit"
fi
acceptance_build_kernel "$build_root" "$kernel_target" "$build_root/kernel/kernel.elf" \
  release-lto capacity-observation "$output_dir/kernel-build-command.txt"
# Fresh, disjoint guest workspaces; only native build-tool compiler outputs are
# shared. Do not run Make -j inside a member: strip/meta have ordering contracts.
build_t10_contract() { make -C "$build_root/contract-examples/txplane_t10_acceptance" all verify-bpa; }
build_fib_contract() { make -C "$build_root/contract-examples/txplane_fib_entry" all verify-bpa; }
build_group_contract() { make -C "$build_root/contract-examples/txplane_trust_group" all verify-bpa; }
build_call_enter_deny_module() {
  make -C "$build_root/sdk-and-tools/security-modules" \
    CARGO="$GEN_CONTRACT_META_CARGO" RUSTC="$GEN_CONTRACT_META_RUSTC" \
    out/decision_guard_deny.elf
}
# One bounded queue for all independent guest workspaces. Each Observe count
# consumes one slot, rather than creating an unbudgeted nested pool.
observe_work="$work_root/observe"
cross_work="$work_root/cross"
build_cross_contract() {
  python3 "$build_root/contract-examples/txplane_t10_acceptance/build-cross.py" --output "$cross_work"
}
build_observe_count() {
  python3 "$build_root/contract-examples/txplane_t10_acceptance/build-observe.py" \
    --output "$observe_work" --counts "$1" --counts-only --jobs 1
}
build_observe_zero() { build_observe_count 0; }
build_observe_one() { build_observe_count 1; }
build_observe_two() { build_observe_count 2; }
build_observe_eight() { build_observe_count 8; }
build_observe_nine() { build_observe_count 9; }
build_observe_twenty() { build_observe_count 20; }
acceptance_build_batch "$output_dir/contract-builds" \
  build_cross_contract build_group_contract build_t10_contract build_fib_contract \
  build_observe_zero build_observe_one build_observe_two build_observe_eight \
  build_observe_nine build_observe_twenty build_call_enter_deny_module || {
  for build_log in "$output_dir/contract-builds/"*.log; do cat "$build_log"; done
  exit 1
}
for build_log in "$output_dir/contract-builds/"*.log; do cat "$build_log"; done
# Assembly and final publication happen only after every producer has joined.
python3 "$build_root/contract-examples/txplane_t10_acceptance/build-observe.py" \
  --output "$observe_work" --assembly-only >"$output_dir/observe-build.log" 2>&1
cp "$output_dir/contract-builds/build_cross_contract.log" "$output_dir/cross-build.log"

# The Makefiles may replace committed output artifacts, but not source or locks.
build_source_changes=$(source_changes "$build_root")
[[ -z "$build_source_changes" ]] || {
  echo "Artifact build changed source/lock inputs: $build_source_changes" >&2; exit 1
}

changes=$(source_changes "$source_root") && [[ "$(git -C "$source_root" rev-parse HEAD)" == "$source_commit" && \
   -z "$changes" ]] || {
  echo 'Source changed while building artifacts.' >&2; exit 1
}
python3 - "$output_dir" "$source_commit" "$build_root" "$observe_work" "$cross_work" <<'PY'
import hashlib, json, pathlib, shutil, sys
output = pathlib.Path(sys.argv[1])
build_root = pathlib.Path(sys.argv[3])
observe_work = pathlib.Path(sys.argv[4])
cross_work = pathlib.Path(sys.argv[5])
paths = {
    'kernel': ('source/kernel/kernel.elf', build_root / 'kernel/kernel.elf'),
    'object_reader': ('source/contract-examples/txplane_t10_acceptance/out/txplane_t10_acceptance.bpa',
                      build_root / 'contract-examples/txplane_t10_acceptance/out/txplane_t10_acceptance.bpa'),
    'object_writer': ('source/contract-examples/txplane_t10_acceptance/out/txplane_t10_acceptance.bpa',
                      build_root / 'contract-examples/txplane_t10_acceptance/out/txplane_t10_acceptance.bpa'),
    'multi_member': ('source/contract-examples/txplane_trust_group/out/txplane_trust_group.bpa',
                     build_root / 'contract-examples/txplane_trust_group/out/txplane_trust_group.bpa'),
    'byte_return': ('source/contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa',
                    build_root / 'contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa'),
    'observe_module': ('observe/observe.elf', observe_work / 'observe.elf'),
    'direct_module': ('observe/direct.elf', observe_work / 'direct.elf'),
    'observe_error_module': ('observe/observe-error.elf', observe_work / 'observe-error.elf'),
    'observe_no_write_module': ('observe/observe-no-write.elf', observe_work / 'observe-no-write.elf'),
    'cross_view': ('cross/cross.bpa', cross_work / 'cross.bpa'),
    'call_enter_deny_module': ('source/sdk-and-tools/security-modules/out/decision_guard_deny.elf',
                               build_root / 'sdk-and-tools/security-modules/out/decision_guard_deny.elf'),
}
paths.update({f'observe_{count}': (f'observe/observe-{count}/out/observe.bpa',
                                   observe_work / f'observe-{count}/out/observe.bpa')
              for count in (0, 1, 2, 8, 9, 20)})
artifacts = []
kernel_release = None
for role, (path, source) in paths.items():
    destination = output / path
    if source.resolve() != destination.resolve():
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    content = destination.read_bytes()
    if not content:
        raise ValueError('empty artifact: ' + path)
    if role == 'kernel' and (b'TXPLANE_ABI_SUITE_7' not in content or any(f'TXPLANE_ABI_SUITE_{n}'.encode() in content for n in range(1, 7))):
        raise ValueError('wrong Kernel suite marker')
    if role == 'kernel':
        markers = {release for release in (1, 2)
                   if f'TXPLANE_KERNEL_RELEASE_{release}'.encode() in content}
        if len(markers) != 1:
            raise ValueError(f'ambiguous/missing Kernel release marker: {markers}')
        kernel_release = markers.pop()
    artifacts.append(dict(role=role, path=path, sha256=hashlib.sha256(content).hexdigest()))
if kernel_release is None:
    raise ValueError('Kernel artifact is missing')
(output / 'manifest.json').write_text(json.dumps(dict(schema=1, suite_id=7,
    kernel_release=kernel_release, source_commit=sys.argv[2], fallback=0,
    artifacts=artifacts), indent=2) + '\n')
PY

if [[ "$cache_enabled" == 1 ]]; then
  # Recompute before publication so toolchain/input changes cannot poison a key.
  final_key=$(python3 "$cache_helper" key --source-root "$identity_root" --output-dir "$output_dir")
  [[ "$final_key" == "$cache_key" ]] || { echo 'Build inputs changed; refusing cache publication' >&2; exit 1; }
  python3 "$cache_helper" publish --source-root "$build_root" --output-dir "$output_dir" \
    --entry "$cache_root/$cache_key" --key "$cache_key"
  echo "ARTIFACT_CACHE status=STORED key=$cache_key"
fi
