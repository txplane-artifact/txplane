#!/usr/bin/env bash
# T1-T5 real contract -> kernel -> VM -> chain -> VM -> kernel -> contract acceptance.
#
# The script always reports method and scenario counts. Product failures remain ordinary
# red tests; build/list/coverage failures are reported separately as infrastructure
# failures. No old kernel, synthetic ELF, fixture VM, ignored test, or missing-artifact
# early return is accepted.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT" || exit 2
source "$REPO_ROOT/vm/scripts/build-toolchain-preflight.sh"
source "$REPO_ROOT/vm/scripts/acceptance-build-jobs.sh"
META_GENERATOR_BIN="$REPO_ROOT/sdk-and-tools/tools/source/gen_contract_meta/target/debug/gen_contract_meta"
# A parent acceptance run may provide a private evidence root.  Keep that
# evidence outside its disposable source checkout so a completed run never has
# to retain every local Cargo/contract target merely to retain its report.
TARGET_DIR="${TXPLANE_FOUNDATION_RESULTS:-$REPO_ROOT/target/foundation-e2e}"
MANIFEST="$TARGET_DIR/artifact-manifest.json"
MANIFEST_TMP="$TARGET_DIR/artifact-manifest.json.tmp"
BUILD_ERRORS_FILE="$TARGET_DIR/build-errors.txt"
TEST_OUTPUT_LOG="$TARGET_DIR/test-output.log"
PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$REPO_ROOT/scripts/configure.py" value --field build.host_profile)}" || exit 2
OFFLINE="${OFFLINE:-1}"
STRICT_SOURCE="${TXPLANE_STRICT_SOURCE:-1}"
LIST_ONLY=0
[[ "${1:-}" == "--list" ]] && LIST_ONLY=1

if [[ "$STRICT_SOURCE" != 0 && "$STRICT_SOURCE" != 1 ]]; then
  printf 'TXPLANE_STRICT_SOURCE must be 0 or 1\n' >&2
  exit 2
fi
configure_kernel_build_cache || exit 2
configure_acceptance_build_jobs || exit 2
trap acceptance_build_drain EXIT

KERNEL_DIR="$REPO_ROOT/kernel"
KERNEL_ELF="$TARGET_DIR/kernel-stable-v1.elf"
KERNEL_CARGO_TARGET="$TARGET_DIR/kernel-build-v1"
# Same Suite4 V1 inputs as the umbrella's development asset synchronization.
[[ "$KERNEL_BUILD_CACHE" == 1 ]] && KERNEL_CARGO_TARGET="$KERNEL_DIR/target"
KERNEL_BUILD_COMMAND="$TARGET_DIR/kernel-build-v1.command.txt"
DEFAULT_CONTRACT_DIR="$REPO_ROOT/contract-examples/txplane_foundation_acceptance"
CONTRACT_DIR="${TXPLANE_FOUNDATION_CONTRACT_DIR:-$DEFAULT_CONTRACT_DIR}"
PACKAGE_NAME="${TXPLANE_FOUNDATION_PACKAGE_NAME:-$(basename "$CONTRACT_DIR")}"
BPA_PATH="${TXPLANE_FOUNDATION_BPA:-$CONTRACT_DIR/out/$PACKAGE_NAME.bpa}"
POLICY_PATH="${TXPLANE_FOUNDATION_POLICY:-$CONTRACT_DIR/deployment-profile-fixture.toml}"
# The real-guest simulation gate reads the terminal CAP1 snapshot. This is an
# acceptance artifact; ordinary make/quick-perf keeps the production feature set.
KERNEL_FEATURES="${TXPLANE_FOUNDATION_KERNEL_FEATURES:-capacity-observation}"

ROOT_MEMBER="${TXPLANE_FOUNDATION_ROOT_MEMBER:-root_a}"
WORKER_MEMBER="${TXPLANE_FOUNDATION_WORKER_MEMBER:-worker_b}"
ROOT_ELF="${TXPLANE_FOUNDATION_ROOT_ELF:-$CONTRACT_DIR/modules/$ROOT_MEMBER/out/$ROOT_MEMBER.so}"
ROOT_ABI="${TXPLANE_FOUNDATION_ROOT_ABI:-$CONTRACT_DIR/modules/$ROOT_MEMBER/out/package.abi}"
ROOT_LAYOUT="${TXPLANE_FOUNDATION_ROOT_LAYOUT:-$CONTRACT_DIR/modules/$ROOT_MEMBER/out/${ROOT_MEMBER}_struct_layouts.yaml}"
WORKER_ELF="${TXPLANE_FOUNDATION_WORKER_ELF:-$CONTRACT_DIR/modules/$WORKER_MEMBER/out/$WORKER_MEMBER.so}"
WORKER_ABI="${TXPLANE_FOUNDATION_WORKER_ABI:-$CONTRACT_DIR/modules/$WORKER_MEMBER/out/package.abi}"
WORKER_LAYOUT="${TXPLANE_FOUNDATION_WORKER_LAYOUT:-$CONTRACT_DIR/modules/$WORKER_MEMBER/out/${WORKER_MEMBER}_struct_layouts.yaml}"

EXPECTED_METHODS=(
  foundation_gate_artifacts_match_frozen_profile
  foundation_gate_bpa_metadata_drives_chain_deployment
  foundation_real_root_service_round_trip_commits
  foundation_real_cross_domain_grant_round_trip_matrix
  foundation_real_nested_reentry_affinity_round_trip
  foundation_real_object_lifecycle_and_authority_round_trip
  foundation_real_terminal_failure_matrix_is_atomic
  foundation_real_candidate_publication_failure_is_atomic
  foundation_real_commit_conflict_retries_once_without_double_charge
  foundation_real_replay_reclaim_and_residency_are_deterministic
)

EXPECTED_GATES=(
  ArtifactsMatchFrozenProfile
  BpaMetadataDrivesChainDeployment
)

EXPECTED_ROWS=(
  RootSuccess
  ReadOnly
  ReadWriteNoStore
  ReadWriteOneStore
  A1_B1_A2
  CreateTransferLookupUpdate
  TransferImportedDelete
  ChildPanic
  ChildCrossSlotJalr
  ChildPrivilegedHcall
  ExactOutOfGas
  MemoryBeforePublish
  ContextBeforeInstall
  CommitConflictThenRetry
  InTransactionResidentVsEvicted
  CrossTransactionScrubAndReadonlyCache
)

declare -A EXPECTED_GATE_METHOD=(
  [ArtifactsMatchFrozenProfile]=foundation_gate_artifacts_match_frozen_profile
  [BpaMetadataDrivesChainDeployment]=foundation_gate_bpa_metadata_drives_chain_deployment
)

declare -A EXPECTED_ROW_METHOD=(
  [RootSuccess]=foundation_real_root_service_round_trip_commits
  [ReadOnly]=foundation_real_cross_domain_grant_round_trip_matrix
  [ReadWriteNoStore]=foundation_real_cross_domain_grant_round_trip_matrix
  [ReadWriteOneStore]=foundation_real_cross_domain_grant_round_trip_matrix
  [A1_B1_A2]=foundation_real_nested_reentry_affinity_round_trip
  [CreateTransferLookupUpdate]=foundation_real_object_lifecycle_and_authority_round_trip
  [TransferImportedDelete]=foundation_real_object_lifecycle_and_authority_round_trip
  [ChildPanic]=foundation_real_terminal_failure_matrix_is_atomic
  [ChildCrossSlotJalr]=foundation_real_terminal_failure_matrix_is_atomic
  [ChildPrivilegedHcall]=foundation_real_terminal_failure_matrix_is_atomic
  [ExactOutOfGas]=foundation_real_terminal_failure_matrix_is_atomic
  [MemoryBeforePublish]=foundation_real_candidate_publication_failure_is_atomic
  [ContextBeforeInstall]=foundation_real_candidate_publication_failure_is_atomic
  [CommitConflictThenRetry]=foundation_real_commit_conflict_retries_once_without_double_charge
  [InTransactionResidentVsEvicted]=foundation_real_replay_reclaim_and_residency_are_deterministic
  [CrossTransactionScrubAndReadonlyCache]=foundation_real_replay_reclaim_and_residency_are_deterministic
)

METHOD_TOTAL=0
METHOD_PASS=0
METHOD_FAIL=0
METHOD_IGNORED=0
GATE_RUN=0
GATE_PASS=0
GATE_FAIL=0
GATE_MISSING=0
GATE_DUPLICATE=0
SCENARIO_REPORTED=0
SCENARIO_PASS=0
SCENARIO_FAIL=0
SCENARIO_MISSING=0
SCENARIO_DUPLICATE=0
INFRA_FAIL=0
LIST_MISMATCH=0
KERNEL_STATUS="NOT_RUN"
CONTRACT_STATUS="NOT_RUN"
MANIFEST_STATUS="NOT_RUN"
SOURCE_COMMIT_AT_START=""
SOURCE_DIRTY_AT_START=0
PACKER_BUILD_OK=0
BUILD_FALLBACK_COUNT=0
RUNTIME_FALLBACK="unknown"
RUNTIME_FALLBACK_SOURCE="unavailable"
FLOW_STARTED="unknown"
FLOW_REACHED_CHAIN="unknown"
FLOW_METRIC_SOURCE="unavailable"
FAILED_METHODS=()
INFRA_REASONS=()
DISCOVERED_METHODS=()

log() { printf '%s\n' "$*"; }

record_infra() {
  local reason="$1"
  INFRA_FAIL=$((INFRA_FAIL + 1))
  INFRA_REASONS+=("$reason")
  printf '%s\n' "$reason" >>"$BUILD_ERRORS_FILE"
  log "  INFRA FAIL  $reason"
}

prepare_fresh_run_files() {
  mkdir -p "$TARGET_DIR"
  if [[ $LIST_ONLY -eq 1 ]]; then
    BUILD_ERRORS_FILE="$TARGET_DIR/list-errors.txt"
    : >"$BUILD_ERRORS_FILE"
    return
  fi
  if [[ "$KERNEL_BUILD_CACHE" == 0 && -e "$KERNEL_CARGO_TARGET" ]]; then
    cargo clean --manifest-path "$KERNEL_DIR/Cargo.toml" \
      --target-dir "$KERNEL_CARGO_TARGET" >/dev/null 2>&1 || {
      record_infra "failed to clean the prior Foundation Kernel target directory"
      return
    }
  fi
  rm -f -- "$KERNEL_ELF"
  # Truncation is intentional: a failed manifest/test invocation must never leave a
  # previous run's valid-looking evidence available at the canonical paths.
  : >"$BUILD_ERRORS_FILE"
  : >"$MANIFEST"
  : >"$MANIFEST_TMP"
  : >"$TEST_OUTPUT_LOG"
  : >"$TARGET_DIR/kernel-build.log"
  : >"$KERNEL_BUILD_COMMAND"
  : >"$TARGET_DIR/bpa-packer-build.log"
  : >"$TARGET_DIR/contract-build.log"
  MANIFEST_STATUS="EMPTY"
}

capture_source_provenance() {
  # Capture source identity before any build starts. The current Kernel ELF is
  # emitted only below target/, so Kernel compilation cannot mutate this
  # provenance snapshot.
  SOURCE_COMMIT_AT_START="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)"
  SOURCE_DIRTY_AT_START=0
  local source_changes
  if ! source_changes="$(python3 -B "$REPO_ROOT/experiments/support/runner/workspace_paths.py" --status "$REPO_ROOT" --acceptance)" || [[ -n "$source_changes" ]]; then
    SOURCE_DIRTY_AT_START=1
  fi
}

canonical_path() {
  realpath -m -- "$1"
}

record_fixture_path_mismatch() {
  local label="$1" actual="$2" expected="$3"
  if [[ "$(canonical_path "$actual")" != "$(canonical_path "$expected")" ]]; then
    BUILD_FALLBACK_COUNT=$((BUILD_FALLBACK_COUNT + 1))
    record_infra "strict fixture provenance rejected $label override: actual=$actual expected=$expected"
  fi
}

validate_fixture_provenance() {
  local expected_package="txplane_foundation_acceptance"
  local expected_root="root_a"
  local expected_worker="worker_b"

  record_fixture_path_mismatch "contract directory" "$CONTRACT_DIR" "$DEFAULT_CONTRACT_DIR"
  if [[ "$PACKAGE_NAME" != "$expected_package" ]]; then
    BUILD_FALLBACK_COUNT=$((BUILD_FALLBACK_COUNT + 1))
    record_infra "strict fixture provenance rejected package name $PACKAGE_NAME; expected $expected_package"
  fi
  if [[ "$ROOT_MEMBER" != "$expected_root" ]]; then
    BUILD_FALLBACK_COUNT=$((BUILD_FALLBACK_COUNT + 1))
    record_infra "strict fixture provenance rejected root member $ROOT_MEMBER; expected $expected_root"
  fi
  if [[ "$WORKER_MEMBER" != "$expected_worker" ]]; then
    BUILD_FALLBACK_COUNT=$((BUILD_FALLBACK_COUNT + 1))
    record_infra "strict fixture provenance rejected worker member $WORKER_MEMBER; expected $expected_worker"
  fi

  record_fixture_path_mismatch \
    "BPA" "$BPA_PATH" "$DEFAULT_CONTRACT_DIR/out/$expected_package.bpa"
  record_fixture_path_mismatch \
    "deployment profile fixture" "$POLICY_PATH" "$DEFAULT_CONTRACT_DIR/deployment-profile-fixture.toml"
  record_fixture_path_mismatch \
    "root ELF" "$ROOT_ELF" "$DEFAULT_CONTRACT_DIR/modules/root_a/out/root_a.so"
  record_fixture_path_mismatch \
    "root ABI" "$ROOT_ABI" "$DEFAULT_CONTRACT_DIR/modules/root_a/out/package.abi"
  record_fixture_path_mismatch \
    "root layout" "$ROOT_LAYOUT" "$DEFAULT_CONTRACT_DIR/modules/root_a/out/root_a_struct_layouts.yaml"
  record_fixture_path_mismatch \
    "worker ELF" "$WORKER_ELF" "$DEFAULT_CONTRACT_DIR/modules/worker_b/out/worker_b.so"
  record_fixture_path_mismatch \
    "worker ABI" "$WORKER_ABI" "$DEFAULT_CONTRACT_DIR/modules/worker_b/out/package.abi"
  record_fixture_path_mismatch \
    "worker layout" "$WORKER_LAYOUT" "$DEFAULT_CONTRACT_DIR/modules/worker_b/out/worker_b_struct_layouts.yaml"

  if [[ -d "$DEFAULT_CONTRACT_DIR" ]]; then
    local fixture_rel="contract-examples/txplane_foundation_acceptance"
    if [[ -z "$(git -C "$REPO_ROOT" ls-files -- "$fixture_rel")" ]]; then
      BUILD_FALLBACK_COUNT=$((BUILD_FALLBACK_COUNT + 1))
      record_infra "default acceptance fixture is not tracked by git: $DEFAULT_CONTRACT_DIR"
    fi
  fi
}

profile_args() {
  CARGO_PROFILE_ARGS=()
  [[ "$PROFILE" == "release" ]] && CARGO_PROFILE_ARGS+=(--release)
}

cargo_base() {
  profile_args
  CARGO_BASE=(
    "${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test
    --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}"
    --locked
    -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)"
    --test txplane_foundation_e2e
    "${CARGO_PROFILE_ARGS[@]}"
  )
  [[ "$OFFLINE" == "1" ]] && CARGO_BASE+=(--offline)
}

list_methods() {
  cargo_base
  local output status=0
  output="$(
    cd "$REPO_ROOT" &&
      CARGO_TERM_COLOR=never LC_ALL=C "${CARGO_BASE[@]}" -- --list --format terse 2>"$TARGET_DIR/list-methods.stderr"
  )" || status=$?
  printf '%s\n' "$output"
  if [[ $status -ne 0 ]]; then
    record_infra "foundation target --list/compile failed (cargo exit=$status); see $TARGET_DIR/list-methods.stderr"
    return
  fi

  mapfile -t DISCOVERED_METHODS < <(
    printf '%s\n' "$output" | awk '/: test$/ { sub(/: test$/, ""); print }'
  )
  METHOD_TOTAL=${#DISCOVERED_METHODS[@]}
  local expected found actual
  for expected in "${EXPECTED_METHODS[@]}"; do
    found=0
    for actual in "${DISCOVERED_METHODS[@]}"; do
      [[ "$actual" == "$expected" ]] && found=$((found + 1))
    done
    if [[ $found -ne 1 ]]; then
      LIST_MISMATCH=$((LIST_MISMATCH + 1))
      record_infra "required method $expected appears $found times"
    fi
  done
  for actual in "${DISCOVERED_METHODS[@]}"; do
    found=0
    for expected in "${EXPECTED_METHODS[@]}"; do
      [[ "$actual" == "$expected" ]] && found=1
    done
    if [[ $found -eq 0 ]]; then
      LIST_MISMATCH=$((LIST_MISMATCH + 1))
      record_infra "unexpected foundation method: $actual"
    fi
  done
  if [[ $METHOD_TOTAL -ne ${#EXPECTED_METHODS[@]} ]]; then
    LIST_MISMATCH=$((LIST_MISMATCH + 1))
    record_infra "discovered method count $METHOD_TOTAL != design count ${#EXPECTED_METHODS[@]}"
  fi
  if ! CARGO_TERM_COLOR=never LC_ALL=C "${CARGO_BASE[@]}" -- --list --format terse --ignored \
      >"$TARGET_DIR/list-ignored.log" 2>"$TARGET_DIR/list-ignored.stderr"; then
    record_infra "cannot list ignored foundation methods; see $TARGET_DIR/list-ignored.stderr"
  elif grep -q ': test$' "$TARGET_DIR/list-ignored.log"; then
    record_infra "ignored foundation methods: $(sed -n 's/: test$//p' "$TARGET_DIR/list-ignored.log" | paste -sd,)"
  fi
}

run_logged() {
  local title="$1" logfile="$2"
  shift 2
  log ""
  log "── $title"
  local started=$SECONDS
  acceptance_build_execute "$logfile" "$@"
  local status=$?
  started="${ACCEPTANCE_BUILD_STARTED[$logfile]:-$started}"
  log "  BUILD_TIMING seconds=$((SECONDS - started)) exit=$status log=$logfile"
  if [[ $status -eq 0 ]]; then
    log "  PASS"
  else
    log "  FAIL (exit=$status)"
    tail -n 40 "$logfile" | sed 's/^/    | /'
  fi
  return "$status"
}

sha_or_empty() {
  local path="$1"
  if [[ -f "$path" ]]; then
    sha256sum "$path" | awk '{print $1}'
  else
    printf ''
  fi
}

prepare_artifacts() {
  validate_fixture_provenance

  # PROFILE selects host tests; the guest always uses its canonical kernel profile.
  if run_logged \
    "Build or verify this run's Stable V1 Kernel" \
    "$TARGET_DIR/kernel-build.log" \
    acceptance_build_kernel "$REPO_ROOT" "$KERNEL_CARGO_TARGET" "$KERNEL_ELF" \
      release-lto "$KERNEL_FEATURES" "$KERNEL_BUILD_COMMAND"; then
    if [[ -f "$KERNEL_ELF" ]]; then
      KERNEL_STATUS="PASS"
    else
      KERNEL_STATUS="FAIL"
      record_infra "kernel build returned 0 but $KERNEL_ELF is missing"
    fi
  else
    KERNEL_STATUS="FAIL"
    record_infra "kernel source build failed; see $TARGET_DIR/kernel-build.log"
  fi

  local contract_source_present=1
  if [[ ! -d "$CONTRACT_DIR" ]]; then
    contract_source_present=0
    record_infra "required acceptance contract source is missing: $CONTRACT_DIR"
  fi

  local packer_manifest="$REPO_ROOT/sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml"
  local packer_target="${RUST_BPA_PACK_BUILD_TARGET_DIR:-$REPO_ROOT/sdk-and-tools/tools/source/rust_bpa_pack/target}"
  local packer_bin="$packer_target/release/rust_bpa_pack"
  if run_logged \
    "Build BPA packer used by contract build" \
    "$TARGET_DIR/bpa-packer-build.log" \
    acceptance_build_tools "$packer_manifest" "$packer_bin"; then
    if [[ ! -x "$packer_bin" ]]; then
      record_infra "rust_bpa_pack build returned 0 but binary is missing: $packer_bin"
    else
      PACKER_BUILD_OK=1
    fi
  else
    record_infra "rust_bpa_pack build failed; see $TARGET_DIR/bpa-packer-build.log"
  fi

  if [[ $contract_source_present -eq 1 && $PACKER_BUILD_OK -eq 1 ]]; then
    if run_logged \
      "Build and verify real multi-member contract BPA" \
      "$TARGET_DIR/contract-build.log" \
      env "PATH=$(dirname "$packer_bin"):$PATH" \
        make -C "$CONTRACT_DIR" RUST_BPA_PACK="$packer_bin" \
          GEN_CONTRACT_META="$META_GENERATOR_BIN" all verify-bpa; then
      if [[ -f "$BPA_PATH" ]]; then
        CONTRACT_STATUS="PASS"
      else
        CONTRACT_STATUS="FAIL"
        record_infra "contract build returned 0 but BPA is missing: $BPA_PATH"
      fi
    else
      CONTRACT_STATUS="FAIL"
      record_infra "contract BPA build/verify failed; see $TARGET_DIR/contract-build.log"
    fi
  elif [[ $contract_source_present -eq 1 ]]; then
    CONTRACT_STATUS="FAIL"
    printf '%s\n' "contract build not started because rust_bpa_pack is unavailable" \
      >"$TARGET_DIR/contract-build.log"
    record_infra "contract BPA build/verify not started because rust_bpa_pack is unavailable; see $TARGET_DIR/contract-build.log"
  else
    CONTRACT_STATUS="FAIL"
    printf '%s\n' "contract build not started because the required acceptance source package is missing" \
      >"$TARGET_DIR/contract-build.log"
  fi

}

write_manifest() {
  export FM_SOURCE_COMMIT
  FM_SOURCE_COMMIT="$SOURCE_COMMIT_AT_START"
  export FM_SOURCE_DIRTY=0
  FM_SOURCE_DIRTY="$SOURCE_DIRTY_AT_START"
  export FM_BUILD_FALLBACK_COUNT="$BUILD_FALLBACK_COUNT"
  export FM_KERNEL_STATUS="$KERNEL_STATUS"
  export FM_CONTRACT_STATUS="$CONTRACT_STATUS"
  export FM_KERNEL_PATH="$KERNEL_ELF"
  export FM_KERNEL_SHA
  FM_KERNEL_SHA="$(sha_or_empty "$KERNEL_ELF")"
  export FM_KERNEL_BUILD_COMMAND="$KERNEL_BUILD_COMMAND"
  export FM_KERNEL_BUILD_COMMAND_SHA
  FM_KERNEL_BUILD_COMMAND_SHA="$(sha_or_empty "$KERNEL_BUILD_COMMAND")"
  export FM_KERNEL_BUILD_LOG="$TARGET_DIR/kernel-build.log"
  export FM_KERNEL_BUILD_LOG_SHA
  FM_KERNEL_BUILD_LOG_SHA="$(sha_or_empty "$TARGET_DIR/kernel-build.log")"
  export FM_KERNEL_FEATURES="stable-v1${KERNEL_FEATURES:+,$KERNEL_FEATURES}"
  export FM_PACKAGE_NAME="$PACKAGE_NAME"
  export FM_BPA_PATH="$BPA_PATH"
  export FM_BPA_SHA
  FM_BPA_SHA="$(sha_or_empty "$BPA_PATH")"
  export FM_POLICY_PATH="$POLICY_PATH"
  export FM_POLICY_SHA
  FM_POLICY_SHA="$(sha_or_empty "$POLICY_PATH")"
  export FM_ROOT_MEMBER="$ROOT_MEMBER"
  export FM_ROOT_ELF="$ROOT_ELF"
  export FM_ROOT_ELF_SHA
  FM_ROOT_ELF_SHA="$(sha_or_empty "$ROOT_ELF")"
  export FM_ROOT_ABI="$ROOT_ABI"
  export FM_ROOT_ABI_SHA
  FM_ROOT_ABI_SHA="$(sha_or_empty "$ROOT_ABI")"
  export FM_ROOT_LAYOUT="$ROOT_LAYOUT"
  export FM_ROOT_LAYOUT_SHA
  FM_ROOT_LAYOUT_SHA="$(sha_or_empty "$ROOT_LAYOUT")"
  export FM_WORKER_MEMBER="$WORKER_MEMBER"
  export FM_WORKER_ELF="$WORKER_ELF"
  export FM_WORKER_ELF_SHA
  FM_WORKER_ELF_SHA="$(sha_or_empty "$WORKER_ELF")"
  export FM_WORKER_ABI="$WORKER_ABI"
  export FM_WORKER_ABI_SHA
  FM_WORKER_ABI_SHA="$(sha_or_empty "$WORKER_ABI")"
  export FM_WORKER_LAYOUT="$WORKER_LAYOUT"
  export FM_WORKER_LAYOUT_SHA
  FM_WORKER_LAYOUT_SHA="$(sha_or_empty "$WORKER_LAYOUT")"

  python3 - "$MANIFEST" "$MANIFEST_TMP" "$BUILD_ERRORS_FILE" <<'PY'
import json
import os
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
temporary = pathlib.Path(sys.argv[2])
errors_path = pathlib.Path(sys.argv[3])
errors = errors_path.read_text(encoding="utf-8").splitlines() if errors_path.exists() else []

def record(path_key, sha_key):
    return {"path": os.environ[path_key], "sha256": os.environ[sha_key]}

manifest = {
    "schema": 1,
    "source_commit": os.environ["FM_SOURCE_COMMIT"],
    "source_dirty": os.environ["FM_SOURCE_DIRTY"] == "1",
    "fallback_count": int(os.environ["FM_BUILD_FALLBACK_COUNT"]),
    "build": {
        "kernel_status": os.environ["FM_KERNEL_STATUS"],
        "contract_status": os.environ["FM_CONTRACT_STATUS"],
        "kernel_toolchain": "nightly-2025-11-25",
        "kernel_target": "riscv32im-unknown-none-elf",
        "kernel_profile": "release-lto",
        "kernel_features": os.environ["FM_KERNEL_FEATURES"],
        "kernel_command": record("FM_KERNEL_BUILD_COMMAND", "FM_KERNEL_BUILD_COMMAND_SHA"),
        "kernel_log": record("FM_KERNEL_BUILD_LOG", "FM_KERNEL_BUILD_LOG_SHA"),
        "errors": errors,
    },
    "profile": {
        "vm_kind": "TxPlaneRv32",
        "vm_abi_version": 1,
        "effect_authority": "TxPlaneGuestSealed",
        "address_space_version": 2,
        "user_arena_base": 0x00000000,
        "slot_span": 0x01000000,
        "object_arena_base": 0xF8000000,
        "kernel_base": 0xFC000000,
        "kcall_ids": [1, 2, 3, 4, 5, 6, 7, 8],
        "hcall_ids": [
            0x80000001,
            0x81000001,
            0x82000001,
            0x84000001,
            0x84000002,
        ],
    },
    "kernel": record("FM_KERNEL_PATH", "FM_KERNEL_SHA"),
    "contract_package": {
        "name": os.environ["FM_PACKAGE_NAME"],
        "bpa": record("FM_BPA_PATH", "FM_BPA_SHA"),
        "policy": record("FM_POLICY_PATH", "FM_POLICY_SHA"),
        "members": [
            {
                "name": os.environ["FM_ROOT_MEMBER"],
                "elf": record("FM_ROOT_ELF", "FM_ROOT_ELF_SHA"),
                "abi": record("FM_ROOT_ABI", "FM_ROOT_ABI_SHA"),
                "layout": record("FM_ROOT_LAYOUT", "FM_ROOT_LAYOUT_SHA"),
            },
            {
                "name": os.environ["FM_WORKER_MEMBER"],
                "elf": record("FM_WORKER_ELF", "FM_WORKER_ELF_SHA"),
                "abi": record("FM_WORKER_ABI", "FM_WORKER_ABI_SHA"),
                "layout": record("FM_WORKER_LAYOUT", "FM_WORKER_LAYOUT_SHA"),
            },
        ],
    },
}
out.parent.mkdir(parents=True, exist_ok=True)
temporary.write_text(
    json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
temporary.replace(out)
PY
  local status=$?
  if [[ $status -ne 0 || ! -s "$MANIFEST" ]]; then
    MANIFEST_STATUS="FAIL"
    : >"$MANIFEST"
    record_infra "artifact manifest generation failed (python exit=$status)"
  else
    MANIFEST_STATUS="PASS"
    log "Artifact manifest: $MANIFEST"
  fi
}

validate_scenario_rows() {
  local row count status reason method detail_count detail_method line
  for row in "${EXPECTED_ROWS[@]}"; do
    read -r count status reason method <<<"$(
      awk -v wanted="$row" '
          /^---- foundation_[[:alnum:]_]+ stdout ----$/ {
            method=$0
            sub(/^---- /, "", method)
            sub(/ stdout ----$/, "", method)
          }
          /^FOUNDATION_CASE_RESULT / {
            name=""; status=""; reason=""
            for (i=1; i<=NF; i++) {
              if ($i ~ /^name=/) { name=$i; sub(/^name=/, "", name) }
              if ($i ~ /^status=/) { status=$i; sub(/^status=/, "", status) }
              if ($i ~ /^reason_hex=/) { reason=$i; sub(/^reason_hex=/, "", reason) }
            }
            if (name == wanted) {
              count++
              last_status=status
              last_reason=reason
              last_method=method
            }
          }
          END { printf "%d %s %s %s\n", count+0, last_status, last_reason, last_method }
        ' "$TEST_OUTPUT_LOG"
    )"
    if [[ $count -eq 0 ]]; then
      SCENARIO_MISSING=$((SCENARIO_MISSING + 1))
      record_infra "scenario row missing: $row"
    elif [[ $count -gt 1 ]]; then
      SCENARIO_DUPLICATE=$((SCENARIO_DUPLICATE + 1))
      record_infra "scenario row appears $count times: $row"
    else
      SCENARIO_REPORTED=$((SCENARIO_REPORTED + 1))
      if [[ "$method" != "${EXPECTED_ROW_METHOD[$row]}" ]]; then
        record_infra "scenario row $row was emitted by method '${method:-<none>}'; expected ${EXPECTED_ROW_METHOD[$row]}"
      fi
      read -r detail_count detail_method <<<"$(
        awk -v wanted="$row" '
          /^---- foundation_[[:alnum:]_]+ stdout ----$/ {
            method=$0
            sub(/^---- /, "", method)
            sub(/ stdout ----$/, "", method)
          }
          /^FOUNDATION_CASE_DETAIL / {
            name=""
            for (i=1; i<=NF; i++) {
              if ($i ~ /^name=/) { name=$i; sub(/^name=/, "", name) }
            }
            if (name == wanted) {
              count++
              last_method=method
            }
          }
          END { printf "%d %s\n", count+0, last_method }
        ' "$TEST_OUTPUT_LOG"
      )"
      if [[ "$status" == "PASS" ]]; then
        SCENARIO_PASS=$((SCENARIO_PASS + 1))
        if [[ "$reason" != "-" ]]; then
          record_infra "passing scenario row $row has non-canonical reason_hex '$reason'"
        fi
        if [[ $detail_count -ne 0 ]]; then
          record_infra "passing scenario row $row unexpectedly has $detail_count DETAIL records"
        fi
      elif [[ "$status" == "FAIL" ]]; then
        SCENARIO_FAIL=$((SCENARIO_FAIL + 1))
        if [[ -z "$reason" || "$reason" == "-" || ! "$reason" =~ ^[0-9A-Fa-f]+$ ]]; then
          record_infra "failing scenario row $row has missing/invalid reason_hex '$reason'"
        fi
        if [[ $detail_count -ne 1 ]]; then
          record_infra "failing scenario row $row has $detail_count DETAIL records; expected exactly one"
        elif [[ "$detail_method" != "${EXPECTED_ROW_METHOD[$row]}" ]]; then
          record_infra "scenario DETAIL $row was emitted by method '${detail_method:-<none>}'; expected ${EXPECTED_ROW_METHOD[$row]}"
        fi
      else
        record_infra "scenario row has invalid status '$status': $row"
      fi
    fi
  done

  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    row="${line#*name=}"
    row="${row%% *}"
    local known=0 expected
    for expected in "${EXPECTED_ROWS[@]}"; do
      [[ "$row" == "$expected" ]] && known=1
    done
    [[ $known -eq 0 ]] && record_infra "unexpected scenario row: $row"
  done < <(awk '/^FOUNDATION_CASE_RESULT /' "$TEST_OUTPUT_LOG")

  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    row="${line#*name=}"
    row="${row%% *}"
    local known=0 expected
    for expected in "${EXPECTED_ROWS[@]}"; do
      [[ "$row" == "$expected" ]] && known=1
    done
    [[ $known -eq 0 ]] && record_infra "unexpected scenario DETAIL row: $row"
  done < <(awk '/^FOUNDATION_CASE_DETAIL /' "$TEST_OUTPUT_LOG")
}

validate_gate_rows() {
  local row count status reason method detail_count detail_method line
  for row in "${EXPECTED_GATES[@]}"; do
    read -r count status reason method <<<"$(
      awk -v wanted="$row" '
          /^---- foundation_[[:alnum:]_]+ stdout ----$/ {
            method=$0
            sub(/^---- /, "", method)
            sub(/ stdout ----$/, "", method)
          }
          /^FOUNDATION_GATE_RESULT / {
            name=""; status=""; reason=""
            for (i=1; i<=NF; i++) {
              if ($i ~ /^name=/) { name=$i; sub(/^name=/, "", name) }
              if ($i ~ /^status=/) { status=$i; sub(/^status=/, "", status) }
              if ($i ~ /^reason_hex=/) { reason=$i; sub(/^reason_hex=/, "", reason) }
            }
            if (name == wanted) {
              count++
              last_status=status
              last_reason=reason
              last_method=method
            }
          }
          END { printf "%d %s %s %s\n", count+0, last_status, last_reason, last_method }
        ' "$TEST_OUTPUT_LOG"
    )"
    if [[ $count -eq 0 ]]; then
      GATE_MISSING=$((GATE_MISSING + 1))
      record_infra "gate row missing: $row"
    elif [[ $count -gt 1 ]]; then
      GATE_DUPLICATE=$((GATE_DUPLICATE + 1))
      record_infra "gate row appears $count times: $row"
    else
      GATE_RUN=$((GATE_RUN + 1))
      if [[ "$method" != "${EXPECTED_GATE_METHOD[$row]}" ]]; then
        record_infra "gate row $row was emitted by method '${method:-<none>}'; expected ${EXPECTED_GATE_METHOD[$row]}"
      fi
      read -r detail_count detail_method <<<"$(
        awk -v wanted="$row" '
          /^---- foundation_[[:alnum:]_]+ stdout ----$/ {
            method=$0
            sub(/^---- /, "", method)
            sub(/ stdout ----$/, "", method)
          }
          /^FOUNDATION_GATE_DETAIL / {
            name=""
            for (i=1; i<=NF; i++) {
              if ($i ~ /^name=/) { name=$i; sub(/^name=/, "", name) }
            }
            if (name == wanted) {
              count++
              last_method=method
            }
          }
          END { printf "%d %s\n", count+0, last_method }
        ' "$TEST_OUTPUT_LOG"
      )"
      if [[ "$status" == "PASS" ]]; then
        GATE_PASS=$((GATE_PASS + 1))
        if [[ "$reason" != "-" ]]; then
          record_infra "passing gate row $row has non-canonical reason_hex '$reason'"
        fi
        if [[ $detail_count -ne 0 ]]; then
          record_infra "passing gate row $row unexpectedly has $detail_count DETAIL records"
        fi
      elif [[ "$status" == "FAIL" ]]; then
        GATE_FAIL=$((GATE_FAIL + 1))
        if [[ -z "$reason" || "$reason" == "-" || ! "$reason" =~ ^[0-9A-Fa-f]+$ ]]; then
          record_infra "failing gate row $row has missing/invalid reason_hex '$reason'"
        fi
        if [[ $detail_count -ne 1 ]]; then
          record_infra "failing gate row $row has $detail_count DETAIL records; expected exactly one"
        elif [[ "$detail_method" != "${EXPECTED_GATE_METHOD[$row]}" ]]; then
          record_infra "gate DETAIL $row was emitted by method '${detail_method:-<none>}'; expected ${EXPECTED_GATE_METHOD[$row]}"
        fi
      else
        record_infra "gate row has invalid status '$status': $row"
      fi
    fi
  done

  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    row="${line#*name=}"
    row="${row%% *}"
    local known=0 expected
    for expected in "${EXPECTED_GATES[@]}"; do
      [[ "$row" == "$expected" ]] && known=1
    done
    [[ $known -eq 0 ]] && record_infra "unexpected gate row: $row"
  done < <(awk '/^FOUNDATION_GATE_RESULT /' "$TEST_OUTPUT_LOG")

  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    row="${line#*name=}"
    row="${row%% *}"
    local known=0 expected
    for expected in "${EXPECTED_GATES[@]}"; do
      [[ "$row" == "$expected" ]] && known=1
    done
    [[ $known -eq 0 ]] && record_infra "unexpected gate DETAIL row: $row"
  done < <(awk '/^FOUNDATION_GATE_DETAIL /' "$TEST_OUTPUT_LOG")
}

parse_runtime_fallback_metric() {
  local count invalid total
  read -r count invalid total <<<"$(
    awk '
      /^FOUNDATION_FLOW_RESULT / {
        fallback=""
        for (i=1; i<=NF; i++) {
          if ($i ~ /^fallback_count=/) {
            fallback=$i
            sub(/^fallback_count=/, "", fallback)
          }
        }
        if (fallback != "") {
          count++
          if (fallback !~ /^[0-9]+$/) invalid++
          else total += fallback
        }
      }
      END { printf "%d %d %d\n", count+0, invalid+0, total+0 }
    ' "$TEST_OUTPUT_LOG"
  )"
  if [[ $count -eq 0 ]]; then
    RUNTIME_FALLBACK="unknown"
    RUNTIME_FALLBACK_SOURCE="unavailable"
    record_infra "runtime fallback measurement is unavailable; expected one FOUNDATION_FLOW_RESULT fallback_count=<n> record per scenario row"
  elif [[ $count -ne ${#EXPECTED_ROWS[@]} ]]; then
    RUNTIME_FALLBACK="unknown"
    RUNTIME_FALLBACK_SOURCE="invalid"
    record_infra "runtime fallback metrics appear $count times; expected ${#EXPECTED_ROWS[@]}"
  elif [[ $invalid -ne 0 ]]; then
    RUNTIME_FALLBACK="unknown"
    RUNTIME_FALLBACK_SOURCE="invalid"
    record_infra "runtime fallback metrics contain $invalid invalid values"
  else
    RUNTIME_FALLBACK="$total"
    RUNTIME_FALLBACK_SOURCE="FOUNDATION_FLOW_RESULT"
    if [[ $RUNTIME_FALLBACK -ne 0 ]]; then
      record_infra "runtime fallback_count=$RUNTIME_FALLBACK; strict acceptance requires 0"
    fi
  fi
}

parse_flow_metrics() {
  local metric_lines row count started reached valid=1 line
  metric_lines="$(awk '/^FOUNDATION_FLOW_RESULT /' "$TEST_OUTPUT_LOG")"
  if [[ -z "$metric_lines" ]]; then
    FLOW_STARTED="unknown"
    FLOW_REACHED_CHAIN="unknown"
    FLOW_METRIC_SOURCE="unavailable"
    return
  fi

  FLOW_STARTED=0
  FLOW_REACHED_CHAIN=0
  FLOW_METRIC_SOURCE="FOUNDATION_FLOW_RESULT"
  count="$(printf '%s\n' "$metric_lines" | awk 'END { print NR+0 }')"
  if [[ $count -ne ${#EXPECTED_ROWS[@]} ]]; then
    valid=0
    record_infra "flow metric record count=$count; expected ${#EXPECTED_ROWS[@]}"
  fi
  while IFS= read -r line; do
    row="${line#*name=}"
    row="${row%% *}"
    local known=0 expected
    for expected in "${EXPECTED_ROWS[@]}"; do
      [[ "$row" == "$expected" ]] && known=1
    done
    if [[ $known -eq 0 ]]; then
      valid=0
      record_infra "unexpected flow metric row: $row"
    fi
  done <<<"$metric_lines"
  for row in "${EXPECTED_ROWS[@]}"; do
    read -r count started reached <<<"$(
      printf '%s\n' "$metric_lines" | awk -v wanted="$row" '
        {
          name=""; started=""; reached=""
          for (i=1; i<=NF; i++) {
            if ($i ~ /^name=/) { name=$i; sub(/^name=/, "", name) }
            if ($i ~ /^started=/) { started=$i; sub(/^started=/, "", started) }
            if ($i ~ /^reached_chain=/) { reached=$i; sub(/^reached_chain=/, "", reached) }
          }
          if (name == wanted) {
            count++
            last_started=started
            last_reached=reached
          }
        }
        END { printf "%d %s %s\n", count+0, last_started, last_reached }
      '
    )"
    if [[ $count -ne 1 || ! "$started" =~ ^[01]$ || ! "$reached" =~ ^[01]$ ]]; then
      valid=0
      record_infra "flow metric for $row is invalid: count=$count started='${started:-}' reached_chain='${reached:-}'"
      continue
    fi
    FLOW_STARTED=$((FLOW_STARTED + started))
    FLOW_REACHED_CHAIN=$((FLOW_REACHED_CHAIN + reached))
  done
  if [[ $valid -eq 0 ]]; then
    FLOW_STARTED="unknown"
    FLOW_REACHED_CHAIN="unknown"
    FLOW_METRIC_SOURCE="invalid"
  fi
}

run_tests() {
  cargo_base
  local status=0 summaries run_count
  (
    cd "$REPO_ROOT" &&
      CARGO_TERM_COLOR=never LC_ALL=C \
      TXPLANE_STRICT_SOURCE="$STRICT_SOURCE" \
      TXPLANE_FOUNDATION_ARTIFACT_MANIFEST="$MANIFEST" \
      "${CARGO_BASE[@]}" -- --test-threads=1 --show-output 2>&1
  ) >"$TEST_OUTPUT_LOG" || status=$?

  log ""
  log "Tests and failure reasons:"
  awk '
    /^test foundation_.* \.\.\. (ok|FAILED|ignored)$/ { print "  " $0 }
    /^FOUNDATION_(GATE|CASE|FLOW)_RESULT / { print "  " $0 }
    /^FOUNDATION_(GATE|CASE)_DETAIL / { print "  " $0 }
    /^test result: / { print "  " $0 }
  ' "$TEST_OUTPUT_LOG"

  read -r METHOD_PASS METHOD_FAIL METHOD_IGNORED summaries <<<"$(
    awk '
      /^test result: (ok|FAILED)\./ {
        summaries++
        for (i=1; i<=NF; i++) {
          if ($i == "passed;") passed += $(i-1)
          if ($i == "failed;") failed += $(i-1)
          if ($i == "ignored;") ignored += $(i-1)
        }
      }
      END { printf "%d %d %d %d\n", passed+0, failed+0, ignored+0, summaries+0 }
    ' "$TEST_OUTPUT_LOG"
  )"
  if [[ $summaries -eq 0 ]]; then
    record_infra "test run produced no libtest summary (cargo exit=$status)"
  fi
  run_count=$((METHOD_PASS + METHOD_FAIL + METHOD_IGNORED))
  if [[ $run_count -ne ${#EXPECTED_METHODS[@]} ]]; then
    record_infra "executed method count $run_count != design count ${#EXPECTED_METHODS[@]}"
  fi
  if [[ $METHOD_IGNORED -gt 0 ]]; then
    record_infra "required foundation methods ignored=$METHOD_IGNORED"
  fi
  while IFS= read -r line; do
    [[ -n "$line" ]] && FAILED_METHODS+=("$line")
  done < <(
    awk '
      /^test .* \.\.\. FAILED$/ {
        line=$0
        sub(/^test /, "", line)
        sub(/ \.\.\. FAILED$/, "", line)
        print line
      }
    ' "$TEST_OUTPUT_LOG"
  )
  validate_gate_rows
  validate_scenario_rows
  parse_runtime_fallback_metric
  parse_flow_metrics
  if [[ $METHOD_FAIL -eq 0 && $status -ne 0 ]]; then
    record_infra "cargo exit=$status without a method-level failure"
    tail -n 60 "$TEST_OUTPUT_LOG" | sed 's/^/  | /'
  fi
  log "Full libtest output (including failure blocks): $TEST_OUTPUT_LOG"
  if [[ $status -ne 0 ]]; then
    log "  cargo/libtest exit=$status. The log above contains all original failure blocks."
  fi
}

prepare_fresh_run_files
capture_source_provenance

log "=== T1-T5 joint end-to-end acceptance (profile=$PROFILE) ==="
if ! check_build_toolchains; then
  mode=run; [[ $LIST_ONLY == 1 ]] && mode=list
  log "TXPLANE_E2E_SUMMARY scope=t1-t5 mode=$mode status=FAIL product_fail=0 infra_fail=$INFRA_FAIL fallback=0 reason=build-toolchain-preflight"
  exit 1
fi
prepare_acceptance_build_cache 7 || exit 2
META_GENERATOR_BIN="${GEN_CONTRACT_META_BUILD_TARGET_DIR:-$REPO_ROOT/sdk-and-tools/tools/source/gen_contract_meta/target}/debug/gen_contract_meta"

acceptance_build_configuration | tee "$TARGET_DIR/host-build-config.txt"

# Native test compilation and SDK tools use different Cargo workspaces.
if [[ $LIST_ONLY == 0 && $ACCEPTANCE_BUILD_JOBS -gt 1 ]]; then
  acceptance_build_submit "$TARGET_DIR/bpa-packer-build.log" acceptance_build_tools \
    "$REPO_ROOT/sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml" \
    "${RUST_BPA_PACK_BUILD_TARGET_DIR:-$REPO_ROOT/sdk-and-tools/tools/source/rust_bpa_pack/target}/release/rust_bpa_pack"
fi
list_methods

if [[ $LIST_ONLY -eq 1 ]]; then
  log ""
  log "=== Test inventory summary ==="
  log "design_methods=${#EXPECTED_METHODS[@]}"
  log "discovered=$METHOD_TOTAL"
  log "design_e2e=8"
  log "gate_rows=${#EXPECTED_GATES[@]}"
  log "scenario_rows=${#EXPECTED_ROWS[@]}"
  log "acceptance_cases=$((${#EXPECTED_GATES[@]} + ${#EXPECTED_ROWS[@]}))"
  log "list_mismatch=$LIST_MISMATCH"
  log "infra_fail=$INFRA_FAIL"
  for method in "${DISCOVERED_METHODS[@]}"; do
    log "  - $method"
  done
  if [[ $INFRA_FAIL -eq 0 ]]; then
    log "TXPLANE_E2E_SUMMARY scope=t1-t5 mode=list status=PASS list_mismatch=0 infra_fail=0"
    exit 0
  fi
  log "TXPLANE_E2E_SUMMARY scope=t1-t5 mode=list status=FAIL list_mismatch=$LIST_MISMATCH infra_fail=$INFRA_FAIL"
  exit 1
fi

prepare_artifacts
write_manifest
if [[ "$MANIFEST_STATUS" == "PASS" ]]; then
  run_tests
else
  GATE_MISSING=${#EXPECTED_GATES[@]}
  SCENARIO_MISSING=${#EXPECTED_ROWS[@]}
  record_infra "foundation tests were not started because this run did not create a valid artifact manifest"
fi
verify_build_toolchains_stable

log ""
log "=== Summary ==="
log "design_methods=${#EXPECTED_METHODS[@]}"
log "design_e2e=8"
log "discovered=$METHOD_TOTAL"
log "list_mismatch=$LIST_MISMATCH"
log "run=$((METHOD_PASS + METHOD_FAIL + METHOD_IGNORED))"
log "methods_total=$((METHOD_PASS + METHOD_FAIL + METHOD_IGNORED))"
log "pass=$METHOD_PASS"
log "fail=$METHOD_FAIL"
log "ignored=$METHOD_IGNORED"
log "methods_not_passed=$((${#EXPECTED_METHODS[@]} - METHOD_PASS))"
log "gate_total=${#EXPECTED_GATES[@]}"
log "gate_run=$GATE_RUN"
log "gate_pass=$GATE_PASS"
log "gate_fail=$GATE_FAIL"
log "gate_missing=$GATE_MISSING"
log "gate_duplicate=$GATE_DUPLICATE"
log "scenario_total=${#EXPECTED_ROWS[@]}"
log "scenario_reported=$SCENARIO_REPORTED"
log "scenario_pass=$SCENARIO_PASS"
log "scenario_fail=$SCENARIO_FAIL"
log "scenario_missing=$SCENARIO_MISSING"
log "scenario_duplicate=$SCENARIO_DUPLICATE"
log "scenario_flow_started=$FLOW_STARTED"
log "scenario_reached_chain=$FLOW_REACHED_CHAIN"
log "flow_metric_source=$FLOW_METRIC_SOURCE"
log "test_cases_total=$((${#EXPECTED_GATES[@]} + ${#EXPECTED_ROWS[@]}))"
log "test_cases_reported=$((GATE_RUN + SCENARIO_REPORTED))"
log "test_cases_pass=$((GATE_PASS + SCENARIO_PASS))"
log "test_cases_fail=$((GATE_FAIL + SCENARIO_FAIL))"
log "test_cases_missing=$((GATE_MISSING + SCENARIO_MISSING))"
log "test_cases_not_passed=$((${#EXPECTED_GATES[@]} + ${#EXPECTED_ROWS[@]} - GATE_PASS - SCENARIO_PASS))"
log "build_fallback_count=$BUILD_FALLBACK_COUNT"
log "source_dirty=$SOURCE_DIRTY_AT_START"
log "source_strict=$STRICT_SOURCE"
if [[ "$RUNTIME_FALLBACK" =~ ^[0-9]+$ ]]; then
  log "fallback=$((BUILD_FALLBACK_COUNT + RUNTIME_FALLBACK))"
else
  log "fallback=unknown"
fi
log "runtime_fallback_count=$RUNTIME_FALLBACK"
log "fallback_metric_source=$RUNTIME_FALLBACK_SOURCE"
log "infra_fail=$INFRA_FAIL"
log "libtest_output=$TEST_OUTPUT_LOG"

if [[ ${#FAILED_METHODS[@]} -gt 0 ]]; then
  log "Failed tests:"
  for method in "${FAILED_METHODS[@]}"; do
    log "  - $method"
  done
fi
if [[ ${#INFRA_REASONS[@]} -gt 0 ]]; then
  log "Infrastructure or coverage failures:"
  for reason in "${INFRA_REASONS[@]}"; do
    log "  - $reason"
  done
fi

if [[ $METHOD_FAIL -gt 0 \
   || $METHOD_IGNORED -gt 0 \
   || $GATE_FAIL -gt 0 \
   || $GATE_MISSING -gt 0 \
   || $GATE_DUPLICATE -gt 0 \
   || $SCENARIO_FAIL -gt 0 \
   || $SCENARIO_MISSING -gt 0 \
   || $SCENARIO_DUPLICATE -gt 0 \
   || $INFRA_FAIL -gt 0 ]]; then
  product_fail=$((METHOD_FAIL + GATE_FAIL + SCENARIO_FAIL))
  if [[ "$RUNTIME_FALLBACK" =~ ^[0-9]+$ ]]; then
    final_fallback=$((BUILD_FALLBACK_COUNT + RUNTIME_FALLBACK))
  else
    final_fallback=unknown
  fi
  log "TXPLANE_E2E_SUMMARY scope=t1-t5 mode=run status=FAIL product_fail=$product_fail infra_fail=$INFRA_FAIL fallback=$final_fallback"
  log "T1-T5 joint end-to-end acceptance failed."
  exit 1
fi

log "TXPLANE_E2E_SUMMARY scope=t1-t5 mode=run status=PASS product_fail=0 infra_fail=0 fallback=0"
log "T1-T5 joint end-to-end acceptance passed."
