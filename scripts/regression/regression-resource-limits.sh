#!/usr/bin/env bash
# OPT-010 round 2: real activation, ordinary value and loading capacity checks.
# Later-round requirements remain PENDING; this is not full T1-T10 acceptance.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BACKEND=both
OUTPUT=""
PHASE=round2
ROUND3_KERNEL_COUNT=219
ROUND3_KERNEL_SHA=b35510a17061669587335fd1e8c3a7d88ade48949061ff6eb45618fec515657d
ROUND3_KERNEL_REQUIRED=(
  event_log::tests::catalog_shrink_empty_and_regrow_never_restore_old_declarations
  event_log::tests::declared_65_is_member_local_and_unknown_type_does_not_append
  kcall_request_facts::borrowed_tests::function_projection_requires_bounded_canonical_frozen_descriptor
  hcall::memory::member_layout_tests::batch_operation_words_match_canonical_wire_including_capture_source
  event_log::tests::independent_item_and_transaction_byte_boundaries
  event_log::tests::partial_second_copy_scrub_keeps_prior_rows_and_short_recovery
  active_tx_policy::tests::root_and_repeated_binding_activations_share_budget_without_partial_publish
  object_table::tests::imports_and_cumulative_creates_share_64_identities_without_delete_refund
  object_table::tests::ordinary_and_service_creation_use_the_same_cumulative_budget
  object_table::tests::exhausted_grant_history_rejects_create_before_identity_or_arena_publication
  object_table::tests::multipage_create_reserves_frozen_capacity_without_overlap_or_reject_side_effects
  grant::tests::borrow_budget_is_independent_of_grant_history_and_reusable_after_retirement
  grant::tests::projection_prefix_preserves_capacity_hole_reuse_and_reset
  grant::tests::grant_history_accepts_256_valid_ids_and_rejects_257_without_mutation
  grant::tests::candidate_iterator_numbers_only_derived_rows_in_commit_order
  write_epoch::tests::resumed_closed_source_accepts_only_matching_unique_host_receipt
  write_epoch::tests::real_dirty_intervals_cross_33_and_255_256_without_clean_resume_regression
)
ROUND3_OBJECT_COUNT=8
ROUND3_OBJECT_SHA=23fbb181d78e4faddc1fcc550cfb1f1391fb7be3dade7e4b02e2c51782e93fbe
ROUND3_OBJECT_REQUIRED=(
  core::object_plane::tests::frozen_capacity_import_preserves_multipage_content_and_zero_spare_pages
  core::object_plane::tests::invalid_import_capacity_plan_publishes_no_partial_spans
  core::object_plane::tests::shared_canonical_capacity_replaces_stale_tail_with_immutable_zero_pages
)
ROUND4_FUNCTION_COUNT=2
ROUND4_FUNCTION_SHA=6ee84e2766b22edef947ae32d772ab6e710d0c7d90744eb3534dbec3e818362e
ROUND4_FUNCTION_REQUIRED=(
  opt010_functions::declared_event_65_preserves_persistent_member_identity_and_recovers
  opt010_functions::function_request_hook_allows_denies_aliases_and_rolls_back_nonempty_writes
)
ROUND4_POLICY_COUNT=1
ROUND4_POLICY_SHA=969223c2ff72e9961d9c587bcc6bad33e771ee0a26f5822b3c753086eb2517a8
ROUND4_POLICY_REQUIRED=(opt010_policies::root_and_returned_siblings_share_64_policy_instances_and_recover)
ROUND4_EVENT_COUNT=2
ROUND4_EVENT_SHA=66650a13c551038417da5796d596727745774e360c2b58e7fdb61fc9646bed9d
ROUND4_EVENT_REQUIRED=(
  opt010_events::independent_event_item_count_bytes_and_abort_recover
  opt010_events::maximum_event_typed_hook_consumes_full_body_denies_and_recovers
)
ROUND3_COIN_COUNT=1
ROUND3_COIN_SHA=df1f55f1ca8913371046c7eb9e223603afbf9858db1c744d898e3f8d56f7995a
ROUND3_COIN_REQUIRED=(opt010_coin::mixed_coin_64_65_deleted_identities_cross_domain_and_failure_recovery)
ROUND3_REAL_COUNT=5
ROUND3_REAL_SHA=ae5085a85f50dc0cf2db31b91c61fe3b78fe4af90c625e6e22b311bb32aedd51
ROUND3_REAL_REQUIRED=(
  opt010_objects::independent_borrow_128_projection_128_and_grant_256_boundaries_recover
  opt010_objects::multipage_create_import_borrow_return_delete_transfer_and_abort_recover
  opt010_objects::real_same_value_intervals_255_256_257_and_same_object_33_recover
  opt010_objects::sixty_four_creates_and_deleted_identities_do_not_refund_the_65th
  opt010_objects::type_directories_4_17_64_sparse_ids_and_domain_creation_isolation_execute
)
ROUND3_DIRTY_REQUIRED=(
  core::memory_view::object_dirty::tests::capture_rejects_wrong_binding_source_and_permissions_without_consuming_evidence
  core::memory_view::object_dirty::tests::dirty_receipts_255_256_257_and_reclaim_are_bounded
  core::memory_view::object_dirty::tests::discarded_capture_candidate_keeps_live_bits_and_never_publishes_handles
  core::memory_view::object_dirty::tests::multipage_capture_preserves_observe_and_same_value_interval_writes
)
ROUND3_DIRECTORY_REQUIRED=(
  protocol::stable_v1::records::domain_table::tests::shared_dictionary_64_uses_positions_and_preserves_domain_isolation
  protocol::stable_v1::records::domain_table::tests::domain_32_limit_is_independent_of_global_64_dictionary
)
ROUND3_TYPE_REQUIRED=(
  protocol::stable_v1::records::execution_profile::rows::tests::object_execution_capacity_is_frozen_by_type_not_a_global_page_limit
)
ROUND3_PROFILE_REQUIRED=(
  protocol::stable_v1::records::execution_profile::tests::frozen_type_directory_accepts_64_and_rejects_65_or_unsorted_ids
)
# Frozen from the compiled --list inventories; update count, digest and required
# names together when the corresponding tests intentionally change.
L02_COUNT=10
L02_SHA=affe33603b874156a474b1c754b8c52411d506619387feb5105133c1cf054c8c
L02_REQUIRED=(
  bpa_fixed_bytes_roundtrip_and_declared_heap_are_executable
  opt010_l02::real_l02_child_copy_budget_and_root_return_charge
  opt010_l02::real_l02_root_value_boundaries_and_recovery
  opt010_l03::real_l03_child_fixed_dynamic_validation_and_recovery
  opt010_l03::real_l03_mixed_bytes_object_value_path_projection
  opt010_l03::real_l03_root_fixed_dynamic_boundaries_and_recovery
  opt010_l05::entry_security_binding_256_tail_is_consumed_and_257_rejects_before_vm
  opt010_l05::external_entry_64_and_call_binding_256_boundaries_execute_and_reject
  opt010_l05::loaded_member_domain_64_and_65_boundaries_recover_with_real_bpa
  opt010_l05::module_config_above_512_bytes_enforces_the_final_word_and_recovers
)
SNAPSHOT_SOFTWARE_COUNT=54
SNAPSHOT_SOFTWARE_SHA=2592a6de57026a12f10bdb25797402e1ea1561e1610c94fb38af20ffd5d2d188
SNAPSHOT_HOST_COUNT=77
SNAPSHOT_HOST_SHA=ac874125bb69944ca3fffb1182d978cf9ea750cfed58c0896a0dc9487ef655d5
SNAPSHOT_SOFTWARE_REQUIRED=(
  core::ecall::tests::canonical_dispatcher_origin_tracks_actual_table_changes
  core::ecall::span_borrow_tests::dirty_authority_cache_revalidates_each_material_window
  core::ecall::span_borrow_tests::dirty_snapshot_cannot_invent_or_reassign_host_receipts
  # Covers both capture-only and atomic capture+CLEAR with identical inventory.
  core::ecall::memory_family_tests::dirty_capture_failed_batch_short_output_and_publication_preserve_live_evidence
  core::ecall::tests::typed_kernel_fail_stop_halts_without_committable_effects
)
SNAPSHOT_HOST_REQUIRED=(
  "${SNAPSHOT_SOFTWARE_REQUIRED[@]}"
  core::ecall::span_borrow_tests::host_dirty_authority_cache_revalidates_each_material_window
  core::ecall::span_borrow_tests::host_dirty_authority_cache_never_bypasses_backend_quarantine
)
DIRECT_REQUIRED=(
  core::memory_view::tests::activation_budget_is_distinct_from_geometry_and_rejections_preserve_identifiers
  core::module_runtime::tests::profile_publication_maps_and_seals_actual_pages_across_reclaim
  core::module_runtime::tests::invalid_or_failed_profile_publication_never_exposes_ready_and_reclaims_old_tail
  core::txplane_loader::tests::bootstrap_buffers_follow_actual_lengths_and_reclaim_unused_directory_and_input_pages
)
DIRECT_SHA=(
  b2afdc4a4509ba71e1f0924715312e40278e40df8fc5fc646b02a8c229f66847
  cc850844efaa94d968eac68d624895a3313c03a16dfce11e4714c3cfa829215b
  50074905023def75dcddd29eb7abeaad6486abcb2f3f4ca58a8ee8d9c5221d94
  4acda2b2c8d10b328b367977adb5fdaf8ae0ac95f8b6c3fcf8b54b204ec2d6a4
)

while (($#)); do
  case "$1" in
    --output) OUTPUT="${2:?missing output}"; shift 2 ;;
    --memory-backend) BACKEND="${2:?missing backend}"; shift 2 ;;
    --phase) PHASE="${2:?missing phase}"; shift 2 ;;
    --list)
      printf '%s\n' 'ABI lock and selected limits' 'Kernel/BPA source build' \
        'L01 31 activation slots, alternating A-B-A and failure recovery' \
        'L02 real root/child values, copy budget and recovery' \
        'L03 fixed/dynamic Bytes boundaries and mixed object ValuePath' \
        'L05 64 loaded members/domains/entries, 256 call/security bindings and multi-page config' \
        'Actual-page Profile/input/directory lifecycle and failure atomicity' \
        'L04 cumulative frame history' 'L10 frozen snapshot lifecycle' \
        '--phase round3-admission: L06/L07 unit boundaries and dual-MMU snapshot compatibility only' \
        '--phase round3-types: admission plus L08/L09 type/capacity units (real guest closure pending)' \
        '--phase round3-real: type/admission checks plus real L06-L10 objects, independent boundaries and GS/capacity execution' \
        '--phase round3-coin: real mixed ordinary/Coin 64/65 identities, cross-domain use and rollback/recovery' \
        '--phase round4-policies: real root/returned sibling 5/64/65 policies, subtree denial and recovery' \
        '--phase round4-functions: L13 declared events and L15 V4 FUNCTION hooks, identity, rollback and recovery' \
        '--phase round4-events: L11/L12 real events, failure rollback/recovery; L14 instance units' \
        'Later rounds: PENDING; performance and full T1-T10: NOT_RUN'
      exit 0 ;;
    *) echo "usage: $0 [--output NEW_DIR] [--memory-backend software-mmu|host-mmu|both] [--phase round2|round3-admission|round3-types|round3-real|round3-coin|round4-events|round4-policies|round4-functions] [--list]" >&2; exit 2 ;;
  esac
done
case "$BACKEND" in software-mmu|host-mmu|both) ;; *) echo 'invalid memory backend' >&2; exit 2 ;; esac
case "$PHASE" in round2|round3-admission|round3-types|round3-real|round3-coin|round4-events|round4-policies|round4-functions) ;; *) echo 'invalid phase' >&2; exit 2 ;; esac
cd "$ROOT"
if [[ -z "$OUTPUT" ]]; then
  OUTPUT="$ROOT/target/Txplane-perf-record/$(TZ=Asia/Shanghai date +%F)/opt010-$PHASE-$(TZ=Asia/Shanghai date +%H%M%S)"
fi
mkdir -p "$(dirname "$OUTPUT")"
mkdir "$OUTPUT" # Never overwrite an earlier run, including failed evidence.
OUTPUT="$(cd "$OUTPUT" && pwd)"
printf 'step\tstatus\n' > "$OUTPUT/status.tsv"
CURRENT_STEP=initialization
trap 'rc=$?; if ((rc)); then printf "%s\tFAIL\n" "$CURRENT_STEP" >> "$OUTPUT/status.tsv"; fi' EXIT
if [[ -x "$ROOT/target/quick-perf-venv/bin/python" ]]; then
  export PATH="$ROOT/target/quick-perf-venv/bin:$PATH"
fi
PYTHON="$(command -v python3)"
TOOLCHAIN="$(sed -n 's/^channel = "\([^"]*\)"/\1/p' kernel/rust-toolchain.toml)"
SYSROOT="$(rustup run "$TOOLCHAIN" rustc --print sysroot)"
HOST="$(rustup run "$TOOLCHAIN" rustc --print host-tuple)"
export PATH="$SYSROOT/lib/rustlib/$HOST/bin:$PATH"
export CARGO_NET_OFFLINE=true
record_command() {
  printf '%q ' "$@" >> "$OUTPUT/commands.txt"
  printf '\n' >> "$OUTPUT/commands.txt"
}
run() {
  CURRENT_STEP="$1"; shift
  printf 'Running %s\n' "$CURRENT_STEP"
  record_command "$@"
  "$@" > "$OUTPUT/$CURRENT_STEP.log" 2>&1
  printf '%s\tPASS\n' "$CURRENT_STEP" >> "$OUTPUT/status.tsv"
}
checked_cargo_tests() {
  local expected_count="$1" expected_sha="$2" required_name="$3"
  shift 3
  local -n required_tests="$required_name"
  local inventory="$OUTPUT/$CURRENT_STEP.inventory.log"
  local ignored="$OUTPUT/$CURRENT_STEP.ignored.log"
  local test_log="$OUTPUT/$CURRENT_STEP.tests.log"
  local actual_sha required summary status
  local -a names=()
  record_command "$@" -- --list --format terse
  "$@" -- --list --format terse > "$inventory" 2>&1
  mapfile -t names < <(awk '/: test$/ {sub(/: test$/, ""); print}' "$inventory")
  [[ ${#names[@]} == "$expected_count" ]] || {
    printf 'test inventory count=%s; expected=%s\n' "${#names[@]}" "$expected_count" >&2; return 1;
  }
  actual_sha="$(printf '%s\n' "${names[@]}" | LC_ALL=C sort | sha256sum | awk '{print $1}')"
  [[ "$actual_sha" == "$expected_sha" ]] || {
    printf 'test inventory digest=%s; expected=%s\n' "$actual_sha" "$expected_sha" >&2; return 1;
  }
  for required in "${required_tests[@]}"; do
    [[ "$(printf '%s\n' "${names[@]}" | grep -Fxc "$required")" == 1 ]] || {
      printf 'required test absent or duplicated: %s\n' "$required" >&2; return 1;
    }
  done
  record_command "$@" -- --ignored --list --format terse
  "$@" -- --ignored --list --format terse > "$ignored" 2>&1
  [[ "$(awk '/: test$/ {count++} END {print count+0}' "$ignored")" == 0 ]] || {
    printf 'required inventory contains ignored tests\n' >&2; return 1;
  }
  record_command "$@" -- --test-threads=1 --nocapture
  if "$@" -- --test-threads=1 --nocapture > "$test_log" 2>&1; then
    status=0
  else
    status=$?
  fi
  cat "$test_log"
  [[ "$status" == 0 ]] || return "$status"
  summary="$(awk '/^test result: / {line=$0} END {print line}' "$test_log")"
  [[ "$summary" == "test result: ok. $expected_count passed; 0 failed; 0 ignored;"* ]] || {
    printf 'unexpected final test summary: %s\n' "$summary" >&2; return 1;
  }
  printf 'inventory_tests=%s inventory_sha256=%s required_tests=%s\n' \
    "$expected_count" "$actual_sha" "${#required_tests[@]}"
}
check_capacity_inventory() {
  "$PYTHON" -B - "$1" "$2" <<'PY_CAPACITY'
import json
from pathlib import Path
import sys
if not __debug__:
    raise RuntimeError('capacity acceptance requires Python assertions enabled')
directory = Path(sys.argv[1])
request = json.loads((directory / 'request.json').read_text())
result = json.loads((directory / 'verification.json').read_text())
expected = ['run', 'small', 'return64', 'tiny', 'root5', 'root64',
            'root_interleaved64', 'root_projection_recovery', 'frames64', 'frames65',
            'depth6', 'depth16', 'depth31', 'depth32']
assert request['run_id'] == 'opt010-capacity-v4'
assert [row['id'] for row in request['vectors']] == expected
assert sum(len(row['recipe']['steps']) for row in request['vectors']) == 24
assert result['status'] == 'PASS' and result['memory_backend'] == sys.argv[2]
assert len(result['cases']) == 24
assert result['dirty_sources'], 'missing actual Host receipt validation'
print('capacity_vectors=14 capacity_executions=24 activation_depths=6,16,31,32 recovery_depth=3')
PY_CAPACITY
}

build_kernel() {
  local diagnostics=capacity-observation
  [[ "$PHASE" != round4-* ]] || diagnostics=security-evidence,capacity-observation
  local -a command=(make -C kernel PROFILE=release-lto CARGO_TARGET_DIR="$ROOT/kernel/target"
    ABI_SUITE=7 FEATURES="$diagnostics" FUNCTION_LOCATION=host-reference all)
  record_command "${command[@]}"
  "${command[@]}"
  [[ -s kernel/kernel.elf && -s kernel/target/riscv32im-unknown-none-elf/release-lto/minikernel ]]
  cp kernel/kernel.elf "$OUTPUT/kernel.elf"
  cp kernel/target/riscv32im-unknown-none-elf/release-lto/minikernel "$OUTPUT/kernel-symbols.elf"
}
git rev-parse HEAD > "$OUTPUT/source-commit.txt"
git status --short > "$OUTPUT/source-status.txt"
git diff HEAD --binary > "$OUTPUT/source.patch"
# Reuse the existing source inventory: hashes current tracked and untracked
# build/test sources, excluding generated outputs and reusable compiler caches.
"$PYTHON" -B - "$ROOT" "$OUTPUT/source-files.json" <<'PY'
import json
from pathlib import Path
import sys
root = Path(sys.argv[1])
sys.path.insert(0, str(root / 'experiments/support/runner'))
from t6_build import source_files
Path(sys.argv[2]).write_text(json.dumps(source_files(root), sort_keys=True, indent=2) + '\n')
PY
run oracle-preflight "$PYTHON" -B -c \
  'import sys; sys.path.insert(0, sys.argv[1]); import opt009_oracle' "$ROOT/experiments/support/runner"
run abi-lock "$PYTHON" -B common/txplane_abi/tests/stable_release.py --self-test
run limits "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo run --offline --locked -p txplane_abi --example resource-limits
if [[ "$PHASE" == round3-* && "$PHASE" != round3-coin ]]; then
  run round3-kernel checked_cargo_tests "$ROUND3_KERNEL_COUNT" "$ROUND3_KERNEL_SHA" ROUND3_KERNEL_REQUIRED \
    "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo +"$TOOLCHAIN" test --offline --locked --manifest-path "$ROOT/kernel/Cargo.toml" \
      -p minikernel --target "$HOST" --lib
  BACKENDS=("$BACKEND")
  [[ "$BACKEND" == both ]] && BACKENDS=(software-mmu host-mmu)
  for backend in "${BACKENDS[@]}"; do
    if [[ "$backend" == software-mmu ]]; then
      count="$SNAPSHOT_SOFTWARE_COUNT"; digest="$SNAPSHOT_SOFTWARE_SHA"; required=SNAPSHOT_SOFTWARE_REQUIRED
    else
      count="$SNAPSHOT_HOST_COUNT"; digest="$SNAPSHOT_HOST_SHA"; required=SNAPSHOT_HOST_REQUIRED
    fi
    run "round3-snapshot-$backend" checked_cargo_tests "$count" "$digest" "$required" \
      "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p riscv32_vm --no-default-features \
        --features "$backend-only" --lib core::ecall::
    if [[ "$PHASE" == round3-real ]]; then
      run "round3-dirty-$backend" checked_cargo_tests 4 454f6e871d6a0bd0a8bfbf09eb8d34d854c39aa67984ab716cd0e293269ec479 ROUND3_DIRTY_REQUIRED \
        "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p riscv32_vm --no-default-features \
          --features "$backend-only" --lib core::memory_view::object_dirty::
    fi
    if [[ "$PHASE" != round3-admission ]]; then
      run "round3-objects-$backend" checked_cargo_tests "$ROUND3_OBJECT_COUNT" "$ROUND3_OBJECT_SHA" ROUND3_OBJECT_REQUIRED \
        "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p riscv32_vm --no-default-features \
          --features "$backend-only,mock-ledger" --lib core::object_plane::
    fi
  done
  if [[ "$PHASE" != round3-admission ]]; then
    run round3-directory checked_cargo_tests 5 04a280d8b3b81a685bdbf8d950ae6a1113d5dcabec800af601a76044d7226091 ROUND3_DIRECTORY_REQUIRED \
      "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p txplane_abi --lib protocol::stable_v1::records::domain_table::
    run round3-type-capacity checked_cargo_tests 3 9f5a0e088b8906dfb5875a241f09dcf27d73ff28f2c7fe0e04e5ed2d41d74bed ROUND3_TYPE_REQUIRED \
      "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p txplane_abi --lib protocol::stable_v1::records::execution_profile::rows::
    run round3-profile checked_cargo_tests 1 06574845a8d1b1db0238c84be20ec93838ef4813108bcbd9adf30a0f136ff83b ROUND3_PROFILE_REQUIRED \
      "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p txplane_abi --lib "${ROUND3_PROFILE_REQUIRED[0]}"
  fi
  if [[ "$PHASE" != round3-real ]]; then
  printf '%s\n' 'round3_admission_units=PASS' 'round3_snapshot_compatibility=PASS' \
    'round3_real_execution=PENDING' 'round3_full_acceptance=PENDING' \
    'L08_REAL_EXECUTION=PENDING' 'L09_REAL_EXECUTION=PENDING' 'L10_DIRTY_PROTOCOL=PENDING' \
    'performance=NOT_RUN' 'full_T1_T10=NOT_RUN' > "$OUTPUT/summary.txt"
  if [[ "$PHASE" == round3-types ]]; then
    printf '%s\n' 'L08_L09_units=PASS' >> "$OUTPUT/summary.txt"
  fi
  echo "Round 3 admission unit checks passed: $OUTPUT/summary.txt"
  exit 0
  fi
fi
if [[ "$PHASE" == round4-events ]]; then
  run round4-kernel checked_cargo_tests "$ROUND3_KERNEL_COUNT" "$ROUND3_KERNEL_SHA" ROUND3_KERNEL_REQUIRED \
    "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo +"$TOOLCHAIN" test --offline --locked --manifest-path "$ROOT/kernel/Cargo.toml" \
      -p minikernel --target "$HOST" --lib
fi
run kernel-build build_kernel
if [[ "$PHASE" == round4-functions ]]; then
  run functions-build "$PYTHON" -B experiments/support/runner/opt010_functions.py \
    --output "$OUTPUT/functions-build" --kernel "$OUTPUT/kernel.elf"
  BACKENDS=("$BACKEND")
  [[ "$BACKEND" == both ]] && BACKENDS=(software-mmu host-mmu)
  for backend in "${BACKENDS[@]}"; do
    run "round4-functions-$backend" checked_cargo_tests "$ROUND4_FUNCTION_COUNT" "$ROUND4_FUNCTION_SHA" ROUND4_FUNCTION_REQUIRED \
      env TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1 TXPLANE_RISCV32_KERNEL="$OUTPUT/kernel.elf" \
      TXPLANE_OPT010_OBJECT_FIXTURE="$OUTPUT/functions-build/resolved.json" \
      "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p txplane-chain --no-default-features \
        --features "$backend-only,foundation-e2e" --test toolchain_roundtrip opt010_functions::
  done
  printf '%s\n' 'L13_L15_directed_execution=PASS' 'performance=NOT_RUN' 'full_T1_T10=NOT_RUN' > "$OUTPUT/summary.txt"
  exit 0
fi
if [[ "$PHASE" == round3-coin ]]; then
  run coin-build "$PYTHON" -B experiments/support/runner/opt010_objects.py --coin --type-counts 4 \
    --output "$OUTPUT/coin-build" --kernel "$OUTPUT/kernel.elf"
  BACKENDS=("$BACKEND")
  [[ "$BACKEND" == both ]] && BACKENDS=(software-mmu host-mmu)
  for backend in "${BACKENDS[@]}"; do
    run "round3-coin-$backend" checked_cargo_tests "$ROUND3_COIN_COUNT" "$ROUND3_COIN_SHA" ROUND3_COIN_REQUIRED \
      env TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1 TXPLANE_RISCV32_KERNEL="$OUTPUT/kernel.elf" \
      TXPLANE_OPT010_COIN_FIXTURE="$OUTPUT/coin-build/resolved.json" \
      "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p txplane-chain --no-default-features \
        --features "$backend-only,foundation-e2e" --test toolchain_roundtrip opt010_coin::
  done
  printf '%s\n' 'Coin_mixed_creation=PASS' 'T4_Foundation_T9_T10=PENDING' \
    'performance=NOT_RUN' 'full_T1_T10=NOT_RUN' > "$OUTPUT/summary.txt"
  exit 0
fi
if [[ "$PHASE" == round4-events ]]; then
  run events-build "$PYTHON" -B experiments/support/runner/opt010_events.py \
    --output "$OUTPUT/events-build" --kernel "$OUTPUT/kernel.elf"
  BACKENDS=("$BACKEND")
  [[ "$BACKEND" == both ]] && BACKENDS=(software-mmu host-mmu)
  for backend in "${BACKENDS[@]}"; do
    run "round4-events-$backend" checked_cargo_tests "$ROUND4_EVENT_COUNT" "$ROUND4_EVENT_SHA" ROUND4_EVENT_REQUIRED \
      env TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1 TXPLANE_RISCV32_KERNEL="$OUTPUT/kernel.elf" \
      TXPLANE_OPT010_OBJECT_FIXTURE="$OUTPUT/events-build/resolved.json" \
      "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p txplane-chain --no-default-features \
        --features "$backend-only,foundation-e2e" --test toolchain_roundtrip opt010_events::
  done
  printf '%s\n' 'L11_L12_events=PASS' 'L14_instance_units=PASS' 'L13_member_declarations=PENDING' \
    'L14_real_scoped_policies=PENDING' 'L15_function_hooks=PENDING' 'performance=NOT_RUN' \
    'full_T1_T10=NOT_RUN' > "$OUTPUT/summary.txt"
  echo "Round 4 event phase passed: $OUTPUT/summary.txt"
  exit 0
fi
if [[ "$PHASE" == round4-policies ]]; then
  run policies-build "$PYTHON" -B experiments/support/runner/opt010_policies.py \
    --output "$OUTPUT/policies-build" --kernel "$OUTPUT/kernel.elf"
  BACKENDS=("$BACKEND")
  [[ "$BACKEND" == both ]] && BACKENDS=(software-mmu host-mmu)
  for backend in "${BACKENDS[@]}"; do
    run "round4-policies-$backend" checked_cargo_tests "$ROUND4_POLICY_COUNT" "$ROUND4_POLICY_SHA" ROUND4_POLICY_REQUIRED \
      env TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1 TXPLANE_RISCV32_KERNEL="$OUTPUT/kernel.elf" \
      TXPLANE_OPT010_OBJECT_FIXTURE="$OUTPUT/policies-build/resolved.json" \
      "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p txplane-chain --no-default-features \
        --features "$backend-only,foundation-e2e" --test toolchain_roundtrip opt010_policies::
  done
  printf '%s\n' 'L14_real_scoped_policies=PASS' 'L13_member_declarations=PENDING' \
    'L15_function_hooks=PENDING' 'performance=NOT_RUN' 'full_T1_T10=NOT_RUN' > "$OUTPUT/summary.txt"
  exit 0
fi
if [[ "$PHASE" == round3-real ]]; then
  run objects-build "$PYTHON" -B experiments/support/runner/opt010_objects.py \
    --output "$OUTPUT/objects-build" --kernel "$OUTPUT/kernel.elf"
  run capacity-build "$PYTHON" -B experiments/support/runner/opt009_capacity.py prepare \
    --output "$OUTPUT/capacity-build" --kernel "$OUTPUT/kernel.elf" \
    --symbol-elf "$OUTPUT/kernel-symbols.elf" --memory-backend "$BACKEND"
  for backend in "${BACKENDS[@]}"; do
    run "round3-real-$backend" checked_cargo_tests "$ROUND3_REAL_COUNT" "$ROUND3_REAL_SHA" ROUND3_REAL_REQUIRED \
      env TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1 TXPLANE_RISCV32_KERNEL="$OUTPUT/kernel.elf" \
      TXPLANE_OPT010_OBJECT_FIXTURE="$OUTPUT/objects-build/resolved.json" \
      "$PYTHON" -B "$ROOT/scripts/txplane-build.py" run cargo test --offline --locked -p txplane-chain --no-default-features \
        --features "$backend-only,foundation-e2e" --test toolchain_roundtrip opt010_objects::
    run "capacity-$backend" "$PYTHON" -B experiments/support/runner/opt009_capacity.py run \
      --build "$OUTPUT/capacity-build" --output "$OUTPUT/capacity-$backend" --memory-backend "$backend"
    run "capacity-inventory-$backend" check_capacity_inventory "$OUTPUT/capacity-$backend" "$backend"
  done
  printf '%s\n' 'round3_admission_units=PASS' 'round3_type_units=PASS' 'round3_snapshot_compatibility=PASS' \
    'round3_object_execution=PASS' 'round3_capacity_execution=PASS' 'L10_DIRTY_PROTOCOL=PASS' \
    'Coin_mixed_creation=PENDING' 'T4_Foundation_T9_T10=PENDING' 'performance=NOT_RUN' 'full_T1_T10=NOT_RUN' > "$OUTPUT/summary.txt"
  echo "Round 3 object/capacity checks passed: $OUTPUT/summary.txt"
  exit 0
fi
run bytes-build make -C contract-examples/txplane_bytes_roundtrip verify-bpa
run loading-build "$PYTHON" -B experiments/support/runner/opt010_loading.py \
  --output "$OUTPUT/loading-build" --kernel "$OUTPUT/kernel.elf"
run capacity-build "$PYTHON" -B experiments/support/runner/opt009_capacity.py prepare \
  --output "$OUTPUT/capacity-build" --kernel "$OUTPUT/kernel.elf" \
  --symbol-elf "$OUTPUT/kernel-symbols.elf" --memory-backend "$BACKEND"
BACKENDS=("$BACKEND")
[[ "$BACKEND" == both ]] && BACKENDS=(software-mmu host-mmu)
for backend in "${BACKENDS[@]}"; do
  export TXPLANE_CONFIG_RECIPES="$(case "$backend" in host-mmu) echo host ;; *) echo software ;; esac)"
  run "l02-$backend" checked_cargo_tests "$L02_COUNT" "$L02_SHA" L02_REQUIRED \
    env TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1 TXPLANE_RISCV32_KERNEL="$OUTPUT/kernel.elf" \
    TXPLANE_OPT010_LOADING_FIXTURE="$OUTPUT/loading-build/resolved.json" \
    "$PYTHON" -B scripts/txplane-build.py cargo test --offline --locked -p txplane-chain --no-default-features --features "$backend-only" \
    --test toolchain_roundtrip
  if [[ "$backend" == software-mmu ]]; then
    snapshot_count="$SNAPSHOT_SOFTWARE_COUNT"; snapshot_sha="$SNAPSHOT_SOFTWARE_SHA"
    snapshot_required=SNAPSHOT_SOFTWARE_REQUIRED
  else
    snapshot_count="$SNAPSHOT_HOST_COUNT"; snapshot_sha="$SNAPSHOT_HOST_SHA"
    snapshot_required=SNAPSHOT_HOST_REQUIRED
  fi
  run "snapshot-$backend" checked_cargo_tests "$snapshot_count" "$snapshot_sha" "$snapshot_required" \
    "$PYTHON" -B scripts/txplane-build.py cargo test --offline --locked -p riscv32_vm --no-default-features \
    --features "$backend-only" --lib core::ecall::
  for index in "${!DIRECT_REQUIRED[@]}"; do
    DIRECT_CURRENT=("${DIRECT_REQUIRED[$index]}")
    run "actual-capacity-$backend-$index" checked_cargo_tests 1 "${DIRECT_SHA[$index]}" DIRECT_CURRENT \
      "$PYTHON" -B scripts/txplane-build.py cargo test --offline --locked -p riscv32_vm --no-default-features \
      --features "$backend-only" --lib "${DIRECT_REQUIRED[$index]}"
  done
  run "capacity-$backend" "$PYTHON" -B experiments/support/runner/opt009_capacity.py run \
    --build "$OUTPUT/capacity-build" --output "$OUTPUT/capacity-$backend" --memory-backend "$backend"
  run "capacity-inventory-$backend" check_capacity_inventory "$OUTPUT/capacity-$backend" "$backend"
done
printf '%s\n' 'round2_targeted_functional=PASS' 'round2_full_acceptance=PENDING' \
  'L01=PASS' 'L02=PASS' 'L03_GENERAL_BYTES=PASS' 'L04=PASS' 'L05=PASS' \
  'L06=PENDING_ROUND3' 'L07_CURRENT_BUDGET_ONLY' 'L08=PENDING_ROUND3' \
  'L09=PENDING_ROUND3' 'L10_SNAPSHOT_LIFECYCLE=PASS' \
  'L10_DIRTY_PROTOCOL=PENDING_ROUND3' 'L11=PENDING_ROUND4' 'L12=PENDING_ROUND4' \
  'L13=PENDING_ROUND4' 'L14=PENDING_ROUND4' 'L15=PENDING_ROUND4' 'L16=PENDING_ROUND5' \
  'performance=NOT_RUN' 'full_T1_T10=NOT_RUN' > "$OUTPUT/summary.txt"
echo "Round 2 targeted functional checks passed: $OUTPUT/summary.txt"
