#!/usr/bin/env bash
# T6-T8 Stable V1 final acceptance.
#
# This script keeps the component regression inventory, but a green unit/profile suite
# is not sufficient. Final acceptance also requires source-built artifacts and real
# cross-component evidence for every frozen T6-T8 case. An absent implementation or
# machine-checkable observation is reported as MISSING and fails closed; it is never
# converted into PASS or hidden behind a fixture fallback.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT" || exit 2
source "$REPO_ROOT/vm/scripts/build-toolchain-preflight.sh"
source "$REPO_ROOT/vm/scripts/acceptance-build-jobs.sh"
META_GENERATOR_BIN="$REPO_ROOT/sdk-and-tools/tools/source/gen_contract_meta/target/debug/gen_contract_meta"
RUN_ID="${TXPLANE_T6_T8_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
if [[ ! "$RUN_ID" =~ ^[A-Za-z0-9._-]+$ ]]; then
  printf 'TXPLANE_T6_T8_RUN_ID may contain only letters, digits, dot, underscore and dash\n' >&2
  exit 2
fi
# Stable/verification parents may route the durable evidence outside their
# disposable checkout.  The default remains the historical standalone root.
TARGET_ROOT="${TXPLANE_T6_T8_RESULTS:-$REPO_ROOT/target/t6-t8-e2e}"
TARGET_DIR="$TARGET_ROOT/runs/$RUN_ID"
MANIFEST="$TARGET_DIR/artifact-manifest.json"
ERROR_LOG="$TARGET_DIR/infrastructure-errors.txt"
PRODUCT_LOG="$TARGET_DIR/product-errors.txt"
MISSING_LOG="$TARGET_DIR/coverage-missing.txt"
CASE_LOG="$TARGET_DIR/acceptance-cases.txt"
OBSERVER_VALIDATION_LOG="$TARGET_DIR/observer-validation.log"
T6_OBSERVER_RECORDS="$TARGET_DIR/t6-host-observer.records"
T7_OBSERVER_RECORDS="$TARGET_DIR/t7-host-observer.records"
T8_OBSERVER_RECORDS="$TARGET_DIR/t8-host-observer.records"
PROFILE="${PROFILE:-$("${TXPLANE_CONFIG_PYTHON:-python3}" -B "$REPO_ROOT/scripts/configure.py" value --field build.host_profile)}" || exit 2
OFFLINE="${OFFLINE:-1}"
STRICT_SOURCE="${TXPLANE_STRICT_SOURCE:-1}"
FUNCTIONAL_ONLY="${TXPLANE_ACCEPTANCE_FUNCTIONAL_ONLY:-0}"
[[ "$FUNCTIONAL_ONLY" == 0 || "$FUNCTIONAL_ONLY" == 1 ]] || exit 2
if [[ "$STRICT_SOURCE" != 0 && "$STRICT_SOURCE" != 1 ]]; then
  printf 'TXPLANE_STRICT_SOURCE must be 0 or 1\n' >&2
  exit 2
fi
configure_kernel_build_cache || exit 2
configure_acceptance_build_jobs || exit 2
ACCEPTANCE_SCOPE=t6-t8-final-acceptance
SUCCESS_STATUS=PASS
if [[ "$STRICT_SOURCE" == 0 ]]; then
  ACCEPTANCE_SCOPE=t6-t8-development-integration
  SUCCESS_STATUS=DEV_PASS
fi
if [[ "$FUNCTIONAL_ONLY" == 1 ]]; then
  ACCEPTANCE_SCOPE=t6-t8-functional-acceptance
  [[ "$STRICT_SOURCE" == 1 ]] || ACCEPTANCE_SCOPE=t6-t8-functional-development
fi
FIB_SOAK_COUNT="${TXPLANE_T6_T8_FIB_SOAK_COUNT:-20}"
[[ "$FUNCTIONAL_ONLY" == 0 ]] || FIB_SOAK_COUNT=2
# Native security probes validate the Host-sealed module binding inside
# RV32 before executing the hook. Keep their semantic-denial budget separate
# from the deliberately constrained out-of-gas acceptance cases.
T7_NATIVE_SECURITY_RESOURCE_LIMIT=8000000
# Calibrate Function KCALL OOG against the successful run of the same workload.
# A fixed budget becomes stale when real Kernel instruction costs improve.
LIST_ONLY=0
CONTINUE_DIAGNOSTICS=0

KERNEL_DIR="$REPO_ROOT/kernel"
KERNEL_V1_ELF="$TARGET_DIR/kernel-stable-v1.elf"
KERNEL_V2_ELF="$TARGET_DIR/kernel-stable-v2.elf"
KERNEL_V1_CARGO_TARGET="$TARGET_DIR/kernel-build-v1"
KERNEL_V2_CARGO_TARGET="$TARGET_DIR/kernel-build-v2"
if [[ "$KERNEL_BUILD_CACHE" == 1 ]]; then
  KERNEL_V1_CARGO_TARGET="$KERNEL_DIR/target"
  # V2 must not overwrite V1's executable: Cargo locks end before Make copies it.
  KERNEL_V2_CARGO_TARGET="$TARGET_ROOT/build-cache/kernel-v2"
fi
KERNEL_V1_BUILD_COMMAND="$TARGET_DIR/kernel-build-v1.command.txt"
KERNEL_V2_BUILD_COMMAND="$TARGET_DIR/kernel-build-v2.command.txt"
KERNEL_RELEASE_IMPLEMENTATION="$TARGET_DIR/kernel-release-implementation.txt"
# Final acceptance freezes the two compared kernel feature sets. Development
# experiments belong in a separate script and cannot silently redefine them.
# The pair represents two byte-distinct but ABI-compatible Stable V1 releases.
# Release identity is independent from Profile/KCALL selection, so the V2
# artifact uses the dedicated release marker instead of profile-formal-min.
# SEV1 is acceptance evidence, absent from production clean Kernels. Keep the
# historical boundary watches explicit without enabling G3 stage instrumentation.
KERNEL_FEATURES="security-evidence"
KERNEL_V2_FEATURES="kernel-release-v2,security-evidence"
KERNEL_EFFECTIVE_FEATURES="stable-v1,security-evidence"
KERNEL_V2_EFFECTIVE_FEATURES="stable-v1,kernel-release-v2,security-evidence"
KERNEL_BUILD_PROFILE="release-lto"
KERNEL_WATCHPOINTS=""

MARKET_DIR="$REPO_ROOT/contract-examples/txplane_object_market"
MARKET_BPA="$MARKET_DIR/out/txplane_object_market.bpa"
TRUST_GROUP_DIR="$REPO_ROOT/contract-examples/txplane_trust_group"
TRUST_GROUP_BPA="$TARGET_DIR/txplane_trust_group.bpa"
ENTRYPROBE_DIR="$REPO_ROOT/contract-examples/txplane_t7_entryprobe"
ENTRYPROBE_BPA="$ENTRYPROBE_DIR/out/txplane_t7_entryprobe.bpa"
ENTRYPROBE_SECURITY_DIR="$REPO_ROOT/sdk-and-tools/security-modules"
ENTRYPROBE_ALLOW="$ENTRYPROBE_SECURITY_DIR/out/decision_guard_allow.elf"
ENTRYPROBE_DENY="$ENTRYPROBE_SECURITY_DIR/out/decision_guard_deny.elf"
ENTRYPROBE_ARGUMENT="$ENTRYPROBE_SECURITY_DIR/out/argument_constraint_guard.elf"
ENTRYPROBE_EVENT_SCHEMA="$ENTRYPROBE_SECURITY_DIR/out/event_schema_guard.elf"
ENTRYPROBE_NO_REENTRY="$ENTRYPROBE_SECURITY_DIR/out/no_reentry.elf"
ENTRYPROBE_ENTRY_FORM="$ENTRYPROBE_SECURITY_DIR/out/entry_form_guard.elf"
ENTRYPROBE_CALLER_RELATION="$ENTRYPROBE_SECURITY_DIR/out/caller_relation_guard.elf"
ENTRYPROBE_REQUIRED_CAPABILITY="$ENTRYPROBE_SECURITY_DIR/out/required_capability_guard.elf"
ENTRYPROBE_GRANT_SHAPE="$ENTRYPROBE_SECURITY_DIR/out/grant_shape_guard.elf"
ENTRYPROBE_CALLBACK_TOPOLOGY="$ENTRYPROBE_SECURITY_DIR/out/callback_topology_guard.elf"
ENTRYPROBE_KCALL_CALLER="$ENTRYPROBE_SECURITY_DIR/out/kcall_caller_guard.elf"
CALL_ROUTER_DIR="$REPO_ROOT/contract-examples/txplane_t7_call_router"
CALL_ROUTER_BPA="$CALL_ROUTER_DIR/out/txplane_t7_call_router.bpa"
T7_REENTRY_PAIR_DIR="$REPO_ROOT/contract-examples/txplane_t7_reentry_pair"
T7_REENTRY_PAIR_BPA="$T7_REENTRY_PAIR_DIR/out/txplane_t7_reentry_pair.bpa"
T7_KCALL_PROBE_DIR="$REPO_ROOT/contract-examples/txplane_t7_kcall_probe"
T7_KCALL_PROBE_BPA="$T7_KCALL_PROBE_DIR/out/txplane_t7_kcall_probe.bpa"
T7_OBJECT_EFFECT_PROBE_DIR="$REPO_ROOT/contract-examples/txplane_t7_object_effect_probe"
T7_OBJECT_EFFECT_PROBE_BPA="$T7_OBJECT_EFFECT_PROBE_DIR/out/txplane_t7_object_effect_probe.bpa"
T7_TRUST_GROUP_PAIR_DIR="$REPO_ROOT/contract-examples/txplane_t7_trust_group_pair"
T7_TRUST_GROUP_PAIR_BPA="$T7_TRUST_GROUP_PAIR_DIR/out/txplane_t7_trust_group_pair.bpa"
FIB_DIR="$REPO_ROOT/contract-examples/txplane_fib_entry"
FIB_BPA="$TARGET_DIR/txplane_fib_entry.bpa"
CHAIN_ASSETS="$TARGET_DIR/chain-fixtures"
export TXPLANE_CHAIN_FIXTURE_DIR="$CHAIN_ASSETS"
PACKER_MANIFEST="$REPO_ROOT/sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml"
SUITE4_LOCK="$REPO_ROOT/common/txplane_abi/releases/stable-v1/abi-lock.toml"
SUITE4_WIRE_MANIFEST="$REPO_ROOT/common/txplane_abi/releases/stable-v1/wire-manifest.txt"
HOST_OBSERVER="$REPO_ROOT/vm/scripts/e2e-txplane-t6-t8-host-observer.sh"
GOVERNANCE_DIR="$REPO_ROOT/contract-examples/txplane_t8_governance"
GOVERNANCE_BPA="$GOVERNANCE_DIR/out/txplane_t8_governance.bpa"
FUNCTION_KCALL_BPA="$GOVERNANCE_DIR/out/txplane_function_kcall_acceptance.bpa"
FUNCTION_MODULE_DIR="$REPO_ROOT/contract-examples/txplane_t8_function_kcall"
FUNCTION_MODULE_TXAR="$FUNCTION_MODULE_DIR/modules/merkle_verify/out/merkle_verify.txar"
SECURITY_MODULE_DIR="$REPO_ROOT/contract-examples/txplane_t7_entryprobe_v2/security-modules"
SECURITY_MODULE_TXAR="$SECURITY_MODULE_DIR/out/decision_guard_deny_stable.txar"
KCALL_SECURITY_MODULE_TXAR="$SECURITY_MODULE_DIR/out/kcall_request_guard.txar"
FUNCTION_SECURITY_MODULE_TXAR="$SECURITY_MODULE_DIR/out/kcall_function_guard.txar"
EFFECT_SECURITY_MODULE_TXAR="$SECURITY_MODULE_DIR/out/effect_commitment_guard.txar"
CROSS_DOMAIN_SECURITY_MODULE_TXAR="$SECURITY_MODULE_DIR/out/cross_domain_guard.txar"
T8_SECURITY_UPGRADE_DIR="$REPO_ROOT/contract-examples/txplane_t8_security_kernel_upgrade"
T8_SECURITY_UPGRADE_TXAR="$T8_SECURITY_UPGRADE_DIR/out/security_upgrade_guard.txar"

usage() {
  cat <<'EOF'
Usage: e2e-txplane-t6-t8.sh [--list [--continue-diagnostics]]

  --list  Verify the frozen regression inventory and print final acceptance cases.
  --continue-diagnostics  List every suite even after an inventory failure.

The default final acceptance requires a clean source tree. For local development only,
TXPLANE_STRICT_SOURCE=0 records but does not reject a dirty tree; success is
DEV_PASS with development scope, never a final acceptance PASS.
TXPLANE_T6_T8_FIB_SOAK_COUNT controls the real Fib soak transaction count
(default: 20; release/nightly jobs can raise it to 200).
TXPLANE_T6_T8_RUN_ID optionally supplies the evidence-directory identifier.
Final acceptance defaults to PROFILE=release. PROFILE=debug is only for local
development and cannot satisfy SourceAndSuiteRelease.
EOF
}

if [[ $# == 2 && "$1" == --list && "$2" == --continue-diagnostics ]]; then
  CONTINUE_DIAGNOSTICS=1
  set -- --list
fi
if [[ $# -gt 1 ]]; then usage >&2; exit 2; fi
case "${1:-}" in
  "") ;;
  --list) LIST_ONLY=1 ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac
if [[ ! "$FIB_SOAK_COUNT" =~ ^[1-9][0-9]*$ ]]; then
  log_prefix="TXPLANE_T6_T8_FIB_SOAK_COUNT"
  printf '%s must be a positive integer\n' "$log_prefix" >&2
  exit 2
fi
if [[ "$FUNCTIONAL_ONLY" == 0 ]] && (( 10#$FIB_SOAK_COUNT < 20 )); then
  printf 'TXPLANE_T6_T8_FIB_SOAK_COUNT must be at least 20 for final acceptance\n' >&2
  exit 2
fi
if [[ "$PROFILE" != "debug" && "$PROFILE" != "release" ]]; then
  printf 'PROFILE must be debug or release\n' >&2
  exit 2
fi
if [[ "$OFFLINE" == "1" ]]; then
  export CARGO_NET_OFFLINE=true
fi

EXPECTED_SUITE4_ABI=(
  protocol::stable_v1::tests::legacy_create_module_requirement_is_rejected
  protocol::stable_v1::records::domain_table::tests::user_create_sets_cannot_claim_any_kernel_namespace_type
  configuration::tests::note_rejects_missing_truncated_mixed_and_duplicate_identities
  configuration::tests::kernel_identity_rejects_invalid_readonly_elf_carriers
  protocol::stable_v1::records::ledger::member_event_catalog_checks_count_not_numeric_id_and_rejects_malformed_rows
  protocol::stable_v1::records::domain_table::tests::shared_dictionary_64_uses_positions_and_preserves_domain_isolation
  protocol::stable_v1::records::domain_table::tests::domain_32_limit_is_independent_of_global_64_dictionary
  protocol::stable_v1::records::execution_profile::rows::tests::object_execution_capacity_is_frozen_by_type_not_a_global_page_limit
  protocol::stable_v1::records::execution_profile::tests::frozen_type_directory_accepts_64_and_rejects_65_or_unsorted_ids
  protocol::stable_v1::records::entry_abi::string_value::tests::eap3_is_explicit_and_keeps_vector_validation_separate
  protocol::stable_v1::records::entry_abi::string_value::tests::utf8_byte_length_and_malformed_inputs
  protocol::stable_v1::records::entry_abi::struct_value::tests::schema_identity_bounds_and_canonical_names
  protocol::stable_v1::records::entry_abi::vector_u32::tests::bcs_tails_and_master_bytes_types_keep_distinct_tags_and_padding_checks
  protocol::stable_v1::records::entry_abi::vector_u32::tests::golden_and_boundary_vectors
  protocol::stable_v1::records::entry_abi::vector_u32::tests::native_and_wire_plans_agree_and_validate_dynamic_payloads
  protocol::stable_v1::records::entry_abi::vector_u32::tests::rejects_malformed_and_excessive_lengths
  protocol::stable_v1::records::slot::slot_allocator::tests::production_stamp_rejects_unadmitted_and_conflicting_bits
  protocol::stable_v1::records::buffer::tests::buffer_cannot_cross_the_new_slot_boundary
  protocol::stable_v1::records::pool::pool_deploy::tests::seals_reject_retired_128_mib_geometry_even_with_current_version
  protocol::stable_v1::records::trust_group::tests::complete_domain_must_fit_the_16_mib_slot_including_links_and_guards
  protocol::stable_v1::records::entry_abi::compact_tests::compact_bundle_validates_config_ranges_and_rejects_mixed_record_encodings
  protocol::stable_v1::records::entry_abi::compact_tests::compact_maximum_objects_have_no_reserved_slots_and_reject_malformed_extents
  protocol::stable_v1::records::entry_abi::compact_tests::compact_size_tracks_real_signature_and_plan_preserves_value_paths
  protocol::stable_v1::records::entry_abi::compact_tests::compact_zero_objects_variable_chain_and_return_only_keep_validation
  protocol::stable_v1::records::effect::tests::root_projection_paths_preserve_interleaved_results_and_reject_noncanonical_order
  protocol::stable_v1::records::capacity_observation::tests::validates_both_boundaries_and_rejects_absent_partial_or_over_limit_records
  protocol::stable_v1::records::memory::tests::dirty_capture_wire_is_batch_only_and_response_ranges_are_disjoint
  protocol::stable_v1::records::execution_profile::tests::profile_frame_capacity_matches_cumulative_history_and_call_admission
  protocol::stable_v1::records::artifact::gap_validation_tests::tests::all_gap_positions_and_covered_bytes_preserve_exact_results_and_input
  protocol::stable_v1::records::artifact::gap_validation_tests::tests::combined_bad_fields_and_extreme_ranges_preserve_first_error
  protocol::stable_v1::records::artifact::gap_validation_tests::tests::frozen_artifact_containers_and_metadata_failures
  protocol::stable_v1::records::entry_abi::tests::bytes256_is_exact_ordinary_input_with_no_object_authority
  protocol::stable_v1::records::entry_abi::tests::current_argument_layout_maximum_is_96_not_packet_capacity
  protocol::stable_v1::records::entry_abi::tests::four_combined_input_return_slots_keep_direction_local_offsets
  protocol::stable_v1::records::entry_abi::tests::four_input_slots_preserve_offsets_and_reject_packet_sized_payload
  protocol::stable_v1::records::effect::tests::current_design_layout_is_exactly_40_8_8
  protocol::stable_v1::records::effect::tests::operation_specific_lifecycle_rules_fail_closed
  protocol::stable_v1::records::entry_abi::tests::policy_config_ref_is_relative_bounded_and_exact
  protocol::stable_v1::records::execution_profile::tests::stable_kcall_capacity_is_the_full_profile_not_the_function_row_limit
  protocol::stable_v1::records::execution_profile::tests::stable_kcall_security_slices_are_canonical_disjoint_and_bounded
  protocol::stable_v1::records::execution_profile::tests::stable_object_capacity_remains_page_aligned
  protocol::stable_v1::records::hook::typed::tests::security_hook_payloads_and_output_have_stable_golden_bytes
  protocol::stable_v1::records::hook::helpers::evidence_tests::security_execution_evidence_has_frozen_layout_and_golden_bytes
  protocol::stable_v1::records::hook::helpers::evidence_tests::security_execution_evidence_rejects_wrong_header_or_size
  protocol::stable_v1::records::kcall::tests::call_request_contains_only_the_local_import_id
  protocol::stable_v1::records::kernel_config::tests::padding_scan_checks_maximum_size_boundaries_and_unused_capacity
  protocol::stable_v1::records::kernel_config::tests::padding_scan_matches_bytewise_oracle_for_layouts_and_each_body_byte
  protocol::stable_v1::records::kernel_config::tests::padding_scan_preserves_original_error_precedence
  protocol::stable_v1::records::kernel_config::tests::padding_scan_rejects_invalid_ranges_before_slicing
  protocol::stable_v1::records::kernel_config::tests::replay_applies_due_updates_in_height_then_sequence_order
  protocol::stable_v1::records::ledger::tests::v4_encoder_does_not_modify_short_output
  protocol::stable_v1::records::ledger::tests::v4_encodes_and_decodes_call_binding_slices
  protocol::stable_v1::records::ledger::tests::v4_fixed_records_match_documented_layout
  protocol::stable_v1::records::ledger::tests::v4_rejects_same_domain_external_binding
  protocol::stable_v1::records::memory::tests::v4_memory_layout_and_golden_bytes_are_stable
  protocol::stable_v1::records::memory::tests::v4_memory_rejects_missing_or_stray_load_handles
  protocol::stable_v1::tests::stable_selects_the_complete_t1_t10_family_set
  protocol::stable_v1::records::trust_group::rows::tests::binding_order_coverage_and_load_closure_are_enforced
  protocol::stable_v1::records::trust_group::rows::tests::frozen_record_layout_and_golden_bytes
  protocol::stable_v1::records::trust_group::rows::tests::placement_link_resolution_and_member_attribution_are_checked
  protocol::stable_v1::records::trust_group::rows::tests::trap_attribution_rejects_domain_end_before_last_member
  protocol::stable_v1::records::trust_group::rows::tests::zero_import_group_has_no_link_page
  protocol::stable_v1::records::trust_group::tests::links_start_at_slot_base_without_a_boot_prefix
  protocol::stable_v1::tests::stable_candidate_identity_is_not_a_release_approval
  support::rv32_module::tests::coverage_reference_matches_role_and_kernel_proofs_and_errors
  support::rv32_module::tests::coverage_reference_real_coin_source_final_image_and_rejections
  support::rv32_module::tests::coverage_reference_replays_existing_admission_cases
  support::rv32_module::tests::coverage_reference_scope_restores_after_unwind
  support::rv32_module::tests::coverage_state_predicate_preserves_slots_bytes_and_capacity_bounds
  support::rv32_module::tests::coverage_value_predicate_matches_join_for_all_variants_and_set_boundaries
  protocol::stable_v1::records::entry_abi::policy_prescan_tests::complete_bundles_and_each_byte_mutation_match_legacy_validator
  protocol::stable_v1::records::entry_abi::policy_prescan_tests::every_truncation_and_extreme_range_matches_legacy_validator
  protocol::stable_v1::records::entry_abi::policy_prescan_tests::all_four_config_refs_and_zero_length_offsets_keep_exact_errors
  protocol::stable_v1::records::entry_abi::policy_prescan_tests::combined_failures_and_entry_order_preserve_first_error
  protocol::stable_v1::records::entry_abi::compact_tests::compact_entry_count_and_actual_metadata_bytes_are_independent_budgets
  protocol::stable_v1::records::entry_abi::value_layout_tests::counted_value_plans_keep_small_records_small_and_reject_forged_rules
  protocol::stable_v1::records::entry_abi::value_layout_tests::dynamic_bytes_descriptor_counts_toward_both_directional_limits
  protocol::stable_v1::records::entry_abi::value_layout_tests::dynamic_tail_rejects_aliases_gaps_overflow_trailing_and_noncanonical_empty
  protocol::stable_v1::records::entry_abi::value_layout_tests::dynamic_values_and_sixty_four_objects_have_independent_directional_positions
  protocol::stable_v1::records::entry_abi::value_layout_tests::mixed_byte_object_layout_preserves_u32_offsets_paths_and_zero_padding
  protocol::stable_v1::records::entry_abi::value_layout_tests::parameterized_byte_types_are_bounded_and_do_not_alias_legacy_types
  protocol::stable_v1::records::layout::shared::capacity_layout_tests::admission_layout_is_disjoint_without_changing_slot_geometry
  protocol::stable_v1::records::hook::borrowed::tests::all_three_events_require_v4_exact_geometry_and_declared_facts
  protocol::stable_v1::records::hook::borrowed::tests::canonical_segments_borrow_ordinary_bytes_and_leave_object_slots_intact
  protocol::stable_v1::records::hook::borrowed::tests::normalization_rejects_overlapping_wrapping_and_out_of_bounds_ranges
  protocol::stable_v1::records::hook::borrowed::tests::spans_reject_wraparound_and_distinguish_absence_from_empty
  protocol::stable_v1::records::hook::provider::tests::persistent_golden_is_not_a_runtime_pointer_or_a_v1_module_record
  protocol::stable_v1::records::hook::provider::tests::provider_kinds_cannot_reinterpret_each_others_identity_or_configuration
  protocol::stable_v1::records::kernel_config::builtin::tests::explicit_version_and_activation_height
  protocol::stable_v1::records::kernel_config::builtin::tests::malformed_extension_fails_closed
  protocol::stable_v1::records::kernel_config::builtin::tests::prototype_v3_and_mixed_versions_fail_closed
  protocol::stable_v1::records::execution_profile::tests::v6_builtin_has_no_loaded_module_and_rejects_version_or_reference_substitution
  protocol::stable_v1::records::execution_profile::tests::v6_hook_order_is_binding_order_and_configs_cannot_cross_provider
  protocol::stable_v1::security_family_admission_tests::borrowed_family_is_explicit_and_old_family_unchanged
)
# Update the frozen full-library count together with its name digest. Only explicitly required cases are listed
# above. Discovery and summary share the frozen count independently of this run's results.
EXPECTED_SUITE4_ABI_COUNT=493
# chain-types library unit tests are maintained separately from experiment
# acceptance. Their names, count and results do not gate E01-E10. The Stable V1
# ABI inventory and real T6 deployment/closure evidence remain required.
EXPECTED_CHAIN_SUITE4=(
  process_package_restores_cached_kernel_before_canonical_validation
  external_package_cannot_inherit_cached_kernel_validation
  parallel_configuration_barriers_preserve_trusted_create_capability
  suite4_error_append_order_and_projection_are_checked_before_commit
  suite4_function_static_proof_rejects_zero_and_exceeding_stack_budget
  suite4_future_compatibility_failure_is_atomic_then_same_height_upgrade_succeeds
  suite4_governance_rejects_unexecutable_module_stack_before_commit
  suite4_module_errors_must_be_active_with_the_module
  suite4_package_freezes_one_config_view_per_block_and_round_trips
  suite4_policy_static_proof_rejects_zero_and_over_limit_stack_budget
  suite4_restore_preserves_the_older_block_start_view
  suite4_security_updates_keep_empty_slices_canonical_after_bound_modules
)
EXPECTED_SUITE4_RUNTIME=(
  vm::backends::txplane_rv32::execution_profile_builder::tests::fixed_row_tables_reject_empty_and_partial_rows
  vm::backends::txplane_rv32::execution_profile_builder::tests::function_error_projection_rebases_sorted_slice_without_widening
  vm::backends::txplane_rv32::execution_profile_builder::tests::module_placement_reserves_executable_tail_gaps_and_checks_capacity
  vm::backends::txplane_rv32::execution_profile_builder::tests::runtime_errors_are_sorted_independently_of_ledger_append_order
  vm::backends::txplane_rv32::execution_candidate::migrated_candidate_tests::activation_without_object_version_change_matches_cold_runtime
  vm::backends::txplane_rv32::execution_candidate::migrated_candidate_tests::candidate_rejects_mismatched_target_height
  vm::backends::txplane_rv32::execution_candidate::migrated_candidate_tests::current_execution_preserves_next_worker_and_its_activation_measurements
  vm::backends::txplane_rv32::execution_candidate::migrated_candidate_tests::due_background_candidate_is_not_hidden_by_old_active_image
  vm::backends::txplane_rv32::execution_candidate::migrated_candidate_tests::stale_background_candidate_cannot_cross_activation
  vm::backends::txplane_rv32::execution_candidate::migrated_candidate_tests::tampered_activation_is_rejected_cold_and_warm
  vm::backends::txplane_rv32::execution_candidate::migrated_candidate_tests::tampered_background_candidate_is_rejected_cold_and_warm
  vm::backends::txplane_rv32::execution_candidate::migrated_candidate_tests::tampered_transaction_runtime_is_rejected_cold_and_warm
  vm::backends::txplane_rv32::execution_candidate::migrated_candidate_tests::transaction_cache_matches_cold_runtime_across_activation
  vm::backends::txplane_rv32::execution_candidate::tests::cached_kernel_parse_survives_rebind_but_not_eviction_or_bad_source
  vm::backends::txplane_rv32::execution_candidate::tests::earlier_candidate_invalidates_later_background_work
  vm::backends::txplane_rv32::execution_candidate::tests::h9_to_h10_matches_cold_and_does_not_hit_old_profile
  vm::backends::txplane_rv32::execution_candidate::tests::mismatched_source_version_rejects_prepare_without_discarding_pending
  vm::backends::txplane_rv32::execution_candidate::tests::mismatched_source_versions_fail_even_on_a_cache_hit
  vm::backends::txplane_rv32::execution_candidate::tests::pending_survives_version_only_and_later_schedule_changes
  vm::backends::txplane_rv32::execution_candidate::tests::same_height_changed_content_replaces_pending
  vm::backends::txplane_rv32::execution_candidate::tests::source_version_and_future_schedule_keep_hot_active_identity
  vm::backends::txplane_rv32::execution_candidate::tests::t10_appending_height15_after20_and22_invalidates_the_nearest_candidate
  vm::backends::txplane_rv32::execution_code::tests::t10_module_cache_reuses_linked_code_and_counts_cold_builds
  vm::backends::txplane_rv32::execution_image::tests::pending_schedule_excluded_but_activation_changes_digest
  vm::backends::txplane_rv32::execution_image::tests::source_version_reseal_equals_cold_build_and_reuses_code
  vm::backends::txplane_rv32::execution_image::tests::stable_security_requires_explicit_v3_or_v4_and_rejects_historical_requirements
)
EXPECTED_SUITE4_POLICY=(
  genesis_policy_cross_domain_allows_denies_and_bounds_child_rights
  genesis_policy_missing_id_is_rejected_at_entry_admission
  genesis_policy_root_cannot_escalate_host_authority
  genesis_policy_root_deny_prevents_commit
  genesis_policy_root_executes_real_elf_and_commits
  policy_registration_rejects_wire_valid_unknown_call_atomically
)
EXPECTED_CHAIN_RUNNER=(
  workloads::tests::closure_only_loads_reachable_same_domain_members
  workloads::tests::closure_recursively_follows_group_and_external_calls
  workloads::tests::closure_rejects_missing_declared_target
  workloads::tests::deployed_entry_lookup_uses_the_selected_non_root_member
  workloads::tests::governance_genesis_freezes_artifact_and_config_layouts
  workloads::tests::kcall_request_uses_the_per_kcall_security_table
  workloads::tests::semantic_digest_binds_results_and_effect_kinds_not_cache_timing
  workloads::tests::workload_genesis_freezes_matching_layouts_and_bounded_capacities
)
EXPECTED_CHAIN_LOADGEN=(
  tests::backend_argument_overrides_selected_environment_without_changing_workload
  tests::backend_argument_rejects_missing_and_unknown_values
  tests::cross_domain_requires_explicit_package_and_uses_real_entry
  tests::explicit_fib_bpa_path_is_authoritative_and_fails_closed
  tests::flow_profile_argument_is_rejected_outside_the_profile_build
  tests::loop_mix_uses_explicit_package_and_fixed_guest_input
  tests::object_bulk_uses_cross_page_payload_and_fixed_call
  tests::object_effect_check_rejects_missing_wrong_or_deleted_ledger_material
  tests::object_effects_uses_explicit_package_and_fixed_write
  tests::reentry_requires_explicit_package_and_selects_callback_cycle
  tests::retired_fixture_cannot_be_selected
  tests::security_measurement_arguments_require_explicit_artifact_and_supported_hook
  tests::semantic_diagnostic_binds_input_receipt_and_unreported_ledger_bytes
)
if [[ "${TXPLANE_MEMORY_BACKEND:-software-mmu}" == host-mmu ]]; then
  EXPECTED_CHAIN_LOADGEN+=(tests::host_only_rejects_software_before_loadgen_work_starts)
fi
EXPECTED_T6_CHAIN=(
  chain::runner::tests::bpa_scalar_returns_follow_the_existing_entry_abi_capacity
  chain::runner::tests::host_handles_use_independent_namespaces
  chain::runner::tests::multi_member_domain_keeps_frozen_member_indices_and_domain_sorted_state
  chain::runner::tests::root_arguments_only_import_sender_slots_and_apply_builtin_policy_ceiling
  chain::runner::tests::root_arguments_publish_external_policy_authority_ceiling
  chain::runner::tests::root_only_metadata_projection_preserves_admission_and_call_closures
  chain::runner::tests::security_registration_rejects_unproved_code_without_partial_insert
  chain::runner::tests::suite4_entry_binding_config_is_copied_into_metadata_bundle
  chain::runner::tests::suite4_entry_security_catalog_rejects_missing_active_artifact
  chain::runner::tests::suite4_entry_security_catalog_uses_frozen_activation_height
  chain::runner::tests::t6_call_binding_rejects_missing_target_entry
  chain::runner::tests::t6_call_binding_rejects_same_domain_target
  chain::runner::tests::t6_deployment_is_atomic_and_freezes_the_group_directory
  chain::runner::tests::t6_load_plan_recursively_closes_group_links
  chain::runner::tests::t6_load_plan_selects_the_minimal_closed_member_set_and_keeps_holes
)
mapfile -t EXPECTED_PACKER <"$REPO_ROOT/vm/scripts/t6-t8-packer-tests.txt" || exit 2
EXPECTED_T7=(
  tech_point_7_asset_recipient_guard_checks_final_effect_atomically
  tech_point_7_event_obligation_guard_requires_event_material
  tech_point_7_global_transfer_policy_guard_combines_transfer_facts
  tech_point_7_grant_lineage_object_invariant_guard_protects_source_grant
  tech_point_7_object_effect_probe_executes_complete_lifecycle_matrix
  tech_point_7_recipient_guard_enforces_canonical_ownership_recipient
  tech_point_7_system_effect_quota_guard_enforces_operation_classes
  tech_point_7_call_router_executes_real_cross_domain_public_call
  tech_point_7_cross_domain_effect_only_binding_survives_empty_call_enter
  tech_point_7_callback_fixture_executes_cross_domain_a_b_a_cycle
  tech_point_7_callback_topology_guard_rejects_unauthorized_callback_path
  tech_point_7_caller_relation_guard_rejects_untrusted_entry_domain
  tech_point_7_call_enter_deny_prevents_target_execution_and_effects
  tech_point_7_call_enter_fib_limit_boundary_is_deterministic
  tech_point_7_call_payload_cannot_disable_mandatory_hook
  tech_point_7_combined_hook_deny_short_circuits_later_module
  tech_point_7_entry_call_hook_deny_prevents_target_guest
  tech_point_7_entry_effect_guard_deny_blocks_commit_after_system_allow
  tech_point_7_entry_form_guard_rejects_root_only_entry_from_child
  tech_point_7_entryprobe_fixture_family_validation_is_fail_closed
  tech_point_7_entryprobe_argument_constraint_guard_enforces_u32_boundaries
  tech_point_7_entry_runtime_record_freezes_hooks_and_effect_bindings
  tech_point_7_entryprobe_contract_executes_public_guarded_and_effect_entries
  tech_point_7_entryprobe_decision_guard_allow_allows_effect_probe
  tech_point_7_entryprobe_decision_guard_deny_blocks_effect_probe
  tech_point_7_entryprobe_effect_event_preserves_typed_u32_values
  tech_point_7_event_schema_guard_rejects_invalid_event_contract_side
  tech_point_7_grant_shape_guard_rejects_extra_mutable_grant
  tech_point_7_historical_security_profile_replay_is_deterministic
  tech_point_7_hook_upgrade_preserves_kernel_isa_and_hcalls
  tech_point_7_invalid_hook_decision_is_vm_execution_failed
  tech_point_7_invalid_hook_error_code_is_vm_execution_failed
  tech_point_7_invalid_security_elf_is_rejected_before_guest
  tech_point_7_kcall_binding_rejects_security_module_outside_profile
  tech_point_7_kcall_binding_security_module_deny_prevents_target_guest
  tech_point_7_kcall_caller_guard_checks_selected_kcall_and_caller_identity
  tech_point_7_kcall_probe_executes_one_entry_per_kcall_family
  tech_point_7_kcall_request_hook_deny_prevents_target_guest
  tech_point_7_manifest_rejects_noncanonical_entry_security_bindings
  tech_point_7_multiple_system_hooks_fail_closed_in_order
  tech_point_7_no_reentry_entry_scope
  tech_point_7_reentry_pair_executes_real_cross_domain_a_b_a_cycle
  tech_point_7_required_capability_guard_allows_cross_domain_object_grant
  tech_point_7_required_capability_guard_rejects_missing_capability_object
  tech_point_7_required_capability_then_grant_shape_denies_extra_grant_in_order
  tech_point_7_runtime_table_preserves_all_control_event_kinds
  tech_point_7_security_hook_exhausts_transaction_gas_and_rolls_back
  tech_point_7_security_hook_stack_overflow_is_rejected_at_deployment
  tech_point_7_second_priority_hook_combination_allows_only_after_all_allow
  tech_point_7_suite4_hook_payloads_have_golden_bytes
  tech_point_7_system_call_enter_deny_short_circuits_entry_hook
  tech_point_7_system_call_enter_runs_before_entry_call_enter
  tech_point_7_system_hook_binding_validation_is_fail_closed
  tech_point_7_trust_group_pair_executes_distinct_direct_and_ipc_routes
  tech_point_7_tx_effect_check_hook_deny_blocks_commit
  tech_point_7_unselected_kcall_hook_does_not_run
)
EXPECTED_T8=(
  tech_point_8_block_height_transition_requires_and_consumes_candidate
  tech_point_8_candidate_tracks_only_the_nearest_revision_identity
  tech_point_8_earlier_schedule_replays_future_profiles_atomically
  tech_point_8_governance_rejects_invalid_bindings
  tech_point_8_governance_schedule_capacity_fails_atomically
  tech_point_8_historical_profile_replay_is_deterministic
  tech_point_8_kernel_config_and_revision_have_golden_vectors
  tech_point_8_kernel_governance_exposes_three_update_entries
  tech_point_8_legacy_governance_cannot_activate_suite4_function_module
  tech_point_8_legacy_kcall_binding_cannot_override_suite4_dispatch
  tech_point_8_legacy_profile_service_is_inert_under_suite4
  tech_point_8_legacy_service_cannot_restore_retired_fresh_id
  tech_point_8_minikernel_profile_switch_freezes_kernel
  tech_point_8_minikernel_unified_got_links_closure
  tech_point_8_multiple_security_hooks_fail_closed_in_order
  tech_point_8_prelink_unified_got_links_closure
  tech_point_8_production_tables_codec_and_candidate_cache
  tech_point_8_profile_freezes_complete_configuration
  tech_point_8_profile_id_rejects_conflicting_content
  tech_point_8_profile_switch_changes_frozen_execution_package
  tech_point_8_retired_fresh_id_selector_fails_closed
  tech_point_8_revision_digest_covers_object_transfer_policy
  tech_point_8_same_height_updates_apply_in_schedule_order
  tech_point_8_security_hook_upgrade_preserves_kernel
  tech_point_8_suite4_ignores_legacy_invalid_service_artifact
  tech_point_8_system_hook_table_preserves_all_t7_hook_kinds
  tech_point_8_system_hook_replay_preserves_binding_append_order
)

# Final cases are deliberately broader than the component test inventory. Keep
# these names stable: cross-team implementations add executable evidence for a
# case; they do not silently remove the requirement.
FINAL_ACCEPTANCE_CASES=(
  SourceAndSuiteRelease
  CommonRealRv32Baseline
  T6AtomicDeployAndCanonicalClosure
  T6GeneratedTrustGroupArtifact
  T6RealSameDomainABA
  T6GeneratedGroupCallLowering
  T6MinimalSameDomainLoadSet
  T6DomainResourceInvariants
  T6MemberAttribution
  T6RetireRestoreEvict
  T6D1D2D3Performance
  T7NativeCallEnterBeforeViewPublish
  T7NativeKcallRequest
  T7NativeTxEffectCheck
  T7ComponentOrderingAuthorityAndFailClosed
  T7GroupBypassBoundary
  T7TrustedContextAndMemberEntryBindings
  T7CacheEquivalenceAndPerformance
  T8RealGovernanceContract
  T8ChainTimelineAndBlockBarrier
  T8FunctionKcallActivationAndFailureMatrix
  T8CompatibleKernelAndFunctionUpgrade
  T8SecuritySurvivesKernelUpgrade
  T8KernelConsumesRuntimeTables
  T8CandidateBackgroundBarrier
)
EXPECTED_FINAL_ACCEPTANCE_COUNT=25
EXPECTED_FINAL_ACCEPTANCE_SHA256="6f88701088ee15328d0e6b09c1166189661151dce2ae299091ef2b64ed55befc"

EXPECTED_K20_VM=(
  core::module_runtime::function_entries::tests::exact_exports_aliases_multimodule_capacity_and_missing_entries
  core::module_runtime::function_entries::tests::invalid_geometry_headers_and_unknown_markers_fail_closed
  core::module_runtime::image_seal::tests::provider_profile_publication_requires_matching_explicit_version
  core::module_runtime::image_seal::tests::seal_golden_and_every_binding_field_fail_closed
  core::module_runtime::image_seal::tests::self_consistent_but_invalid_header_is_not_admitted
  core::module_runtime::image_seal::tests::verified_publication_accepts_a_nonzero_byte_at_every_seal_position
  core::module_runtime::image_seal::tests::verified_publication_header_rejects_stale_identity_and_every_seal_header_change
  core::module_runtime::service_bindings::tests::every_carrier_byte_and_full_seal_identity_are_checked
  core::module_runtime::service_bindings::tests::kernel_capability_absence_is_explicit_and_corruption_never_falls_back
  core::module_runtime::service_bindings::tests::matcher_rejects_truncation_and_checks_unaligned_carriers
  core::module_runtime::service_bindings::tests::maximum_sparse_imports_and_alternating_modules_are_independent
  core::module_runtime::service_bindings::tests::zero_imports_and_invalid_dependency_shapes
  core::module_runtime::tests::bad_sha_descriptor_and_failed_rx_seal_never_publish_ready
  core::module_runtime::tests::bound_import_publication_rebind_and_readonly_lifetime
  core::module_runtime::tests::construction_seals_once_and_preserves_the_raw_validation_contract
  core::module_runtime::tests::e04_coin_native_function_declaration_cannot_bypass_static_admission
  core::module_runtime::tests::executable_scan_checks_kcall_entries_not_only_the_primary_entry
  core::module_runtime::tests::function_raw_admission_proves_capacity_stack_and_reuses_analysis
  core::module_runtime::tests::image_entry_bindings_publish_rebind_and_keep_historical_pages
  core::module_runtime::tests::invalid_or_failed_profile_publication_never_exposes_ready_and_reclaims_old_tail
  core::module_runtime::tests::module_page_layout_rejects_bad_maps_and_adjacent_executable_tails
  core::module_runtime::tests::module_pool_is_separated_from_kernel_main_image_by_a_non_executable_gap
  core::module_runtime::tests::non_v1_module_abi_is_rejected_fail_closed
  core::module_runtime::tests::policy_cannot_borrow_an_outer_functions_core_gateway
  core::module_runtime::tests::policy_raw_admission_requires_graph_and_stack_proof_once
  core::module_runtime::tests::prepared_host_content_reuses_only_content_not_runtime_admission
  core::module_runtime::tests::profile_producer_reuses_encoder_validation_and_rejects_bad_bindings
  core::module_runtime::tests::profile_publication_maps_and_seals_actual_pages_across_reclaim
  core::module_runtime::tests::provenance_rebind_reuses_modules_and_matches_full_raw_validation
  core::module_runtime::tests::publication_preserves_nx_holes_and_pins_data_for_raw_and_cached_images
  core::module_runtime::tests::publication_seals_exact_sha_and_rejects_writes_aliases_rebinding_and_republication
  core::module_runtime::tests::publication_uses_full_digest_without_legacy_fnv
  core::module_runtime::tests::raw_profile_claimed_seal_never_bypasses_complete_validation
  core::module_runtime::tests::read_only_seal_covers_existing_aliases_and_pins_the_selected_mapping
  core::module_runtime::tests::repeated_installation_reuses_validation_without_scanning_source_bytes
  core::module_runtime::tests::resealed_raw_runtime_cannot_bypass_full_executable_scan
  core::module_runtime::tests::runtime_cannot_be_published_after_private_gate_state_exists
  core::module_runtime::tests::selected_security_analysis_checks_every_export_and_host_premise
  core::module_runtime::tests::unbound_exports_participate_in_module_proof
  core::module_runtime::tests::verified_profile_publication_reuses_validation_and_binds_selected_version
)
# These two methods are compiled only by host-mmu-only. Shared prepared-content
# validation above is required by both backends.
if [[ "${TXPLANE_MEMORY_BACKEND:-software-mmu}" == host-mmu ]]; then
  EXPECTED_K20_VM+=(
    core::module_runtime::tests::host_only_marker_scan_does_not_memoize_bytes_or_skip_profile_validation
    core::module_runtime::tests::host_only_marker_scan_matches_legacy_search_for_binary_boundaries_and_suffixes
  )
fi
EXPECTED_K20_REAL=(
  k20_image_seal::tests::provider_profile_publication_requires_matching_explicit_version
  k20_image_seal::tests::seal_golden_and_every_binding_field_fail_closed
  k20_image_seal::tests::self_consistent_but_invalid_header_is_not_admitted
  k20_image_seal::tests::verified_publication_accepts_a_nonzero_byte_at_every_seal_position
  k20_image_seal::tests::verified_publication_header_rejects_stale_identity_and_every_seal_header_change
  k20_real_kernel_rejects_corrupt_seal_and_table_before_user
  k20_real_kernel_replay_preserves_result_and_stack_margin
)



declare -A EXPECTED_INVENTORY_SHA=(
  [k20_vm]=3d11a43c229e047c2686a33c2dd00d23e619645671f092d9c696be53d9d74969
  [k20_real]=cde01bf1543e727b5280500efc79d725965190a707c0e4c51798673d75d40cbb
  [suite4_abi]=a649b7efead6423adef07232fac50b2e48a076bd7f1b7b36bad7c9b0a535e8f0
  [chain_suite4]=ef42ea22133871128b11845bce9baec4ff08a439ddbda4499cd398aff03e1b50
  [module_runtime]=6e646f2b01a0fe4dfe3516e12ad9241b092318b01a993e2df83582e1f106e476
  [genesis_policy]=fb87ab422d8d9f0c56cfa46b9d53e4dfcf09406f284144d0a3734a246357c911
  [chain_runner]=2fbe4c5f3989c3043904b529af2eb82f5fb2352c0f9c6edc9f71eba3d2ca694d
  [chain_loadgen]=8d1580214c0fa86b7354f90a61b045f5a1948451f8de224f3af1514246edddf0
  [t6_chain]=33e0d42214626ffd910f2b7b04320748ef0e6a4b5eee2eee8f2a94db701acba7
  [packer]=5c99c6df1e793aaa173b04ec4059bcfb16c21fda4a4f9ab9486c335e8a10251e
  [t7]=739d611b33f1cfced071065f144c218577a86c73445b723e04e611abdc13c7e0
  [t8]=e1340ad2fb51882a70e0ea860d93677995f597f5c18e16a6660c0ddb9488ac5b
)
if [[ "${TXPLANE_MEMORY_BACKEND:-software-mmu}" == host-mmu ]]; then
  EXPECTED_INVENTORY_SHA[k20_vm]=a0b2f9ee36015c7042a0da3be869ce7d789c86763597b6e7ae4230fb66900178
  EXPECTED_INVENTORY_SHA[chain_loadgen]=4e986b149916e5be6779bac7ff9821897d2c25397903519f0177ff7b5ff1b06f
fi


declare -A SUITE_RUN_STATUS=()
INFRA_FAIL=0
PRODUCT_FAIL=0
COVERAGE_MISSING=0
LIST_MISMATCH=0
LIST_TARGET_TOTAL=0
LIST_TARGET_PASS=0
LIST_TARGET_FAIL=0
TEST_TARGET_TOTAL=0
TEST_TARGET_PASS=0
TEST_TARGET_FAIL=0
METHOD_DISCOVERED_TOTAL=0
METHOD_PASS_TOTAL=0
METHOD_FAIL_TOTAL=0
METHOD_IGNORED_TOTAL=0
BUILD_STEP_TOTAL=0
BUILD_STEP_PASS=0
BUILD_STEP_FAIL=0
PACKER_BUILD_OK=0
BUILD_FALLBACK_COUNT=0
BUILD_FALLBACK_SOURCE="strict-build-no-substitution"
RUNTIME_FALLBACK_COUNT="unknown"
RUNTIME_FALLBACK_SOURCE="unavailable"
SOURCE_COMMIT=""
SOURCE_DIRTY=0
SOURCE_STATUS="NOT_CHECKED"
MANIFEST_STATUS="NOT_WRITTEN"
KERNEL_STATUS="NOT_RUN"
MARKET_STATUS="NOT_RUN"
ENTRYPROBE_STATUS="NOT_RUN"
CALL_ROUTER_STATUS="NOT_RUN"
T7_PROFILE_FIXTURE_STATUS="NOT_RUN"
FIB_STATUS="NOT_RUN"
FIXTURE_STATUS="NOT_RUN"
TRUST_GROUP_STATUS="NOT_RUN"
T8_FIXTURE_STATUS="NOT_RUN"
T8_GOVERNANCE_STATUS="NOT_RUN"
T8_FUNCTION_STATUS="NOT_RUN"
T8_SECURITY_STATUS="NOT_RUN"
T8_SECURITY_UPGRADE_STATUS="NOT_RUN"
T8_UPGRADE_STATUS="NOT_RUN"
T8_CANDIDATE_STATUS="NOT_RUN"
T7_NATIVE_KCALL_STATUS="NOT_RUN"
T7_NATIVE_EFFECT_STATUS="NOT_RUN"
T7_NATIVE_CALL_STATUS="NOT_RUN"
T7_CACHE_STATUS="NOT_RUN"
T7_ENTRY_AUTHORITY_STATUS="NOT_RUN"
T6_LIFECYCLE_STATUS="NOT_RUN"
T6_PERFORMANCE_STATUS="NOT_RUN"
T7_GROUP_BYPASS_STATUS="NOT_RUN"
T6_MEMBER_ATTRIBUTION_STATUS="NOT_RUN"
SUITE_RELEASE_STATUS="NOT_RUN"
HOST_OBSERVER_STATUS="NOT_RUN"
REAL_T6_PASS=0
REAL_T6_FAIL=0
REAL_T6_MISSING=0
REAL_T6_PACKAGE_MEMBERS=0
REAL_T6_DEPENDENCIES=0
REAL_T6_KCALLS=0
REAL_T6_CROSS_DOMAIN_CALLS=0
GENERATED_T6_STATUS="NOT_RUN"
GENERATED_T6_PACKAGE_MEMBERS=0
GENERATED_T6_DEPENDENCIES=0
REAL_FIB_PASS=0
REAL_FIB_FAIL=0
REAL_FIB_MISSING=0
REAL_FIB_TRANSACTIONS=0
REAL_FIB_COMMITTED=0
REAL_FIB_INSTRUCTIONS=0
ACCEPTANCE_PASS=0
ACCEPTANCE_FAIL=0
ACCEPTANCE_SKIPPED=0
declare -A ACCEPTANCE_SEEN=()
FAILED_METHODS=()
INFRA_REASONS=()
PRODUCT_REASONS=()
MISSING_REASONS=()

log() { printf '%s\n' "$*"; }
record_infra() {
  INFRA_FAIL=$((INFRA_FAIL + 1))
  INFRA_REASONS+=("$1")
  printf '%s\n' "$1" >>"$ERROR_LOG"
  log "  INFRA FAIL  $1"
}
record_product() {
  PRODUCT_FAIL=$((PRODUCT_FAIL + 1))
  PRODUCT_REASONS+=("$1")
  printf '%s\n' "$1" >>"$PRODUCT_LOG"
  log "  PRODUCT FAIL  $1"
}
record_missing() {
  COVERAGE_MISSING=$((COVERAGE_MISSING + 1))
  MISSING_REASONS+=("$1")
  printf '%s\n' "$1" >>"$MISSING_LOG"
  log "  COVERAGE MISSING  $1"
}

reason_hex() {
  printf '%s' "$1" | od -An -tx1 | tr -d ' \n'
}

observer_case_valid() {
  local path="$1" case_name="$2"
  [[ -f "$path" ]] || return 2
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO_ROOT/vm/scripts${PYTHONPATH:+:$PYTHONPATH}" \
  python3 - "$path" "$case_name" "$RUN_ID" "$SOURCE_COMMIT" \
    "$TARGET_DIR" "$KERNEL_V1_ELF" "$KERNEL_V2_ELF" \
    "market=$MARKET_BPA" "trust_group=$TRUST_GROUP_BPA" \
    "entryprobe=$ENTRYPROBE_BPA" "fib=$FIB_BPA" \
    "call_router=$CALL_ROUTER_BPA" \
    "kcall_handler=$CHAIN_ASSETS/kcall_handler.elf" \
    "governance=$GOVERNANCE_BPA" "function_kcall=$FUNCTION_KCALL_BPA" \
    "function_module=$FUNCTION_MODULE_TXAR" \
    "security_module=$SECURITY_MODULE_TXAR" \
    "kcall_security_module=$KCALL_SECURITY_MODULE_TXAR" \
    "governance_kcall_security_module=$FUNCTION_SECURITY_MODULE_TXAR" \
    "effect_security_module=$EFFECT_SECURITY_MODULE_TXAR" \
    "cross_domain_security_module=$CROSS_DOMAIN_SECURITY_MODULE_TXAR" \
    "security_kernel_upgrade_module=$T8_SECURITY_UPGRADE_TXAR" \
    >>"$OBSERVER_VALIDATION_LOG" 2>&1 <<'PY'
import hashlib
import json
import os
import pathlib
import re
import shlex
import sys
from t7_security_evidence import verify as verify_kernel_evidence

path = pathlib.Path(sys.argv[1])
case = sys.argv[2]
run_id = sys.argv[3]
source_commit = sys.argv[4]
target_dir = pathlib.Path(sys.argv[5]).resolve()
kernel_paths = [pathlib.Path(value) for value in sys.argv[6:8]]
artifact_paths = {}
for value in sys.argv[8:]:
    role, raw_path = value.split("=", 1)
    artifact_paths[role] = pathlib.Path(raw_path)


def fail(message):
    print(f"{path.name}:{case}: {message}")
    raise SystemExit(1)


def missing(message):
    print(f"{path.name}:{case}: {message}")
    raise SystemExit(2)


def parse(line):
    try:
        tokens = shlex.split(line)
    except ValueError as error:
        fail(f"invalid quoting: {error}")
    if not tokens or tokens[0] != "TXPLANE_ACCEPTANCE_OBSERVATION":
        return None
    record = {}
    for token in tokens[1:]:
        if "=" not in token:
            fail(f"token is not key=value: {token}")
        key, value = token.split("=", 1)
        if not key or key in record:
            fail(f"empty or duplicate key: {key}")
        record[key] = value
    return record


records = []
for line in path.read_text(encoding="utf-8").splitlines():
    record = parse(line)
    if record is not None and record.get("case") == case:
        records.append(record)
if not records:
    missing("record is absent")
if len(records) != 1:
    fail(f"expected exactly one record, found {len(records)}")
r = records[0]


def equal(key, expected):
    actual = r.get(key)
    if actual != str(expected):
        fail(f"{key}={actual!r}, expected {expected!r}")


def integer(key, minimum=None):
    value = r.get(key)
    if value is None or not re.fullmatch(r"-?[0-9]+", value):
        fail(f"{key} is not an integer")
    value = int(value)
    if minimum is not None and value < minimum:
        fail(f"{key}={value}, expected >= {minimum}")
    return value


def digest(key):
    value = r.get(key, "")
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        fail(f"{key} is not a lowercase SHA-256 digest")
    return value


def role_artifact(role, key="artifact_sha256"):
    value = digest(key)
    expected = artifact_hashes.get(role)
    if expected is None:
        fail(f"canonical {role} artifact is absent from this run")
    if value != expected:
        fail(f"{key} does not match this run's {role} artifact")
    return value


def different(left, right):
    if r.get(left) == r.get(right):
        fail(f"{left} and {right} must differ")


def same(left, right):
    if r.get(left) != r.get(right):
        fail(f"{left} and {right} must match")


equal("schema", "txplane.acceptance.observer.v1")
equal("case", case)
equal("run_id", run_id)
equal("source_commit", source_commit)
equal("source", "host-observer")
if "status" in r:
    fail("self-declared status is forbidden; provide raw observations")
equal("backend", "TxPlaneRv32")
equal("build_profile", "release")
equal("kernel_profile", "release-lto")
equal("configured_backend_count", 1)
equal("fallback_count", 0)

raw_name = r.get("raw_evidence_file", "")
if not raw_name or pathlib.Path(raw_name).is_absolute():
    fail("raw_evidence_file must be a relative path inside this run")
raw_path = (target_dir / raw_name).resolve()
if not raw_path.is_relative_to(target_dir) or raw_path == path.resolve():
    fail("raw_evidence_file escapes the run or points at the observer record")
if not raw_path.is_file() or raw_path.stat().st_size == 0:
    fail("raw evidence file is missing or empty")
raw_digest = hashlib.sha256(raw_path.read_bytes()).hexdigest()
if digest("raw_evidence_sha256") != raw_digest:
    fail("raw_evidence_sha256 does not match the raw evidence file")

raw_events = []
scenario_id = r.get("scenario_id", "")
if not scenario_id or not re.fullmatch(r"[A-Za-z0-9._:-]+", scenario_id):
    fail("scenario_id is absent or malformed")
for line_number, line in enumerate(raw_path.read_text(encoding="utf-8").splitlines(), 1):
    if not line.strip():
        continue
    try:
        event = json.loads(line)
    except json.JSONDecodeError as error:
        fail(f"raw evidence line {line_number} is not JSON: {error}")
    if not isinstance(event, dict):
        fail(f"raw evidence line {line_number} is not an object")
    expected_common = {
        "schema": "txplane.host.raw-event.v1",
        "case": case,
        "run_id": run_id,
        "source_commit": source_commit,
        "scenario_id": scenario_id,
        "producer": "vm-host",
        "backend": "TxPlaneRv32",
    }
    for key, expected in expected_common.items():
        if event.get(key) != expected:
            fail(f"raw evidence line {line_number} has {key}={event.get(key)!r}, expected {expected!r}")
    raw_events.append(event)
if not raw_events:
    fail("raw evidence contains no host events")
equal("raw_event_count", len(raw_events))

kernel_cases = {
    "T7NativeKcallRequest": ("kcall", "run-t7-native-kcall.log"),
    "T7NativeTxEffectCheck": ("effect", "run-t7-native-effect.log"),
    "T7NativeCallEnterBeforeViewPublish": ("call", "run-t7-native-call-cross.log"),
}
if case in kernel_cases:
    kind, default_log = kernel_cases[case]
    for event in raw_events:
        logfile = "run-t8-security-call-enter.log" if event["phase"].startswith("root-") else default_log
        try:
            verify_kernel_evidence(event, (target_dir / logfile).read_text(), kind)
        except (ValueError, OSError) as error:
            fail(str(error))

def raw_text(value):
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, list):
        return ",".join(raw_text(item) for item in value)
    return str(value)


if "transaction_id" in r and all("transaction_id" in event for event in raw_events):
    correlated_events = [
        event for event in raw_events
        if raw_text(event.get("transaction_id", "")) == r["transaction_id"]
    ]
    if not correlated_events:
        fail("no raw event matches the observation transaction_id")
else:
    correlated_events = raw_events
raw_values = {
    (key, raw_text(value))
    for event in correlated_events
    for key, value in event.items()
}
record_only = {
    "schema", "case", "run_id", "source_commit", "source",
    "scenario_id",
    "raw_evidence_file", "raw_evidence_sha256", "raw_event_count",
    "evidence_digest", "run_a_log_sha256", "run_b_log_sha256",
}
for key, value in r.items():
    if key not in record_only and (key, value) not in raw_values:
        fail(f"{key}={value!r} is not backed by any canonical raw host event")


def raw_together(*keys):
    for event in correlated_events:
        if all(key in r and raw_text(event.get(key, "")) == r[key] for key in keys):
            return
    fail(f"raw host evidence does not correlate fields together: {','.join(keys)}")


def exact_run_log(key, filename):
    log_path = target_dir / filename
    if not log_path.is_file() or log_path.stat().st_size == 0:
        fail(f"canonical subrun log is missing: {filename}")
    expected = hashlib.sha256(log_path.read_bytes()).hexdigest()
    if digest(key) != expected:
        fail(f"{key} does not match {filename}")
    return expected


def raw_in_subrun(subrun_id, log_sha256, *keys):
    for event in correlated_events:
        if event.get("subrun_id") != subrun_id:
            continue
        if event.get("subrun_log_sha256") != log_sha256:
            continue
        if all(key in r and raw_text(event.get(key, "")) == r[key] for key in keys):
            return
    fail(f"raw host evidence does not bind {subrun_id} to its canonical log and fields")

provided_evidence_digest = digest("evidence_digest")
canonical_record = "".join(
    f"{key}={r[key]}\n" for key in sorted(r) if key != "evidence_digest"
).encode()
if hashlib.sha256(canonical_record).hexdigest() != provided_evidence_digest:
    fail("evidence_digest does not match the canonical observation fields")

known_kernel_hashes = {
    hashlib.sha256(kernel.read_bytes()).hexdigest()
    for kernel in kernel_paths
    if kernel.is_file() and kernel.stat().st_size > 0
}
if not known_kernel_hashes:
    fail("no source-built kernel exists for evidence binding")
if digest("kernel_sha256") not in known_kernel_hashes:
    fail("kernel_sha256 is not one of this run's source-built kernels")
artifact_hashes = {
    role: hashlib.sha256(artifact.read_bytes()).hexdigest()
    for role, artifact in artifact_paths.items()
    if artifact.is_file() and artifact.stat().st_size > 0
}

if case == "CommonRealRv32Baseline":
    requested = integer("requested_invocations", 2 if os.environ.get("TXPLANE_ACCEPTANCE_FUNCTIONAL_ONLY", "0") == "1" else 20)
    transactions = integer("transactions", requested + 1)
    equal("committed", transactions)
    integer("native_instructions", 1)
    equal("guest", "fib")
    equal("guest_result", 55)
    equal("fixture_markers", 0)
    digest("transaction_digest")
    digest("stdout_digest")
    raw_together("transactions", "committed", "native_instructions", "transaction_digest")
    role_artifact("fib")
elif case == "T6RealSameDomainABA":
    integer("transaction_id", 1)
    equal("deploy_status", "Committed")
    equal("invoke_status", "Committed")
    equal("package_members", 2)
    equal("dependency_count", 1)
    equal("group_path", "A-B-A")
    equal("same_domain", 1)
    equal("group_call_count", 2)
    equal("cross_domain_call_count", 0)
    equal("new_kernel_frame_count", 0)
    integer("native_instructions", 1)
    digest("result_digest")
    digest("receipt_digest")
    raw_together("group_path", "group_call_count", "cross_domain_call_count", "result_digest")
    role_artifact("market")
elif case == "T6GeneratedGroupCallLowering":
    integer("transaction_id", 1)
    equal("receipt_status", "Committed")
    equal("caller", "group_caller")
    equal("callee", "group_callee")
    equal("argument", 7)
    equal("first_result", 8)
    equal("repeat_result", 8)
    equal("callee_invocations", 2)
    equal("first_path", "group-link")
    equal("repeat_path", "group-link")
    caller_heap = integer("caller_heap_base", 1)
    callee_heap = integer("callee_heap_base", 1)
    if caller_heap == callee_heap:
        fail("caller and callee heaps must be independent")
    equal("cross_member_pointer_supported", 1)
    integer("independent_runs", 2)
    equal("run_a_cold_invocations", 1)
    equal("run_a_warm_invocations", 1)
    equal("run_b_cold_invocations", 1)
    equal("run_b_warm_invocations", 1)
    same("run_a_result_digest", "run_b_result_digest")
    same("run_a_layout_digest", "run_b_layout_digest")
    same("run_a_pointer_digest", "run_b_pointer_digest")
    digest("run_a_result_digest")
    digest("run_a_layout_digest")
    digest("run_a_pointer_digest")
    run_a_log = exact_run_log("run_a_log_sha256", "run-generated-trust-group-a.log")
    run_b_log = exact_run_log("run_b_log_sha256", "run-generated-trust-group-b.log")
    raw_in_subrun(
        "a", run_a_log, "run_a_result_digest", "run_a_layout_digest",
        "run_a_pointer_digest", "run_a_cold_invocations", "run_a_warm_invocations",
    )
    raw_in_subrun(
        "b", run_b_log, "run_b_result_digest", "run_b_layout_digest",
        "run_b_pointer_digest", "run_b_cold_invocations", "run_b_warm_invocations",
    )
    integer("native_instructions", 1)
    role_artifact("trust_group")
    digest("receipt_digest")
elif case == "T6MinimalSameDomainLoadSet":
    integer("transaction_id", 1)
    integer("domain_load_handle", 1)
    equal("domain_member_indices", "0,1,2")
    equal("loaded_members", "0,1")
    equal("unmapped_members", 2)
    equal("member_2_same_domain", 1)
    equal("same_domain_hole", 1)
    digest("layout_digest")
    role_artifact("trust_group")
elif case == "T6DomainResourceInvariants":
    integer("transaction_id", 1)
    for key in ("frame_delta", "slot_delta", "view_delta", "grant_delta", "hook_delta"):
        equal(key, 0)
    for key in ("stack_restored", "sp_restored", "ra_restored", "argument_restored"):
        equal(key, 1)
    integer("cross_domain_frame_delta", 1)
    digest("receipt_digest")
    role_artifact("trust_group")
elif case == "T6MemberAttribution":
    integer("transaction_id", 1)
    integer("trap_pc", 1)
    equal("contract_handle", 0)
    equal("contract", "group_callee")
    equal("member_index", 0)
    for key in ("kcall_attributed", "create_attributed", "event_attributed", "error_attributed"):
        equal(key, 1)
    digest("attribution_digest")
    role_artifact("trust_group")
elif case == "T6RetireRestoreEvict":
    integer("transaction_id", 1)
    for key in ("retire", "restore", "evict", "link_restored", "stack_restored"):
        equal(key, 1)
    equal("post_retire_link_unreachable", 1)
    equal("post_evict_stack_unreachable", 1)
    equal("fee_deterministic", 1)
    digest("lifecycle_digest")
    role_artifact("call_router")
elif case == "T6D1D2D3Performance":
    integer("samples", 20)
    integer("cold_samples", 20)
    integer("warm_samples", 20)
    equal("member_counts", "2,3")
    equal("load_ratios", "partial,full")
    equal("call_counts", "1,8")
    equal("argument_bytes", "4,4096")
    for key in (
        "d1_native_instructions", "d2_native_instructions", "d3_native_instructions",
        "d1_mapping_ns", "d2_mapping_ns", "d3_mapping_ns",
        "d1_copy_bytes", "d2_copy_bytes", "d3_copy_bytes",
        "d1_peak_bytes", "d2_peak_bytes", "d3_peak_bytes",
    ):
        integer(key, 1)
    d1_events = integer("d1_boundary_events", 1)
    d2_events = integer("d2_boundary_events", 0)
    if d2_events >= d1_events:
        fail("D2 must use fewer boundary events than D1")
    same("d1_result_digest", "d2_result_digest")
    same("d1_result_digest", "d3_result_digest")
    digest("d1_result_digest")
    raw_together("d1_result_digest", "d2_result_digest", "d3_result_digest")
    raw_together("d1_boundary_events", "d2_boundary_events")
    role_artifact("trust_group")
elif case == "T7NativeCallEnterBeforeViewPublish":
    integer("transaction_id", 1)
    equal("origin", "kernel")
    equal("paths", "root,cross-domain")
    equal("allow_count", 2)
    equal("deny_count", 2)
    if integer("event_ordinal", 0) >= integer("view_publish_ordinal", 1):
        fail("CALL_ENTER must precede MemoryView publication")
    raw_together("event_ordinal", "view_publish_ordinal")
    equal("denied_memory_batch_count", 0)
    role_artifact("call_router")
    role_artifact("cross_domain_security_module", "security_module_sha256")
    role_artifact("fib", "root_artifact_sha256")
    role_artifact("security_module", "root_security_module_sha256")
elif case == "T7NativeKcallRequest":
    integer("transaction_id", 1)
    equal("origin", "kernel")
    integer("kcall_id", 1)
    if integer("event_ordinal", 0) >= integer("handler_ordinal", 1):
        fail("KCALL_REQUEST must precede handler execution")
    raw_together("event_ordinal", "handler_ordinal")
    equal("deny_handler_invocations", 0)
    role_artifact("fib")
    role_artifact("kcall_security_module", "security_module_sha256")
elif case == "T7NativeTxEffectCheck":
    integer("transaction_id", 1)
    equal("origin", "kernel")
    if integer("event_ordinal", 0) >= integer("effect_stage_ordinal", 1):
        fail("TX_EFFECT_CHECK must precede effect staging")
    raw_together("event_ordinal", "effect_stage_ordinal")
    equal("deny_host_stage_count", 0)
    role_artifact("fib")
    role_artifact("effect_security_module", "security_module_sha256")
    digest("effect_material_digest")
elif case == "T7GroupBypassBoundary":
    integer("transaction_id", 1)
    equal("group_hook_delta", 0)
    equal("cross_domain_hook_delta", 1)
    equal("group_result", 8)
    equal("cross_domain_result", 8)
    equal("group_path", "jalr")
    equal("cross_domain_path", "kcall")
    role_artifact("trust_group")
    role_artifact("call_router", "cross_artifact_sha256")
elif case == "T7TrustedContextAndMemberEntryBindings":
    integer("transaction_id", 1)
    integer("domain_load_handle", 1)
    integer("caller_contract_handle", 0)
    integer("callee_contract_handle", 0)
    different("caller_contract_handle", "callee_contract_handle")
    integer("caller_entry_id", 0)
    integer("callee_entry_id", 0)
    equal("same_domain", 1)
    digest("caller_abi_digest")
    digest("callee_abi_digest")
    digest("caller_hook_set_digest")
    digest("callee_hook_set_digest")
    digest("caller_effect_binding_digest")
    digest("callee_effect_binding_digest")
    digest("caller_entry_binding_digest")
    digest("callee_entry_binding_digest")
    different("caller_entry_binding_digest", "callee_entry_binding_digest")
    equal("public_from_root", "Allowed")
    equal("public_from_member", "Allowed")
    equal("root_only_from_root", "Allowed")
    equal("root_only_from_member", "Rejected")
    equal("caller_set_allowed", "Allowed")
    equal("caller_set_denied", "Rejected")
    for key in (
        "forged_caller_rejected", "forged_domain_rejected", "forged_frame_rejected",
        "forged_grant_rejected", "forged_effect_rejected",
    ):
        equal(key, 1)
    role_artifact("trust_group")
elif case == "T7CacheEquivalenceAndPerformance":
    integer("samples", 20)
    same("cold_result_digest", "warm_result_digest")
    same("cold_event_digest", "warm_event_digest")
    digest("cold_result_digest")
    digest("cold_event_digest")
    raw_together("cold_result_digest", "warm_result_digest")
    raw_together("cold_event_digest", "warm_event_digest")
    integer("cold_native_instructions", 1)
    integer("warm_native_instructions", 1)
    integer("cache_hits", 1)
    for key in ("cold_parse_ns", "warm_parse_ns", "cold_prelink_ns", "warm_prelink_ns"):
        integer(key, 0)
    equal("failed_run_cache_pollution", 0)
    role_artifact("call_router")
elif case == "T8RealGovernanceContract":
    integer("transaction_id", 1)
    equal("origin", "rv32")
    equal("entries", 3)
    equal("entry_names", "update-kernel,extend-function,extend-security")
    equal("committed_receipts", 3)
    equal("unauthorized_rejected", 1)
    equal("incompatible_rejected", 1)
    equal("readonly_artifacts", 1)
    equal("ordinary_transaction_path", 1)
    equal("activation_barrier", "PASS")
    integer("native_instructions", 1)
    before = integer("config_version_before", 0)
    after = integer("config_version_after", 1)
    if after <= before:
        fail("governance must advance config version")
    integer("scheduled_changes_delta", 3)
    role_artifact("governance")
    digest("receipts_digest")
elif case == "T8FunctionKcallActivationAndFailureMatrix":
    integer("transaction_id", 1)
    equal("before_activation", "Rejected")
    equal("after_activation", "Committed")
    for key in (
        "unauthorized_governance", "duplicate_kcall_id", "abi_mismatch",
        "capacity_exceeded", "invalid_binding", "missing_handler", "handler_fault",
        "registered_error", "out_of_gas", "illegal_hcall",
    ):
        equal(key, "Rejected")
    same("result_digest_a", "result_digest_b")
    digest("result_digest_a")
    role_artifact("function_kcall")
    role_artifact("function_module", "handler_sha256")
elif case == "T8CompatibleKernelAndFunctionUpgrade":
    before_kernel = digest("kernel_before_sha256")
    after_kernel = digest("kernel_after_sha256")
    different("kernel_before_sha256", "kernel_after_sha256")
    if {before_kernel, after_kernel} != known_kernel_hashes:
        fail("kernel_before/after_sha256 must be this run's exact kernel pair")
    role_artifact("function_module", "module_before_sha256")
    role_artifact("function_module", "module_after_sha256")
    same("module_before_sha256", "module_after_sha256")
    equal("compatibility_checked", 1)
    equal("incompatible_rejected", 1)
    equal("historical_replay", 1)
    equal("before_workload", "Committed")
    equal("after_workload", "Committed")
    same("before_result_digest", "after_result_digest")
    digest("before_result_digest")
    raw_together("kernel_before_sha256", "kernel_after_sha256")
    raw_together("before_result_digest", "after_result_digest")
elif case == "T8KernelConsumesRuntimeTables":
    equal("consumer", "kernel")
    digest("runtime_table_digest")
    integer("kcall_binding_count", 1)
    integer("system_hook_binding_count", 1)
    integer("handler_dispatches", 1)
    digest("config_revision_digest")
    equal("host_dispatch_bypass", 0)
    role_artifact("function_module", "handler_sha256")
    role_artifact("security_module", "security_handler_sha256")
    equal("security_failure_kind", "SemanticError")
    equal("security_failure_code", 33539)
elif case == "T8CandidateBackgroundBarrier":
    equal("mode", "background")
    equal("barrier", "block-start")
    integer("samples", 20)
    prepare = integer("prepare_ns", 1)
    overlap = integer("overlap_ns", 0)
    exposed = integer("exposed_ns", 0)
    if exposed != max(prepare - overlap, 0):
        fail("exposed_ns must equal max(prepare_ns-overlap_ns, 0)")
    raw_together("prepare_ns", "overlap_ns", "exposed_ns")
    integer("sync_prepare_ns", 1)
    integer("cold_prepare_ns", 1)
    integer("warm_prepare_ns", 0)
    equal("warm_cache_hit", 1)
    equal("activation_before_barrier", 0)
    equal("activation_at_barrier", 1)
    integer("first_transaction_latency_ns", 1)
    integer("pre_activation_committed", 1)
    equal("timeline_change_invalidated_candidate", 1)
else:
    fail("acceptance case has no raw-observation validator")

print(f"{path.name}:{case}: valid")
PY
}

observer_acceptance_case() {
  local point="$1" name="$2" owner="$3" evidence="$4" pass_reason="$5" missing_reason="$6"
  observer_case_valid "${7}" "$name"
  local validation_status=$?
  case "$validation_status" in
    0) acceptance_case "$point" "$name" PASS "$owner" "$evidence" "$pass_reason" ;;
    2) acceptance_case "$point" "$name" MISSING "$owner" "$evidence" "$missing_reason" ;;
    *) acceptance_case "$point" "$name" FAIL "$owner" "$evidence" \
      "Host observations failed independent raw evidence validation. See $OBSERVER_VALIDATION_LOG" ;;
  esac
}

acceptance_case() {
  local point="$1" name="$2" status="$3" owner="$4" evidence="$5" reason="$6"
  local known=0 expected
  for expected in "${FINAL_ACCEPTANCE_CASES[@]}"; do
    [[ "$expected" == "$name" ]] && known=1
  done
  if [[ $known -ne 1 ]]; then
    record_infra "acceptance emitted unknown case '$name'"
    return
  fi
  if [[ -n "${ACCEPTANCE_SEEN[$name]:-}" ]]; then
    record_infra "acceptance emitted duplicate case '$name'"
    return
  fi
  ACCEPTANCE_SEEN["$name"]="$status"
  case "$status" in
    PASS) ACCEPTANCE_PASS=$((ACCEPTANCE_PASS + 1)) ;;
    SKIPPED_PERFORMANCE)
      if [[ "$FUNCTIONAL_ONLY" != 1 ]] || [[ "$name" != T6D1D2D3Performance && "$name" != T7CacheEquivalenceAndPerformance && "$name" != T8CandidateBackgroundBarrier ]]; then
        record_infra "invalid performance omission: $name"; return
      fi
      ACCEPTANCE_SKIPPED=$((ACCEPTANCE_SKIPPED + 1))
      ;;
    FAIL)
      ACCEPTANCE_FAIL=$((ACCEPTANCE_FAIL + 1))
      record_product "$point/$name [$owner]: $reason"
      ;;
    MISSING)
      record_missing "$point/$name [$owner]: $reason"
      ;;
    *) record_infra "acceptance case '$name' has invalid status '$status'"; return ;;
  esac
  local line="TXPLANE_ACCEPTANCE_CASE point=$point case=$name status=$status owner=$owner evidence=$evidence source_commit=${SOURCE_COMMIT:--} run_id=$RUN_ID fallback=${RUNTIME_FALLBACK_COUNT:-unknown} reason_hex=$(reason_hex "$reason")"
  printf '%s\n' "$line" >>"$CASE_LOG"
  log "$line"
}

complete_acceptance_inventory() {
  local expected
  for expected in "${FINAL_ACCEPTANCE_CASES[@]}"; do
    if [[ -z "${ACCEPTANCE_SEEN[$expected]:-}" ]]; then
      acceptance_case T6-T8 "$expected" MISSING acceptance-script none \
        "This run produced no evidence for the frozen acceptance item"
    fi
  done
}

validate_final_acceptance_inventory() {
  local actual_digest name
  local -A seen=()
  if [[ ${#FINAL_ACCEPTANCE_CASES[@]} -ne $EXPECTED_FINAL_ACCEPTANCE_COUNT ]]; then
    record_infra "final acceptance case count=${#FINAL_ACCEPTANCE_CASES[@]}; expected $EXPECTED_FINAL_ACCEPTANCE_COUNT"
  fi
  for name in "${FINAL_ACCEPTANCE_CASES[@]}"; do
    if [[ -n "${seen[$name]:-}" ]]; then
      record_infra "final acceptance case '$name' appears more than once"
    fi
    seen["$name"]=1
  done
  actual_digest="$(printf '%s\n' "${FINAL_ACCEPTANCE_CASES[@]}" | sha256sum | awk '{print $1}')"
  if [[ "$actual_digest" != "$EXPECTED_FINAL_ACCEPTANCE_SHA256" ]]; then
    record_infra "final acceptance name/order digest changed: $actual_digest"
  fi
}

mkdir -p "$TARGET_ROOT/runs"
if ! mkdir "$TARGET_DIR" 2>/dev/null; then
  printf 'refusing to reuse T6-T8 evidence directory: %s\n' "$TARGET_DIR" >&2
  exit 2
fi
if [[ $LIST_ONLY -eq 1 ]]; then
  ERROR_LOG="$TARGET_DIR/list-infrastructure-errors.txt"
  PRODUCT_LOG="$TARGET_DIR/list-product-errors.txt"
  MISSING_LOG="$TARGET_DIR/list-coverage-missing.txt"
  CASE_LOG="$TARGET_DIR/list-acceptance-cases.txt"
  : >"$ERROR_LOG"
  : >"$PRODUCT_LOG"
  : >"$MISSING_LOG"
  : >"$CASE_LOG"
  : >"$OBSERVER_VALIDATION_LOG"
else
  : >"$ERROR_LOG"
  : >"$PRODUCT_LOG"
  : >"$MISSING_LOG"
  : >"$CASE_LOG"
  : >"$OBSERVER_VALIDATION_LOG"
  : >"$T6_OBSERVER_RECORDS"
  : >"$T7_OBSERVER_RECORDS"
  : >"$T8_OBSERVER_RECORDS"
  : >"$MANIFEST"
  : >"$TARGET_DIR/source-changes.txt"
fi
validate_final_acceptance_inventory
if (( INFRA_FAIL && ! CONTINUE_DIAGNOSTICS )); then exit 1; fi

write_source_content_snapshot() {
  python3 -B "$REPO_ROOT/vm/scripts/source-content-snapshot.py" "$REPO_ROOT" >"$1"
}

capture_source_provenance() {
  SOURCE_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)"
  python3 -B "$REPO_ROOT/experiments/support/runner/workspace_paths.py" --status "$REPO_ROOT" --acceptance >"$TARGET_DIR/source-changes.txt" || {
    SOURCE_STATUS="FAIL_SOURCE_INSPECTION"
    record_infra "cannot inspect source status for source-changes.txt"
    return 1
  }
  if [[ -s "$TARGET_DIR/source-changes.txt" ]]; then
    SOURCE_DIRTY=1
    if [[ "$STRICT_SOURCE" == "1" ]]; then
      SOURCE_STATUS="FAIL"
      record_infra "source tree is dirty; commit identity cannot uniquely identify this run"
    else
      SOURCE_STATUS="DIRTY_RECORDED"
      log "  SOURCE NOTICE  dirty tree recorded because TXPLANE_STRICT_SOURCE=0"
    fi
  elif [[ -z "$SOURCE_COMMIT" ]]; then
    SOURCE_STATUS="FAIL"
    record_infra "cannot resolve source commit"
  else
    SOURCE_STATUS="PASS"
  fi
  if ! write_source_content_snapshot "$TARGET_DIR/source-content.json"; then
    SOURCE_STATUS="FAIL_SOURCE_SNAPSHOT"
    record_infra "cannot fingerprint working-tree source content"
  fi
}

verify_source_provenance_stable() {
  local final_commit
  final_commit="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)"
  if [[ -z "$final_commit" || "$final_commit" != "$SOURCE_COMMIT" ]]; then
    SOURCE_STATUS=FAIL_HEAD_CHANGED
    record_infra "source HEAD changed during acceptance: frozen=$SOURCE_COMMIT final=$final_commit"
  fi
  python3 -B "$REPO_ROOT/experiments/support/runner/workspace_paths.py" --status "$REPO_ROOT" --acceptance >"$TARGET_DIR/source-changes-after.txt" || {
    SOURCE_STATUS="FAIL_SOURCE_INSPECTION"
    record_infra "cannot inspect source status for source-changes-after.txt"
    return 1
  }
  # Staging identical bytes is harmless in development. Preserve the raw status
  # evidence, but compare content as well so edits to an already-dirty file cannot
  # escape detection merely because its Git status stays M.
  if ! write_source_content_snapshot "$TARGET_DIR/source-content-after.json"; then
    SOURCE_STATUS="FAIL_SOURCE_SNAPSHOT"
    record_infra "cannot fingerprint final working-tree source content"
  elif ! cmp -s "$TARGET_DIR/source-content.json" "$TARGET_DIR/source-content-after.json"; then
    SOURCE_STATUS="FAIL_BUILD_MUTATED_SOURCE"
    record_infra "working-tree source content changed during acceptance; compare source-content.json with source-content-after.json"
  fi
  if [[ "$STRICT_SOURCE" == 1 ]] && ! cmp -s "$TARGET_DIR/source-changes.txt" "$TARGET_DIR/source-changes-after.txt"; then
    SOURCE_STATUS="FAIL_BUILD_MUTATED_SOURCE"
    record_infra "strict source status changed during acceptance; compare source-changes.txt with source-changes-after.txt"
  fi
}

discover_suite() {
  local label="$1" title="$2" expected_name="$3" exact="$4" expected_total="$5" command_name="$6" filter="$7"
  local -n expected_ref="$expected_name"
  local -n command_ref="$command_name"
  local -a harness=(--list --format terse)
  local -a ignored_harness=(--list --format terse --ignored)
  [[ -n "$filter" ]] && harness=("$filter" "${harness[@]}")
  [[ -n "$filter" ]] && ignored_harness=("$filter" "${ignored_harness[@]}")
  local output ignored_output status=0 ignored_status=0 before=$INFRA_FAIL

  LIST_TARGET_TOTAL=$((LIST_TARGET_TOTAL + 1))
  log ""
  log "── Inventory: $title"
  output="$(cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command_ref[@]}" -- "${harness[@]}" 2>"$TARGET_DIR/list-$label.stderr")" || status=$?
  printf '%s\n' "$output" >"$TARGET_DIR/list-$label.log"
  if [[ $status -ne 0 ]]; then
    DISCOVERED_COUNT["$label"]=0
    record_infra "$title --list/compile failed (cargo exit=$status); see $TARGET_DIR/list-$label.stderr"
  else
    local -a discovered=()
    mapfile -t discovered < <(printf '%s\n' "$output" | awk '/: test$/ {sub(/: test$/, ""); print}')
    DISCOVERED_COUNT["$label"]=${#discovered[@]}
    METHOD_DISCOVERED_TOTAL=$((METHOD_DISCOVERED_TOTAL + ${#discovered[@]}))
    local actual_inventory_sha
    actual_inventory_sha="$(printf '%s\n' "${discovered[@]}" | LC_ALL=C sort | sha256sum | awk '{print $1}')"
    if [[ "$actual_inventory_sha" != "${EXPECTED_INVENTORY_SHA[$label]:-missing}" ]]; then
      LIST_MISMATCH=$((LIST_MISMATCH + 1))
      record_infra "$title method-name inventory digest changed: $actual_inventory_sha"
    fi
    if [[ ${#discovered[@]} -ne $expected_total ]]; then
      LIST_MISMATCH=$((LIST_MISMATCH + 1))
      record_infra "$title discovered ${#discovered[@]} methods; frozen inventory=$expected_total"
    fi
    local expected actual count
    for expected in "${expected_ref[@]}"; do
      count=0
      for actual in "${discovered[@]}"; do [[ "$actual" == "$expected" ]] && count=$((count + 1)); done
      if [[ $count -ne 1 ]]; then
        LIST_MISMATCH=$((LIST_MISMATCH + 1))
        record_infra "$title required method '$expected' appears $count times"
      fi
    done
    if [[ "$exact" == "1" ]]; then
      for actual in "${discovered[@]}"; do
        count=0
        for expected in "${expected_ref[@]}"; do [[ "$actual" == "$expected" ]] && count=1; done
        if [[ $count -eq 0 ]]; then
          LIST_MISMATCH=$((LIST_MISMATCH + 1))
          record_infra "$title has unexpected method '$actual'"
        fi
      done
      if [[ ${#discovered[@]} -ne ${#expected_ref[@]} ]]; then
        LIST_MISMATCH=$((LIST_MISMATCH + 1))
        record_infra "$title method count ${#discovered[@]} != frozen count ${#expected_ref[@]}"
      fi
    fi

    ignored_output="$(cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command_ref[@]}" -- "${ignored_harness[@]}" 2>"$TARGET_DIR/list-$label-ignored.stderr")" || ignored_status=$?
    printf '%s\n' "$ignored_output" >"$TARGET_DIR/list-$label-ignored.log"
    if [[ $ignored_status -ne 0 ]]; then
      record_infra "$title ignored inventory failed (cargo exit=$ignored_status)"
    else
      count="$(printf '%s\n' "$ignored_output" | awk '/: test$/ {count++} END {print count+0}')"
      [[ $count -ne 0 ]] && record_infra "$title has $count ignored methods"
    fi
    log "  discovered=${#discovered[@]} frozen=$expected_total required_named=${#expected_ref[@]} exact_names=$exact inventory_sha=$actual_inventory_sha"
    if [[ $LIST_ONLY -eq 1 ]]; then
      for actual in "${expected_ref[@]}"; do log "    - $actual"; done
    fi
  fi
  if [[ $INFRA_FAIL -eq $before ]]; then
    LIST_TARGET_PASS=$((LIST_TARGET_PASS + 1))
  else
    LIST_TARGET_FAIL=$((LIST_TARGET_FAIL + 1))
    if [[ "${CONTINUE_DIAGNOSTICS:-0}" == 0 ]]; then
      local mode=run
      [[ "$LIST_ONLY" == 1 ]] && mode=list
      log "TXPLANE_E2E_SUMMARY scope=${ACCEPTANCE_SCOPE:-t6-t8-final-acceptance} mode=$mode status=FAIL reason=inventory suite=$label list_mismatch=$LIST_MISMATCH infra_fail=$INFRA_FAIL"
      exit 1
    fi
  fi
}

run_cargo_suite() {
  local label="$1" title="$2" command_name="$3" filter="$4"
  local -n command_ref="$command_name"
  local logfile="$TARGET_DIR/run-$label.log" status=0
  local -a harness=(--test-threads=1 --show-output)
  [[ -n "$filter" ]] && harness=("$filter" "${harness[@]}")
  TEST_TARGET_TOTAL=$((TEST_TARGET_TOTAL + 1))
  log ""
  log "── Running: $title"
  if [[ "$label" == "k20_real" ]]; then
    (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C \
      TXPLANE_KERNEL_ELF="$KERNEL_V1_ELF" \
      TXPLANE_FIB_BPA="$FIB_BPA" \
      "${command_ref[@]}" --no-fail-fast -- "${harness[@]}") >"$logfile" 2>&1 || status=$?
  elif [[ "$label" == "t7" || "$label" == "genesis_policy" ]]; then
    (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C \
      TXPLANE_RISCV32_KERNEL="$KERNEL_V1_ELF" \
      TXPLANE_RISCV32_KERNEL_V2="$KERNEL_V2_ELF" \
      TXPLANE_FIB_BPA="$FIB_BPA" \
      "${command_ref[@]}" --no-fail-fast -- "${harness[@]}") >"$logfile" 2>&1 || status=$?
  elif [[ "$label" == "t8" ]]; then
    (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C \
      TXPLANE_RISCV32_KERNEL="$KERNEL_V1_ELF" \
      TXPLANE_RISCV32_KERNEL_V2="$KERNEL_V2_ELF" \
      TXPLANE_FIB_BPA="$FIB_BPA" \
      "${command_ref[@]}" --no-fail-fast -- "${harness[@]}") >"$logfile" 2>&1 || status=$?
  else
    (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C \
      "${command_ref[@]}" --no-fail-fast -- "${harness[@]}") >"$logfile" 2>&1 || status=$?
  fi

  local passed failed ignored summaries run_count expected_count
  read -r passed failed ignored summaries <<<"$(awk '
    /^test result: (ok|FAILED)\./ {
      summaries++
      for (i=1; i<=NF; i++) {
        if ($i == "passed;") passed += $(i-1)
        if ($i == "failed;") failed += $(i-1)
        if ($i == "ignored;") ignored += $(i-1)
      }
    }
    END {printf "%d %d %d %d\n", passed+0, failed+0, ignored+0, summaries+0}
  ' "$logfile")"
  METHOD_PASS_TOTAL=$((METHOD_PASS_TOTAL + passed))
  METHOD_FAIL_TOTAL=$((METHOD_FAIL_TOTAL + failed))
  METHOD_IGNORED_TOTAL=$((METHOD_IGNORED_TOTAL + ignored))
  run_count=$((passed + failed + ignored))
  expected_count=${DISCOVERED_COUNT[$label]:-0}
  local valid=1
  if [[ $summaries -ne 1 ]]; then valid=0; record_infra "$title produced $summaries libtest summaries; expected one"; fi
  if [[ $expected_count -eq 0 || $run_count -ne $expected_count ]]; then
    valid=0
    record_infra "$title executed $run_count methods; discovered inventory=$expected_count"
  fi
  if [[ $ignored -ne 0 ]]; then valid=0; record_infra "$title ignored=$ignored"; fi

  local -a failed_here=()
  mapfile -t failed_here < <(awk '/^test .* \.\.\. FAILED$/ {sub(/^test /, ""); sub(/ \.\.\. FAILED$/, ""); print}' "$logfile")
  local method
  for method in "${failed_here[@]}"; do
    FAILED_METHODS+=("$label::$method")
    record_product "$title::$method"
  done
  if [[ $status -ne 0 && ${#failed_here[@]} -eq 0 ]]; then record_infra "$title cargo exit=$status without method failure"; fi
  if [[ $status -eq 0 && $failed -ne 0 ]]; then record_infra "$title reports failures but cargo exited 0"; fi

  if [[ $status -eq 0 && $valid -eq 1 && $failed -eq 0 ]]; then
    TEST_TARGET_PASS=$((TEST_TARGET_PASS + 1))
    SUITE_RUN_STATUS["$label"]="PASS"
    log "  PASS ($passed/$run_count)"
  else
    TEST_TARGET_FAIL=$((TEST_TARGET_FAIL + 1))
    SUITE_RUN_STATUS["$label"]="FAIL"
    log "  FAIL (pass=$passed fail=$failed ignored=$ignored cargo_exit=$status)"
    tail -n 100 "$logfile" | sed 's/^/    | /'
  fi
  log "  log=$logfile"
}

run_logged() {
  local title="$1" logfile="$2"
  shift 2
  BUILD_STEP_TOTAL=$((BUILD_STEP_TOTAL + 1))
  log ""
  log "── $title"
  local started=$SECONDS
  acceptance_build_execute "$logfile" "$@"
  local status=$?
  started="${ACCEPTANCE_BUILD_STARTED[$logfile]:-$started}"
  log "  BUILD_TIMING seconds=$((SECONDS - started)) exit=$status log=$logfile"
  if [[ $status -eq 0 ]]; then
    BUILD_STEP_PASS=$((BUILD_STEP_PASS + 1)); log "  PASS"
  else
    BUILD_STEP_FAIL=$((BUILD_STEP_FAIL + 1)); log "  FAIL (exit=$status)"
    tail -n 60 "$logfile" | sed 's/^/    | /'
  fi
  return "$status"
}

collect_host_observations() {
  local logfile="$TARGET_DIR/run-host-observer.log"
  if [[ ! -e "$HOST_OBSERVER" ]]; then
    HOST_OBSERVER_STATUS="MISSING"
    log "  SKIP  independent host observer is not implemented: $HOST_OBSERVER"
    return
  fi
  if [[ ! -x "$HOST_OBSERVER" ]]; then
    HOST_OBSERVER_STATUS="FAIL"
    record_product "independent host observer exists but is not executable: $HOST_OBSERVER"
    return
  fi
  if ! run_logged "Collect independent T6-T8 host observations" "$logfile" \
    env \
      TXPLANE_ACCEPTANCE_RUN_ID="$RUN_ID" \
      TXPLANE_ACCEPTANCE_SOURCE_COMMIT="$SOURCE_COMMIT" \
      TXPLANE_ACCEPTANCE_BUILD_PROFILE="$PROFILE" \
      TXPLANE_ACCEPTANCE_KERNEL_PROFILE="$KERNEL_BUILD_PROFILE" \
      TXPLANE_ACCEPTANCE_KERNEL_V1="$KERNEL_V1_ELF" \
      TXPLANE_ACCEPTANCE_KERNEL_V2="$KERNEL_V2_ELF" \
      TXPLANE_ACCEPTANCE_T6_RECORDS="$T6_OBSERVER_RECORDS" \
      TXPLANE_ACCEPTANCE_T7_RECORDS="$T7_OBSERVER_RECORDS" \
      TXPLANE_ACCEPTANCE_T8_RECORDS="$T8_OBSERVER_RECORDS" \
      TXPLANE_ACCEPTANCE_ENTRYPROBE_BPA="$ENTRYPROBE_BPA" \
      TXPLANE_ACCEPTANCE_KCALL_HANDLER="$CHAIN_ASSETS/kcall_handler.elf" \
      TXPLANE_ACCEPTANCE_MARKET_BPA="$MARKET_BPA" \
      TXPLANE_ACCEPTANCE_TRUST_GROUP_BPA="$TRUST_GROUP_BPA" \
      TXPLANE_ACCEPTANCE_GOVERNANCE_BPA="$GOVERNANCE_BPA" \
      TXPLANE_ACCEPTANCE_FUNCTION_BPA="$FUNCTION_KCALL_BPA" \
      TXPLANE_ACCEPTANCE_FUNCTION_MODULE="$FUNCTION_MODULE_TXAR" \
      TXPLANE_ACCEPTANCE_SECURITY_MODULE="$SECURITY_MODULE_TXAR" \
      TXPLANE_ACCEPTANCE_KCALL_SECURITY_MODULE="$KCALL_SECURITY_MODULE_TXAR" \
      TXPLANE_ACCEPTANCE_EFFECT_SECURITY_MODULE="$EFFECT_SECURITY_MODULE_TXAR" \
      TXPLANE_ACCEPTANCE_CALL_ROUTER_BPA="$CALL_ROUTER_BPA" \
      TXPLANE_ACCEPTANCE_CROSS_DOMAIN_SECURITY_MODULE="$CROSS_DOMAIN_SECURITY_MODULE_TXAR" \
      "$HOST_OBSERVER" \
        --run-dir "$TARGET_DIR" \
        --t6-run-a-log "$TARGET_DIR/run-generated-trust-group-a.log" \
        --t6-run-b-log "$TARGET_DIR/run-generated-trust-group-b.log" \
        --t7-log "$TARGET_DIR/run-t7.log" \
        --t8-log "$TARGET_DIR/run-t8.log"; then
    HOST_OBSERVER_STATUS="FAIL"
    record_product "independent T6-T8 host observer failed"
  else
    HOST_OBSERVER_STATUS="PASS"
  fi
}

require_file() {
  [[ -s "$2" ]] || { log "missing $1: $2"; return 1; }
}

cleanup_fresh_kernel_targets() {
  [[ "$KERNEL_BUILD_CACHE" == 0 ]] || return 0
  local target_dir
  for target_dir in "$KERNEL_V1_CARGO_TARGET" "$KERNEL_V2_CARGO_TARGET"; do
    [[ -e "$target_dir" ]] || continue
    cargo clean --manifest-path "$KERNEL_DIR/Cargo.toml" \
      --target-dir "$target_dir" >/dev/null 2>&1 || true
  done
}
trap 'acceptance_build_drain; cleanup_fresh_kernel_targets' EXIT

build_kernel_pair() {
  if [[ "$KERNEL_BUILD_CACHE" == 0 && ( -e "$KERNEL_V1_CARGO_TARGET" || -e "$KERNEL_V2_CARGO_TARGET" ) ]]; then
    log "fresh Kernel target directory already exists; refusing stale Kernel reuse"
    return 1
  fi
  make --no-print-directory -s -C "$KERNEL_DIR" check-toolchain \
    >"$TARGET_DIR/kernel-toolchain.txt" || return
  acceptance_build_kernel "$REPO_ROOT" "$KERNEL_V1_CARGO_TARGET" "$KERNEL_V1_ELF" \
    "$KERNEL_BUILD_PROFILE" "$KERNEL_FEATURES" "$KERNEL_V1_BUILD_COMMAND" || return
  require_file "Stable V1 kernel v1" "$KERNEL_V1_ELF" || return
  acceptance_build_kernel "$REPO_ROOT" "$KERNEL_V2_CARGO_TARGET" "$KERNEL_V2_ELF" \
    "$KERNEL_BUILD_PROFILE" "$KERNEL_V2_FEATURES" "$KERNEL_V2_BUILD_COMMAND" || return
  require_file "Stable V1 kernel v2" "$KERNEL_V2_ELF" || return
  python3 -B "$KERNEL_DIR/scripts/check-module-image-binding.py" "$KERNEL_V1_ELF" || return
  python3 -B "$KERNEL_DIR/scripts/check-module-image-binding.py" "$KERNEL_V2_ELF" || return
  if cmp -s "$KERNEL_V1_ELF" "$KERNEL_V2_ELF"; then
    log "kernel v1 and v2 are identical; refusing T8's silent same-image fallback"
    return 1
  fi
  verify_kernel_release_implementation || return
  configure_kernel_watchpoints || return
  cleanup_fresh_kernel_targets
}

verify_kernel_release_implementation() {
  local v1_symbol v2_symbol
  v1_symbol="$(nm -an "$KERNEL_V1_ELF" | awk '$2 ~ /^[tT]$/ && index($3, "find_kcall_row_linear") {print $1 " " $3}')"
  v2_symbol="$(nm -an "$KERNEL_V2_ELF" | awk '$2 ~ /^[tT]$/ && index($3, "find_kcall_row_binary") {print $1 " " $3}')"
  [[ -n "$v1_symbol" && -n "$v2_symbol" ]] || {
    log "missing retained release-specific KCALL lookup implementation"
    return 1
  }
  if nm -an "$KERNEL_V1_ELF" | grep -Fq 'find_kcall_row_binary' \
    || nm -an "$KERNEL_V2_ELF" | grep -Fq 'find_kcall_row_linear'; then
    log "Kernel release contains the other release's private KCALL lookup implementation"
    return 1
  fi
  {
    printf 'schema=txplane.kernel-release-implementation.v1\n'
    printf 'v1_algorithm=ordered-linear-scan\n'
    printf 'v2_algorithm=ordered-binary-search\n'
    printf 'v1_symbol=%s\n' "$v1_symbol"
    printf 'v2_symbol=%s\n' "$v2_symbol"
    printf 'v1_sha256=%s\n' "$(sha256sum "$KERNEL_V1_ELF" | awk '{print $1}')"
    printf 'v2_sha256=%s\n' "$(sha256sum "$KERNEL_V2_ELF" | awk '{print $1}')"
  } >"$KERNEL_RELEASE_IMPLEMENTATION"
}

kernel_symbol_address() {
  local needle="$1"
  nm -anC "$KERNEL_V1_ELF" | awk -v needle="$needle" '
    ($2 == "t" || $2 == "T") && ($3 == needle || (!index(needle, "::") && index($3, needle))) {
      value=$1
      matches = matches (matches == "" ? "" : ", ") $3
      count++
    }
    END {
      if (count != 1) {
        printf "expected exactly one executable Kernel symbol containing %s; found %d: %s\n", \
          needle, count, matches > "/dev/stderr"
        exit 1
      }
      print value
    }
  '
}

configure_kernel_watchpoints() {
  local root_call call_enter cross_domain kcall event_handler create_handler effect_check
  root_call="$(kernel_symbol_address 'dispatch_root_call_enter')" || return
  # CALL_ENTER is observed even when an empty security chain skips Hook input
  # materialization and module invocation. Both paths enter this native marker.
  call_enter="$(kernel_symbol_address 'call_enter_begin')" || return
  # Observe the staged cross-domain handoff before CALL_ENTER and MEMORY.
  # prepare_copy_spawn is kept inline(never) for Kernel stack lifetime;
  # its caller enter_cross_domain_copy can disappear under release LTO.
  cross_domain="$(kernel_symbol_address 'minikernel::syscall::trap::prepare_copy_spawn')" || return
  # Both admitted and compatibility dispatch enter this stable boundary for
  # nonempty KCALL hook chains; an empty chain never reaches it.
  kcall="$(kernel_symbol_address 'minikernel::security_evidence::kcall_request_begin')" || return
  # The dispatch-table handlers retain their addresses after LTO; the old
  # orch_trap wrappers may be inlined. Observe the real post-policy handler
  # boundary, with exact qualified names to exclude unrelated symbols.
  event_handler="$(kernel_symbol_address 'minikernel::kcall::table::event')" || return
  create_handler="$(kernel_symbol_address 'minikernel::kcall::table::create')" || return
  effect_check="$(kernel_symbol_address 'dispatch_tx_effect_seal')" || return
  KERNEL_WATCHPOINTS="0x${root_call}@1,0x${call_enter}@2,0x${cross_domain}@3,0x${kcall}@4,0x${event_handler}@5,0x${create_handler}@6,0x${effect_check}@7"
  export TXPLANE_ACCEPTANCE_KERNEL_WATCHPOINTS="$KERNEL_WATCHPOINTS"
}

build_market_contract() {
  make -C "$MARKET_DIR" \
    MODULES="modules/market_front modules/settlement_hub" \
    BPA_OUTPUT="$MARKET_BPA" \
    RUST_BPA_PACK="$PACKER_BIN" GEN_CONTRACT_META="$META_GENERATOR_BIN" \
    all verify-bpa
}

build_trust_group_contract() {
  make -C "$TRUST_GROUP_DIR" \
    MODULES="modules/group_callee modules/group_caller modules/group_isolated" \
    BPA_OUTPUT="$TRUST_GROUP_BPA" \
    RUST_BPA_PACK="$PACKER_BIN" GEN_CONTRACT_META="$META_GENERATOR_BIN" \
    all verify-bpa || return
  "$PACKER_BIN" list -i "$TRUST_GROUP_BPA" >"$TARGET_DIR/trust-group-list.txt"
}

verify_trust_group_outputs() {
  require_file "source-built trust-group BPA" "$TRUST_GROUP_BPA" || return
  local member elf symbol_count
  for member in group_callee group_caller group_isolated; do
    elf="$TRUST_GROUP_DIR/modules/$member/out/$member.so"
    require_file "$member ELF" "$elf" || return
    require_file "$member ABI" "$TRUST_GROUP_DIR/modules/$member/out/package.abi" || return
    require_file "$member layout" \
      "$TRUST_GROUP_DIR/modules/$member/out/${member}_struct_layouts.yaml" || return
    rg -q "member=$member logical=$member" "$TARGET_DIR/trust-group-list.txt" || {
      log "trust-group list is missing member $member"
      return 1
    }
    symbol_count="$(readelf -Ws "$elf" 2>/dev/null | awk '$8 == "__txplane_member_runtime_v1" {count++} END {print count+0}')"
    [[ "$symbol_count" == "1" ]] || {
      log "$member must contain exactly one __txplane_member_runtime_v1; found $symbol_count"
      return 1
    }
  done
  [[ "$(rg -c '^  \[[0-9]+\] member=' "$TARGET_DIR/trust-group-list.txt")" == "3" ]] || {
    log "trust-group BPA does not contain exactly three members"
    return 1
  }
  readelf -Ws "$TRUST_GROUP_DIR/modules/group_callee/out/group_callee.so" 2>/dev/null \
    | awk '$8 == "group_group_callee_add_one" {count++} END {exit count == 1 ? 0 : 1}' || {
    log "group_callee must export exactly one group_group_callee_add_one symbol"
    return 1
  }
  if readelf -Ws "$TRUST_GROUP_DIR/modules/group_callee/out/group_callee.so" 2>/dev/null \
    | awk '$8 == "entry_group_callee_add_one" {found=1} END {exit found ? 0 : 1}'; then
    log "group export add_one must not be emitted as a transaction entry"
    return 1
  fi
  python3 - "$TRUST_GROUP_DIR" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])


def require(condition, message):
    if not condition:
        raise SystemExit(message)


manifests = {}
for abi in sorted(root.glob("modules/*/out/package.abi")):
    modules = json.loads(abi.read_text(encoding="utf-8"))
    require(len(modules) == 1, f"{abi}: expected exactly one module")
    metadata = modules[0]["metadata"]
    matches = []
    for item in metadata:
        if bytes(item["key"]).decode() == "txplane.contract-manifest.v1":
            matches.append(json.loads(bytes(item["value"]).decode())["manifest"])
    require(len(matches) == 1, f"{abi}: expected one contract manifest, found {len(matches)}")
    manifests[matches[0]["member"]] = matches[0]

require(
    set(manifests) == {"group_callee", "group_caller", "group_isolated"},
    f"unexpected trust-group members: {sorted(manifests)}",
)
callee = manifests["group_callee"]
caller = manifests["group_caller"]
isolated = manifests["group_isolated"]
require(callee["domain_id"] != 0 and callee["domain_id"] == caller["domain_id"],
        "group caller and callee must share one non-zero DomainID")
require(isolated["domain_id"] == callee["domain_id"],
        "all three trust-group members must share one DomainID")
require(
    (callee["member_index"], caller["member_index"], isolated["member_index"]) == (0, 1, 2),
    "trust-group member indices changed",
)
require(callee["group_imports"] == [], "group_callee must not import group exports")
require(callee["group_exports"] == [
    {
        "name": "add_one", "group_export_id": 0,
        "rva_symbol": "group_group_callee_add_one",
        "parameters": ["u32"], "returns": ["u32"],
    },
    {
        "name": "attribute_error", "group_export_id": 1,
        "rva_symbol": "group_group_callee_attribute_error",
        "parameters": ["u32"], "returns": ["u32"],
    },
    {
        "name": "attribute_success", "group_export_id": 2,
        "rva_symbol": "group_group_callee_attribute_success",
        "parameters": ["u32"], "returns": ["u32"],
    },
    {
        "name": "performance", "group_export_id": 3,
        "rva_symbol": "group_group_callee_performance",
        "parameters": ["u32"], "returns": ["u32"],
    },
], "group_callee exports do not match the acceptance fixture")
require(caller["group_exports"] == [
    {
        "name": "performance_scan", "group_export_id": 0,
        "rva_symbol": "group_group_caller_performance_scan",
        "parameters": ["u32"], "returns": ["u32"],
    },
], "group_caller exports do not match the acceptance fixture")
require(caller["group_imports"] == [
    {
        "target_member": "group_callee", "group_export_id": 0, "import_id": 0,
        "parameters": ["u32"], "returns": ["u32"],
    },
    {
        "target_member": "group_callee", "group_export_id": 1, "import_id": 1,
        "parameters": ["u32"], "returns": ["u32"],
    },
    {
        "target_member": "group_callee", "group_export_id": 2, "import_id": 2,
        "parameters": ["u32"], "returns": ["u32"],
    },
    {
        "target_member": "group_callee", "group_export_id": 3, "import_id": 3,
        "parameters": ["u32"], "returns": ["u32"],
    },
], "group_caller imports do not match the acceptance fixture")
require(isolated["group_exports"] == [], "group_isolated must not export group functions")
require(isolated["group_imports"] == [
    {
        "target_member": "group_callee", "group_export_id": 3, "import_id": 0,
        "parameters": ["u32"], "returns": ["u32"],
    },
    {
        "target_member": "group_caller", "group_export_id": 0, "import_id": 1,
        "parameters": ["u32"], "returns": ["u32"],
    },
], "group_isolated imports do not match the performance fixture")
PY
}

trust_group_has_three_member_domain() {
  python3 - "$TRUST_GROUP_DIR" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
members = {}
try:
    for abi in sorted(root.glob("modules/*/out/package.abi")):
        modules = json.loads(abi.read_text(encoding="utf-8"))
        if len(modules) != 1:
            raise ValueError("module cardinality")
        manifests = []
        for item in modules[0]["metadata"]:
            if bytes(item["key"]).decode() == "txplane.contract-manifest.v1":
                manifests.append(json.loads(bytes(item["value"]).decode())["manifest"])
        if len(manifests) != 1:
            raise ValueError("manifest cardinality")
        manifest = manifests[0]
        members[manifest["member"]] = manifest
except (KeyError, TypeError, ValueError, json.JSONDecodeError, UnicodeDecodeError, OSError):
    raise SystemExit(1)

expected = {"group_callee", "group_caller", "group_isolated"}
if set(members) != expected:
    raise SystemExit(1)
domain_ids = {members[name]["domain_id"] for name in expected}
member_indices = sorted(members[name]["member_index"] for name in expected)
raise SystemExit(0 if len(domain_ids) == 1 and member_indices == [0, 1, 2] else 1)
PY
}

build_fib_contract() {
  make -C "$FIB_DIR" \
    MODULES="modules/fib" \
    BPA_OUTPUT="$FIB_BPA" \
    RUST_BPA_PACK="$PACKER_BIN" GEN_CONTRACT_META="$META_GENERATOR_BIN" \
    all verify-bpa
}

build_entryprobe() {
  make -C "$ENTRYPROBE_SECURITY_DIR" check || return
  make -C "$ENTRYPROBE_DIR" \
    MODULES="modules/entryprobe" \
    BPA_OUTPUT="$ENTRYPROBE_BPA" \
    RUST_BPA_PACK="$PACKER_BIN" GEN_CONTRACT_META="$META_GENERATOR_BIN" \
    all check verify-bpa
}

build_call_router() {
  make -C "$CALL_ROUTER_DIR" \
    CALL_ROUTER_ACCEPTANCE=1 \
    RUST_BPA_PACK="$PACKER_BIN" GEN_CONTRACT_META="$META_GENERATOR_BIN" \
    all check verify-bpa
}

build_t7_profile_contract_fixtures() {
  local fixture_dir fixture_bpa failed=0
  while IFS='|' read -r fixture_dir fixture_bpa; do
    if make -C "$fixture_dir" \
      RUST_BPA_PACK="$PACKER_BIN" GEN_CONTRACT_META="$META_GENERATOR_BIN" \
      all check verify-bpa; then
      require_file "T7 profile fixture BPA" "$fixture_bpa" || failed=1
    else
      failed=1
    fi
  done <<EOF
$T7_REENTRY_PAIR_DIR|$T7_REENTRY_PAIR_BPA
$T7_KCALL_PROBE_DIR|$T7_KCALL_PROBE_BPA
$T7_OBJECT_EFFECT_PROBE_DIR|$T7_OBJECT_EFFECT_PROBE_BPA
$T7_TRUST_GROUP_PAIR_DIR|$T7_TRUST_GROUP_PAIR_BPA
EOF
  return "$failed"
}

build_t8_acceptance_fixtures() {
  make -C "$FUNCTION_MODULE_DIR" check || return
  make -C "$SECURITY_MODULE_DIR" check || return
  make -C "$SECURITY_MODULE_DIR" check-stable || return
  make -C "$T8_SECURITY_UPGRADE_DIR" check || return
  make -C "$GOVERNANCE_DIR" RUST_BPA_PACK="$PACKER_BIN" GEN_CONTRACT_META="$META_GENERATOR_BIN" check || return
  require_file "T8 KernelGovernance BPA" "$GOVERNANCE_BPA" || return
  require_file "T8 Function KCALL caller BPA" "$FUNCTION_KCALL_BPA" || return
  require_file "T8 Function module TXAR" "$FUNCTION_MODULE_TXAR" || return
  require_file "T8 Security module TXAR" "$SECURITY_MODULE_TXAR" || return
  require_file "T7 KCALL_REQUEST Security module TXAR" "$KCALL_SECURITY_MODULE_TXAR" || return
  require_file "T8 borrowed FUNCTION Security module TXAR" "$FUNCTION_SECURITY_MODULE_TXAR" || return
  require_file "T7 TX_EFFECT_CHECK Security module TXAR" "$EFFECT_SECURITY_MODULE_TXAR" || return
  require_file "T7 cross-domain CALL_ENTER Security module TXAR" "$CROSS_DOMAIN_SECURITY_MODULE_TXAR" || return
  require_file "T8 SECURITY Kernel upgrade TXAR" "$T8_SECURITY_UPGRADE_TXAR" || return
  "$PACKER_BIN" verify -i "$GOVERNANCE_BPA" || return
  "$PACKER_BIN" verify -i "$FUNCTION_KCALL_BPA" || return
}

verify_entryprobe_outputs() {
  require_file "EntryProbe BPA" "$ENTRYPROBE_BPA" || return
  require_file "EntryProbe ELF" "$ENTRYPROBE_DIR/modules/entryprobe/out/entryprobe.so" || return
  require_file "EntryProbe ABI" "$ENTRYPROBE_DIR/modules/entryprobe/out/package.abi" || return
  require_file "EntryProbe layout" "$ENTRYPROBE_DIR/modules/entryprobe/out/entryprobe_struct_layouts.yaml" || return
  require_file "EntryProbe allow guard" "$ENTRYPROBE_ALLOW" || return
  require_file "EntryProbe deny guard" "$ENTRYPROBE_DENY" || return
  require_file "EntryProbe argument guard" "$ENTRYPROBE_ARGUMENT" || return
  require_file "EntryProbe event schema guard" "$ENTRYPROBE_EVENT_SCHEMA" || return
  require_file "EntryProbe no-reentry guard" "$ENTRYPROBE_NO_REENTRY" || return
  require_file "EntryProbe entry-form guard" "$ENTRYPROBE_ENTRY_FORM" || return
  require_file "EntryProbe caller-relation guard" "$ENTRYPROBE_CALLER_RELATION" || return
  require_file "EntryProbe required-capability guard" "$ENTRYPROBE_REQUIRED_CAPABILITY" || return
  require_file "EntryProbe grant-shape guard" "$ENTRYPROBE_GRANT_SHAPE" || return
  require_file "EntryProbe callback-topology guard" "$ENTRYPROBE_CALLBACK_TOPOLOGY" || return
  require_file "EntryProbe KCALL-caller guard" "$ENTRYPROBE_KCALL_CALLER" || return
  local guard
  for guard in event_obligation_guard system_effect_quota_guard asset_recipient_guard recipient_guard global_transfer_policy_guard grant_lineage_object_invariant_guard; do
    require_file "Stable typed effect guard $guard" "$ENTRYPROBE_SECURITY_DIR/out/$guard.elf" || return
  done
}

validate_suite4_lock() {
  python3 -B "$REPO_ROOT/common/txplane_abi/tests/stable_release.py" --self-test
}

# Candidate verification is deliberately separate from publication approval.
# The Stable V1 checker rejects self-authorized frozen/reviewed/e2e-ready flags.
suite4_release_is_ready() {
  validate_suite4_lock
}

validate_fixture_assets() {
  validate_suite4_lock || return
  local scripts="$REPO_ROOT/chain/txplane-chain/scripts"
  bash "$scripts/build-security-hooks.sh" "$CHAIN_ASSETS" || return
  bash "$scripts/build-kcall-handler.sh" "$CHAIN_ASSETS" || return
  local -a required=(
    "$CHAIN_ASSETS/kcall_handler.elf"
    "$CHAIN_ASSETS/security_hook_allow_all.elf"
    "$CHAIN_ASSETS/security_hook_fib_n_max_20.elf"
    "$CHAIN_ASSETS/security_hook_invalid_decision.elf"
    "$CHAIN_ASSETS/security_hook_invalid_error_code.elf"
    "$CHAIN_ASSETS/security_hook_stack_overflow.elf"
  )
  local path
  for path in "${required[@]}"; do
    require_file "source-built T7/T8 fixture" "$path" || return
  done
}

verify_fib_outputs() {
  local -a required=(
    "$FIB_BPA"
    "$FIB_DIR/modules/fib/out/fib.so"
    "$FIB_DIR/modules/fib/out/package.abi"
    "$FIB_DIR/modules/fib/out/fib_struct_layouts.yaml"
  )
  local path
  for path in "${required[@]}"; do
    require_file "source-built Fib artifact" "$path" || return
  done
  "$PACKER_BIN" verify -i "$FIB_BPA" || return
}

prepare_artifacts() {
  if ! run_logged "Build exact BPA packer and metadata tool" "$TARGET_DIR/build-packer.log" \
      acceptance_build_tools "$PACKER_MANIFEST" "$PACKER_BIN"; then
    record_product "BPA packer source build failed"
  elif [[ ! -x "$PACKER_BIN" ]]; then
    record_infra "BPA packer binary is missing after build"
  else
    PACKER_BUILD_OK=1
  fi

  if run_logged "Build two distinct Stable V1 kernels" "$TARGET_DIR/build-kernels.log" build_kernel_pair; then
    KERNEL_STATUS="PASS"
  else
    KERNEL_STATUS="FAIL"; record_product "Stable V1 kernel pair source build failed"
  fi

  if [[ $PACKER_BUILD_OK -eq 1 ]]; then
    if [[ $ACCEPTANCE_BUILD_JOBS -gt 1 ]]; then
      # Only independent output trees. EntryProbe and CallRouter share a module
      # and remain on the original parent sequence, including their validation.
      acceptance_build_submit "$TARGET_DIR/build-t7-profile-fixtures.log" build_t7_profile_contract_fixtures
      acceptance_build_submit "$TARGET_DIR/build-t8-fixtures.log" build_t8_acceptance_fixtures
      acceptance_build_submit "$TARGET_DIR/build-object-market.log" build_market_contract
      acceptance_build_submit "$TARGET_DIR/build-trust-group.log" build_trust_group_contract
      acceptance_build_submit "$TARGET_DIR/build-fib.log" build_fib_contract
    fi
    if run_logged "Build and verify two-member ObjectMarket BPA" "$TARGET_DIR/build-object-market.log" build_market_contract \
      && require_file "ObjectMarket BPA" "$MARKET_BPA" \
      && require_file "market_front ELF" "$MARKET_DIR/modules/market_front/out/market_front.so" \
      && require_file "market_front ABI" "$MARKET_DIR/modules/market_front/out/package.abi" \
      && require_file "market_front layout" "$MARKET_DIR/modules/market_front/out/market_front_struct_layouts.yaml" \
      && require_file "settlement_hub ELF" "$MARKET_DIR/modules/settlement_hub/out/settlement_hub.so" \
      && require_file "settlement_hub ABI" "$MARKET_DIR/modules/settlement_hub/out/package.abi" \
      && require_file "settlement_hub layout" "$MARKET_DIR/modules/settlement_hub/out/settlement_hub_struct_layouts.yaml"; then
      MARKET_STATUS="PASS"
    else
      MARKET_STATUS="FAIL"; record_product "ObjectMarket source build or artifact validation failed"
    fi

    if run_logged "Build and verify canonical three-member trust-group BPA" \
      "$TARGET_DIR/build-trust-group.log" build_trust_group_contract \
      && verify_trust_group_outputs; then
      TRUST_GROUP_STATUS="PASS"
    else
      TRUST_GROUP_STATUS="FAIL"
      record_product "canonical trust-group source build or artifact validation failed"
    fi

    if run_logged "Build, check, and verify T7 EntryProbe fixtures" "$TARGET_DIR/build-entryprobe.log" build_entryprobe \
      && verify_entryprobe_outputs; then
      ENTRYPROBE_STATUS="PASS"
    else
      ENTRYPROBE_STATUS="FAIL"; record_product "EntryProbe source build or artifact validation failed"
    fi

    if run_logged "Build and verify T7 cross-domain call-router BPA" \
      "$TARGET_DIR/build-call-router.log" build_call_router \
      && require_file "T7 call-router BPA" "$CALL_ROUTER_BPA"; then
      CALL_ROUTER_STATUS="PASS"
    else
      CALL_ROUTER_STATUS="FAIL"
      record_product "T7 call-router source build or artifact validation failed"
    fi

    if run_logged "Build and verify T7 complete-profile contract fixtures" \
      "$TARGET_DIR/build-t7-profile-fixtures.log" build_t7_profile_contract_fixtures; then
      T7_PROFILE_FIXTURE_STATUS="PASS"
    else
      T7_PROFILE_FIXTURE_STATUS="FAIL"
      record_product "T7 complete-profile contract fixture build or validation failed"
    fi

    if run_logged "Build and verify canonical Fib BPA" "$TARGET_DIR/build-fib.log" \
      build_fib_contract && verify_fib_outputs; then
      FIB_STATUS="PASS"
    else
      FIB_STATUS="FAIL"; record_product "Fib source build or artifact validation failed"
    fi

    if run_logged "Build and verify T8 governance/function/security fixtures" \
      "$TARGET_DIR/build-t8-fixtures.log" build_t8_acceptance_fixtures; then
      T8_FIXTURE_STATUS="PASS"
    else
      T8_FIXTURE_STATUS="FAIL"
      record_product "T8 governance/function/security fixture build or validation failed"
    fi
  else
    MARKET_STATUS="FAIL"; TRUST_GROUP_STATUS="FAIL"; ENTRYPROBE_STATUS="FAIL"; CALL_ROUTER_STATUS="FAIL"; T7_PROFILE_FIXTURE_STATUS="FAIL"; FIB_STATUS="FAIL"; T8_FIXTURE_STATUS="FAIL"
    log "  SKIP  contract builds require the exact BPA packer"
  fi

  if [[ "$FIB_STATUS" == "PASS" && "$T7_PROFILE_FIXTURE_STATUS" == "PASS" ]] \
    && run_logged "Validate Stable V1 lock and build chain fixtures" "$TARGET_DIR/check-fixtures.log" validate_fixture_assets; then
    FIXTURE_STATUS="PASS"
  else
    FIXTURE_STATUS="FAIL"; record_product "Stable V1 lock or chain fixture build failed"
  fi

  if suite4_release_is_ready >/dev/null 2>&1; then
    SUITE_RELEASE_STATUS="PASS"
  else
    SUITE_RELEASE_STATUS="DEVELOPMENT"
  fi
}

write_manifest() {
  export E2E_BUILD_TOOLCHAINS_REPORT="$BUILD_TOOLCHAINS_REPORT"
  local t6_flow_status="NOT_RUN" fib_flow_status="NOT_RUN"
  [[ $REAL_T6_PASS -eq 1 ]] && t6_flow_status="PASS"
  [[ $REAL_T6_FAIL -eq 1 ]] && t6_flow_status="FAIL"
  [[ $REAL_FIB_PASS -eq 1 ]] && fib_flow_status="PASS"
  [[ $REAL_FIB_FAIL -eq 1 ]] && fib_flow_status="FAIL"
  export E2E_SOURCE_COMMIT="$SOURCE_COMMIT" E2E_SOURCE_DIRTY="$SOURCE_DIRTY"
  export E2E_SOURCE_STATUS="$SOURCE_STATUS" E2E_SOURCE_STRICT="$STRICT_SOURCE"
  export E2E_BUILD_PROFILE="$PROFILE"
  export E2E_BUILD_FALLBACK="$BUILD_FALLBACK_COUNT"
  export E2E_BUILD_FALLBACK_SOURCE="$BUILD_FALLBACK_SOURCE"
  export E2E_RUNTIME_FALLBACK="$RUNTIME_FALLBACK_COUNT" E2E_ERROR_LOG="$ERROR_LOG"
  export E2E_PRODUCT_LOG="$PRODUCT_LOG" E2E_OBSERVER_VALIDATION_LOG="$OBSERVER_VALIDATION_LOG"
  export E2E_RUNTIME_FALLBACK_SOURCE="$RUNTIME_FALLBACK_SOURCE"
  export E2E_KERNEL_V1="$KERNEL_V1_ELF" E2E_KERNEL_V2="$KERNEL_V2_ELF"
  export E2E_KERNEL_V1_BUILD_COMMAND="$KERNEL_V1_BUILD_COMMAND"
  export E2E_KERNEL_V2_BUILD_COMMAND="$KERNEL_V2_BUILD_COMMAND"
  export E2E_KERNEL_RELEASE_IMPLEMENTATION="$KERNEL_RELEASE_IMPLEMENTATION"
  export E2E_KERNEL_BUILD_LOG="$TARGET_DIR/build-kernels.log"
  export E2E_KERNEL_TOOLCHAIN="$TARGET_DIR/kernel-toolchain.txt"
  export E2E_SUITE4_LOCK="$SUITE4_LOCK" E2E_SUITE4_MANIFEST="$SUITE4_WIRE_MANIFEST"
  export E2E_MARKET_BPA="$MARKET_BPA" E2E_ENTRYPROBE_BPA="$ENTRYPROBE_BPA"
  export E2E_CALL_ROUTER_BPA="$CALL_ROUTER_BPA"
  export E2E_T7_REENTRY_PAIR_BPA="$T7_REENTRY_PAIR_BPA"
  export E2E_T7_KCALL_PROBE_BPA="$T7_KCALL_PROBE_BPA"
  export E2E_T7_OBJECT_EFFECT_PROBE_BPA="$T7_OBJECT_EFFECT_PROBE_BPA"
  export E2E_T7_TRUST_GROUP_PAIR_BPA="$T7_TRUST_GROUP_PAIR_BPA"
  export E2E_TRUST_GROUP_BPA="$TRUST_GROUP_BPA" E2E_FIB_BPA="$FIB_BPA"
  export E2E_GOVERNANCE_BPA="$GOVERNANCE_BPA" E2E_FUNCTION_KCALL_BPA="$FUNCTION_KCALL_BPA"
  export E2E_FUNCTION_MODULE_TXAR="$FUNCTION_MODULE_TXAR"
  export E2E_SECURITY_MODULE_TXAR="$SECURITY_MODULE_TXAR"
  export E2E_KCALL_SECURITY_MODULE_TXAR="$KCALL_SECURITY_MODULE_TXAR"
  export E2E_FUNCTION_SECURITY_MODULE_TXAR="$FUNCTION_SECURITY_MODULE_TXAR"
  export E2E_CROSS_DOMAIN_SECURITY_MODULE_TXAR="$CROSS_DOMAIN_SECURITY_MODULE_TXAR"
  export E2E_SECURITY_UPGRADE_MODULE_TXAR="$T8_SECURITY_UPGRADE_TXAR"
  export E2E_KCALL_HANDLER="$CHAIN_ASSETS/kcall_handler.elf"
  export E2E_KERNEL_FEATURES="$KERNEL_EFFECTIVE_FEATURES" \
    E2E_KERNEL_V2_FEATURES="$KERNEL_V2_EFFECTIVE_FEATURES"
  export E2E_KERNEL_BUILD_PROFILE="$KERNEL_BUILD_PROFILE"
  export E2E_MARKET_POLICY="$MARKET_DIR/deployment-policy.toml"
  export E2E_MARKET_FRONT_ELF="$MARKET_DIR/modules/market_front/out/market_front.so"
  export E2E_MARKET_FRONT_ABI="$MARKET_DIR/modules/market_front/out/package.abi"
  export E2E_MARKET_FRONT_LAYOUT="$MARKET_DIR/modules/market_front/out/market_front_struct_layouts.yaml"
  export E2E_SETTLEMENT_ELF="$MARKET_DIR/modules/settlement_hub/out/settlement_hub.so"
  export E2E_SETTLEMENT_ABI="$MARKET_DIR/modules/settlement_hub/out/package.abi"
  export E2E_SETTLEMENT_LAYOUT="$MARKET_DIR/modules/settlement_hub/out/settlement_hub_struct_layouts.yaml"
  export E2E_ENTRYPROBE_ELF="$ENTRYPROBE_DIR/modules/entryprobe/out/entryprobe.so"
  export E2E_ENTRYPROBE_ABI="$ENTRYPROBE_DIR/modules/entryprobe/out/package.abi"
  export E2E_ENTRYPROBE_LAYOUT="$ENTRYPROBE_DIR/modules/entryprobe/out/entryprobe_struct_layouts.yaml"
  export E2E_ENTRYPROBE_ALLOW="$ENTRYPROBE_ALLOW" E2E_ENTRYPROBE_DENY="$ENTRYPROBE_DENY"
  export E2E_ENTRYPROBE_ARGUMENT="$ENTRYPROBE_ARGUMENT"
  export E2E_ENTRYPROBE_EVENT_SCHEMA="$ENTRYPROBE_EVENT_SCHEMA"
  export E2E_ENTRYPROBE_NO_REENTRY="$ENTRYPROBE_NO_REENTRY"
  export E2E_ENTRYPROBE_ENTRY_FORM="$ENTRYPROBE_ENTRY_FORM"
  export E2E_ENTRYPROBE_CALLER_RELATION="$ENTRYPROBE_CALLER_RELATION"
  export E2E_ENTRYPROBE_REQUIRED_CAPABILITY="$ENTRYPROBE_REQUIRED_CAPABILITY"
  export E2E_ENTRYPROBE_GRANT_SHAPE="$ENTRYPROBE_GRANT_SHAPE"
  export E2E_ENTRYPROBE_CALLBACK_TOPOLOGY="$ENTRYPROBE_CALLBACK_TOPOLOGY"
  export E2E_ENTRYPROBE_KCALL_CALLER="$ENTRYPROBE_KCALL_CALLER"
  export E2E_STABLE_EFFECT_GUARDS="$ENTRYPROBE_SECURITY_DIR/out"
  export E2E_FIB_ELF="$FIB_DIR/modules/fib/out/fib.so"
  export E2E_FIB_ABI="$FIB_DIR/modules/fib/out/package.abi"
  export E2E_FIB_LAYOUT="$FIB_DIR/modules/fib/out/fib_struct_layouts.yaml"
  export E2E_SECURITY_ALLOW="$CHAIN_ASSETS/security_hook_allow_all.elf"
  export E2E_SECURITY_LIMIT="$CHAIN_ASSETS/security_hook_fib_n_max_20.elf"
  export E2E_SECURITY_BAD_DECISION="$CHAIN_ASSETS/security_hook_invalid_decision.elf"
  export E2E_SECURITY_BAD_CODE="$CHAIN_ASSETS/security_hook_invalid_error_code.elf"
  export E2E_SECURITY_STACK="$CHAIN_ASSETS/security_hook_stack_overflow.elf"
  export E2E_KERNEL_STATUS="$KERNEL_STATUS" E2E_MARKET_STATUS="$MARKET_STATUS"
  export E2E_TRUST_GROUP_STATUS="$TRUST_GROUP_STATUS"
  export E2E_ENTRYPROBE_STATUS="$ENTRYPROBE_STATUS" E2E_FIB_STATUS="$FIB_STATUS"
  export E2E_T7_PROFILE_FIXTURE_STATUS="$T7_PROFILE_FIXTURE_STATUS"
  export E2E_T8_FIXTURE_STATUS="$T8_FIXTURE_STATUS"
  export E2E_T8_GOVERNANCE_STATUS="$T8_GOVERNANCE_STATUS"
  export E2E_T8_FUNCTION_STATUS="$T8_FUNCTION_STATUS"
  export E2E_T8_SECURITY_STATUS="$T8_SECURITY_STATUS"
  export E2E_T8_SECURITY_UPGRADE_STATUS="$T8_SECURITY_UPGRADE_STATUS"
  export E2E_T8_UPGRADE_STATUS="$T8_UPGRADE_STATUS"
  export E2E_T8_CANDIDATE_STATUS="$T8_CANDIDATE_STATUS"
  export E2E_FIXTURE_STATUS="$FIXTURE_STATUS"
  export E2E_SUITE_RELEASE_STATUS="$SUITE_RELEASE_STATUS" E2E_RUN_ID="$RUN_ID"
  export E2E_ACCEPTANCE_TOTAL="${#FINAL_ACCEPTANCE_CASES[@]}"
  export E2E_ACCEPTANCE_PASS="$ACCEPTANCE_PASS" E2E_ACCEPTANCE_FAIL="$ACCEPTANCE_FAIL"
  export E2E_COVERAGE_MISSING="$COVERAGE_MISSING"
  export E2E_ACCEPTANCE_SCOPE="$ACCEPTANCE_SCOPE" E2E_ACCEPTANCE_SKIPPED="$ACCEPTANCE_SKIPPED"
  export E2E_CASE_LOG="$CASE_LOG" E2E_MISSING_LOG="$MISSING_LOG"
  export E2E_T6_OBSERVER_RECORDS="$T6_OBSERVER_RECORDS"
  export E2E_T7_OBSERVER_RECORDS="$T7_OBSERVER_RECORDS"
  export E2E_T8_OBSERVER_RECORDS="$T8_OBSERVER_RECORDS"
  export E2E_HOST_OBSERVER="$HOST_OBSERVER" E2E_HOST_OBSERVER_STATUS="$HOST_OBSERVER_STATUS"
  export E2E_T6_STATUS="$t6_flow_status"
  export E2E_T6_MEMBERS="$REAL_T6_PACKAGE_MEMBERS" E2E_T6_DEPENDENCIES="$REAL_T6_DEPENDENCIES"
  export E2E_T6_KCALLS="$REAL_T6_KCALLS" E2E_T6_CROSS_DOMAIN="$REAL_T6_CROSS_DOMAIN_CALLS"
  export E2E_FIB_SOAK_STATUS="$fib_flow_status"
  export E2E_FIB_SOAK_COUNT="$FIB_SOAK_COUNT" E2E_FIB_TRANSACTIONS="$REAL_FIB_TRANSACTIONS"
  export E2E_FIB_COMMITTED="$REAL_FIB_COMMITTED" E2E_FIB_INSTRUCTIONS="$REAL_FIB_INSTRUCTIONS"
  export E2E_FIB_SOAK_LOG="$TARGET_DIR/run-real-fib-soak.log"
  python3 - "$MANIFEST" <<'PY'
import hashlib, json, os, pathlib, sys

def item(key):
    path = pathlib.Path(os.environ[key])
    return {
        "path": str(path),
        "size": path.stat().st_size if path.is_file() else 0,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "",
    }

runtime = os.environ["E2E_RUNTIME_FALLBACK"]
errors = pathlib.Path(os.environ["E2E_ERROR_LOG"])
product_errors = pathlib.Path(os.environ["E2E_PRODUCT_LOG"])
doc = {
    "schema": 1,
    "scope": os.environ["E2E_ACCEPTANCE_SCOPE"],
    "run_id": os.environ["E2E_RUN_ID"],
    "source": {"commit": os.environ["E2E_SOURCE_COMMIT"], "dirty": os.environ["E2E_SOURCE_DIRTY"] == "1", "strict": os.environ["E2E_SOURCE_STRICT"] == "1", "status": os.environ["E2E_SOURCE_STATUS"]},
    "kernel_toolchain": item("E2E_KERNEL_TOOLCHAIN"),
    "kernel_release_implementation": item("E2E_KERNEL_RELEASE_IMPLEMENTATION"),
    "kernel_build_log": item("E2E_KERNEL_BUILD_LOG"),
    "build_toolchains": json.loads(pathlib.Path(os.environ["E2E_BUILD_TOOLCHAINS_REPORT"]).read_text()),
    "build_profile": os.environ["E2E_BUILD_PROFILE"],
    "fallback": {
        "build_count": int(os.environ["E2E_BUILD_FALLBACK"]),
        "build_source": os.environ["E2E_BUILD_FALLBACK_SOURCE"],
        "runtime_count": int(runtime) if runtime.isdigit() else None,
        "runtime_source": os.environ["E2E_RUNTIME_FALLBACK_SOURCE"],
    },
    "build": {
        "kernel": os.environ["E2E_KERNEL_STATUS"], "object_market": os.environ["E2E_MARKET_STATUS"],
        "trust_group": os.environ["E2E_TRUST_GROUP_STATUS"],
        "entryprobe": os.environ["E2E_ENTRYPROBE_STATUS"], "fib": os.environ["E2E_FIB_STATUS"],
        "t7_profile_fixtures": os.environ["E2E_T7_PROFILE_FIXTURE_STATUS"],
        "t8_fixtures": os.environ["E2E_T8_FIXTURE_STATUS"],
        "fixtures": os.environ["E2E_FIXTURE_STATUS"],
        "infrastructure_errors": errors.read_text(encoding="utf-8").splitlines() if errors.exists() else [],
        "product_errors": product_errors.read_text(encoding="utf-8").splitlines() if product_errors.exists() else [],
    },
    "abi": {"suite_id": 7, "release_status": os.environ["E2E_SUITE_RELEASE_STATUS"], "lock": item("E2E_SUITE4_LOCK"), "wire_manifest": item("E2E_SUITE4_MANIFEST")},
    "kernels": [
        {"role": "v1", "target": "riscv32im-unknown-none-elf", "profile": os.environ["E2E_KERNEL_BUILD_PROFILE"], "features": os.environ["E2E_KERNEL_FEATURES"], "build_command": item("E2E_KERNEL_V1_BUILD_COMMAND"), **item("E2E_KERNEL_V1")},
        {"role": "v2", "target": "riscv32im-unknown-none-elf", "profile": os.environ["E2E_KERNEL_BUILD_PROFILE"], "features": os.environ["E2E_KERNEL_V2_FEATURES"], "build_command": item("E2E_KERNEL_V2_BUILD_COMMAND"), **item("E2E_KERNEL_V2")},
    ],
    "contracts": {
        "object_market": {
            "bpa": item("E2E_MARKET_BPA"), "policy": item("E2E_MARKET_POLICY"),
            "members": [
                {"name": "market_front", "elf": item("E2E_MARKET_FRONT_ELF"), "abi": item("E2E_MARKET_FRONT_ABI"), "layout": item("E2E_MARKET_FRONT_LAYOUT")},
                {"name": "settlement_hub", "elf": item("E2E_SETTLEMENT_ELF"), "abi": item("E2E_SETTLEMENT_ABI"), "layout": item("E2E_SETTLEMENT_LAYOUT")},
            ],
        },
        "trust_group": {"bpa": item("E2E_TRUST_GROUP_BPA")},
        "entryprobe": {
            "bpa": item("E2E_ENTRYPROBE_BPA"), "elf": item("E2E_ENTRYPROBE_ELF"),
            "abi": item("E2E_ENTRYPROBE_ABI"), "layout": item("E2E_ENTRYPROBE_LAYOUT"),
            "guards": [
                item("E2E_ENTRYPROBE_ALLOW"), item("E2E_ENTRYPROBE_DENY"),
                item("E2E_ENTRYPROBE_ARGUMENT"), item("E2E_ENTRYPROBE_EVENT_SCHEMA"),
                item("E2E_ENTRYPROBE_NO_REENTRY"), item("E2E_ENTRYPROBE_ENTRY_FORM"),
                item("E2E_ENTRYPROBE_CALLER_RELATION"), item("E2E_ENTRYPROBE_REQUIRED_CAPABILITY"),
                item("E2E_ENTRYPROBE_GRANT_SHAPE"), item("E2E_ENTRYPROBE_CALLBACK_TOPOLOGY"),
                item("E2E_ENTRYPROBE_KCALL_CALLER"),
            ],
            "stable_effect_guards": [
                {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                for name in ("event_obligation_guard", "system_effect_quota_guard", "asset_recipient_guard",
                             "recipient_guard", "global_transfer_policy_guard", "grant_lineage_object_invariant_guard")
                for path in [pathlib.Path(os.environ["E2E_STABLE_EFFECT_GUARDS"]) / (name + ".elf")]
            ],
        },
        "call_router": {"bpa": item("E2E_CALL_ROUTER_BPA")},
        "t7_profile_fixtures": {
            "reentry_pair": item("E2E_T7_REENTRY_PAIR_BPA"),
            "kcall_probe": item("E2E_T7_KCALL_PROBE_BPA"),
            "object_effect_probe": item("E2E_T7_OBJECT_EFFECT_PROBE_BPA"),
            "trust_group_pair": item("E2E_T7_TRUST_GROUP_PAIR_BPA"),
        },
        "fib": {
            "canonical_bpa": item("E2E_FIB_BPA"),
            "elf": item("E2E_FIB_ELF"), "abi": item("E2E_FIB_ABI"), "layout": item("E2E_FIB_LAYOUT"),
        },
        "kernel_governance": {"bpa": item("E2E_GOVERNANCE_BPA")},
        "function_kcall": {
            "bpa": item("E2E_FUNCTION_KCALL_BPA"),
            "module": item("E2E_FUNCTION_MODULE_TXAR"),
        },
        "security_module": item("E2E_SECURITY_MODULE_TXAR"),
        "kcall_security_module": item("E2E_KCALL_SECURITY_MODULE_TXAR"),
        "governance_kcall_security_module": item("E2E_FUNCTION_SECURITY_MODULE_TXAR"),
        "cross_domain_security_module": item("E2E_CROSS_DOMAIN_SECURITY_MODULE_TXAR"),
        "security_kernel_upgrade_module": item("E2E_SECURITY_UPGRADE_MODULE_TXAR"),
    },
    "services": {
        "kcall_handler": item("E2E_KCALL_HANDLER"),
        "security_hooks": [item("E2E_SECURITY_ALLOW"), item("E2E_SECURITY_LIMIT"), item("E2E_SECURITY_BAD_DECISION"), item("E2E_SECURITY_BAD_CODE"), item("E2E_SECURITY_STACK")],
    },
    "real_flows": {
        "same_domain_aba": {
            "status": os.environ["E2E_T6_STATUS"],
            "package_member_count": int(os.environ["E2E_T6_MEMBERS"]),
            "dependency_count": int(os.environ["E2E_T6_DEPENDENCIES"]),
            "kcalls": int(os.environ["E2E_T6_KCALLS"]),
            "cross_domain_calls": int(os.environ["E2E_T6_CROSS_DOMAIN"]),
        },
        "real_fib_soak": {
            "status": os.environ["E2E_FIB_SOAK_STATUS"],
            "requested_invocations": int(os.environ["E2E_FIB_SOAK_COUNT"]),
            "transactions": int(os.environ["E2E_FIB_TRANSACTIONS"]),
            "committed": int(os.environ["E2E_FIB_COMMITTED"]),
            "native_instructions": int(os.environ["E2E_FIB_INSTRUCTIONS"]),
            "log": item("E2E_FIB_SOAK_LOG"),
        },
        "function_kcall": {
            "status": os.environ["E2E_T8_FUNCTION_STATUS"],
        },
        "kernel_governance": {
            "status": os.environ["E2E_T8_GOVERNANCE_STATUS"],
        },
        "security_hook": {
            "status": os.environ["E2E_T8_SECURITY_STATUS"],
        },
        "security_kernel_upgrade": {
            "status": os.environ["E2E_T8_SECURITY_UPGRADE_STATUS"],
        },
        "kernel_upgrade": {
            "status": os.environ["E2E_T8_UPGRADE_STATUS"],
        },
        "candidate_barrier": {
            "status": os.environ["E2E_T8_CANDIDATE_STATUS"],
        },
    },
    "acceptance": {
        "total": int(os.environ["E2E_ACCEPTANCE_TOTAL"]),
        "pass": int(os.environ["E2E_ACCEPTANCE_PASS"]),
        "skipped_performance": int(os.environ["E2E_ACCEPTANCE_SKIPPED"]),
        "fail": int(os.environ["E2E_ACCEPTANCE_FAIL"]),
        "missing": int(os.environ["E2E_COVERAGE_MISSING"]),
        "case_log": item("E2E_CASE_LOG"),
        "missing_log": item("E2E_MISSING_LOG"),
        "observer_validation_log": item("E2E_OBSERVER_VALIDATION_LOG"),
        "host_observer": {"status": os.environ["E2E_HOST_OBSERVER_STATUS"], **item("E2E_HOST_OBSERVER")},
        "host_observer_records": {
            "t6": item("E2E_T6_OBSERVER_RECORDS"),
            "t7": item("E2E_T7_OBSERVER_RECORDS"),
            "t8": item("E2E_T8_OBSERVER_RECORDS"),
        },
    },
}
out = pathlib.Path(sys.argv[1]); tmp = out.with_suffix(out.suffix + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"); tmp.replace(out)
PY
  local status=$?
  if [[ $status -ne 0 || ! -s "$MANIFEST" ]]; then
    MANIFEST_STATUS="FAIL"; record_infra "artifact manifest generation failed"
  else
    MANIFEST_STATUS="PASS"; log "Artifact manifest: $MANIFEST"
  fi
}

run_real_t6() {
  local logfile="$TARGET_DIR/run-real-t6.log" status=0
  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  command+=(-- --bpa "$MARKET_BPA" --kernel "$KERNEL_V1_ELF"
    --module market_front --function buy_demo --param 7)
  log ""
  log "── Real T6: market_front -> settlement_hub -> market_front"
  (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") >"$logfile" 2>&1 || status=$?

  local package_lines deploy_lines invoke_lines result_lines
  package_lines="$(awk '/^package_hash=/ {count++} END {print count+0}' "$logfile")"
  deploy_lines="$(awk '/^deploy: / {count++} END {print count+0}' "$logfile")"
  invoke_lines="$(awk '/^invoke: status=/ {count++} END {print count+0}' "$logfile")"
  result_lines="$(awk '/^TXPLANE_CONTRACT_RUN_RESULT / {count++} END {print count+0}' "$logfile")"

  local values
  values="$(awk '
    function take(prefix, key,   i, value) {
      for (i=1; i<=NF; i++) {
        if ($i ~ ("^" key "=")) {
          value=$i; sub("^" key "=", "", value); return value
        }
      }
      return ""
    }
    /^package_hash=/ {
      package_members=take("", "package_member_count")
      dependency_count=take("", "dependency_count")
    }
    /^deploy: / {
      deploy_status=take("", "status")
      deploy_verification=take("", "instruction_verification")
      deploy_failure_kind=take("", "failure_kind")
      deploy_failure_code=take("", "failure_code")
    }
    /^invoke: status=/ {
      invoke_status=take("", "status")
      native=take("", "native_instructions")
      gas=take("", "gas")
      hcalls=take("", "hcalls")
      kcalls=take("", "kcalls")
      cross_domain_calls=take("", "cross_domain_calls")
      invoke_failure_kind=take("", "failure_kind")
      invoke_failure_code=take("", "failure_code")
    }
    /^TXPLANE_CONTRACT_RUN_RESULT / {
      result_status=take("", "status")
      backend=take("", "backend")
      configured_backends=take("", "configured_backend_count")
      fallback=take("", "fallback_count")
      fallback_source=take("", "source")
      result_members=take("", "package_member_count")
      result_dependencies=take("", "dependency_count")
      result_kcalls=take("", "kcalls")
      result_cross_domain=take("", "cross_domain_calls")
    }
    END {
      printf "%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n",
        package_members, dependency_count, deploy_status, deploy_verification,
        deploy_failure_kind, deploy_failure_code, invoke_status, native, gas,
        hcalls, kcalls, cross_domain_calls, invoke_failure_kind,
        invoke_failure_code, result_status, backend, configured_backends,
        fallback, fallback_source, result_members, result_dependencies,
        result_kcalls ":" result_cross_domain
    }
  ' "$logfile")"
  local package_members dependency_count deploy_status deploy_verification
  local deploy_failure_kind deploy_failure_code invoke_status native gas hcalls
  local kcalls cross_domain_calls invoke_failure_kind invoke_failure_code
  local result_status backend configured_backends runtime_fallback fallback_source
  local result_members result_dependencies result_usage
  IFS='|' read -r package_members dependency_count deploy_status deploy_verification \
    deploy_failure_kind deploy_failure_code invoke_status native gas hcalls kcalls \
    cross_domain_calls invoke_failure_kind invoke_failure_code result_status backend \
    configured_backends runtime_fallback fallback_source result_members \
    result_dependencies result_usage <<<"$values"
  local result_kcalls="${result_usage%%:*}"
  local result_cross_domain="${result_usage#*:}"

  if [[ "$runtime_fallback" =~ ^[0-9]+$ ]]; then
    RUNTIME_FALLBACK_COUNT="$runtime_fallback"
    RUNTIME_FALLBACK_SOURCE="${fallback_source:-runner-unspecified}"
  fi

  REAL_T6_FAIL=1
  if rg -q '^(deploy|invoke): status=(Rejected|Failed)' "$logfile"; then
    record_product "real T6 SameDomainABA transaction was rejected"
  elif [[ $package_lines -ne 1 || $deploy_lines -ne 1 || $invoke_lines -ne 1 || $result_lines -ne 1 ]]; then
    REAL_T6_MISSING=1
    record_infra "real T6 evidence cardinality is package=$package_lines deploy=$deploy_lines invoke=$invoke_lines result=$result_lines; expected one each"
  elif [[ $status -ne 0 ]]; then
    REAL_T6_MISSING=1
    record_infra "real T6 runner exited $status after emitting an apparently complete result"
  else
    local -a semantic_errors=()
    [[ "$package_members" == "2" ]] || semantic_errors+=("package_member_count=${package_members:-missing}, expected 2")
    [[ "$dependency_count" == "1" ]] || semantic_errors+=("dependency_count=${dependency_count:-missing}, expected 1")
    [[ "$deploy_status" == "Committed" ]] || semantic_errors+=("deploy status=${deploy_status:-missing}")
    [[ "$deploy_verification" == "passed" ]] || semantic_errors+=("deploy instruction_verification=${deploy_verification:-missing}")
    [[ "$deploy_failure_kind" == "-" && "$deploy_failure_code" == "-" ]] || semantic_errors+=("deploy failure=${deploy_failure_kind:-missing}/${deploy_failure_code:-missing}")
    [[ "$invoke_status" == "Committed" ]] || semantic_errors+=("invoke status=${invoke_status:-missing}")
    [[ "$invoke_failure_kind" == "-" && "$invoke_failure_code" == "-" ]] || semantic_errors+=("invoke failure=${invoke_failure_kind:-missing}/${invoke_failure_code:-missing}")
    [[ "$native" =~ ^[0-9]+$ && $native -gt 0 ]] || semantic_errors+=("native_instructions=${native:-missing}")
    [[ "$gas" =~ ^[0-9]+$ && $gas -gt 0 ]] || semantic_errors+=("gas=${gas:-missing}")
    [[ "$hcalls" =~ ^[0-9]+$ && $hcalls -gt 0 ]] || semantic_errors+=("hcalls=${hcalls:-missing}")
    [[ "$kcalls" == "2" ]] || semantic_errors+=("kcalls=${kcalls:-missing}, expected 2")
    [[ "$cross_domain_calls" == "0" ]] || semantic_errors+=("cross_domain_calls=${cross_domain_calls:-missing}, expected 0")
    [[ "$result_status" == "PASS" && "$backend" == "TxPlaneRv32" ]] || semantic_errors+=("runner result/backend=${result_status:-missing}/${backend:-missing}")
    [[ "$configured_backends" == "1" ]] || semantic_errors+=("configured_backend_count=${configured_backends:-missing}, expected 1")
    [[ "$runtime_fallback" == "0" && "$fallback_source" == "single_backend_router" ]] || semantic_errors+=("fallback=${runtime_fallback:-missing} source=${fallback_source:-missing}")
    [[ "$result_members" == "$package_members" && "$result_dependencies" == "$dependency_count" ]] || semantic_errors+=("runner package/dependency metrics disagree")
    [[ "$result_kcalls" == "$kcalls" && "$result_cross_domain" == "$cross_domain_calls" ]] || semantic_errors+=("runner usage metrics disagree with receipt")
    if [[ ${#semantic_errors[@]} -eq 0 ]]; then
      REAL_T6_PASS=1
      REAL_T6_FAIL=0
      REAL_T6_PACKAGE_MEMBERS="$package_members"
      REAL_T6_DEPENDENCIES="$dependency_count"
      REAL_T6_KCALLS="$kcalls"
      REAL_T6_CROSS_DOMAIN_CALLS="$cross_domain_calls"
      log "T68_CASE_RESULT name=SameDomainABA status=PASS reason_hex=-"
      log "T68_FLOW_RESULT name=SameDomainABA deploy_committed=1 invoke_committed=1 fallback_count=$RUNTIME_FALLBACK_COUNT package_members=$package_members dependency_count=$dependency_count kcalls=$kcalls cross_domain_calls=$cross_domain_calls"
      log "  PASS (native=$native gas=$gas hcalls=$hcalls kcalls=$kcalls cross_domain_calls=$cross_domain_calls)"
      return
    fi
    local joined
    joined="$(IFS='; '; printf '%s' "${semantic_errors[*]}")"
    record_product "real T6 SameDomainABA semantic mismatch: $joined"
  fi

  log "T68_CASE_RESULT name=SameDomainABA status=FAIL reason_hex=72756e6e6572"
  log "T68_FLOW_RESULT name=SameDomainABA deploy_committed=$([[ "$deploy_status" == "Committed" ]] && printf 1 || printf 0) invoke_committed=$([[ "$invoke_status" == "Committed" ]] && printf 1 || printf 0) fallback_count=$RUNTIME_FALLBACK_COUNT"
  tail -n 80 "$logfile" | sed 's/^/    | /'
}

run_generated_trust_group() {
  local logfile_a="$TARGET_DIR/run-generated-trust-group-a.log"
  local logfile_b="$TARGET_DIR/run-generated-trust-group-b.log"
  local status_a=0 status_b=0
  if [[ "$TRUST_GROUP_STATUS" != "PASS" ]]; then
    GENERATED_T6_STATUS="MISSING"
    return
  fi
  if [[ "$KERNEL_STATUS" != "PASS" ]]; then
    GENERATED_T6_STATUS="MISSING"
    return
  fi

  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  command+=(-- --bpa "$TRUST_GROUP_BPA" --kernel "$KERNEL_V1_ELF"
    --module group_caller --function invoke --param 7 --repeat 2)
  log ""
  log "── T6 generated trust group: cold and warm calls in each of two independent processes"
  (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C \
    "${command[@]}") \
    >"$logfile_a" 2>&1 || status_a=$?
  (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C \
    "${command[@]}") \
    >"$logfile_b" 2>&1 || status_b=$?

  local package_members_a package_members_b dependency_count_a dependency_count_b
  local invoke_count_a invoke_count_b repeat_count_a repeat_count_b
  local result_status_a result_status_b
  package_members_a="$(awk '/^package_hash=/ {for(i=1;i<=NF;i++) if($i~/^package_member_count=/){sub(/^package_member_count=/,"",$i); print $i}}' "$logfile_a")"
  package_members_b="$(awk '/^package_hash=/ {for(i=1;i<=NF;i++) if($i~/^package_member_count=/){sub(/^package_member_count=/,"",$i); print $i}}' "$logfile_b")"
  dependency_count_a="$(awk '/^package_hash=/ {for(i=1;i<=NF;i++) if($i~/^dependency_count=/){sub(/^dependency_count=/,"",$i); print $i}}' "$logfile_a")"
  dependency_count_b="$(awk '/^package_hash=/ {for(i=1;i<=NF;i++) if($i~/^dependency_count=/){sub(/^dependency_count=/,"",$i); print $i}}' "$logfile_b")"
  invoke_count_a="$(awk '/^invoke(_repeat_[0-9]+)?: status=Committed/ {count++} END {print count+0}' "$logfile_a")"
  invoke_count_b="$(awk '/^invoke(_repeat_[0-9]+)?: status=Committed/ {count++} END {print count+0}' "$logfile_b")"
  repeat_count_a="$(awk '/^TXPLANE_CONTRACT_RUN_RESULT / {for(i=1;i<=NF;i++) if($i~/^invocation_count=/){sub(/^invocation_count=/,"",$i); print $i}}' "$logfile_a")"
  repeat_count_b="$(awk '/^TXPLANE_CONTRACT_RUN_RESULT / {for(i=1;i<=NF;i++) if($i~/^invocation_count=/){sub(/^invocation_count=/,"",$i); print $i}}' "$logfile_b")"
  result_status_a="$(awk '/^TXPLANE_CONTRACT_RUN_RESULT / {for(i=1;i<=NF;i++) if($i~/^status=/){sub(/^status=/,"",$i); print $i}}' "$logfile_a")"
  result_status_b="$(awk '/^TXPLANE_CONTRACT_RUN_RESULT / {for(i=1;i<=NF;i++) if($i~/^status=/){sub(/^status=/,"",$i); print $i}}' "$logfile_b")"
  GENERATED_T6_PACKAGE_MEMBERS="${package_members_a:-0}"
  GENERATED_T6_DEPENDENCIES="${dependency_count_a:-0}"

  if [[ $status_a -ne 0 || $status_b -ne 0 \
    || "$result_status_a" != "PASS" || "$result_status_b" != "PASS" \
    || "$invoke_count_a" != "2" || "$invoke_count_b" != "2" \
    || "$repeat_count_a" != "2" || "$repeat_count_b" != "2" \
    || "$package_members_a" != "$package_members_b" \
    || "$dependency_count_a" != "$dependency_count_b" ]]; then
    GENERATED_T6_STATUS="FAIL"
    record_product "generated trust-group deployment or invocation failed"
  else
    GENERATED_T6_STATUS="PASS"
  fi
  log "  run_a=$logfile_a"
  tail -n 40 "$logfile_a" | sed 's/^/    | /'
  log "  run_b=$logfile_b"
  tail -n 40 "$logfile_b" | sed 's/^/    | /'
}

run_function_contract() {
  local function="$1" logfile="$2"
  shift 2
  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  command+=(-- --bpa "$FUNCTION_KCALL_BPA" --kernel "$KERNEL_V1_ELF"
    --module function_kcall_acceptance --function "$function"
    --function-module "$FUNCTION_MODULE_TXAR" --function-kcall-id 100 "$@")
  (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") >"$logfile" 2>&1
}

run_t8_governance_acceptance() {
  local mode
  T8_GOVERNANCE_STATUS="PASS"
  for mode in system entry kcall; do
    if ! run_t8_governance_variant "$mode"; then
      T8_GOVERNANCE_STATUS="FAIL"
    fi
  done
}

run_t8_governance_variant() {
  local mode="$1"
  local logfile="$TARGET_DIR/run-t8-governance.log"
  local security_module="$SECURITY_MODULE_TXAR"
  [[ "$mode" != "system" ]] && logfile="$TARGET_DIR/run-t8-governance-$mode.log"
  [[ "$mode" == "kcall" ]] && security_module="$FUNCTION_SECURITY_MODULE_TXAR"
  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  command+=(-- --bpa "$GOVERNANCE_BPA" --kernel "$KERNEL_V1_ELF"
    --module kernel_governance --function extend_function_module
    --function-module "$FUNCTION_MODULE_TXAR" --function-kcall-id 100
    --security-module "$security_module"
    --kernel-upgrade "$KERNEL_V2_ELF" --governance-probe --resource-limit 20000000)
  case "$mode" in
    entry) command+=(--governance-entry-selectable) ;;
    kcall) command+=(--security-hook kcall-request --security-kcall-id 100) ;;
  esac

  log ""
  log "── T8 real KernelGovernance: three update types, admission rejection and activation barrier ($mode)"
  if (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") >"$logfile" 2>&1 \
    && python3 - "$logfile" "$mode" <<'PY'
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
rows = [line for line in text.splitlines() if line.startswith("TXPLANE_GOVERNANCE_RESULT ")]
if len(rows) != 1:
    raise SystemExit(f"expected one governance result, found {len(rows)}")
fields = dict(token.split("=", 1) for token in rows[0].split()[1:])
expected = {
    "status": "PASS",
    "unauthorized": "Rejected",
    "incompatible": "Rejected",
    "function": "Committed",
    "security": "Committed",
    "kernel": "Committed",
    "schedule_count": "3",
    "readonly_artifacts": "1",
    "ordinary_transaction_path": "1",
    "activation_barrier": "PASS",
    "security_binding": sys.argv[2],
}
for key, value in expected.items():
    if fields.get(key) != value:
        raise SystemExit(f"governance result has {key}={fields.get(key)!r}, expected {value!r}")
before = int(fields["version_before"])
after = int(fields["version_after"])
if after != before + 3:
    raise SystemExit("governance config version did not advance exactly three revisions")
for prefix, status in (
    ("governance_unauthorized: ", "Rejected("),
    ("governance_incompatible: ", "Rejected("),
    ("governance_function: ", "Committed"),
    ("governance_security: ", "Committed"),
    ("governance_kernel: ", "Committed"),
):
    matches = [line for line in text.splitlines() if line.startswith(prefix) and " status=" in line]
    if len(matches) != 1 or f"status={status}" not in matches[0]:
        raise SystemExit(f"governance receipt {prefix!r} is absent or invalid")
PY
  then
    log "  PASS"
  else
    record_product "T8 real KernelGovernance contract probe failed ($mode)"
    tail -n 50 "$logfile" | sed 's/^/    | /'
    return 1
  fi
}

run_candidate_contract() {
  local logfile="$1"
  shift
  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  command+=(-- --bpa "$FIB_BPA" --kernel "$KERNEL_V1_ELF"
    --module fib --function fib_boot_v1
    --function-module "$FUNCTION_MODULE_TXAR" --function-kcall-id 100
    --candidate-barrier-probe
    --kernel-upgrade "$KERNEL_V2_ELF" --kernel-activate-height 3 "$@")
  (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") >"$logfile" 2>&1
}

run_t7_native_security_acceptance() {
  local hook="$1" module="$2" expected_code="$3" logfile="$4"
  shift 4
  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  command+=(-- --bpa "$FIB_BPA" --kernel "$KERNEL_V1_ELF"
    --module fib --function fib_boot_v1
    --security-module "$module" --security-hook "$hook"
    --security-activate-height 2 --probe-before-security-activation
    --expect-rejected --expect-failure-code "$expected_code"
    --resource-limit "$T7_NATIVE_SECURITY_RESOURCE_LIMIT" "$@")

  log ""
  log "── T7 native ${hook}: kernel ordering and short-circuit on denial"
  if (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") >"$logfile" 2>&1 \
    && rg -q '^invoke_before_security_activation: status=Committed ' "$logfile" \
    && rg -q '^invoke: status=Rejected\(InvalidEffect\) ' "$logfile" \
    && rg -q '^TXPLANE_CONTRACT_RUN_RESULT status=PASS .*security_activation_probe=1 expected_rejected=1 ' "$logfile"; then
    log "  PASS"
    return 0
  fi
  record_product "T7 native ${hook} activation probe failed"
  tail -n 50 "$logfile" | sed 's/^/    | /'
  return 1
}

run_t6_lifecycle_acceptance() {
  local variant logfile
  T6_LIFECYCLE_STATUS="PASS"
  for variant in resident evicted; do
    logfile="$TARGET_DIR/run-t6-lifecycle-${variant}.log"
    local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
      --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
    [[ "$PROFILE" == "release" ]] && command+=(--release)
    [[ "$OFFLINE" == "1" ]] && command+=(--offline)
    command+=(-- --bpa "$CALL_ROUTER_BPA" --kernel "$KERNEL_V1_ELF"
      --module call_router --function call_public_twice)
    [[ "$variant" == "evicted" ]] && command+=(--evict-retired-backing)
    log ""
    log "── T6 backing lifecycle: second cross-domain entry (${variant})"
    if (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") >"$logfile" 2>&1 \
      && rg -q '^invoke: status=Committed ' "$logfile" \
      && rg -q '^TXPLANE_CONTRACT_RUN_RESULT status=PASS .*invocation_count=1 .*cross_domain_calls=2 ' "$logfile"; then
      log "  PASS"
    else
      T6_LIFECYCLE_STATUS="FAIL"
      record_product "T6 ${variant} backing lifecycle probe failed"
      tail -n 50 "$logfile" | sed 's/^/    | /'
    fi
  done
}

run_t6_member_attribution_acceptance() {
  local success_log="$TARGET_DIR/run-t6-member-attribution-success.log"
  local error_log="$TARGET_DIR/run-t6-member-attribution-error.log"
  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  local -a common=(-- --bpa "$TRUST_GROUP_BPA" --kernel "$KERNEL_V1_ELF"
    --module group_caller --param 7)

  log ""
  log "── T6 member attribution: callee KCALL, CREATE, events and faults"
  local success=0 failure=0
  (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}" \
    "${common[@]}" --function member_attribution_success) \
    >"$success_log" 2>&1 || success=$?
  (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}" \
    "${common[@]}" --function member_attribution_error \
    --expect-rejected) \
    >"$error_log" 2>&1 || failure=$?

  if [[ $success -eq 0 && $failure -eq 0 ]] \
    && rg -q '^invoke: status=Committed ' "$success_log" \
    && rg -q '^invoke: event_material=.*emitter_contract_handle=0 ' "$success_log" \
    && rg -q '^invoke: created_object=.*owner=contract:[1-9][0-9]* ' "$success_log" \
    && rg -q '^invoke: status=Rejected\(InvalidEffect\).*failure_kind=UserPanic .*failure_code=30211 .*failure_source_contract_handle=0 ' "$error_log"; then
    T6_MEMBER_ATTRIBUTION_STATUS="PASS"
    log "  PASS"
  else
    T6_MEMBER_ATTRIBUTION_STATUS="FAIL"
    record_product "T6 member attribution probe failed"
    tail -n 40 "$success_log" | sed 's/^/    | success: /'
    tail -n 40 "$error_log" | sed 's/^/    | error: /'
  fi
}

run_t6_performance_acceptance() {
  local -a matrix=(
    "d1 separate $CALL_ROUTER_BPA call_router call_capability"
    "d2 partial $TRUST_GROUP_BPA group_caller performance"
    "d2 full $TRUST_GROUP_BPA group_isolated performance_full"
    "d3 static $TRUST_GROUP_BPA group_callee performance_static"
  )
  local spec design load bpa module function calls bytes round logfile status
  T6_PERFORMANCE_STATUS="PASS"
  log ""
  log "── T6 D1/D2/D3: real RV32 full factorial matrix (32 cold starts and 32 warm executions)"
  for spec in "${matrix[@]}"; do
    read -r design load bpa module function <<<"$spec"
    for calls in 1 8; do
      for bytes in 4 4096; do
        for round in 1 2; do
          logfile="$TARGET_DIR/run-t6-performance-${design}-${load}-c${calls}-b${bytes}-r${round}.log"
          local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
            --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
          [[ "$PROFILE" == "release" ]] && command+=(--release)
          [[ "$OFFLINE" == "1" ]] && command+=(--offline)
          command+=(-- --bpa "$bpa" --kernel "$KERNEL_V1_ELF"
            --module "$module" --function "$function" --param "$calls"
            --object-bytes "$bytes" --repeat 2)
          status=0
          (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") \
            >"$logfile" 2>&1 || status=$?
          if [[ $status -ne 0 ]] \
            || [[ "$(rg -c '^invoke: status=Committed ' "$logfile")" != "1" ]] \
            || [[ "$(rg -c '^invoke_repeat_2: status=Committed ' "$logfile")" != "1" ]] \
            || ! rg -q '^TXPLANE_CONTRACT_RUN_RESULT status=PASS .*fallback_count=0 .*invocation_count=2 ' "$logfile" \
            || ! rg -q "^performance_object=97 object_type_id=2147483648 object_bytes=${bytes} marker=7$" "$logfile"; then
            T6_PERFORMANCE_STATUS="FAIL"
            record_product "T6 performance ${design}/${load} calls=${calls} bytes=${bytes} round=${round} failed"
            tail -n 30 "$logfile" | sed 's/^/    | /'
          fi
        done
      done
    done
  done
  [[ "$T6_PERFORMANCE_STATUS" == "PASS" ]] && log "  PASS"
}

run_t7_group_bypass_acceptance() {
  local logfile="$TARGET_DIR/run-t7-group-bypass-cross.log"
  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  command+=(-- --bpa "$CALL_ROUTER_BPA" --kernel "$KERNEL_V1_ELF"
    --module call_router --function call_add_one --param 7)
  log ""
  log "── T7 in-group jalr versus cross-domain KCALL boundaries"
  if (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") >"$logfile" 2>&1 \
    && rg -q '^invoke: status=Committed ' "$logfile" \
    && rg -q '^invoke: event_text="t7_cross_domain_add_one argument=7 result=8\\n"$' "$logfile" \
    && rg -q '^TXPLANE_CONTRACT_RUN_RESULT status=PASS .*cross_domain_calls=1 ' "$logfile"; then
    T7_GROUP_BYPASS_STATUS="PASS"
    log "  PASS"
  else
    T7_GROUP_BYPASS_STATUS="FAIL"
    record_product "T7 group/cross-domain boundary comparison failed"
    tail -n 50 "$logfile" | sed 's/^/    | /'
  fi
}

run_t7_cache_acceptance() {
  local logfile="$TARGET_DIR/run-t7-cache.log"
  local samples=20 probe=--cache-acceptance-probe
  [[ "$FUNCTIONAL_ONLY" == 0 ]] || { samples=2; probe=--cache-functional-probe; }
  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  command+=(-- --bpa "$CALL_ROUTER_BPA" --kernel "$KERNEL_V1_ELF"
    --module call_router --function call_add_one --param 1 "$probe")

  log ""
  log "── T7 read-only artifact cache: failure isolation and ${samples} cold/warm equivalence checks"
  if (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") >"$logfile" 2>&1 \
    && [[ "$(rg -c '^invoke_cache_failure: status=Rejected\(' "$logfile")" == "1" ]] \
    && [[ "$(rg -c '^invoke_cache_cold: status=Committed ' "$logfile")" == "1" ]] \
    && [[ "$(rg -c '^invoke_cache_warm_[0-9][0-9]: status=Committed ' "$logfile")" == "$((samples-1))" ]] \
    && rg -q "^TXPLANE_CACHE_PROBE_RESULT status=PASS .*samples=${samples} " "$logfile"; then
    T7_CACHE_STATUS="PASS"
    log "  PASS"
  else
    T7_CACHE_STATUS="FAIL"
    record_product "T7 readonly artifact cache acceptance probe failed"
    tail -n 60 "$logfile" | sed 's/^/    | /'
  fi
}

run_t7_entry_authority_case() {
  local name="$1" module="$2" function="$3" outcome="$4"
  shift 4
  local logfile="$TARGET_DIR/run-t7-entry-${name}.log"
  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  command+=(-- --bpa "$CALL_ROUTER_BPA" --kernel "$KERNEL_V1_ELF"
    --module "$module" --function "$function" "$@")
  [[ "$outcome" == "Rejected" ]] && command+=(--expect-rejected)

  if ! (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") >"$logfile" 2>&1; then
    return 1
  fi
  if [[ "$outcome" == "Committed" ]]; then
    rg -q '^invoke: status=Committed ' "$logfile" || return 1
  else
    rg -q '^invoke: status=Rejected\(' "$logfile" || return 1
  fi
  rg -q '^TXPLANE_CONTRACT_RUN_RESULT status=PASS .*fallback_count=0 ' "$logfile"
}

run_t7_entry_authority_acceptance() {
  log ""
  log "── T7 entry authority: six PUBLIC / ROOT_ONLY / CALLER_SET paths"
  local failed=0
  run_t7_entry_authority_case public-root entryprobe public_noop Committed || failed=1
  run_t7_entry_authority_case public-member call_router call_public Committed || failed=1
  run_t7_entry_authority_case root-only-root entryprobe root_only_noop Committed || failed=1
  run_t7_entry_authority_case root-only-member call_router call_root_only Rejected || failed=1
  run_t7_entry_authority_case caller-set-allowed call_router call_caller_set Committed --param 7 || failed=1
  run_t7_entry_authority_case caller-set-denied entryprobe caller_set_noop Rejected || failed=1
  if [[ $failed -eq 0 ]]; then
    T7_ENTRY_AUTHORITY_STATUS="PASS"
    log "  PASS"
  else
    T7_ENTRY_AUTHORITY_STATUS="FAIL"
    record_product "T7 entry visibility authority matrix failed"
    local logfile
    for logfile in "$TARGET_DIR"/run-t7-entry-*.log; do
      tail -n 20 "$logfile" | sed "s/^/    | $(basename "$logfile"): /"
    done
  fi
}

run_t7_native_acceptance() {
  if run_t7_native_security_acceptance \
    kcall-request "$KCALL_SECURITY_MODULE_TXAR" 0xffffffff \
    "$TARGET_DIR/run-t7-native-kcall.log" --security-kcall-id 4; then
    T7_NATIVE_KCALL_STATUS="PASS"
  else
    T7_NATIVE_KCALL_STATUS="FAIL"
  fi
  if run_t7_native_security_acceptance \
    tx-effect-check "$EFFECT_SECURITY_MODULE_TXAR" 77 \
    "$TARGET_DIR/run-t7-native-effect.log"; then
    T7_NATIVE_EFFECT_STATUS="PASS"
  else
    T7_NATIVE_EFFECT_STATUS="FAIL"
  fi

  local logfile="$TARGET_DIR/run-t7-native-call-cross.log"
  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  command+=(-- --bpa "$CALL_ROUTER_BPA" --kernel "$KERNEL_V1_ELF"
    --module call_router --function call_public
    --security-module "$CROSS_DOMAIN_SECURITY_MODULE_TXAR"
    --security-hook call-enter --security-activate-height 2
    --probe-before-security-activation --expect-rejected --expect-failure-code 78
    --resource-limit "$T7_NATIVE_SECURITY_RESOURCE_LIMIT")
  log ""
  log "── T7 native CALL_ENTER: root and cross-domain entries precede view publication"
  if (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") >"$logfile" 2>&1 \
    && rg -q '^invoke_before_security_activation: status=Committed ' "$logfile" \
    && rg -q '^invoke: status=Rejected\(InvalidEffect\) ' "$logfile" \
    && rg -q '^TXPLANE_CONTRACT_RUN_RESULT status=PASS .*cross_domain_calls=1 .*security_activation_probe=1 ' "$logfile"; then
    T7_NATIVE_CALL_STATUS="PASS"
    log "  PASS"
  else
    T7_NATIVE_CALL_STATUS="FAIL"
    record_product "T7 native cross-domain CALL_ENTER activation probe failed"
    tail -n 50 "$logfile" | sed 's/^/    | /'
  fi
}

run_t8_security_acceptance() {
  local logfile="$TARGET_DIR/run-t8-security-call-enter.log"
  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  command+=(-- --bpa "$FIB_BPA" --kernel "$KERNEL_V1_ELF"
    --module fib --function fib_boot_v1
    --security-module "$SECURITY_MODULE_TXAR" --security-activate-height 2
    --probe-before-security-activation --expect-rejected --expect-failure-code 0x8303)

  log ""
  log "── T8 real Security CALL_ENTER: runtime table use and error code propagation"
  if (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") >"$logfile" 2>&1 \
    && python3 - "$logfile" <<'PY'
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")


def one(prefix):
    rows = [line for line in text.splitlines() if line.startswith(prefix)]
    if len(rows) != 1:
        raise SystemExit(f"expected one {prefix!r} row, found {len(rows)}")
    return rows[0]


def one_receipt(prefix):
    rows = [
        line for line in text.splitlines()
        if line.startswith(prefix) and " status=" in line
    ]
    if len(rows) != 1:
        raise SystemExit(f"expected one {prefix!r} receipt, found {len(rows)}")
    return rows[0]


before = one_receipt("invoke_before_security_activation:")
after = one("invoke: ")
result = one("TXPLANE_CONTRACT_RUN_RESULT ")
if "status=Committed" not in before:
    raise SystemExit("security hook unexpectedly affected the pre-activation call")
for marker in (
    "status=Rejected(InvalidEffect)",
    "failure_kind=SemanticError",
    "failure_code=33539",
):
    if marker not in after:
        raise SystemExit(f"post-activation receipt lacks {marker}")
for marker in (
    "status=PASS",
    "backend=TxPlaneRv32",
    "configured_backend_count=1",
    "fallback_count=0",
    "security_activation_probe=1",
    "expected_rejected=1",
    "expected_failure_code=33539",
):
    if marker not in result:
        raise SystemExit(f"security runner result lacks {marker}")
PY
  then
    T8_SECURITY_STATUS="PASS"
    log "  PASS"
  else
    T8_SECURITY_STATUS="FAIL"
    record_product "T8 real Security CALL_ENTER runtime-table probe failed"
    tail -n 40 "$logfile" | sed 's/^/    | /'
  fi
}

run_t8_kernel_upgrade_acceptance() {
  local logfile="$TARGET_DIR/run-t8-kernel-upgrade.log"
  log ""
  log "── T8 compatible kernel update: Function preservation, admission rejection and historical replay"
  if run_function_contract verify_known_pair "$logfile" \
      --probe-before-function-activation \
      --kernel-upgrade "$KERNEL_V2_ELF" --kernel-activate-height 3 \
    && python3 - "$logfile" <<'PY'
import pathlib
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")


def one(prefix):
    rows = [line for line in text.splitlines() if line.startswith(prefix)]
    if len(rows) != 1:
        raise SystemExit(f"expected one {prefix!r} row, found {len(rows)}")
    return rows[0]


result = one("TXPLANE_CONTRACT_RUN_RESULT ")
upgrade = one("TXPLANE_KERNEL_UPGRADE_RESULT ")
for marker in (
    "status=PASS",
    "fallback_count=0",
    "kernel_upgrade_probe=1",
):
    if marker not in result:
        raise SystemExit(f"kernel upgrade runner result lacks {marker}")
for marker in (
    "status=PASS",
    "compatibility_checked=1",
    "incompatible_rejected=1",
    "historical_replay=1",
    "before_workload=Committed",
    "after_workload=Committed",
):
    if marker not in upgrade:
        raise SystemExit(f"kernel upgrade evidence lacks {marker}")
fields = dict(token.split("=", 1) for token in upgrade.split()[1:])
if fields["kernel_before_sha256"] == fields["kernel_after_sha256"]:
    raise SystemExit("kernel upgrade reused the same image")
if not (
    fields["before_result_digest"]
    == fields["after_result_digest"]
    == fields["replay_result_digest"]
):
    raise SystemExit("kernel upgrade changed the workload result")
PY
  then
    T8_UPGRADE_STATUS="PASS"
    log "  PASS"
  else
    T8_UPGRADE_STATUS="FAIL"
    record_product "T8 compatible Kernel/Function upgrade probe failed"
    tail -n 50 "$logfile" | sed 's/^/    | /'
  fi
}

run_t8_security_kernel_upgrade_acceptance() {
  local hook logfile failed=0
  log ""
  log "── T8 SECURITY across kernel upgrades: fixed TXAR/ModuleRef/config, three events and helper coverage"
  for hook in call-enter kcall-request tx-effect-check; do
    logfile="$TARGET_DIR/run-t8-security-kernel-upgrade-${hook}.log"
    local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
      --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-contract-runner --locked)
    [[ "$PROFILE" == "release" ]] && command+=(--release)
    [[ "$OFFLINE" == "1" ]] && command+=(--offline)
    command+=(-- --bpa "$FIB_BPA" --kernel "$KERNEL_V1_ELF"
      --module fib --function fib_boot_v1
      --security-module "$T8_SECURITY_UPGRADE_TXAR" --security-hook "$hook"
      --security-activate-height 2 --security-kernel-upgrade-probe
      --kernel-upgrade "$KERNEL_V2_ELF" --kernel-activate-height 3
      --resource-limit "$T7_NATIVE_SECURITY_RESOURCE_LIMIT")
    [[ "$hook" == "kcall-request" ]] && command+=(--security-kcall-id 4)

    if ! (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C "${command[@]}") >"$logfile" 2>&1 \
      || ! python3 - "$logfile" "$hook" <<'PY'
import pathlib
import re
import struct
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
hook = sys.argv[2]
rows = re.findall(r"^TXPLANE_KERNEL_SECURITY_EVIDENCE transaction_id=\d+ bytes=([0-9a-f]+)$", text, re.M)
if len(rows) != 3:
    raise SystemExit(f"expected three Kernel SECURITY evidence records, got {len(rows)}")
for encoded in rows:
    if len(encoded) != 160:
        raise SystemExit("Kernel SECURITY evidence is not SEV1/80 bytes")
    words = struct.unpack("<20I", bytes.fromhex(encoded))
    if words[:3] != (0x31564553, 1, 80):
        raise SystemExit("invalid Kernel SECURITY evidence header")
    flags = words[3]
    if hook == "call-enter" and not (words[11] > 0 and flags & 1):
        raise SystemExit("CALL_ENTER did not execute and allow")
    if hook == "kcall-request" and not (words[12] > 0 and flags & 4 and words[15] == 4):
        raise SystemExit("KCALL_REQUEST did not execute and allow KCALL_RETURN")
    if hook == "tx-effect-check" and not (
        words[13] > 0 and flags & 16 and words[10] > words[9]
    ):
        raise SystemExit("TX_EFFECT_CHECK did not execute before effect stage")

upgrade = [line for line in text.splitlines()
           if line.startswith("TXPLANE_SECURITY_KERNEL_UPGRADE_RESULT ")]
result = [line for line in text.splitlines()
          if line.startswith("TXPLANE_CONTRACT_RUN_RESULT ")]
if len(upgrade) != 1 or len(result) != 1:
    raise SystemExit("missing unique SECURITY Kernel upgrade result")
fields = dict(token.split("=", 1) for token in upgrade[0].split()[1:])
for key in (
    "status", "compatibility_checked", "incompatible_rejected", "historical_replay",
    "security_module_ref_stable", "security_config_digest_stable", "security_bindings_stable",
):
    expected = "PASS" if key == "status" else "1"
    if fields.get(key) != expected:
        raise SystemExit(f"{key}={fields.get(key)!r}, expected {expected!r}")
if fields["kernel_before_sha256"] == fields["kernel_after_sha256"]:
    raise SystemExit("Kernel upgrade reused the same ELF")
if not (fields["before_result_digest"] == fields["after_result_digest"] == fields["replay_result_digest"]):
    raise SystemExit("SECURITY workload changed across Kernel upgrade or replay")
if hook == "tx-effect-check" and fields.get("helper_checked") != "1":
    raise SystemExit("TX_EFFECT_CHECK did not attest the typed helper path")
if "security_kernel_upgrade_probe=1" not in result[0] or "fallback_count=0" not in result[0]:
    raise SystemExit("runner did not report the SECURITY upgrade path without fallback")
PY
    then
      failed=1
      record_product "T8 SECURITY Kernel upgrade ${hook} probe failed"
      tail -n 50 "$logfile" | sed 's/^/    | /'
    fi
  done
  if [[ $failed -eq 0 ]]; then
    T8_SECURITY_UPGRADE_STATUS="PASS"
    log "  PASS"
  else
    T8_SECURITY_UPGRADE_STATUS="FAIL"
  fi
}

run_t8_candidate_functional_acceptance() {
  local logfile="$TARGET_DIR/run-t8-candidate-functional.log"
  if run_candidate_contract "$logfile" --disable-candidate-background \
    && python3 - "$TARGET_DIR/run-t8-kernel-upgrade.log" "$logfile" <<'PY'
from pathlib import Path
import sys
for path, mode in zip(sys.argv[1:], ('background', 'sync')):
    rows = [dict(word.split('=', 1) for word in line.split()[1:])
            for line in Path(path).read_text().splitlines()
            if line.startswith('TXPLANE_CANDIDATE_SAMPLE ')]
    assert len(rows) == 1 and rows[0]['mode'] == mode
    for key, value in {'barrier': 'block-start', 'warm_cache_hit': '1',
                       'activation_before_barrier': '0', 'activation_at_barrier': '1',
                       'pre_activation_committed': '1'}.items():
        assert rows[0].get(key) == value, key
    if mode == 'background':
        assert rows[0].get('timeline_change_invalidated_candidate') == '1'
PY
  then
    T8_CANDIDATE_STATUS=PASS
    log '  PASS candidate activation/invalidation semantics (no timing sampling)'
  else
    T8_CANDIDATE_STATUS=FAIL
    record_product 'T8 functional candidate/barrier checks failed'
  fi
}

run_t8_candidate_acceptance() {
  local logfile="$TARGET_DIR/run-t8-candidate-background.log"
  local scratch="$TARGET_DIR/run-t8-candidate-sample.tmp.log"
  local failed=0 sample
  : >"$logfile"
  log ""
  log "── T8 VM background candidate and block-start barrier: 20 release samples and synchronous recovery baseline"

  if ! grep '^TXPLANE_CANDIDATE_SAMPLE mode=background ' \
      "$TARGET_DIR/run-t8-kernel-upgrade.log" >>"$logfile"; then
    failed=1
  fi
  for sample in $(seq 2 20); do
    if ! run_candidate_contract "$scratch" \
      || [[ $(grep -c '^TXPLANE_CANDIDATE_SAMPLE mode=background ' "$scratch") -ne 1 ]]; then
      failed=1
      break
    fi
    grep '^TXPLANE_CANDIDATE_SAMPLE mode=background ' "$scratch" >>"$logfile"
  done
  if [[ $failed -eq 0 ]]; then
    if ! run_candidate_contract "$scratch" --disable-candidate-background \
      || [[ $(grep -c '^TXPLANE_CANDIDATE_SAMPLE mode=sync ' "$scratch") -ne 1 ]]; then
      failed=1
    else
      grep '^TXPLANE_CANDIDATE_SAMPLE mode=sync ' "$scratch" >>"$logfile"
    fi
  fi

  if [[ $failed -eq 0 ]] && python3 - "$logfile" <<'PY'
import pathlib
import sys

rows = []
for line in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    if not line.startswith("TXPLANE_CANDIDATE_SAMPLE "):
        continue
    rows.append(dict(token.split("=", 1) for token in line.split()[1:]))
background = [row for row in rows if row.get("mode") == "background"]
sync = [row for row in rows if row.get("mode") == "sync"]
if len(background) != 20 or len(sync) != 1:
    raise SystemExit(f"candidate sample count is {len(background)}/20 and {len(sync)}/1")
for row in rows:
    for key in (
        "prepare_ns", "overlap_ns", "exposed_ns", "warm_prepare_ns",
        "first_transaction_latency_ns",
    ):
        if not row.get(key, "").isdigit():
            raise SystemExit(f"candidate {key} is not numeric")
    prepare = int(row["prepare_ns"])
    overlap = int(row["overlap_ns"])
    exposed = int(row["exposed_ns"])
    if prepare < 1 or exposed != max(prepare - overlap, 0):
        raise SystemExit("candidate timing identity is invalid")
    for key, expected in {
        "barrier": "block-start",
        "warm_prepare_ns": "0",
        "warm_cache_hit": "1",
        "activation_before_barrier": "0",
        "activation_at_barrier": "1",
        "pre_activation_committed": "1",
    }.items():
        if row.get(key) != expected:
            raise SystemExit(f"candidate {key} is not {expected}")
    if int(row["first_transaction_latency_ns"]) < 1:
        raise SystemExit("first transaction latency is absent")
if any(row.get("timeline_change_invalidated_candidate") != "1" for row in background):
    raise SystemExit("background timeline invalidation was not observed")
PY
  then
    T8_CANDIDATE_STATUS="PASS"
    log "  PASS"
  else
    T8_CANDIDATE_STATUS="FAIL"
    record_product "T8 candidate background/barrier acceptance failed"
    tail -n 30 "$scratch" | sed 's/^/    | /'
  fi
  log "  samples=$logfile"
}

validate_function_contract_log() {
  python3 - "$1" "$2" <<'PY'
import hashlib
import pathlib
import re
import sys

mode = sys.argv[1]
text = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace")

def one(prefix):
    rows = [line for line in text.splitlines() if line.startswith(prefix)]
    if len(rows) != 1:
        raise SystemExit(f"{mode}: expected one {prefix!r} row, found {len(rows)}")
    return rows[0]

result = one("TXPLANE_CONTRACT_RUN_RESULT ")
for marker in (
    "status=PASS", "backend=TxPlaneRv32", "configured_backend_count=1",
    "fallback_count=0", "source=single_backend_router",
):
    if marker not in result:
        raise SystemExit(f"{mode}: runner result lacks {marker}")

invoke = one("invoke: ")
if mode == "activation":
    before = one("invoke_before_function_activation: ")
    repeat = one("invoke_repeat_2: ")
    if "status=Rejected(" not in before or "status=Committed" not in invoke or "status=Committed" not in repeat:
        raise SystemExit("activation: expected reject then two commits")
    if "function_activation_probe=1" not in result or "invocation_count=2" not in result:
        raise SystemExit("activation: probe/repeat counters are invalid")
    def stable_receipt(line):
        # Stable engines reuse backing, so private View generations and timing
        # differ. Compare the actual typed receipt (including return/events),
        # plus every execution resource counter; observer ordering is checked
        # separately from the raw VM evidence, not stripped from that evidence.
        fields = ("authority", "native_instructions", "gas", "hcalls", "kcalls",
                  "copied_bytes", "cross_domain_calls", "peak_memory_bytes", "semantic_digest")
        values = []
        prefix = line.split(" trace=", 1)[0]
        for field in fields:
            source = line if field == "semantic_digest" else prefix
            matches = re.findall(r"\b" + field + r"=([^ ]+)", source)
            if len(matches) != 1:
                raise SystemExit("activation: missing or ambiguous " + field)
            values.append(matches[0])
        if not re.fullmatch(r"[0-9a-f]{64}", values[-1]):
            raise SystemExit("activation: invalid semantic digest")
        return tuple(values)
    if stable_receipt(invoke) != stable_receipt(repeat):
        raise SystemExit("activation: repeated successful receipt is not deterministic")
elif mode == "registered-error":
    required = ("status=Rejected(InvalidEffect)", "failure_kind=SemanticError", "failure_code=33537")
    if any(marker not in invoke for marker in required):
        raise SystemExit("registered-error: expected declared 0x8301 semantic failure")
elif mode == "missing-handler":
    if "status=Rejected(" not in invoke or "expected_rejected=1" not in result:
        raise SystemExit("missing-handler: unknown KCALL did not reject")
elif mode == "handler-fault":
    required = ("status=Rejected(VmExecutionFailed)", "KernelFault", "IllegalInstruction", "failure_kind=-")
    if any(marker not in invoke for marker in required):
        raise SystemExit("handler-fault: trusted module trap was not preserved as KernelFault")
elif mode == "illegal-hcall":
    required = ("status=Rejected(VmExecutionFailed)", "KernelFault", "undefined Effect HCALL 0x84FFFFFE", "failure_kind=-")
    if any(marker not in invoke for marker in required):
        raise SystemExit("illegal-hcall: undefined module HCALL was not preserved as KernelFault")
elif mode == "out-of-gas":
    if "status=Rejected(ResourceExhausted)" not in invoke or "txplane-rv32:out-of-gas" not in invoke:
        raise SystemExit("out-of-gas: expected typed resource exhaustion")
    match = re.search(r"\bkcalls=([0-9]+)", invoke)
    if match is None or int(match.group(1)) < 1:
        raise SystemExit("out-of-gas: execution did not reach the Function KCALL path")
else:
    raise SystemExit(f"unknown function acceptance mode: {mode}")
PY
}

run_t8_function_acceptance() {
  local failed=0 mode function logfile oog_limit
  local -a cases=(
    "activation:verify_known_pair"
    "registered-error:invalid_request"
    "missing-handler:unknown_selector"
    "handler-fault:handler_fault"
    "illegal-hcall:illegal_hcall"
    "out-of-gas:verify_known_pair"
  )
  log ""
  log "── T8 real Function KCALL: activation, determinism and failure matrix"
  for item in "${cases[@]}"; do
    mode="${item%%:*}"
    function="${item#*:}"
    logfile="$TARGET_DIR/run-t8-function-$mode.log"
    local -a options=(--expect-rejected)
    case "$mode" in
      activation) options=(--probe-before-function-activation --repeat 2) ;;
      out-of-gas)
        if ! oog_limit="$(python3 - "$TARGET_DIR/run-t8-function-activation.log" <<'PY_GAS'
import pathlib, re, sys
lines = [line for line in pathlib.Path(sys.argv[1]).read_text().splitlines()
         if line.startswith("invoke: ")]
if len(lines) != 1 or "status=Committed" not in lines[0]:
    raise SystemExit("OOG calibration requires a unique successful activation invoke")
match = re.search(r"\bgas=([0-9]+)\b", lines[0].split(" trace=", 1)[0])
if match is None or int(match.group(1)) <= 1:
    raise SystemExit("OOG calibration requires a positive metered execution")
print(int(match.group(1)) - 1)
PY_GAS
        )"; then
          failed=$((failed + 1))
          log "  FAIL  out-of-gas: no valid same-workload gas calibration"
          continue
        fi
        log "  OOG calibration: successful same-workload gas minus one = $oog_limit"
        options+=(--resource-limit "$oog_limit")
        ;;
    esac
    if run_function_contract "$function" "$logfile" "${options[@]}" \
      && validate_function_contract_log "$mode" "$logfile"; then
      log "  PASS  $mode"
    else
      failed=$((failed + 1))
      log "  FAIL  $mode"
      tail -n 30 "$logfile" | sed 's/^/    | /'
    fi
  done
  if [[ $failed -eq 0 ]]; then
    T8_FUNCTION_STATUS="PASS"
  else
    T8_FUNCTION_STATUS="FAIL"
    record_product "T8 real Function KCALL failed $failed subrun(s)"
  fi
}

run_real_fib_soak() {
  local logfile="$TARGET_DIR/run-real-fib-soak.log" status=0
  # Run the same real continuous ledger workload directly. The former wrapper
  # first ran a retired fake-Kernel/TXDI channel, before reaching this binary.
  # Ledger fault/fee/rollback assertions live in the real Foundation stage.
  local -a command=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo run
    --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain
    --features "$(acceptance_memory_features foundation-e2e)" --bin txplane-ledger-loadgen --locked)
  [[ "$PROFILE" == "release" ]] && command+=(--release)
  [[ "$OFFLINE" == "1" ]] && command+=(--offline)
  command+=(-- --guest fib --count "$FIB_SOAK_COUNT" --redeploy-every 0
    --samples "$TARGET_DIR/fib-soak-samples.csv")
  log ""
  log "── Real T6-T8 baseline: consecutive Fib executions (count=$FIB_SOAK_COUNT)"
  if [[ "$OFFLINE" == "1" ]]; then
    (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C CARGO_NET_OFFLINE=true \
      CARGO_TARGET_DIR="${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" \
      TXPLANE_RISCV32_KERNEL="$KERNEL_V1_ELF" TXPLANE_FIB_BPA="$FIB_BPA" \
      "${command[@]}") >"$logfile" 2>&1 || status=$?
  else
    (cd "$REPO_ROOT" && CARGO_TERM_COLOR=never LC_ALL=C \
      CARGO_TARGET_DIR="${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" \
      TXPLANE_RISCV32_KERNEL="$KERNEL_V1_ELF" TXPLANE_FIB_BPA="$FIB_BPA" \
      "${command[@]}") >"$logfile" 2>&1 || status=$?
  fi

  local result_lines
  result_lines="$(awk '/^[[:space:]]*TXPLANE_LOADGEN_RESULT / {count++} END {print count+0}' "$logfile")"
  local values
  values="$(awk '
    function take(key,   i, value) {
      for (i=1; i<=NF; i++) {
        if ($i ~ ("^" key "=")) {
          value=$i; sub("^" key "=", "", value); return value
        }
      }
      return ""
    }
    /^[[:space:]]*TXPLANE_LOADGEN_RESULT / {
      printf "%s|%s|%s|%s|%s|%s|%s|%s\n",
        take("status"), take("backend"), take("configured_backend_count"),
        take("fallback_count"), take("source"), take("transactions"),
        take("committed"), take("native_instructions")
    }
  ' "$logfile")"
  local result_status backend configured_backends fallback fallback_source
  local transactions committed instructions
  IFS='|' read -r result_status backend configured_backends fallback fallback_source \
    transactions committed instructions <<<"$values"

  REAL_FIB_FAIL=1
  if [[ $result_lines -ne 1 ]]; then
    REAL_FIB_MISSING=1
    RUNTIME_FALLBACK_COUNT="unknown"
    RUNTIME_FALLBACK_SOURCE="unavailable"
    record_infra "real Fib soak emitted $result_lines TXPLANE_LOADGEN_RESULT rows; expected one"
  elif [[ $status -ne 0 ]]; then
    RUNTIME_FALLBACK_COUNT="unknown"
    RUNTIME_FALLBACK_SOURCE="unavailable"
    record_product "real Fib soak exited $status"
  else
    local -a semantic_errors=()
    [[ "$result_status" == "PASS" && "$backend" == "TxPlaneRv32" ]] || semantic_errors+=("result/backend=${result_status:-missing}/${backend:-missing}")
    [[ "$configured_backends" == "1" ]] || semantic_errors+=("configured_backend_count=${configured_backends:-missing}, expected 1")
    [[ "$fallback" == "0" && "$fallback_source" == "single_backend_router" ]] || semantic_errors+=("fallback=${fallback:-missing} source=${fallback_source:-missing}")
    [[ "$transactions" =~ ^[0-9]+$ && $transactions -gt $FIB_SOAK_COUNT ]] || semantic_errors+=("transactions=${transactions:-missing}, expected more than $FIB_SOAK_COUNT including deploys")
    [[ "$committed" == "$transactions" ]] || semantic_errors+=("committed=${committed:-missing}, transactions=${transactions:-missing}")
    [[ "$instructions" =~ ^[0-9]+$ && $instructions -gt 0 ]] || semantic_errors+=("native_instructions=${instructions:-missing}")
    rg -q '^backend=txplane-rv32 guest=fib\(real RV32 mini-kernel\)' "$logfile" || semantic_errors+=("real RV32 guest marker missing")
    rg -q 'Fibonacci 10 is 55' "$logfile" || semantic_errors+=("Fib stdout marker missing")
    if rg -q 'fixture, no RV32 instructions retired|fixture guest; structurally 0' "$logfile"; then
      semantic_errors+=("fixture execution marker present")
    fi
    if [[ ${#semantic_errors[@]} -eq 0 ]]; then
      REAL_FIB_PASS=1
      REAL_FIB_FAIL=0
      REAL_FIB_TRANSACTIONS="$transactions"
      REAL_FIB_COMMITTED="$committed"
      REAL_FIB_INSTRUCTIONS="$instructions"
      if [[ "$RUNTIME_FALLBACK_COUNT" =~ ^[0-9]+$ ]]; then
        RUNTIME_FALLBACK_COUNT=$((RUNTIME_FALLBACK_COUNT + fallback))
        RUNTIME_FALLBACK_SOURCE="TXPLANE_CONTRACT_RUN_RESULT+TXPLANE_LOADGEN_RESULT"
      else
        RUNTIME_FALLBACK_COUNT="unknown"
        RUNTIME_FALLBACK_SOURCE="incomplete-structured-results"
      fi
      log "T68_CASE_RESULT name=RealFibSoak status=PASS reason_hex=-"
      log "T68_FLOW_RESULT name=RealFibSoak transactions=$transactions committed=$committed native_instructions=$instructions fallback_count=$fallback"
      log "  PASS (transactions=$transactions committed=$committed native_instructions=$instructions)"
      return
    fi
    local joined
    joined="$(IFS='; '; printf '%s' "${semantic_errors[*]}")"
    record_product "real Fib soak semantic mismatch: $joined"
    RUNTIME_FALLBACK_COUNT="unknown"
    RUNTIME_FALLBACK_SOURCE="invalid-structured-results"
  fi

  log "T68_CASE_RESULT name=RealFibSoak status=FAIL reason_hex=6669622d736f616b"
  log "T68_FLOW_RESULT name=RealFibSoak transactions=${transactions:-unknown} committed=${committed:-unknown} native_instructions=${instructions:-unknown} fallback_count=${fallback:-unknown}"
  tail -n 80 "$logfile" | sed 's/^/    | /'
}

skip_test_target() {
  TEST_TARGET_TOTAL=$((TEST_TARGET_TOTAL + 1))
  TEST_TARGET_FAIL=$((TEST_TARGET_FAIL + 1))
  log "  SKIP  $1 not started: $2"
}

record_final_acceptance_cases() {
  local source_acceptable=0
  if [[ "$SOURCE_STATUS" == "PASS" \
    || ( "$STRICT_SOURCE" == "0" && "$SOURCE_STATUS" == "DIRTY_RECORDED" ) ]]; then
    source_acceptable=1
  fi

  if [[ "$FIXTURE_STATUS" != "PASS" \
    || "${SUITE_RUN_STATUS[suite4_abi]:-NOT_RUN}" != "PASS" ]]; then
    acceptance_case Common SourceAndSuiteRelease FAIL abi-owner release-metadata \
      "Stable V1 release marker, wire/fixture checks or full ABI regression results disagree"
  elif [[ "$SUITE_RELEASE_STATUS" == "DEVELOPMENT" ]]; then
    acceptance_case Common SourceAndSuiteRelease MISSING abi-owner release-metadata \
      "Stable V1 release metadata or implementation amendment awaits acceptance; final release evidence is incomplete"
  elif [[ "$SUITE_RELEASE_STATUS" != "PASS" ]]; then
    acceptance_case Common SourceAndSuiteRelease FAIL abi-owner release-metadata \
      "Invalid Stable V1 release status"
  elif [[ "$PROFILE" != "release" || "$source_acceptable" -ne 1 \
    || "$BUILD_FALLBACK_COUNT" -ne 0 \
    || "$RUNTIME_FALLBACK_COUNT" != "0" ]]; then
    acceptance_case Common SourceAndSuiteRelease FAIL integration provenance \
      "Final acceptance requires a release build, clean commit, uniquely identified artifact source and zero build/runtime fallbacks"
  else
    if [[ "$SOURCE_STATUS" == "DIRTY_RECORDED" ]]; then
      acceptance_case Common SourceAndSuiteRelease PASS integration provenance \
        "Stable V1 candidate lock verified; local development run recorded uncommitted sources and zero fallbacks; release not frozen"
    else
      acceptance_case Common SourceAndSuiteRelease PASS integration provenance \
        "Stable V1 candidate lock verified; sources and runtime evidence are uniquely traceable with zero fallbacks; release not frozen"
    fi
  fi

  if [[ $REAL_FIB_PASS -eq 1 ]]; then
    observer_acceptance_case Common CommonRealRv32Baseline chain-vm-kernel real-rv32 \
      "Independent host observations confirm at least 20 consecutive real RV32 Fib executions, all committed with zero fallbacks" \
      "Fib runner passed; missing independent host transaction, instruction and stdout evidence" \
      "$T6_OBSERVER_RECORDS"
  elif [[ $REAL_FIB_MISSING -eq 1 ]]; then
    acceptance_case Common CommonRealRv32Baseline MISSING chain-vm-kernel real-rv32 \
      "Real RV32 Fib baseline did not run or lacks a unique structured result"
  else
    acceptance_case Common CommonRealRv32Baseline FAIL chain-vm-kernel real-rv32 \
      "Real RV32 Fib baseline ran but failed execution, commit or fallback checks"
  fi

  if [[ "${SUITE_RUN_STATUS[t6_chain]:-FAIL}" == "PASS" \
    && "${SUITE_RUN_STATUS[chain_runner]:-FAIL}" == "PASS" ]]; then
    acceptance_case T6 T6AtomicDeployAndCanonicalClosure PASS chain unit-and-runner \
      "Atomic deployment, rollback, recursive linking and exact closure regressions all passed"
  else
    acceptance_case T6 T6AtomicDeployAndCanonicalClosure FAIL chain unit-and-runner \
      "Chain-side T6 atomic deployment or exact closure regression failed"
  fi

  if [[ "$TRUST_GROUP_STATUS" == "PASS" ]]; then
    acceptance_case T6 T6GeneratedTrustGroupArtifact PASS toolchain source-build \
      "Three-member BPA built from source and verified with a complete member inventory"
  else
    acceptance_case T6 T6GeneratedTrustGroupArtifact FAIL toolchain source-build \
      "Source build or structural verification of the generated three-member BPA failed"
  fi

  if [[ $REAL_T6_PASS -eq 1 ]]; then
    observer_acceptance_case T6 T6RealSameDomainABA chain-vm-kernel real-rv32 \
      "Independent host observations confirm a committed real RV32 ObjectMarket A->B->A transaction with no additional kernel frame" \
      "ObjectMarket runner passed; missing independent host evidence for the A->B->A path, result and resource usage" \
      "$T6_OBSERVER_RECORDS"
  elif [[ "$MARKET_STATUS" == "FAIL" || "$KERNEL_STATUS" == "FAIL" ]]; then
    acceptance_case T6 T6RealSameDomainABA FAIL cross-group real-rv32 \
      "ObjectMarket or Stable V1 Kernel failed source build or artifact verification"
  elif [[ $REAL_T6_MISSING -eq 1 ]]; then
    acceptance_case T6 T6RealSameDomainABA MISSING cross-group real-rv32 \
      "Real A->B->A did not run or lacks a unique structured result"
  else
    acceptance_case T6 T6RealSameDomainABA FAIL cross-group real-rv32 \
      "Real A->B->A ran but failed deployment, invocation or same-domain semantics"
  fi


  if [[ "$GENERATED_T6_STATUS" == "FAIL" ]]; then
    acceptance_case T6 T6GeneratedGroupCallLowering FAIL cross-group real-rv32 \
      "Generated trust group deployment or invocation failed. See $TARGET_DIR/run-generated-trust-group.log"
  elif [[ "$GENERATED_T6_STATUS" == "PASS" ]]; then
    observer_acceptance_case T6 T6GeneratedGroupCallLowering cross-group real-rv32 \
      "Host observed group_caller invoke the callee twice through the group link with deterministic results" \
      "Call committed; missing independent host evidence of real group_call lowering" \
      "$T6_OBSERVER_RECORDS"
  else
    acceptance_case T6 T6GeneratedGroupCallLowering MISSING cross-group real-rv32 \
      "Generated trust group or Kernel unavailable; real group_call did not execute"
  fi

  if ! trust_group_has_three_member_domain; then
    acceptance_case T6 T6MinimalSameDomainLoadSet MISSING toolchain runtime-observer \
      "The third member belongs to a separate domain; evidence does not establish that same-domain C remains unloaded with its address range vacant"
  elif [[ "$GENERATED_T6_STATUS" != "PASS" \
    || "$GENERATED_T6_PACKAGE_MEMBERS" != "3" \
    || "$GENERATED_T6_DEPENDENCIES" != "1" ]]; then
    acceptance_case T6 T6MinimalSameDomainLoadSet MISSING cross-group runtime-observer \
      "Real three-member same-domain artifact did not complete the minimal closure call"
  else
    observer_acceptance_case T6 T6MinimalSameDomainLoadSet cross-group runtime-observer \
      "Only A and B were loaded in the three-member domain; C remained unmapped with its address range vacant" \
      "Missing independent evidence of LoadMemberSet={A,B}, unmapped same-domain C and its vacant address range" \
      "$T6_OBSERVER_RECORDS"
  fi

  observer_acceptance_case T6 T6DomainResourceInvariants vm-kernel runtime-observer \
    "In-group call allocated no additional domain resources and restored the member stack and call registers" \
    "Missing Frame/Slot/View/Grant/Hook observations, cross-domain comparison or stack/register restoration evidence" \
    "$T6_OBSERVER_RECORDS"
  observer_acceptance_case T6 T6MemberAttribution vm-kernel-chain runtime-observer \
    "Callee KCALL, CREATE, events and faults were attributed to its own ContractHandle via trap_pc" \
    "Missing end-to-end trusted attribution from the callee trap_pc to the four member actions" \
    "$T6_OBSERVER_RECORDS"
  observer_acceptance_case T6 T6RetireRestoreEvict vm-kernel real-rv32 \
    "Link/stack reachability restrictions and charges are deterministic after retire, restore and evict" \
    "Missing real lifecycle and charge evidence for retire, restore and evict" \
    "$T6_OBSERVER_RECORDS"
  if [[ "$FUNCTIONAL_ONLY" == 1 ]]; then
    acceptance_case T6 T6D1D2D3Performance SKIPPED_PERFORMANCE vm-kernel-chain none "functional mode excludes the performance matrix"
  elif [[ "$T6_PERFORMANCE_STATUS" == "FAIL" ]]; then
    acceptance_case T6 T6D1D2D3Performance FAIL vm-kernel-chain performance \
      "Real RV32 D1/D2/D3 performance matrix failed"
  elif [[ "$T6_PERFORMANCE_STATUS" == "PASS" ]]; then
    observer_acceptance_case T6 T6D1D2D3Performance vm-kernel-chain performance \
      "Full D1/D2/D3 matrix results agree; D2 has fewer boundary events than D1" \
      "Performance matrix ran; missing independently observed host data that can be correlated with the run" \
      "$T6_OBSERVER_RECORDS"
  else
    acceptance_case T6 T6D1D2D3Performance MISSING vm-kernel-chain performance \
      "Missing the full release D1/D2/D3 matrix or raw performance data from at least 20 rounds"
  fi

  observer_acceptance_case T7 T7NativeCallEnterBeforeViewPublish vm-kernel-chain real-rv32 \
    "Native kernel CALL_ENTER precedes MemoryView publication for root and cross-domain calls; denied calls issue no MemoryBatch" \
    "Missing native root/cross-domain CALL_ENTER, publication ordering or zero-MemoryBatch evidence after denial" \
    "$T7_OBSERVER_RECORDS"
  observer_acceptance_case T7 T7NativeKcallRequest vm-kernel real-rv32 \
    "Native kernel KCALL_REQUEST precedes the handler; denied calls never entered the handler" \
    "Missing actual A7/KCallID, pre-handler event sequence or evidence of zero handler calls after denial" \
    "$T7_OBSERVER_RECORDS"
  observer_acceptance_case T7 T7NativeTxEffectCheck vm-kernel-chain real-rv32 \
    "Native kernel TX_EFFECT_CHECK precedes chain commit; denied calls never entered host stage" \
    "Missing actual EffectMaterialSet, pre-stage event sequence or evidence of zero stages after denial" \
    "$T7_OBSERVER_RECORDS"
  if [[ "${SUITE_RUN_STATUS[t7]:-NOT_RUN}" == "PASS" ]]; then
    acceptance_case T7 T7ComponentOrderingAuthorityAndFailClosed PASS chain-vm regression \
      "Executable regressions cover ordering, mandatory checks, DENY/FAULT/OOG and fail-closed behavior"
  elif [[ "${SUITE_RUN_STATUS[t7]:-NOT_RUN}" == "FAIL" ]]; then
    acceptance_case T7 T7ComponentOrderingAuthorityAndFailClosed FAIL chain-vm regression \
      "One or more T7 ordering, authority or fail-closed regressions failed"
  else
    acceptance_case T7 T7ComponentOrderingAuthorityAndFailClosed MISSING chain-vm regression \
      "Full T7 regression did not run because required canonical artifacts were unavailable"
  fi
  observer_acceptance_case T7 T7GroupBypassBoundary vm-kernel cross-point \
    "Same-domain group links use jalr without triggering a hook; cross-domain KCALL triggers it exactly once" \
    "Missing same-domain jalr versus cross-domain KCALL evidence for paths, results and hook_delta" \
    "$T7_OBSERVER_RECORDS"
  observer_acceptance_case T7 T7TrustedContextAndMemberEntryBindings toolchain-vm-kernel-chain runtime-observer \
    "Same-domain members share domain authority, retain distinct ContractHandles and per-entry security bindings, and reject all five forged contexts" \
    "Missing per-entry metadata, trusted context digests or rejection evidence for all five forged contexts" \
    "$T7_OBSERVER_RECORDS"
  if [[ "$FUNCTIONAL_ONLY" == 1 ]]; then
    acceptance_case T7 T7CacheEquivalenceAndPerformance SKIPPED_PERFORMANCE vm-kernel-chain none "cache failure/cold/warm semantics checked; performance sampling excluded"
  else
  observer_acceptance_case T7 T7CacheEquivalenceAndPerformance vm-kernel-chain performance \
    "Cold and warm results and security event digests agree; raw release performance data covers at least 20 rounds" \
    "Missing cold/warm equivalence, cache hit, failure isolation or performance evidence from at least 20 release rounds" \
    "$T7_OBSERVER_RECORDS"
  fi

  observer_acceptance_case T8 T8RealGovernanceContract toolchain-chain real-rv32 \
    "Real RV32 KernelGovernance executed three update entries; versions and schedules advanced as expected" \
    "Missing the canonical governance BPA, three real entry transactions or unauthorized-call rejection evidence" \
    "$T8_OBSERVER_RECORDS"
  if [[ "${SUITE_RUN_STATUS[t8]:-NOT_RUN}" == "PASS"
    && "${SUITE_RUN_STATUS[chain_suite4]:-NOT_RUN}" == "PASS" ]]; then
    acceptance_case T8 T8ChainTimelineAndBlockBarrier PASS chain regression \
      "Stable ScheduleSeq, replay with arbitrary future insertions, block-start candidate barrier and historical replay regressions all passed"
  elif [[ "${SUITE_RUN_STATUS[t8]:-NOT_RUN}" == "FAIL"
    || "${SUITE_RUN_STATUS[chain_suite4]:-NOT_RUN}" == "FAIL" ]]; then
    acceptance_case T8 T8ChainTimelineAndBlockBarrier FAIL chain regression \
      "One or more T8 activation boundary or historical replay regressions failed"
  else
    acceptance_case T8 T8ChainTimelineAndBlockBarrier MISSING chain regression \
      "Full T8 regression did not run because required canonical artifacts were unavailable"
  fi
  observer_acceptance_case T8 T8FunctionKcallActivationAndFailureMatrix toolchain-vm-kernel-chain real-rv32 \
    "Function KCALL behaved correctly before and after activation, results were deterministic and the full failure matrix failed closed" \
    "Missing canonical Function KCALL BPA, transactions before and after activation or the full failure matrix" \
    "$T8_OBSERVER_RECORDS"
  if [[ "${SUITE_RUN_STATUS[t8]:-NOT_RUN}" != "PASS" || "$KERNEL_STATUS" != "PASS" ]]; then
    acceptance_case T8 T8CompatibleKernelAndFunctionUpgrade MISSING chain-vm real-rv32 \
      "T8 component regressions or dual-kernel source builds are incomplete; cannot start the real upgrade scenario"
  else
    observer_acceptance_case T8 T8CompatibleKernelAndFunctionUpgrade chain-vm real-rv32 \
      "Both kernels passed compatibility checks; Function artifacts are unchanged and historical replay and workload results agree" \
      "Missing compatibility rejection, unchanged module hashes, historical replay or pre/post-upgrade workload evidence" \
      "$T8_OBSERVER_RECORDS"
  fi
  if [[ "$T8_SECURITY_UPGRADE_STATUS" == "PASS" ]]; then
    acceptance_case T8 T8SecuritySurvivesKernelUpgrade PASS toolchain-vm-kernel-chain real-rv32 \
      "The same SECURITY TXAR, ModuleRef, config and binding remained stable across both kernels; all three events, typed helpers and historical replay ran"
  elif [[ "$T8_SECURITY_UPGRADE_STATUS" == "FAIL" ]]; then
    acceptance_case T8 T8SecuritySurvivesKernelUpgrade FAIL toolchain-vm-kernel-chain real-rv32 \
      "SECURITY cross-kernel three-event, helper or historical replay verification failed"
  else
    acceptance_case T8 T8SecuritySurvivesKernelUpgrade MISSING toolchain-vm-kernel-chain real-rv32 \
      "Dual-kernel or SECURITY upgrade artifacts are unavailable"
  fi
  observer_acceptance_case T8 T8KernelConsumesRuntimeTables vm-kernel real-rv32 \
    "The kernel consumed the frozen KCall/SystemHook runtime tables natively with no host dispatch bypass" \
    "Missing evidence of native kernel runtime table use, handler dispatch or prevention of host bypass" \
    "$T8_OBSERVER_RECORDS"
  if [[ "$FUNCTIONAL_ONLY" == 1 ]]; then
    acceptance_case T8 T8CandidateBackgroundBarrier SKIPPED_PERFORMANCE chain-vm none "activation and candidate invalidation checked; timing sampling excluded"
  else
  observer_acceptance_case T8 T8CandidateBackgroundBarrier chain-vm performance \
    "Background candidate preparation, block-start barrier, invalidation rules and cold/warm metrics verified" \
    "Missing release evidence for VM background preparation, T_prepare/T_overlap/T_exposed, block-start latency or candidate invalidation" \
    "$T8_OBSERVER_RECORDS"
  fi
  complete_acceptance_inventory
}

list_summary() {
  local required_named=$((
    ${#EXPECTED_SUITE4_ABI[@]} +
    ${#EXPECTED_CHAIN_SUITE4[@]} + ${#EXPECTED_SUITE4_RUNTIME[@]} + ${#EXPECTED_SUITE4_POLICY[@]} +
    ${#EXPECTED_CHAIN_RUNNER[@]} + ${#EXPECTED_CHAIN_LOADGEN[@]} +
    ${#EXPECTED_T6_CHAIN[@]} + ${#EXPECTED_PACKER[@]} +
    ${#EXPECTED_T7[@]} + ${#EXPECTED_T8[@]} + ${#EXPECTED_K20_VM[@]} + ${#EXPECTED_K20_REAL[@]}
  ))
  # Use the frozen name array for discovery and summary so added tests cannot leave a stale count. ABI lists key
  # cases explicitly but retains an independent total for its full library. Freeze the name digest independently
  # of discovery.
  local frozen_total=$((
    EXPECTED_SUITE4_ABI_COUNT +
    ${#EXPECTED_CHAIN_SUITE4[@]} + ${#EXPECTED_SUITE4_RUNTIME[@]} + ${#EXPECTED_SUITE4_POLICY[@]} +
    ${#EXPECTED_CHAIN_RUNNER[@]} + ${#EXPECTED_CHAIN_LOADGEN[@]} +
    ${#EXPECTED_T6_CHAIN[@]} + ${#EXPECTED_PACKER[@]} +
    ${#EXPECTED_T7[@]} + ${#EXPECTED_T8[@]} + ${#EXPECTED_K20_VM[@]} + ${#EXPECTED_K20_REAL[@]}
  ))
  log ""
  log "=== T6-T8 inventory summary ==="
  log "frozen_method_count_total=$frozen_total"
  log "required_named_method_total=$required_named"
  log "discovered_methods=$METHOD_DISCOVERED_TOTAL"
  log "list_targets_total=$LIST_TARGET_TOTAL"
  log "list_targets_pass=$LIST_TARGET_PASS"
  log "list_targets_fail=$LIST_TARGET_FAIL"
  log "list_mismatch=$LIST_MISMATCH"
  log "infra_fail=$INFRA_FAIL"
  log "final_acceptance_case_total=${#FINAL_ACCEPTANCE_CASES[@]}"
  local final_case
  for final_case in "${FINAL_ACCEPTANCE_CASES[@]}"; do
    log "  - $final_case"
  done
  local status="PASS"; [[ $INFRA_FAIL -ne 0 ]] && status="FAIL"
  log "TXPLANE_E2E_SUMMARY scope=t6-t8-final-acceptance mode=list status=$status list_mismatch=$LIST_MISMATCH infra_fail=$INFRA_FAIL cases_total=${#FINAL_ACCEPTANCE_CASES[@]}"
}

run_summary() {
  log ""
  log "=== T6-T8 final acceptance summary ==="
  log "run_id=$RUN_ID"
  log "evidence_dir=$TARGET_DIR"
  log "source_commit=$SOURCE_COMMIT"
  log "source_dirty=$SOURCE_DIRTY"
  log "source_strict=$STRICT_SOURCE"
  log "source_provenance=$SOURCE_STATUS"
  log "build_profile=$PROFILE"
  log "manifest_status=$MANIFEST_STATUS"
  log "artifact_manifest=$MANIFEST"
  log "list_targets_total=$LIST_TARGET_TOTAL"
  log "list_targets_pass=$LIST_TARGET_PASS"
  log "list_targets_fail=$LIST_TARGET_FAIL"
  log "list_mismatch=$LIST_MISMATCH"
  log "build_steps_total=$BUILD_STEP_TOTAL"
  log "build_steps_pass=$BUILD_STEP_PASS"
  log "build_steps_fail=$BUILD_STEP_FAIL"
  log "kernel_status=$KERNEL_STATUS"
  log "object_market_status=$MARKET_STATUS"
  log "trust_group_status=$TRUST_GROUP_STATUS"
  log "generated_trust_group_run_status=$GENERATED_T6_STATUS"
  log "host_observer_status=$HOST_OBSERVER_STATUS"
  log "entryprobe_status=$ENTRYPROBE_STATUS"
  log "call_router_status=$CALL_ROUTER_STATUS"
  log "t7_profile_fixture_status=$T7_PROFILE_FIXTURE_STATUS"
  log "fib_status=$FIB_STATUS"
  log "fixture_status=$FIXTURE_STATUS"
  log "t8_governance_status=$T8_GOVERNANCE_STATUS"
  log "t8_function_status=$T8_FUNCTION_STATUS"
  log "t8_security_status=$T8_SECURITY_STATUS"
  log "t8_security_upgrade_status=$T8_SECURITY_UPGRADE_STATUS"
  log "t8_upgrade_status=$T8_UPGRADE_STATUS"
  log "t8_candidate_status=$T8_CANDIDATE_STATUS"
  log "t7_native_call_status=$T7_NATIVE_CALL_STATUS"
  log "t7_native_kcall_status=$T7_NATIVE_KCALL_STATUS"
  log "t7_native_effect_status=$T7_NATIVE_EFFECT_STATUS"
  log "t6_lifecycle_status=$T6_LIFECYCLE_STATUS"
  log "t6_performance_status=$T6_PERFORMANCE_STATUS"
  log "t7_group_bypass_status=$T7_GROUP_BYPASS_STATUS"
  log "suite_release_status=$SUITE_RELEASE_STATUS"
  log "test_targets_total=$TEST_TARGET_TOTAL"
  log "test_targets_pass=$TEST_TARGET_PASS"
  log "test_targets_fail=$TEST_TARGET_FAIL"
  log "methods_discovered=$METHOD_DISCOVERED_TOTAL"
  log "methods_pass=$METHOD_PASS_TOTAL"
  log "methods_fail=$METHOD_FAIL_TOTAL"
  log "methods_ignored=$METHOD_IGNORED_TOTAL"
  log "real_t6_total=1"
  log "real_t6_pass=$REAL_T6_PASS"
  log "real_t6_fail=$REAL_T6_FAIL"
  log "real_t6_missing=$REAL_T6_MISSING"
  log "real_fib_total=1"
  log "real_fib_pass=$REAL_FIB_PASS"
  log "real_fib_fail=$REAL_FIB_FAIL"
  log "real_fib_missing=$REAL_FIB_MISSING"
  log "real_fib_requested_invocations=$FIB_SOAK_COUNT"
  log "real_fib_transactions=$REAL_FIB_TRANSACTIONS"
  log "real_fib_committed=$REAL_FIB_COMMITTED"
  log "real_fib_native_instructions=$REAL_FIB_INSTRUCTIONS"
  log "build_fallback_count=$BUILD_FALLBACK_COUNT"
  log "build_fallback_source=$BUILD_FALLBACK_SOURCE"
  log "runtime_fallback_count=$RUNTIME_FALLBACK_COUNT"
  log "runtime_fallback_source=$RUNTIME_FALLBACK_SOURCE"
  if [[ "$RUNTIME_FALLBACK_COUNT" =~ ^[0-9]+$ ]]; then
    log "fallback=$((BUILD_FALLBACK_COUNT + RUNTIME_FALLBACK_COUNT))"
  else
    log "fallback=unknown"
  fi
  log "product_fail=$PRODUCT_FAIL"
  log "infra_fail=$INFRA_FAIL"
  log "cases_total=${#FINAL_ACCEPTANCE_CASES[@]}"
  log "cases_pass=$ACCEPTANCE_PASS"
  log "cases_skipped_performance=$ACCEPTANCE_SKIPPED"
  log "cases_fail=$ACCEPTANCE_FAIL"
  log "cases_missing=$COVERAGE_MISSING"
  log "acceptance_case_log=$CASE_LOG"
  log "product_error_log=$PRODUCT_LOG"
  log "infrastructure_error_log=$ERROR_LOG"
  log "coverage_missing_log=$MISSING_LOG"
  log "observer_validation_log=$OBSERVER_VALIDATION_LOG"
  local value
  if [[ ${#FAILED_METHODS[@]} -gt 0 ]]; then
    log "Failed tests:"; for value in "${FAILED_METHODS[@]}"; do log "  - $value"; done
  fi
  if [[ ${#PRODUCT_REASONS[@]} -gt 0 ]]; then
    log "Product or behavior failures:"; for value in "${PRODUCT_REASONS[@]}"; do log "  - $value"; done
  fi
  if [[ ${#INFRA_REASONS[@]} -gt 0 ]]; then
    log "Infrastructure failures:"; for value in "${INFRA_REASONS[@]}"; do log "  - $value"; done
  fi
  if [[ ${#MISSING_REASONS[@]} -gt 0 ]]; then
    log "Missing final acceptance capabilities or evidence:"; for value in "${MISSING_REASONS[@]}"; do log "  - $value"; done
  fi
}

if [[ $LIST_ONLY -eq 0 ]]; then
  capture_source_provenance
fi

log "=== T6-T8 Stable V1 (scope=$ACCEPTANCE_SCOPE profile=$PROFILE offline=$OFFLINE run_id=$RUN_ID)==="
if ! check_build_toolchains; then
  mode=run; [[ $LIST_ONLY == 1 ]] && mode=list
  log "TXPLANE_E2E_SUMMARY scope=$ACCEPTANCE_SCOPE mode=$mode status=FAIL product_fail=0 infra_fail=$INFRA_FAIL coverage_missing=0 fallback=0 reason=build-toolchain-preflight"
  exit 1
fi
prepare_acceptance_build_cache 7 || exit 2
META_GENERATOR_BIN="${GEN_CONTRACT_META_BUILD_TARGET_DIR:-$REPO_ROOT/sdk-and-tools/tools/source/gen_contract_meta/target}/debug/gen_contract_meta"
PACKER_TARGET="${RUST_BPA_PACK_BUILD_TARGET_DIR:-$REPO_ROOT/sdk-and-tools/tools/source/rust_bpa_pack/target}"
PACKER_BIN="$PACKER_TARGET/release/rust_bpa_pack"
ABI_CMD=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane_abi --features stable-v1 --lib --locked)
CHAIN_SUITE4_CMD=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain --features "$(acceptance_memory_features riscv32-vm)" --test configuration_activation --locked)
SUITE4_RUNTIME_CMD=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain --features "$(acceptance_memory_features riscv32-vm)" --lib --locked)
SUITE4_POLICY_CMD=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain --features "$(acceptance_memory_features riscv32-vm)" --test genesis_policy --locked)
T6_CHAIN_CMD=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain --features "$(acceptance_memory_features riscv32-vm)" --lib --locked)
CHAIN_RUNNER_CMD=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain --features "$(acceptance_memory_features foundation-e2e)" --lib --locked)
CHAIN_LOADGEN_CMD=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain --features "$(acceptance_memory_features riscv32-vm)" --bin txplane-ledger-loadgen --locked)
PACKER_CMD=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --target-dir "$PACKER_TARGET" --manifest-path "$PACKER_MANIFEST" --bin rust_bpa_pack --locked)
T7_CMD=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain --features "$(acceptance_memory_features foundation-e2e)" --test security_hook_profile --locked)
T8_CMD=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p txplane-chain --features "$(acceptance_memory_features foundation-e2e)" --test versioned_configuration --locked)
K20_VM_CMD=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --target-dir "${TXPLANE_ACCEPTANCE_HOST_TARGET:-$REPO_ROOT/target}" --manifest-path "$REPO_ROOT/Cargo.toml" -p riscv32_vm --features "$(acceptance_memory_features test-support)" --lib --locked)
K20_REAL_CMD=("${HOST_CARGO_ENV[@]}" python3 -B "$REPO_ROOT/scripts/txplane-build.py" run cargo test --target-dir "${TXPLANE_ACCEPTANCE_VM_TARGET:-$REPO_ROOT/vm/tests/target}" --manifest-path "$REPO_ROOT/vm/tests/Cargo.toml" --features "$(acceptance_memory_features '' riscv32_vm/host-mmu-only riscv32_vm/software-mmu-only)" --test txplane_real_kernel --locked)
if [[ "$PROFILE" == "release" ]]; then
  SUITE4_RUNTIME_CMD+=(--release); SUITE4_POLICY_CMD+=(--release)
  K20_VM_CMD+=(--release); K20_REAL_CMD+=(--release)
  ABI_CMD+=(--release); CHAIN_SUITE4_CMD+=(--release); T6_CHAIN_CMD+=(--release)
  CHAIN_RUNNER_CMD+=(--release)
  CHAIN_LOADGEN_CMD+=(--release)
  PACKER_CMD+=(--release); T7_CMD+=(--release); T8_CMD+=(--release)
fi
if [[ "$OFFLINE" == "1" ]]; then
  SUITE4_RUNTIME_CMD+=(--offline); SUITE4_POLICY_CMD+=(--offline)
  K20_VM_CMD+=(--offline); K20_REAL_CMD+=(--offline)
  ABI_CMD+=(--offline); CHAIN_SUITE4_CMD+=(--offline); T6_CHAIN_CMD+=(--offline)
  CHAIN_RUNNER_CMD+=(--offline)
  CHAIN_LOADGEN_CMD+=(--offline)
  PACKER_CMD+=(--offline); T7_CMD+=(--offline); T8_CMD+=(--offline)
fi

declare -A DISCOVERED_COUNT=()

acceptance_build_configuration | tee "$TARGET_DIR/host-build-config.txt"
precompile_inventory() {
  # Batch siblings without unifying different feature sets. The original
  # discovery, frozen inventories and actual executions below remain mandatory.
  "${CHAIN_SUITE4_CMD[@]}" --lib --no-run || return
  "${SUITE4_RUNTIME_CMD[@]}" --test genesis_policy --bin txplane-ledger-loadgen --no-run || return
  "${T7_CMD[@]}" --test versioned_configuration --lib --bin txplane-contract-runner --no-run
}
discover_suite packer "BPA packer" EXPECTED_PACKER 1 "${#EXPECTED_PACKER[@]}" PACKER_CMD ""
discover_suite suite4_abi "Stable V1 ABI" EXPECTED_SUITE4_ABI 0 "$EXPECTED_SUITE4_ABI_COUNT" ABI_CMD ""
if [[ "$LIST_ONLY" == 0 ]] && ! run_logged "Precompile identical-feature inventory targets" "$TARGET_DIR/precompile-inventory.log" precompile_inventory; then
  record_infra "inventory precompilation failed; see precompile-inventory.log"
  exit 1
fi
discover_suite chain_suite4 "chain Stable V1 config/release" EXPECTED_CHAIN_SUITE4 1 "${#EXPECTED_CHAIN_SUITE4[@]}" CHAIN_SUITE4_CMD ""
discover_suite module_runtime "Stable V1 activation cache and error projection" EXPECTED_SUITE4_RUNTIME 1 "${#EXPECTED_SUITE4_RUNTIME[@]}" SUITE4_RUNTIME_CMD "vm::backends::txplane_rv32::execution_"
discover_suite genesis_policy "Stable V1 real genesis POLICY" EXPECTED_SUITE4_POLICY 1 "${#EXPECTED_SUITE4_POLICY[@]}" SUITE4_POLICY_CMD ""
discover_suite chain_runner "chain acceptance runner" EXPECTED_CHAIN_RUNNER 1 "${#EXPECTED_CHAIN_RUNNER[@]}" CHAIN_RUNNER_CMD "workloads::tests::"
discover_suite chain_loadgen "chain canonical artifact source" EXPECTED_CHAIN_LOADGEN 1 "${#EXPECTED_CHAIN_LOADGEN[@]}" CHAIN_LOADGEN_CMD ""
discover_suite t6_chain "chain T6 deployment/closure" EXPECTED_T6_CHAIN 1 "${#EXPECTED_T6_CHAIN[@]}" T6_CHAIN_CMD "chain::runner::tests::"
discover_suite t7 "security_hook_profile" EXPECTED_T7 1 "${#EXPECTED_T7[@]}" T7_CMD ""
discover_suite t8 "versioned_configuration" EXPECTED_T8 1 "${#EXPECTED_T8[@]}" T8_CMD ""
discover_suite k20_vm "K20 immutable module publication" EXPECTED_K20_VM 1 "${#EXPECTED_K20_VM[@]}" K20_VM_CMD "core::module_runtime"
discover_suite k20_real "K20 real Kernel admission and replay" EXPECTED_K20_REAL 1 "${#EXPECTED_K20_REAL[@]}" K20_REAL_CMD "k20_"

if [[ $LIST_ONLY -eq 1 ]]; then
  list_summary
  [[ $INFRA_FAIL -eq 0 ]] && exit 0
  exit 1
fi

prepare_artifacts
if [[ "$KERNEL_STATUS" == "PASS" ]]; then
  export TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1
  export TXPLANE_RISCV32_KERNEL="$KERNEL_V1_ELF"
  export TXPLANE_RISCV32_KERNEL_V2="$KERNEL_V2_ELF"
fi

run_cargo_suite suite4_abi "Stable V1 ABI full regression" ABI_CMD ""
run_cargo_suite chain_suite4 "chain Stable V1 config/release regression" CHAIN_SUITE4_CMD ""
run_cargo_suite module_runtime "Stable V1 activation cache and error projection" SUITE4_RUNTIME_CMD "vm::backends::txplane_rv32::execution_"
run_cargo_suite chain_runner "chain acceptance runner regression" CHAIN_RUNNER_CMD "workloads::tests::"
run_cargo_suite chain_loadgen "chain canonical artifact source regression" CHAIN_LOADGEN_CMD ""
run_cargo_suite t6_chain "chain T6 deployment/closure regression" T6_CHAIN_CMD "chain::runner::tests::"
run_cargo_suite packer "BPA packer regression" PACKER_CMD ""
run_cargo_suite k20_vm "K20 immutable module publication" K20_VM_CMD "core::module_runtime"

write_manifest
if [[ "$KERNEL_STATUS" == "PASS" ]]; then
  run_cargo_suite k20_real "K20 real Kernel admission and replay" K20_REAL_CMD "k20_"
  run_cargo_suite genesis_policy "Stable V1 real genesis POLICY" SUITE4_POLICY_CMD ""
else
  skip_test_target "K20 real Kernel admission and replay" "required Kernel is invalid"
  skip_test_target "Stable V1 real genesis POLICY" "required Kernel is invalid"
fi
if [[ "$KERNEL_STATUS" == "PASS" && "$MARKET_STATUS" == "PASS" ]]; then
  run_real_t6
else
  REAL_T6_MISSING=1
  REAL_T6_FAIL=1
  log "  SKIP  real T6 not started because Kernel/ObjectMarket artifacts are invalid"
fi
run_generated_trust_group
if [[ "$KERNEL_STATUS" == "PASS" && "$GENERATED_T6_STATUS" == "PASS" ]]; then
  run_t6_member_attribution_acceptance
else
  T6_MEMBER_ATTRIBUTION_STATUS="MISSING"
fi
if [[ "$KERNEL_STATUS" == "PASS" && "$CALL_ROUTER_STATUS" == "PASS" ]]; then
  run_t6_lifecycle_acceptance
  run_t7_group_bypass_acceptance
  run_t7_cache_acceptance
  run_t7_entry_authority_acceptance
else
  T6_LIFECYCLE_STATUS="MISSING"
  T7_GROUP_BYPASS_STATUS="MISSING"
  T7_CACHE_STATUS="MISSING"
  T7_ENTRY_AUTHORITY_STATUS="MISSING"
fi
if [[ "$FUNCTIONAL_ONLY" == 1 ]]; then
  T6_PERFORMANCE_STATUS="SKIPPED_PERFORMANCE"
elif [[ "$KERNEL_STATUS" == "PASS" && "$TRUST_GROUP_STATUS" == "PASS" && "$CALL_ROUTER_STATUS" == "PASS" ]]; then
  run_t6_performance_acceptance
else
  T6_PERFORMANCE_STATUS="MISSING"
fi
if [[ "$KERNEL_STATUS" == "PASS" && "$T8_FIXTURE_STATUS" == "PASS" && "$CALL_ROUTER_STATUS" == "PASS" ]]; then
  run_t7_native_acceptance
  run_t8_governance_acceptance
  run_t8_function_acceptance
  run_t8_security_acceptance
  run_t8_kernel_upgrade_acceptance
  run_t8_security_kernel_upgrade_acceptance
  if [[ "$T8_UPGRADE_STATUS" == "PASS" ]]; then
    if [[ "$FUNCTIONAL_ONLY" == 1 ]]; then
      run_t8_candidate_functional_acceptance
    else
      run_t8_candidate_acceptance
    fi
  else
    T8_CANDIDATE_STATUS="MISSING"
  fi
else
  T7_NATIVE_KCALL_STATUS="MISSING"
  T7_NATIVE_EFFECT_STATUS="MISSING"
  T7_NATIVE_CALL_STATUS="MISSING"
  T8_GOVERNANCE_STATUS="MISSING"
  T8_FUNCTION_STATUS="MISSING"
  T8_SECURITY_STATUS="MISSING"
  T8_SECURITY_UPGRADE_STATUS="MISSING"
  T8_UPGRADE_STATUS="MISSING"
  T8_CANDIDATE_STATUS="MISSING"
  log "  SKIP  T8 Function/Security modules not started because Kernel/T8 artifacts are invalid"
fi
if [[ "$KERNEL_STATUS" == "PASS" && "$FIB_STATUS" == "PASS" ]]; then
  run_real_fib_soak
else
  REAL_FIB_MISSING=1
  REAL_FIB_FAIL=1
  RUNTIME_FALLBACK_COUNT="unknown"
  RUNTIME_FALLBACK_SOURCE="incomplete-structured-results"
  log "  SKIP  real Fib soak not started because Kernel/Fib artifacts are invalid"
fi
if [[ "$KERNEL_STATUS" == "PASS" && "$ENTRYPROBE_STATUS" == "PASS" && "$T7_PROFILE_FIXTURE_STATUS" == "PASS" && "$FIB_STATUS" == "PASS" && "$FIXTURE_STATUS" == "PASS" ]]; then
  run_cargo_suite t7 "T7 complete profile target" T7_CMD ""
else
  skip_test_target "T7 complete profile target" "required artifacts are invalid"
fi
if [[ "$KERNEL_STATUS" == "PASS" && "$FIB_STATUS" == "PASS" && "$FIXTURE_STATUS" == "PASS" ]]; then
  run_cargo_suite t8 "T8 complete profile target" T8_CMD ""
else
  skip_test_target "T8 complete profile target" "required artifacts are invalid"
fi
if ! run_logged "K20 Kernel service stack margin" "$TARGET_DIR/k20-stack.log" \
  python3 -B "$REPO_ROOT/vm/scripts/check_kernel_stack.py" "$TARGET_DIR"; then
  record_product "K20 Kernel service stack lacks samples or 256-byte safety margin"
fi
collect_host_observations
verify_source_provenance_stable
record_final_acceptance_cases
write_manifest
verify_build_toolchains_stable
run_summary

if [[ $INFRA_FAIL -gt 0 || $PRODUCT_FAIL -gt 0 || $METHOD_FAIL_TOTAL -gt 0 \
  || $METHOD_IGNORED_TOTAL -gt 0 || $REAL_T6_PASS -ne 1 || $REAL_FIB_PASS -ne 1 \
  || $BUILD_FALLBACK_COUNT -ne 0 || "$RUNTIME_FALLBACK_COUNT" != "0" \
  || $ACCEPTANCE_FAIL -ne 0 || $COVERAGE_MISSING -ne 0 \
  || $((ACCEPTANCE_PASS + ACCEPTANCE_FAIL + COVERAGE_MISSING + ACCEPTANCE_SKIPPED)) -ne ${#FINAL_ACCEPTANCE_CASES[@]} \
  || $ACCEPTANCE_SKIPPED -ne $((FUNCTIONAL_ONLY * 3)) ]]; then
  log "TXPLANE_E2E_SUMMARY scope=$ACCEPTANCE_SCOPE mode=run status=FAIL cases_total=${#FINAL_ACCEPTANCE_CASES[@]} cases_pass=$ACCEPTANCE_PASS cases_fail=$ACCEPTANCE_FAIL cases_missing=$COVERAGE_MISSING product_fail=$PRODUCT_FAIL infra_fail=$INFRA_FAIL coverage_missing=$COVERAGE_MISSING fallback=$RUNTIME_FALLBACK_COUNT suite_id=7 suite_frozen=0 source_dirty=$SOURCE_DIRTY source_strict=$STRICT_SOURCE run_id=$RUN_ID"
  exit 1
fi
log "TXPLANE_E2E_SUMMARY scope=$ACCEPTANCE_SCOPE mode=run status=$SUCCESS_STATUS cases_total=${#FINAL_ACCEPTANCE_CASES[@]} cases_pass=$ACCEPTANCE_PASS cases_skipped=$ACCEPTANCE_SKIPPED performance=$([[ "$FUNCTIONAL_ONLY" == 1 ]] && printf NOT_RUN || printf PASS) cases_fail=0 cases_missing=0 product_fail=0 infra_fail=0 coverage_missing=0 fallback=0 suite_id=7 suite_frozen=0 source_dirty=$SOURCE_DIRTY source_strict=$STRICT_SOURCE run_id=$RUN_ID"
