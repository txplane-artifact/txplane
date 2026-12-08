//! Exact source-reviewed entries beyond the original namespace classifier.
//! This is a semantic map, not a completeness claim. Shared helpers and mixed
//! boot/profile orchestration deliberately have no unconditional family here.

pub(super) fn reviewed_family(name: &str) -> Option<&'static str> {
    match name {
        // entry_abi.rs resolves bounded references into the imported metadata
        // arena; ledger/mod.rs decodes one indexed ContractImportV1 record.
        // Neither executes a Policy nor imports/publishes a live object.
        "minikernel::entry_abi::entry_abi_metadata_ref_for"
        | "minikernel::entry_abi::resolved_policy_config"
        | "<txplane_abi::protocol::stable_v1::records::ledger::TxExecutionInputV1>::contract_import" => {
            Some("entry")
        }
        // hcall/context.rs prepares or restores ContextRecordV1 and installs
        // that context after local validation. Its nested Host service time
        // is excluded by the partition recorder, not counted a second time.
        // pmp/mod.rs reads CurrentSlot only; do not classify other PMP code.
        "minikernel::hcall::context::context_from_new_slot"
        | "minikernel::hcall::context::context_from_saved_slot"
        | "minikernel::hcall::context::ecall_context_installed"
        | "minikernel::pmp::current_active_pid" => Some("domain/frame"),
        // effect/mod.rs checks and serializes the canonical EffectMaterialSet
        // for EFFECT_STAGE. This does not classify arbitrary serialization or
        // claim that this local encoding performs the eventual ledger commit.
        "txplane_abi::protocol::stable_v1::records::effect::encode_effect_stage_with_ownership_into" => {
            Some("effect")
        }
        // Explicit non-inlined sub-boundaries preserve the validation/copy/
        // publication order inside the otherwise mixed import/bind wrappers.
        "minikernel::execution_profile::validate_profile_for_binding"
        | "minikernel::execution_profile::publish_profile_identity" => Some("auth"),
        "minikernel::entry_abi::validate_import_bundle" => Some("entry"),
        "minikernel::entry_abi::materialize_policy_configs"
        | "minikernel::entry_abi::materialize_binding_config"
        | "minikernel::entry_abi::materialize_import_entry"
        | "minikernel::entry_abi::publish_import_metadata" => Some("copy/materialize"),
        // Per-entry checks, module admission and candidate row writes remain
        // ordered by import_from_tx_input. The reset and mixed wrapper keep
        // their own unknown intervals rather than inheriting one of these.
        "minikernel::entry_abi::validate_import_entry" => Some("entry"),
        "minikernel::entry_abi::admit_import_binding_module" => Some("auth"),
        "minikernel::entry_abi::write_binding_row"
        | "minikernel::entry_abi::write_resolved_binding" => Some("copy/materialize"),
        // records/entry_abi/mod.rs:401 emits only the canonical 144-byte
        // metadata representation. Its Kernel consumer write_metadata_abi
        // copies that representation into the private arena. This is not a
        // rule for arbitrary to_le_bytes methods or shared byte-copy helpers.
        "<txplane_abi::protocol::stable_v1::records::entry_abi::EntryAbiRecordV1>::to_le_bytes" => {
            Some("copy/materialize")
        }
        // common/txplane_abi/.../records/entry_abi/mod.rs: derive the exact
        // parameter/return shape, check slot alignment/overlap and input wire
        // shape. These are not object-policy execution or memory-map work.
        "<txplane_abi::protocol::stable_v1::records::entry_abi::EntryAbiAccessPlanV1>::derive"
        | "txplane_abi::protocol::stable_v1::records::entry_abi::validate_object_slot_layout"
        | "txplane_abi::protocol::stable_v1::records::entry_abi::validate_input_object_slots" => {
            Some("entry")
        }
        // ObjectSlotPlanV1 has derived field equality; the bundle validator
        // compares the decoded access plan with derive(abi). This one concrete
        // slice comparison checks the Entry shape, not grants or live objects.
        // hook/typed.rs validates canonical metadata blob spans and config
        // references here, without executing security hooks or copying config.
        "<[txplane_abi::protocol::stable_v1::records::entry_abi::ObjectSlotPlanV1] as core::slice::cmp::SlicePartialEq<txplane_abi::protocol::stable_v1::records::entry_abi::ObjectSlotPlanV1>>::equal"
        | "txplane_abi::protocol::stable_v1::records::hook::typed::validate_entry_blob_section"
        | "txplane_abi::protocol::stable_v1::records::hook::typed::validate_binding_config_section" => {
            Some("entry")
        }
        // These only decode/resolve the canonical Entry ABI input boundary.
        // entry_abi::import_from_tx_input remains mixed orchestration.
        "<rbpf_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_record"
        | "<rbpf_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_abi"
        | "<rbpf_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_access_plan"
        | "<kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_record"
        | "<txplane_kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_record"
        | "<kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_abi"
        | "<txplane_kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_abi"
        | "<kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_access_plan"
        | "<txplane_kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_access_plan"
        | "minikernel::entry_abi::plan_for"
        // entry_abi.rs resolves the value's object-slot index from imported
        // ABI types and derives the same canonical access plan. It does not
        // read a live object, decide grants, or publish/copy an object view.
        | "minikernel::entry_abi::input_object_slot_for_value_path" => Some("entry"),
        // execution_profile_v4.rs verifies the transaction-sealed Profile and
        // loaded module identities; none of these functions loads/executes a
        // module. The two ABI digest functions build only the specified Profile
        // identity preimages, not arbitrary payload hashes. Their own PC time
        // is auth; shared compression/copy time still needs a verified caller.
        "minikernel::execution_profile::bound_profile"
        | "minikernel::execution_profile::profile_matches_loaded_modules"
        | "minikernel::execution_profile::loaded_row_metadata_matches_profile"
        | "minikernel::execution_profile::enforce_typed_security_profile"
        | "minikernel::execution_profile::enforce_module"
        | "txplane_abi::protocol::stable_v1::records::execution_profile::compute_active_revision_digest"
        | "txplane_abi::protocol::stable_v1::records::execution_profile::compute_profile_seal_digest" => {
            Some("auth")
        }
        // records/execution_profile/mod.rs:428/812 checks table membership,
        // references, limits and canonical indices at sealed Profile admission.
        // execution_profile_v4.rs:226/302 resolves security bindings and KCALL
        // membership from that bound Profile; neither loads nor invokes code.
        "<txplane_abi::protocol::stable_v1::records::execution_profile::ExecutionProfileV2>::validate_tables"
        | "<txplane_abi::protocol::stable_v1::records::execution_profile::ExecutionProfileV2>::validate_canonical_indices"
        | "minikernel::execution_profile::kcall_hook_binding"
        | "minikernel::execution_profile::find_kcall_row_linear" => Some("auth"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::reviewed_family;

    #[test]
    fn reviewed_metadata_accessors_do_not_classify_mixed_import_or_binding() {
        for name in [
            "minikernel::entry_abi::entry_abi_metadata_ref_for",
            "minikernel::entry_abi::resolved_policy_config",
            "<txplane_abi::protocol::stable_v1::records::ledger::TxExecutionInputV1>::contract_import",
        ] {
            assert_eq!(reviewed_family(name), Some("entry"), "{name}");
            assert_eq!(reviewed_family(&format!("{name}_unchecked")), None);
        }
        for name in [
            "minikernel::entry_abi::import_from_tx_input",
            "minikernel::execution_profile::bind_for_transaction",
            "minikernel::hcall::state::import_and_validate_or_halt",
        ] {
            assert_eq!(reviewed_family(name), None);
        }
    }

    #[test]
    fn context_record_construction_and_restore_have_exact_frame_attribution() {
        for name in [
            "minikernel::hcall::context::context_from_new_slot",
            "minikernel::hcall::context::context_from_saved_slot",
            "minikernel::hcall::context::ecall_context_installed",
            "minikernel::pmp::current_active_pid",
        ] {
            assert_eq!(reviewed_family(name), Some("domain/frame"), "{name}");
            assert_eq!(reviewed_family(&format!("{name}_unchecked")), None);
        }
        for name in [
            "minikernel::hcall::context::unreviewed",
            "minikernel::pmp::unreviewed",
            "gkostd::hcall::invoke_inout_raw",
            "memcpy",
            "memset",
        ] {
            assert_eq!(reviewed_family(name), None);
        }
    }

    #[test]
    fn effect_stage_encoder_is_not_a_rule_for_arbitrary_serialization() {
        let name = "txplane_abi::protocol::stable_v1::records::effect::encode_effect_stage_with_ownership_into";
        assert_eq!(reviewed_family(name), Some("effect"));
        assert_eq!(reviewed_family(&format!("{name}_unchecked")), None);
        assert_eq!(
            reviewed_family("txplane_abi::protocol::stable_v1::records::effect::unreviewed"),
            None
        );
        assert_eq!(reviewed_family("memcpy"), None);
    }

    #[test]
    fn ipc_object_value_path_resolves_entry_shape_without_live_object_authority() {
        let name = "minikernel::entry_abi::input_object_slot_for_value_path";
        assert_eq!(reviewed_family(name), Some("entry"));
        assert_eq!(reviewed_family(&format!("{name}_unchecked")), None);
        assert_eq!(
            reviewed_family("minikernel::entry_abi::import_from_tx_input"),
            None
        );
        assert_eq!(reviewed_family("memcpy"), None);
    }

    #[test]
    fn import_entry_boundaries_keep_reset_and_orchestration_unknown() {
        for (name, family) in [
            (
                "minikernel::entry_abi::materialize_import_entry",
                "copy/materialize",
            ),
            ("minikernel::entry_abi::validate_import_entry", "entry"),
            ("minikernel::entry_abi::admit_import_binding_module", "auth"),
            (
                "minikernel::entry_abi::write_binding_row",
                "copy/materialize",
            ),
            (
                "minikernel::entry_abi::write_resolved_binding",
                "copy/materialize",
            ),
        ] {
            assert_eq!(reviewed_family(name), Some(family), "{name}");
            assert_eq!(reviewed_family(&format!("{name}_unchecked")), None);
        }
        for name in [
            "minikernel::entry_abi::begin_root_entry_staging",
            "minikernel::entry_abi::import_from_tx_input",
        ] {
            assert_eq!(reviewed_family(name), None, "{name}");
        }
    }

    #[test]
    fn metadata_encoding_does_not_classify_arbitrary_encoders() {
        let name =
            "<txplane_abi::protocol::stable_v1::records::entry_abi::EntryAbiRecordV1>::to_le_bytes";
        assert_eq!(reviewed_family(name), Some("copy/materialize"));
        for unreviewed in [
            format!("{name}_unchecked"),
            name.replace("EntryAbiRecordV1", "ObjectValueSlotV1"),
            "memcpy".to_string(),
            "memset".to_string(),
        ] {
            assert_eq!(reviewed_family(&unreviewed), None, "{unreviewed}");
        }
    }

    #[test]
    fn canonical_entry_checks_do_not_classify_other_slice_comparisons() {
        for name in [
            "<[txplane_abi::protocol::stable_v1::records::entry_abi::ObjectSlotPlanV1] as core::slice::cmp::SlicePartialEq<txplane_abi::protocol::stable_v1::records::entry_abi::ObjectSlotPlanV1>>::equal",
            "txplane_abi::protocol::stable_v1::records::hook::typed::validate_entry_blob_section",
            "txplane_abi::protocol::stable_v1::records::hook::typed::validate_binding_config_section",
        ] {
            assert_eq!(reviewed_family(name), Some("entry"), "{name}");
            assert_eq!(reviewed_family(&format!("{name}_unchecked")), None);
        }
        for name in [
            "<[u8] as core::slice::cmp::SlicePartialEq<u8>>::equal",
            "<[txplane_abi::protocol::stable_v1::records::entry_abi::UnreviewedRow] as core::slice::cmp::SlicePartialEq<txplane_abi::protocol::stable_v1::records::entry_abi::UnreviewedRow>>::equal",
            "txplane_abi::protocol::stable_v1::records::hook::typed::unreviewed",
        ] {
            assert_eq!(reviewed_family(name), None, "{name}");
        }
    }

    #[test]
    fn sealed_profile_validation_and_lookup_do_not_classify_mixed_wrappers() {
        for name in [
            "<txplane_abi::protocol::stable_v1::records::execution_profile::ExecutionProfileV2>::validate_tables",
            "<txplane_abi::protocol::stable_v1::records::execution_profile::ExecutionProfileV2>::validate_canonical_indices",
            "minikernel::execution_profile::kcall_hook_binding",
            "minikernel::execution_profile::find_kcall_row_linear",
        ] {
            assert_eq!(reviewed_family(name), Some("auth"), "{name}");
            assert_eq!(reviewed_family(&format!("{name}_unchecked")), None);
            assert_eq!(reviewed_family(&format!("{name}::unreviewed")), None);
        }
        for name in [
            "minikernel::execution_profile::bind_for_transaction",
            "minikernel::execution_profile::resolve_config",
            "minikernel::boot::txplane::enter_root",
            "minikernel::entry_abi::import_from_tx_input",
        ] {
            assert_eq!(reviewed_family(name), None, "{name}");
        }
    }

    #[test]
    fn mixed_import_and_binding_use_separate_source_boundaries() {
        for (name, family) in [
            (
                "minikernel::execution_profile::validate_profile_for_binding",
                "auth",
            ),
            (
                "minikernel::execution_profile::publish_profile_identity",
                "auth",
            ),
            ("minikernel::entry_abi::validate_import_bundle", "entry"),
            (
                "minikernel::entry_abi::materialize_policy_configs",
                "copy/materialize",
            ),
            (
                "minikernel::entry_abi::materialize_binding_config",
                "copy/materialize",
            ),
            (
                "minikernel::entry_abi::publish_import_metadata",
                "copy/materialize",
            ),
        ] {
            assert_eq!(reviewed_family(name), Some(family), "{name}");
            assert_eq!(reviewed_family(&format!("{name}_unchecked")), None);
        }
        assert_eq!(
            reviewed_family("minikernel::entry_abi::import_from_tx_input"),
            None
        );
        assert_eq!(
            reviewed_family("minikernel::execution_profile::bind_for_transaction"),
            None
        );
    }

    #[test]
    fn entry_access_shape_and_layout_are_parameter_boundary_work() {
        for name in [
            "<txplane_abi::protocol::stable_v1::records::entry_abi::EntryAbiAccessPlanV1>::derive",
            "txplane_abi::protocol::stable_v1::records::entry_abi::validate_object_slot_layout",
            "txplane_abi::protocol::stable_v1::records::entry_abi::validate_input_object_slots",
        ] {
            assert_eq!(reviewed_family(name), Some("entry"), "{name}");
            assert_eq!(reviewed_family(&format!("{name}_unchecked")), None);
            assert_eq!(reviewed_family(&format!("{name}::unreviewed")), None);
        }
    }

    #[test]
    fn sealed_profile_identity_checks_are_auth_not_module_loading() {
        for name in [
            "minikernel::execution_profile::bound_profile",
            "minikernel::execution_profile::profile_matches_loaded_modules",
            "minikernel::execution_profile::loaded_row_metadata_matches_profile",
            "minikernel::execution_profile::enforce_typed_security_profile",
            "minikernel::execution_profile::enforce_module",
            "txplane_abi::protocol::stable_v1::records::execution_profile::compute_active_revision_digest",
            "txplane_abi::protocol::stable_v1::records::execution_profile::compute_profile_seal_digest",
        ] {
            assert_eq!(reviewed_family(name), Some("auth"), "{name}");
            assert_eq!(reviewed_family(&format!("{name}_unchecked")), None);
        }
        for name in [
            "minikernel::execution_profile::bind_for_transaction",
            "minikernel::execution_profile::resolve_config",
            "txplane_abi::protocol::stable_v1::records::execution_profile::seal_execution_profile",
            "txplane_abi::protocol::stable_v1::records::execution_profile::build_execution_profile",
        ] {
            assert_eq!(reviewed_family(name), None, "{name}");
        }
    }

    #[test]
    fn entry_bundle_decoders_and_lookup_are_exact_entry_work() {
        for name in [
            "<kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_record",
            "<txplane_kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_record",
            "<kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_abi",
            "<txplane_kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_abi",
            "<kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_access_plan",
            "<txplane_kernel_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_access_plan",
            // Frozen profiles contain symbols from before the crate rename.
            "<rbpf_abi::gate::entry_metadata::EntryMetadataBundleV1>::entry_record",
            "minikernel::entry_abi::plan_for",
        ] {
            assert_eq!(reviewed_family(name), Some("entry"), "{name}");
            assert_eq!(reviewed_family(&format!("{name}_unchecked")), None);
        }
    }

    #[test]
    fn generic_helpers_and_mixed_orchestration_stay_unclassified() {
        for name in [
            "memcpy",
            "memset",
            "sha2::sha256::compress256",
            "minikernel::execution_profile::bind_for_transaction",
            "minikernel::entry_abi::import_from_tx_input",
            "minikernel::boot::txplane::run",
        ] {
            assert_eq!(reviewed_family(name), None);
        }
    }
}
