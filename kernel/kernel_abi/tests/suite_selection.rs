use core::any::TypeId;

use kernel_abi::{selected_suite, wire};

#[test]
fn selected_descriptor_matches_build_feature() {
    assert_eq!(kernel_abi::ABI_SUITE_ID, selected_suite::SUITE_ID);
    assert_eq!(selected_suite::DESCRIPTOR.suite_id, kernel_abi::ABI_SUITE_ID);
}

#[test]
fn boundary_modules_are_exact_selected_suite_types() {
    assert_eq!(
        TypeId::of::<wire::kcall::CallRequestV1>(),
        TypeId::of::<selected_suite::kcall::CallRequestV1>(),
    );
    assert_eq!(
        TypeId::of::<wire::ledger::TxExecutionInputHeaderV1>(),
        TypeId::of::<selected_suite::ledger::TxExecutionInputHeaderV1>(),
    );
    assert_eq!(
        TypeId::of::<wire::memory::MemoryTxnRequestV1>(),
        TypeId::of::<selected_suite::memory::MemoryTxnRequestV1>(),
    );
    assert_eq!(
        TypeId::of::<wire::effect::ObjectMaterialV1>(),
        TypeId::of::<selected_suite::effect::ObjectMaterialV1>(),
    );
    assert_eq!(
        TypeId::of::<kernel_abi::gate::layout::AddressSpaceProfileV1>(),
        TypeId::of::<selected_suite::layout::gate::AddressSpaceProfileV1>(),
    );
    assert_eq!(
        TypeId::of::<kernel_abi::pool_process::PoolProcessPcb>(),
        TypeId::of::<selected_suite::pool::pool_process::PoolProcessPcb>(),
    );
    assert_eq!(
        TypeId::of::<kernel_abi::slot_allocator::SlotOccupancyLogV1>(),
        TypeId::of::<selected_suite::slot::slot_allocator::SlotOccupancyLogV1>(),
    );
    assert_eq!(
        TypeId::of::<kernel_abi::gate::TrapRecordV1>(),
        TypeId::of::<selected_suite::trap::TrapRecordV1>(),
    );
}

#[test]
fn gate_ledger_is_a_pure_selected_shared_facade() {
    assert_eq!(
        TypeId::of::<kernel_abi::gate::ledger::TxExecutionInputHeaderV1>(),
        TypeId::of::<wire::ledger::TxExecutionInputHeaderV1>()
    );
    assert_eq!(
        TypeId::of::<kernel_abi::gate::ledger::ObjectMaterialV1>(),
        TypeId::of::<wire::ledger::ObjectMaterialV1>()
    );
    assert_eq!(
        kernel_abi::gate::ledger::TX_EXECUTION_INPUT_VA,
        wire::ledger::TX_EXECUTION_INPUT_VA
    );
    assert_eq!(
        kernel_abi::gate::ledger::TX_EXECUTION_INPUT_CAPACITY,
        wire::ledger::TX_EXECUTION_INPUT_CAPACITY
    );
    assert_eq!(
        kernel_abi::gate::ledger_runtime::MAX_IMPORTED_OBJECTS,
        wire::ledger::MAX_IMPORTED_OBJECTS
    );
}

#[test]
fn kernel_contract_table_adapter_preserves_selected_wire_extent() {
    use kernel_abi::contract_table as local;
    use selected_suite::contract_table as shared;

    assert_eq!(local::CONTRACT_TABLE_MAX_ENTRIES, 64);
    assert_eq!(local::CONTRACT_TABLE_OFFSET, 0x4000);
    assert_eq!(local::CONTRACT_TABLE_MAX_ENTRIES, shared::CONTRACT_TABLE_MAX_ENTRIES);
    assert_eq!(
        local::ContractTableV1::reservation_address(),
        shared::ContractTableV1::reservation_address()
    );
    assert_eq!(local::ContractTableV1::BYTE_LEN, shared::ContractTableV1::BYTE_LEN);
    let local_rows: Vec<_> = (0..64)
        .map(|i| local::ContractTableEntryV1 {
            contract_handle: i + 1,
            entry_id: i,
            target_id: i + 1,
            domain_id: i,
            deploy_pid: i + 1,
            member_index: i,
        })
        .collect();
    let shared_rows: Vec<_> = local_rows
        .iter()
        .map(|row| shared::ContractTableEntryV1 {
            contract_handle: row.contract_handle,
            entry_id: row.entry_id,
            target_id: row.target_id,
            domain_id: row.domain_id,
            deploy_pid: row.deploy_pid,
            member_index: row.member_index,
        })
        .collect();
    macro_rules! same_layout {
        ($left:ty, $right:ty; $($field:ident),+ ) => {{
            assert_eq!(size_of::<$left>(), size_of::<$right>());
            assert_eq!(align_of::<$left>(), align_of::<$right>());
            $(assert_eq!(core::mem::offset_of!($left, $field), core::mem::offset_of!($right, $field));)+
        }};
    }
    same_layout!(local::ContractTableV1, shared::ContractTableV1;
        magic, version, entry_count, root_contract_handle, entries);
    same_layout!(local::ContractTableEntryV1, shared::ContractTableEntryV1;
        contract_handle, entry_id, target_id, domain_id, deploy_pid, member_index);
    for count in [1, 32, 64] {
        let table = local::ContractTableV1::from_entries(1, &local_rows[..count]);
        let selected = shared::ContractTableV1::from_entries(1, &shared_rows[..count]);
        assert!(table.is_valid());
        assert_eq!(table.magic, selected.magic);
        assert_eq!(table.version, selected.version);
        assert_eq!(table.entry_count, selected.entry_count);
        assert_eq!(table.root_contract_handle, selected.root_contract_handle);
        for (row, shared_row) in table.entries.iter().zip(&selected.entries) {
            assert_eq!(
                *shared_row,
                shared::ContractTableEntryV1 {
                    contract_handle: row.contract_handle,
                    entry_id: row.entry_id,
                    target_id: row.target_id,
                    domain_id: row.domain_id,
                    deploy_pid: row.deploy_pid,
                    member_index: row.member_index,
                }
            );
        }
        assert_eq!(
            table.resolve(count as u32, count as u32 - 1),
            Some(local_rows[count - 1])
        );
        assert!(table.resolve(local::CONTRACT_HANDLE_INVALID, 0).is_none());
    }
    assert!(!local::ContractTableV1::from_entries(1, &[]).is_valid());
    let mut oversized = local_rows;
    oversized.push(oversized[63]);
    assert!(!local::ContractTableV1::from_entries(1, &oversized).is_valid());
}

#[test]
fn kernel_domain_table_adapter_preserves_selected_wire_bytes() {
    use kernel_abi::domain_table as local;

    let local_record = local::DomainRecordV1 {
        domain_id: 7,
        create_type_set_ref: 0,
        publisher_auth: 0,
        member_begin: 0,
        member_count: 1,
        reserved: 0,
    };
    let selected_record = selected_suite::domain_table::DomainRecordV1 {
        domain_id: 7,
        create_type_set_ref: 0,
        publisher_auth: 0,
        member_begin: 0,
        member_count: 1,
        reserved: 0,
    };
    let local_member = local::DomainMemberV1 {
        target_id: 11,
        domain_id: 7,
        contract_handle: 101,
        code_digest: 1,
    };
    let selected_member = selected_suite::domain_table::DomainMemberV1 {
        target_id: 11,
        domain_id: 7,
        contract_handle: 101,
        code_digest: 1,
    };
    let local_table =
        local::DomainTableV1::from_records(&[local_record], &[local_member], &[]).expect("local DomainTable fixture");
    let selected_table =
        selected_suite::domain_table::DomainTableV1::from_records(&[selected_record], &[selected_member], &[])
            .expect("selected DomainTable fixture");
    assert_eq!(
        TypeId::of::<local::DomainTableV1>(),
        TypeId::of::<selected_suite::domain_table::DomainTableV1>()
    );
    assert_eq!(local_table.to_le_bytes(), selected_table.to_le_bytes());
    assert!(local::is_valid(local_table));
    assert!(local::is_canonical(local_table));
    assert!(selected_suite::domain_table::is_valid(selected_table));
}

#[test]
fn stable_selects_member_local_call_and_domain_load_wire() {
    assert_eq!(kernel_abi::ABI_SUITE_ID, 7);
    assert_eq!(size_of::<wire::kcall::CallRequestV1>(), 4);
    assert_eq!(size_of::<wire::kernel_module::KCallRuntimeEntryV1>(), 16);
    assert_eq!(size_of::<wire::kernel_module::FunctionKCallAbiV1>(), 24);
    assert_eq!(size_of::<selected_suite::execution_profile::FunctionKCallAbiV1>(), 24);
    assert_eq!(
        TypeId::of::<wire::execution_profile::ExecutionProfileV5>(),
        TypeId::of::<txplane_abi::suite::stable_v1::execution_profile::ExecutionProfileV5>(),
        "Stable V1 Profile must retain the shared type identity"
    );
    assert_eq!(wire::kernel_module::FUNCTION_MODULE_OK, 0);
    assert_eq!(wire::kernel_module::FUNCTION_MODULE_ERROR, 1);
    assert_eq!(size_of::<wire::ledger::TxExecutionInputHeaderV1>(), 80);
    assert_eq!(size_of::<wire::ledger::EventDeclarationV1>(), 8);
    assert_eq!(size_of::<wire::ledger::ContractImportV1>(), 40);
    assert_eq!(size_of::<wire::memory::MemoryTxnRequestV1>(), 32);
    assert_eq!(size_of::<wire::memory::MemoryViewRequestV1>(), 20);
    assert_eq!(size_of::<wire::effect::ObjectMaterialV1>(), 40);
    assert_eq!(size_of::<wire::effect::WriteEpochMaterialV1>(), 8);
    assert_eq!(size_of::<wire::effect::RootObjectProjectionV1>(), 8);
    assert_eq!(selected_suite::DESCRIPTOR.execution_profile, 10);
    assert_eq!(selected_suite::DESCRIPTOR.hcall, 2);
    assert_eq!(selected_suite::DESCRIPTOR.hook, 8);
    assert_eq!(selected_suite::DESCRIPTOR.kernel_module, 5);
}

#[test]
fn stable_selects_the_current_hcall_family_atomically() {
    use kernel_abi::{gate as local, wire::hcall as current};

    assert_eq!(selected_suite::DESCRIPTOR.hcall, 2);
    assert_eq!(current::HCALL_CONTEXT_GET_GAS_LEFT, 0x8000_0002);
    assert_eq!(current::HCALL_EFFECT_OBSERVE, 0x8400_0003);
    assert!(selected_suite::hcall::is_assigned_hcall(
        current::HCALL_CONTEXT_GET_GAS_LEFT
    ));
    assert!(current::is_assigned_hcall(current::HCALL_CONTEXT_GET_GAS_LEFT));
    assert!(current::is_assigned_hcall(current::HCALL_EFFECT_OBSERVE));
    assert_eq!(current::GasLeftResponseV1::BYTE_LEN, 8);
    assert_eq!(
        TypeId::of::<local::GasLeftResponseV1>(),
        TypeId::of::<current::GasLeftResponseV1>(),
        "Stable V1 gate HCALL records must come from the shared HCALL V2 family"
    );
}

#[test]
fn stable_selected_effect_is_the_current_40_8_8_family() {
    use kernel_abi::wire::{effect as current, ledger as current_ledger};

    assert_eq!(selected_suite::DESCRIPTOR.effect, 3);
    assert_eq!(selected_suite::DESCRIPTOR.ledger, 11);
    assert_eq!(size_of::<wire::effect::ObjectMaterialV1>(), 40);
    assert_eq!(size_of::<current::ObjectMaterialV1>(), 40);
    assert_eq!(size_of::<current::WriteEpochMaterialV1>(), 8);
    assert_eq!(size_of::<current::RootObjectProjectionV1>(), 8);
    assert_eq!(size_of::<current_ledger::TxExecutionInputHeaderV1>(), 80);
    assert_eq!(size_of::<current_ledger::ContractImportV1>(), 40);
    assert_eq!(size_of::<current_ledger::CallBindingImportV1>(), 8);
    assert_eq!(
        TypeId::of::<current::ObjectMaterialV1>(),
        TypeId::of::<current_ledger::ObjectMaterialV1>(),
        "the current Ledger family must select Effect V2 by type identity"
    );
    assert!(current_ledger::grant_rights_ok(
        current_ledger::GRANT_READ | current_ledger::GRANT_WRITE
    ));
    assert!(!current_ledger::grant_rights_ok(4));
    assert_eq!(
        TypeId::of::<wire::effect::ObjectMaterialV1>(),
        TypeId::of::<current::ObjectMaterialV1>(),
        "the selected Stable V1 Effect must be the reviewed shared type"
    );
    let material = current::ObjectMaterialV1 {
        object_id: 0,
        operation: current::LEDGER_DELETE,
        object_type_id: 7,
        lifecycle_grant_id: 1,
        lifecycle_frame_id: 0,
        ..current::ObjectMaterialV1::default()
    };
    assert_eq!(material.validate_fixed(), Ok(()));
    assert_eq!(
        current::ObjectMaterialV1::from_exact_le_bytes(&material.to_le_bytes()),
        Ok(material)
    );

    let mut stage = [0xa5; current_ledger::EMPTY_EFFECT_STAGE_BYTES];
    let written = current_ledger::encode_effect_stage_into(
        &mut stage,
        &[],
        &[],
        &[],
        current_ledger::RootResultMaterialV1::default(),
        &[],
    )
    .unwrap();
    assert_eq!(written as usize, stage.len());
    assert_eq!(
        current_ledger::validate_effect_stage_request(&stage)
            .unwrap()
            .as_bytes(),
        stage
    );
}

#[test]
fn stable_shared_grant_policy_contract_has_no_range_fields() {
    use kernel_abi::wire::kernel_module as current;

    assert_eq!(selected_suite::DESCRIPTOR.kernel_module, 5);
    assert_eq!(size_of::<current::GrantPolicyInputV1>(), 52);
    assert_eq!(size_of::<current::GrantPolicyOutputV1>(), 12);
    assert_eq!(current::GRANT_POLICY_RECEIVER_FRAME, 0);
    assert_eq!(current::GRANT_POLICY_RECEIVER_DOMAIN, 1);
    assert_eq!(
        kernel_abi::kernel_module::GRANT_POLICY_RECEIVER_FRAME,
        current::GRANT_POLICY_RECEIVER_FRAME
    );
    assert_eq!(
        kernel_abi::kernel_module::GRANT_POLICY_RECEIVER_DOMAIN,
        current::GRANT_POLICY_RECEIVER_DOMAIN
    );
    assert_eq!(
        TypeId::of::<current::KernelModuleDescriptorV1>(),
        TypeId::of::<txplane_abi::suite::stable_v1::kernel_module::KernelModuleDescriptorV1>()
    );
    assert_eq!(current::GRANT_POLICY_PARENT_NONE, 0);
    assert_eq!(current::GRANT_POLICY_PARENT_KEEP, 1);
    assert_eq!(current::GRANT_POLICY_PARENT_SUSPEND, 2);
    assert_eq!(current::GRANT_POLICY_PARENT_CONSUME, 3);
    assert_eq!(
        kernel_abi::kernel_module::GRANT_POLICY_PARENT_NONE,
        current::GRANT_POLICY_PARENT_NONE
    );
    assert_eq!(
        kernel_abi::kernel_module::GRANT_POLICY_PARENT_KEEP,
        current::GRANT_POLICY_PARENT_KEEP
    );
    assert_eq!(
        kernel_abi::kernel_module::GRANT_POLICY_PARENT_SUSPEND,
        current::GRANT_POLICY_PARENT_SUSPEND
    );
    assert_eq!(
        kernel_abi::kernel_module::GRANT_POLICY_PARENT_CONSUME,
        current::GRANT_POLICY_PARENT_CONSUME
    );
    assert_eq!(
        kernel_abi::kernel_module::KERNEL_MODULE_KIND_POLICY,
        current::KERNEL_MODULE_KIND_POLICY
    );
    assert_eq!(
        kernel_abi::kernel_module::KERNEL_MODULE_KIND_SECURITY,
        current::KERNEL_MODULE_KIND_SECURITY
    );
    assert_eq!(
        kernel_abi::kernel_module::KERNEL_MODULE_KIND_FUNCTION,
        current::KERNEL_MODULE_KIND_FUNCTION
    );
    assert_eq!(
        kernel_abi::kernel_module::TRACE_REQUIREMENT_EFFECT,
        current::TRACE_REQUIREMENT_EFFECT
    );
    assert_eq!(
        kernel_abi::kernel_module::TRACE_REQUIREMENT_LINEAGE,
        current::TRACE_REQUIREMENT_LINEAGE
    );
    assert_eq!(kernel_abi::hook::SECURITY_HOOK_ABI_V3, wire::hook::SECURITY_HOOK_ABI_V3);
    assert_eq!(kernel_abi::hook::SECURITY_HOOK_ABI_V2, wire::hook::SECURITY_HOOK_ABI_V2);
    assert_eq!(size_of::<current::KernelModuleDescriptorV1>(), 28);
    assert_eq!(size_of::<current::CodeDigestV1>(), 32);
    assert_eq!(
        core::mem::offset_of!(current::KernelModuleDescriptorV1, code_digest_ref),
        8
    );
}

#[test]
fn stable_shared_profile_and_memory_v2_response_are_explicit() {
    use kernel_abi::wire::{execution_profile as profile, memory};

    assert_eq!(selected_suite::DESCRIPTOR.execution_profile, 10);
    assert_eq!(selected_suite::DESCRIPTOR.memory, 6);
    assert_eq!(size_of::<profile::ExecutionProfileV5>(), 300);
    assert_eq!(profile::EXECUTION_PROFILE_MAX_BYTES, 32768);
    assert_eq!(profile::ResourceLimitsV1::demo_limits().max_call_envelope_bytes, 16388);
    assert_eq!(size_of::<memory::MemoryTxnResponseV3>(), 48);
    assert_eq!(size_of::<memory::MemberEnvelopeRegionV1>(), 16);
    assert_eq!(memory::MEMBER_ENVELOPE_CAPACITY_V1, 16388);
}

#[test]
fn stable_selected_entry_contract_uses_whole_object_slots() {
    use kernel_abi::{
        entry_abi as local,
        wire::{entry_abi as current, kcall as current_kcall},
    };

    // Family V4 / table V3 expand position budgets; BYTES256 remains a
    // fixed-width value kind within the larger CALL and RETURN budgets.
    assert_eq!(selected_suite::DESCRIPTOR.entry_abi, 5);
    assert_eq!(current::ENTRY_ABI_TABLE_VERSION, 4);
    assert_eq!(current::ABI_TY_BYTES256, 4);
    assert_eq!(current::FIXED_BYTES256_LEN, 256);
    assert_eq!(size_of::<selected_suite::entry_abi::ObjectValueSlotV1>(), 24);
    assert_eq!(size_of::<current::ObjectValueSlotV1>(), 24);
    assert_eq!(size_of::<current::PolicyConfigRefV1>(), 8);
    assert_eq!(current_kcall::ObjectCreateRequestV1::OUTPUT_LEN, 24);
    assert_eq!(current_kcall::ObjectLookupRequestV1::OUTPUT_LEN, 24);
    assert_eq!(selected_suite::kcall::ObjectCreateRequestV1::OUTPUT_LEN, 24);
    assert_eq!(
        TypeId::of::<kernel_abi::gate::ObjectCreateRequestV1>(),
        TypeId::of::<current_kcall::ObjectCreateRequestV1>(),
        "Stable V1 gate facade must expose the shared KCALL V4 CREATE request"
    );
    assert_eq!(
        TypeId::of::<kernel_abi::gate::ObjectLookupRequestV1>(),
        TypeId::of::<current_kcall::ObjectLookupRequestV1>(),
        "Stable V1 gate facade must expose the shared KCALL V4 LOOKUP request"
    );
    assert_eq!(
        TypeId::of::<selected_suite::entry_abi::ObjectValueSlotV1>(),
        TypeId::of::<current::ObjectValueSlotV1>()
    );
    assert_eq!(
        TypeId::of::<local::ObjectValueSlotV1>(),
        TypeId::of::<current::ObjectValueSlotV1>(),
        "Stable V1 kernel_abi::entry_abi must expose the shared Entry ABI V3 family"
    );

    let request = current::ObjectValueSlotV1::request(0, current::GRANT_READ);
    assert!(request.is_well_formed_request());
    let current_return = current::ObjectValueSlotV1::return_ref(7);
    assert!(current_return.is_well_formed_return_ref());
    let local_return = local::ObjectValueSlotV1::return_ref(7);
    assert!(local_return.return_ref_is_well_formed());
    assert_eq!(
        local_return.to_le_bytes(),
        current_return.to_le_bytes(),
        "the Kernel ABI facade must expose the shared RETURN_REF encoding unchanged"
    );
    assert_eq!(local::OBJECT_VALUE_SLOT_BYTES, 24);
    assert_eq!(local::OBJECT_VALUE_RETURN_REF, 3);
    assert_eq!(request.word2, 0, "range fields do not exist in the current shared ABI");
    assert_eq!(request.word3, 0);
    assert_eq!(request.word4, 0);
}

#[test]
fn stable_shared_hook_exposes_only_the_current_typed_event_family() {
    use kernel_abi::{gate as local, wire::hook as current};

    assert_eq!(selected_suite::DESCRIPTOR.hook, 8);
    assert_eq!(current::SecurityHookInputHeaderV1::BYTE_LEN, 44);
    assert_eq!(current::CallEnterPayloadV2::BYTE_LEN, 64);
    assert_eq!(current::KCallRequestPayloadV1::BYTE_LEN, 40);
    assert_eq!(current::TxEffectCheckPayloadV1::BYTE_LEN, 32);
    assert!(!current::entry_security_hook_mask_is_valid(
        current::SECURITY_HOOK_KCALL_REQUEST
    ));

    let root = current::SecurityHookInputHeaderV1 {
        event_kind: current::SECURITY_EVENT_CALL_ENTER,
        binding_id: 0,
        current_frame_id: 0,
        scope_root_frame_id: u32::MAX,
        payload_offset: current::SecurityHookInputHeaderV1::BYTE_LEN as u32,
        payload_length: current::CallEnterPayloadV2::BYTE_LEN as u32,
        metadata_base: 0xfd01_4000,
        config_ref: 0,
        config_length: 0,
        total_length: 108,
        reserved: 0,
    };
    assert_eq!(current::validate_security_hook_input(root), Ok(()));

    let local_root = local::SecurityHookInputHeaderV1 {
        event_kind: root.event_kind,
        binding_id: root.binding_id,
        current_frame_id: root.current_frame_id,
        scope_root_frame_id: root.scope_root_frame_id,
        payload_offset: root.payload_offset,
        payload_length: root.payload_length,
        metadata_base: root.metadata_base,
        config_ref: root.config_ref,
        config_length: root.config_length,
        total_length: root.total_length,
        reserved: root.reserved,
    };
    assert_eq!(
        TypeId::of::<local::SecurityHookInputHeaderV1>(),
        TypeId::of::<current::SecurityHookInputHeaderV1>(),
        "Stable V1 gate Hook records must retain shared type identity"
    );
    assert_eq!(local_root.to_le_bytes(), root.to_le_bytes());

    let local_deny = local::SecurityHookOutputV1 {
        decision: local::SECURITY_DECISION_DENY,
        error_code: 0x7001,
    };
    let current_deny = current::SecurityHookOutputV1 {
        decision: local_deny.decision,
        error_code: local_deny.error_code,
    };
    assert_eq!(local_deny.to_le_bytes(), current_deny.to_le_bytes());
    assert!(current::validate_security_hook_output(
        current_deny.decision,
        current_deny.error_code
    ));
    assert_eq!(current_deny.error_code, 0x7001);
}

#[test]
fn stable_selects_current_member_memory_and_placement() {
    use kernel_abi::{
        gate,
        wire::{artifact, memory, trust_group},
    };

    assert_eq!(artifact::MemberImageHeaderV1::BYTE_LEN, 136);
    assert_eq!(trust_group::link_span(&[0]), Ok(0));
    assert_eq!(trust_group::link_span(&[0]), Ok(0));
    assert!(!memory::is_suite4_opcode(9));
    assert_eq!(selected_suite::DESCRIPTOR.memory, 6);
    assert_eq!(selected_suite::DESCRIPTOR.trust_group, 5);
    assert_eq!(
        TypeId::of::<memory::MemoryTxnRequestV1>(),
        TypeId::of::<memory::MemoryTxnRequestV1>()
    );
    assert_eq!(
        TypeId::of::<gate::MemoryTxnRequestV1>(),
        TypeId::of::<memory::MemoryTxnRequestV1>(),
        "Stable V1 gate Memory records must come from the shared family"
    );
    assert_eq!(
        TypeId::of::<gate::MemberImageHeaderV1>(),
        TypeId::of::<artifact::MemberImageHeaderV1>(),
        "Stable V1 gate MemberImage records must come from shared Artifact V1"
    );
    assert_eq!(
        TypeId::of::<trust_group::GroupLinkEntryV1>(),
        TypeId::of::<trust_group::GroupLinkEntryV1>()
    );
    assert_eq!(
        TypeId::of::<gate::GroupLinkEntryV1>(),
        TypeId::of::<trust_group::GroupLinkEntryV1>(),
        "Stable V1 gate group-link records must come from shared TrustGroup V4"
    );
    assert_eq!(
        TypeId::of::<gate::DomainImageHeaderV1>(),
        TypeId::of::<selected_suite::domain_image::DomainImageHeaderV1>(),
        "Stable V1 DomainImage records must retain shared type identity"
    );
    assert_eq!(
        TypeId::of::<kernel_abi::abi_image::AbiHeaderV1>(),
        TypeId::of::<selected_suite::abi_image::AbiHeaderV1>(),
        "Stable V1 ABI Image records must retain shared type identity"
    );
    assert_eq!(selected_suite::DESCRIPTOR.domain_image, 2);
}

#[test]
fn stable_envelope_capacity_includes_the_full_argument_payload() {
    use kernel_abi::wire::{entry_abi, ledger};

    assert_eq!(ledger::SUITE4_CALL_ENVELOPE_MAX_BYTES, 16388);
    assert_eq!(
        kernel_abi::gate::CallEnvelopeV1::BYTE_LEN + entry_abi::MAX_CALL_DATA_BYTES,
        ledger::SUITE4_CALL_ENVELOPE_MAX_BYTES
    );
}

#[test]
fn stable_selects_profile_v5_and_ledger_v11_atomically() {
    use kernel_abi::wire::{execution_profile, ledger};
    use txplane_abi::suite::stable_v1::{execution_profile as shared_profile, ledger as shared_ledger};

    assert_eq!(kernel_abi::ABI_SUITE_ID, 7);
    assert_eq!(selected_suite::DESCRIPTOR.suite_id, 7);
    assert_eq!(selected_suite::DESCRIPTOR.execution_profile, 10);
    assert_eq!(selected_suite::DESCRIPTOR.ledger, 11);
    assert_eq!(selected_suite::DESCRIPTOR.hook, 8);
    assert_eq!(selected_suite::DESCRIPTOR.kernel_module, 5);
    assert_eq!(
        TypeId::of::<execution_profile::ExecutionProfileV5>(),
        TypeId::of::<shared_profile::ExecutionProfileV5>(),
        "Stable V1 Profile must retain the selected shared type identity"
    );
    assert_eq!(size_of::<execution_profile::ExecutionProfileV5>(), 300);
    assert_eq!(
        execution_profile::EXECUTION_PROFILE_V5_MAGIC,
        u32::from_le_bytes(*b"TFP5")
    );
    assert_eq!(ledger::MAX_IMPORTED_OBJECTS, 64);
    assert_eq!(ledger::DIRTY_SET_AUTHORITY_SNAPSHOT_CAPACITY, 256);
    assert_eq!(ledger::DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION, 5);
    assert_eq!(size_of::<ledger::DirtySetAuthoritySnapshotV5>(), 4112);
    assert_eq!(
        TypeId::of::<ledger::DirtySetAuthoritySnapshotV5>(),
        TypeId::of::<shared_ledger::DirtySetAuthoritySnapshotV5>(),
        "Stable V1 authority snapshot must come from shared Ledger V11"
    );
    let snapshot = ledger::DirtySetAuthoritySnapshotV5::empty();
    let bytes = snapshot.to_le_bytes();
    let encoded_len = ledger::DirtySetAuthoritySnapshotV5::encoded_len(snapshot.record_count)
        .expect("empty snapshot has a valid wire length") as usize;
    assert_eq!(encoded_len, 16);
    // V5 transmits only the populated prefix, not the backing array capacity.
    assert_eq!(
        ledger::DirtySetAuthoritySnapshotV5::from_le_bytes(&bytes[..encoded_len]),
        Some(snapshot)
    );
    assert!(ledger::DirtySetAuthoritySnapshotV5::from_le_bytes(&bytes).is_none());
    assert!(ledger::DirtySetAuthoritySnapshotV5::from_le_bytes(&bytes[..encoded_len - 1]).is_none());
    for version in [3u32, 4] {
        let mut historical = bytes;
        historical[4..8].copy_from_slice(&version.to_le_bytes());
        assert!(
            ledger::DirtySetAuthoritySnapshotV5::from_le_bytes(&historical[..encoded_len]).is_none(),
            "the current snapshot must reject historical version tags"
        );
    }
}

#[test]
fn stable_kms3_header_is_distinct_and_fail_closed() {
    use kernel_abi::l2::module_image_seal;

    let digest = [0xa5; 32];
    let header = module_image_seal::header_v2(1, 288, digest, 7);
    assert_eq!(&header[..8], b"KMS3\x03\0\0\0");
    assert_eq!(&header[12..16], &1u32.to_le_bytes());
    assert_eq!(&header[24..28], &1u32.to_le_bytes());
    assert_eq!(&header[32..64], &digest);

    let mut table = [0u8; 16 + module_image_seal::MAX_ENTRIES * module_image_seal::LOADED_ROW_LEN];
    table[..8].copy_from_slice(b"KMD0\x03\0\0\0");
    table[8..12].copy_from_slice(&1u32.to_le_bytes());
    table[16..16 + module_image_seal::LOADED_ROW_LEN].fill(0x5a);
    let mut seal = [0u8; module_image_seal::BYTE_LEN];
    seal[..module_image_seal::HEADER_LEN].copy_from_slice(&header);
    seal[module_image_seal::HEADER_LEN..module_image_seal::HEADER_LEN + module_image_seal::LOADED_ROW_LEN]
        .copy_from_slice(&table[16..16 + module_image_seal::LOADED_ROW_LEN]);
    seal[module_image_seal::HEADER_LEN + module_image_seal::LOADED_ROW_LEN
        ..module_image_seal::HEADER_LEN + module_image_seal::ROW_LEN]
        .fill(0xa7);
    assert!(module_image_seal::matches_table_header(&seal, &header, &table));

    let mut kms1 = header;
    kms1[..4].copy_from_slice(b"KMS1");
    kms1[4..8].copy_from_slice(&1u32.to_le_bytes());
    assert!(!module_image_seal::matches_table_header(&seal, &kms1, &table));
    for offset in 0..table.len() {
        let mut corrupt = table;
        corrupt[offset] ^= 1;
        assert!(
            !module_image_seal::matches_table_header(&seal, &header, &corrupt),
            "table offset {offset}"
        );
    }
}

#[test]
fn layout_and_core_facades_preserve_shared_type_identity() {
    use core::any::TypeId;

    use kernel_abi::{layout, selected_suite};
    assert_eq!(
        TypeId::of::<kernel_abi::gate::common::AbiHeaderV1>(),
        TypeId::of::<selected_suite::core::AbiHeaderV1>()
    );
    assert_eq!(
        TypeId::of::<layout::CanonicalLayoutError>(),
        TypeId::of::<selected_suite::layout::CanonicalLayoutError>()
    );
    assert_eq!(
        TypeId::of::<layout::LayoutSizesV1>(),
        TypeId::of::<selected_suite::layout::LayoutSizesV1>()
    );
    assert_eq!(
        TypeId::of::<layout::SlotLayoutV1>(),
        TypeId::of::<selected_suite::layout::SlotLayoutV1>()
    );
    assert_eq!(
        TypeId::of::<layout::PoolLayoutError>(),
        TypeId::of::<selected_suite::layout::PoolLayoutError>()
    );
    assert_eq!(
        TypeId::of::<kernel_abi::pool_pmp::PoolPmpFault>(),
        TypeId::of::<kernel_abi::shared::support::pool::pool_pmp::PoolPmpFault>()
    );
}
