//! Check that reusing admitted Entry metadata preserves raw input validation. Compare valid views and exercise
//! rejection of invalid ABIs, derived plans, layouts and padding. Run from the repository root:
//! cargo test --manifest-path kernel/Cargo.toml -p kernel_abi \
//!   --target x86_64-unknown-linux-gnu --test entry_metadata_reuse

use kernel_abi::{
    gate::EntryMetadataBundleV1,
    wire::{
        entry_abi::{
            ABI_TY_OBJECT, EntryAbiAccessPlanV1, EntryAbiRecordV1, EntryMetadataAbiError, OBJECT_POLICY_READ_ONLY,
            PolicyConfigRefV1,
        },
        hook::{
            ENTRY_VISIBILITY_PUBLIC, EntryMetadataBundleHeaderV1, EntryMetadataRecordV1, EntrySecurityBindingImportV1,
            SECURITY_HOOK_CALL_ENTER,
        },
        ledger::{
            ContractImportV1, LedgerLayoutError, RootCallV1, TxExecutionInputHeaderV1, TxExecutionInputPartsV1,
            encode_tx_execution_input_into, tx_execution_input_encoded_len, validate_tx_execution_input,
            validate_tx_execution_input_ready,
        },
    },
};

fn metadata(with_configs: bool) -> Vec<u8> {
    let records_offset = EntryMetadataBundleHeaderV1::BYTE_LEN as u32;
    let fixed_end = records_offset + EntryMetadataRecordV1::BYTE_LEN as u32;
    let binding_count = if with_configs { 2 } else { 0 };
    let abi_offset = fixed_end + binding_count * EntrySecurityBindingImportV1::BYTE_LEN as u32;
    let plan_offset = abi_offset + EntryAbiRecordV1::BYTE_LEN;
    let first_config = plan_offset + EntryAbiAccessPlanV1::BYTE_LEN;
    // A three-byte first config deliberately leaves one canonical padding byte.
    let second_config = first_config + 4;
    let policy_config = second_config + 4;
    let total_size = if with_configs { policy_config + 4 } else { first_config };
    let header = EntryMetadataBundleHeaderV1 {
        header_size: EntryMetadataBundleHeaderV1::BYTE_LEN as u32,
        total_size,
        entry_records_offset: records_offset,
        entry_record_count: 1,
        bindings_offset: if with_configs { fixed_end } else { 0 },
        binding_count,
        caller_handles_offset: 0,
        caller_handle_count: 0,
    };
    let mut abi = EntryAbiRecordV1::demo_u32_in_u32_out(0, 0);
    if with_configs {
        abi.param_types[0] = ABI_TY_OBJECT;
        abi.object_policy_ids[0] = OBJECT_POLICY_READ_ONLY;
        abi.object_policy_config_refs[0] = PolicyConfigRefV1 {
            config_offset: policy_config,
            config_length: 4,
        };
    }
    let plan = EntryAbiAccessPlanV1::derive(&abi).expect("valid fixture ABI");
    let record = EntryMetadataRecordV1 {
        entry_id: 0,
        external_entry_offset: 4,
        visibility: ENTRY_VISIBILITY_PUBLIC,
        caller_first: 0,
        caller_count: 0,
        entry_abi_offset: abi_offset,
        entry_abi_length: EntryAbiRecordV1::BYTE_LEN,
        access_plan_offset: plan_offset,
        access_plan_length: EntryAbiAccessPlanV1::BYTE_LEN,
        binding_first: 0,
        binding_count,
        reserved: 0,
    };
    let mut bytes = vec![0; total_size as usize];
    put(&mut bytes, 0, &header.to_le_bytes());
    put(&mut bytes, records_offset, &record.to_le_bytes());
    put(&mut bytes, abi_offset, &abi.to_le_bytes());
    put(&mut bytes, plan_offset, &plan.to_le_bytes());
    if with_configs {
        for (index, config_offset, config_length) in [(0, first_config, 3), (1, second_config, 4)] {
            let binding = EntrySecurityBindingImportV1 {
                binding_id: index,
                module_id: 10 + index,
                hook_mask: SECURITY_HOOK_CALL_ENTER,
                config_offset,
                config_length,
                reserved: 0,
            };
            put(
                &mut bytes,
                fixed_end + index * EntrySecurityBindingImportV1::BYTE_LEN as u32,
                &binding.to_le_bytes(),
            );
        }
        put(&mut bytes, first_config, &[0x11, 0x22, 0x33]);
        put(&mut bytes, second_config, &[0x44, 0x55, 0x66, 0x77]);
        put(&mut bytes, policy_config, &[0x88, 0x99, 0xaa, 0xbb]);
    }
    bytes
}

fn metadata_with_two_entries() -> Vec<u8> {
    let records_offset = EntryMetadataBundleHeaderV1::BYTE_LEN as u32;
    let payload_offset = records_offset + 2 * EntryMetadataRecordV1::BYTE_LEN as u32;
    // Canonical order is all ABI blobs, then all access-plan blobs.
    let plans_offset = payload_offset + 2 * EntryAbiRecordV1::BYTE_LEN;
    let header = EntryMetadataBundleHeaderV1 {
        header_size: records_offset,
        total_size: plans_offset + 2 * EntryAbiAccessPlanV1::BYTE_LEN,
        entry_records_offset: records_offset,
        entry_record_count: 2,
        ..EntryMetadataBundleHeaderV1::default()
    };
    let mut bytes = vec![0; header.total_size as usize];
    put(&mut bytes, 0, &header.to_le_bytes());
    for index in 0..2 {
        let abi = EntryAbiRecordV1::demo_u32_in_u32_out(0, index);
        let plan = EntryAbiAccessPlanV1::derive(&abi).unwrap();
        let abi_offset = payload_offset + index * EntryAbiRecordV1::BYTE_LEN;
        let plan_offset = plans_offset + index * EntryAbiAccessPlanV1::BYTE_LEN;
        let record = EntryMetadataRecordV1 {
            entry_id: index,
            external_entry_offset: 4 * (index + 1),
            visibility: ENTRY_VISIBILITY_PUBLIC,
            entry_abi_offset: abi_offset,
            entry_abi_length: EntryAbiRecordV1::BYTE_LEN,
            access_plan_offset: plan_offset,
            access_plan_length: EntryAbiAccessPlanV1::BYTE_LEN,
            ..EntryMetadataRecordV1::default()
        };
        put(
            &mut bytes,
            records_offset + index * EntryMetadataRecordV1::BYTE_LEN as u32,
            &record.to_le_bytes(),
        );
        put(&mut bytes, abi_offset, &abi.to_le_bytes());
        put(&mut bytes, plan_offset, &plan.to_le_bytes());
    }
    bytes
}

fn put(bytes: &mut [u8], offset: u32, value: &[u8]) {
    let start = offset as usize;
    bytes[start..start + value.len()].copy_from_slice(value);
}

fn transaction(metadata: &[u8]) -> Vec<u8> {
    let contracts = [ContractImportV1 {
        host_contract_record_handle: 10,
        domain_id: 0,
        member_index: 0,
        domain_load_handle: 7,
        entry_first: 0,
        call_binding_first: 0,
        create_type_set_ref: 20,
        bound_state_key_set_ref: 30,
        member_base_offset: 0,
        initial_sp_offset: 4096,
    }];
    let parts = TxExecutionInputPartsV1 {
        event_declarations: &[],
        root_contract_handle: 0,
        entry_id: 0,
        contract_imports: &contracts,
        call_bindings: &[],
        object_imports: &[],
        bound_state_access: &[],
        root_argument_access: &[],
        block_height: 5,
        epoch: 2,
        timestamp: 17,
        entry_metadata: metadata,
        root_arguments: &[10, 0, 0, 0],
        sender: &[],
        tx_identity: &[],
    };
    let mut bytes = vec![0; tx_execution_input_encoded_len(&parts).unwrap() as usize];
    encode_tx_execution_input_into(&mut bytes, &parts).unwrap();
    bytes
}

// The production encoder also validates metadata. Start with a valid encoded
// transaction, then replace its metadata and repair only the outer layout so
// rejection exercises the decoder boundary instead of the fixture encoder.
fn transaction_with_replaced_metadata(replacement: &[u8]) -> Vec<u8> {
    let original = transaction(&metadata(false));
    let input = validate_tx_execution_input(&original).unwrap();
    let mut header = input.header();
    let mut root = input.root_call();
    let mut bytes = original[..header.entry_metadata_offset as usize].to_vec();
    header.entry_metadata_offset = if replacement.is_empty() { 0 } else { bytes.len() as u32 };
    header.entry_metadata_size = replacement.len() as u32;
    bytes.extend_from_slice(replacement);
    bytes.resize((bytes.len() + 3) & !3, 0);
    root.args_offset = bytes.len() as u32;
    bytes.extend_from_slice(input.root_args());
    header.total_size = bytes.len() as u32;
    put(&mut bytes, 0, &header.to_le_bytes());
    put(&mut bytes, header.root_call_offset, &root.to_le_bytes());
    bytes
}

fn metadata_header(bytes: &[u8]) -> EntryMetadataBundleHeaderV1 {
    EntryMetadataBundleHeaderV1::from_le_bytes(&bytes[..EntryMetadataBundleHeaderV1::BYTE_LEN]).unwrap()
}

fn entry_record(bytes: &[u8]) -> EntryMetadataRecordV1 {
    let header = metadata_header(bytes);
    let start = header.entry_records_offset as usize;
    EntryMetadataRecordV1::from_le_bytes(&bytes[start..start + EntryMetadataRecordV1::BYTE_LEN]).unwrap()
}

fn assert_raw_and_transaction_reject(bytes: &[u8]) {
    assert!(EntryMetadataBundleV1::parse(bytes).is_err());
    let transaction = transaction_with_replaced_metadata(bytes);
    assert!(validate_tx_execution_input(&transaction).is_err());
    assert!(validate_tx_execution_input_ready(&transaction).is_err());
}

#[test]
fn admitted_view_preserves_records_plans_and_binding_local_configs() {
    for with_configs in [false, true] {
        let metadata = metadata(with_configs);
        let bytes = transaction(&metadata);
        let input = validate_tx_execution_input(&bytes).unwrap();
        let parsed = EntryMetadataBundleV1::parse(input.entry_metadata()).unwrap();
        let reused = EntryMetadataBundleV1::from_tx_input(input).unwrap();
        assert_eq!(parsed.header(), reused.header());
        assert_eq!(parsed.entry_record(0), reused.entry_record(0));
        assert_eq!(parsed.entry_abi(0), reused.entry_abi(0));
        assert_eq!(parsed.entry_access_plan(0), reused.entry_access_plan(0));
        for bundle in [parsed, reused] {
            let entry = bundle.entry_view(0).unwrap();
            assert_eq!(Some(*entry.record()), bundle.entry_record(0));
            assert_eq!(entry.abi(), bundle.entry_abi(0));
            assert_eq!(
                entry.abi_identity(),
                bundle.entry_abi(0).map(|abi| (abi.contract_handle, abi.entry_id))
            );
            assert_eq!(entry.access_plan(), bundle.entry_access_plan(0));
        }
        assert_eq!(parsed.policy_config(0, 0), reused.policy_config(0, 0));
        for index in 0..parsed.header().binding_count {
            assert_eq!(parsed.binding(index), reused.binding(index));
            assert_eq!(parsed.binding_config(index), reused.binding_config(index));
        }
        if with_configs {
            assert_eq!(reused.binding_config(0), Some(&[0x11, 0x22, 0x33][..]));
            assert_eq!(reused.policy_config(0, 0), Some(&[0x88, 0x99, 0xaa, 0xbb][..]));
        }
        let ready = validate_tx_execution_input_ready(&bytes).unwrap();
        assert_eq!(
            EntryMetadataBundleV1::from_tx_input(ready).unwrap().header(),
            reused.header()
        );
    }
}

#[test]
fn entry_views_keep_each_record_bound_to_its_original_bundle() {
    let first_bytes = metadata_with_two_entries();
    let second_bytes = metadata(true);
    let first = EntryMetadataBundleV1::parse(&first_bytes).unwrap();
    let second = EntryMetadataBundleV1::parse(&second_bytes).unwrap();

    for index in 0..first.header().entry_record_count {
        let entry = first.entry_view(index).unwrap();
        assert_eq!(entry.record().entry_id, index);
        // The original independent readers remain the decoding oracle.
        assert_eq!(Some(*entry.record()), first.entry_record(index));
        assert_eq!(entry.abi(), first.entry_abi(index));
        assert_eq!(
            entry.abi_identity(),
            first.entry_abi(index).map(|abi| (abi.contract_handle, abi.entry_id))
        );
        assert_eq!(entry.access_plan(), first.entry_access_plan(index));
    }

    // Both bundles have row zero and entry zero, but distinct ABI and plan.
    // A view must retain its own bytes, even when the row identity is the same.
    let first_entry = first.entry_view(0).unwrap();
    let second_entry = second.entry_view(0).unwrap();
    assert_eq!(first_entry.record().entry_id, second_entry.record().entry_id);
    assert_ne!(first_entry.abi(), second_entry.abi());
    assert_ne!(first_entry.access_plan(), second_entry.access_plan());
    assert_eq!(first_entry.abi(), first.entry_abi(0));
    assert_eq!(second_entry.abi(), second.entry_abi(0));
    assert_eq!(first_entry.access_plan(), first.entry_access_plan(0));
    assert_eq!(second_entry.access_plan(), second.entry_access_plan(0));

    // A caller may copy the public wire record, but cannot change the record
    // or bundle association inside the read-only view.
    let mut detached_record = *first_entry.record();
    detached_record.entry_abi_offset = u32::MAX;
    assert_ne!(detached_record, *first_entry.record());
    assert_eq!(first_entry.abi(), first.entry_abi(0));
}

#[test]
fn entry_views_reject_indices_outside_the_directory() {
    for bytes in [metadata(false), metadata(true), metadata_with_two_entries()] {
        let bundle = EntryMetadataBundleV1::parse(&bytes).unwrap();
        let count = bundle.header().entry_record_count;
        assert!(bundle.entry_view(count - 1).is_some());
        // Payload bytes follow the directory; they must not become another row.
        for index in [count, count + 1, u32::MAX] {
            assert!(bundle.entry_view(index).is_none());
        }
    }
}

#[test]
fn forged_derived_access_plan_is_rejected_before_a_view_can_be_reused() {
    let mut bytes = metadata(false);
    let record = entry_record(&bytes);
    let mut plan = EntryAbiAccessPlanV1::from_le_bytes(&bytes[record.access_plan_offset as usize..]).unwrap();
    plan.param_exact_len += 4;
    put(&mut bytes, record.access_plan_offset, &plan.to_le_bytes());
    assert_eq!(
        EntryMetadataBundleV1::parse(&bytes).unwrap_err(),
        EntryMetadataAbiError::DerivedPlanMismatch
    );
    assert_raw_and_transaction_reject(&bytes);
}

#[test]
fn illegal_abi_type_and_unused_type_tail_are_still_rejected() {
    for index in [0, 1] {
        let mut bytes = metadata(false);
        let record = entry_record(&bytes);
        let mut abi = EntryAbiRecordV1::from_le_bytes(&bytes[record.entry_abi_offset as usize..]).unwrap();
        abi.param_types[index] = u32::MAX;
        put(&mut bytes, record.entry_abi_offset, &abi.to_le_bytes());
        assert_raw_and_transaction_reject(&bytes);
    }
}

#[test]
fn nonzero_record_and_binding_reserved_fields_are_still_rejected() {
    let mut bytes = metadata(false);
    let header = metadata_header(&bytes);
    let mut record = entry_record(&bytes);
    record.reserved = 1;
    put(&mut bytes, header.entry_records_offset, &record.to_le_bytes());
    assert_raw_and_transaction_reject(&bytes);

    let mut bytes = metadata(true);
    let header = metadata_header(&bytes);
    let start = header.bindings_offset as usize;
    let mut binding =
        EntrySecurityBindingImportV1::from_le_bytes(&bytes[start..start + EntrySecurityBindingImportV1::BYTE_LEN])
            .unwrap();
    binding.reserved = 1;
    put(&mut bytes, header.bindings_offset, &binding.to_le_bytes());
    assert_raw_and_transaction_reject(&bytes);
}

#[test]
fn nonzero_internal_config_padding_is_still_rejected() {
    let mut bytes = metadata(true);
    let binding = EntryMetadataBundleV1::parse(&bytes).unwrap().binding(0).unwrap();
    bytes[(binding.config_offset + binding.config_length) as usize] = 1;
    assert_raw_and_transaction_reject(&bytes);
}

#[test]
fn truncated_metadata_and_out_of_bounds_abi_are_still_rejected() {
    let bytes = metadata(false);
    for length in [1, EntryMetadataBundleHeaderV1::BYTE_LEN - 1, bytes.len() - 1] {
        assert_raw_and_transaction_reject(&bytes[..length]);
    }
    let mut bytes = bytes;
    let header = metadata_header(&bytes);
    let mut record = entry_record(&bytes);
    record.entry_abi_offset = u32::MAX - 3;
    put(&mut bytes, header.entry_records_offset, &record.to_le_bytes());
    assert_raw_and_transaction_reject(&bytes);
}

#[test]
fn empty_metadata_has_no_admitted_transaction_view() {
    assert!(EntryMetadataBundleV1::parse(&[]).is_err());
    let bytes = transaction_with_replaced_metadata(&[]);
    // Prove this is the semantic empty-metadata rejection, not a stale total
    // length or argument offset accidentally left by the test mutation.
    assert_eq!(
        validate_tx_execution_input(&bytes).unwrap_err(),
        LedgerLayoutError::EmptyArrayRule
    );
    assert!(validate_tx_execution_input_ready(&bytes).is_err());
    let header = TxExecutionInputHeaderV1::from_le_bytes(&bytes).unwrap();
    let root = RootCallV1::from_le_bytes(&bytes[header.root_call_offset as usize..]).unwrap();
    assert_eq!(header.total_size as usize, bytes.len());
    assert_eq!(root.args_offset + root.args_length, header.total_size);
}
