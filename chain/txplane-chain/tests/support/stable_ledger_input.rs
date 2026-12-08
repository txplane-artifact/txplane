//! Stable input fixture: build valid wire bytes only. It supplies no runtime compatibility path.
use txplane_abi::suite::stable_v1::{entry_abi::*, hook::*, ledger::*};

pub fn input(objects: &[&[u8]]) -> Vec<u8> {
    let abi = EntryAbiRecordV1::demo_u32_in_u32_out(0, 0);
    let plan = EntryAbiAccessPlanV1::derive(&abi).unwrap();
    let record_at = EntryMetadataBundleHeaderV1::BYTE_LEN as u32;
    let abi_at = record_at + EntryMetadataRecordV1::BYTE_LEN as u32;
    let plan_at = abi_at + EntryAbiRecordV1::BYTE_LEN;
    let header = EntryMetadataBundleHeaderV1 {
        header_size: record_at,
        total_size: plan_at + EntryAbiAccessPlanV1::BYTE_LEN,
        entry_records_offset: record_at,
        entry_record_count: 1,
        bindings_offset: 0,
        binding_count: 0,
        caller_handles_offset: 0,
        caller_handle_count: 0,
    };
    let record = EntryMetadataRecordV1 {
        entry_id: 0,
        external_entry_offset: 4,
        visibility: ENTRY_VISIBILITY_PUBLIC,
        caller_first: 0,
        caller_count: 0,
        entry_abi_offset: abi_at,
        entry_abi_length: EntryAbiRecordV1::BYTE_LEN,
        access_plan_offset: plan_at,
        access_plan_length: EntryAbiAccessPlanV1::BYTE_LEN,
        binding_first: 0,
        binding_count: 0,
        reserved: 0,
    };
    let metadata: Vec<u8> = header
        .to_le_bytes()
        .into_iter()
        .chain(record.to_le_bytes())
        .chain(abi.to_le_bytes())
        .chain(plan.to_le_bytes())
        .collect();
    let imports: Vec<_> = objects
        .iter()
        .enumerate()
        .map(|(i, bytes)| ObjectImportV1 {
            host_object_handle: i as u32 + 1,
            page_span_handle: 0,
            object_type_id: 1,
            object_layout_ref: i as u32 + 0x101,
            logical_length: bytes.len() as u32,
        })
        .collect();
    let contracts = [ContractImportV1 {
        host_contract_record_handle: 1,
        domain_id: 0,
        member_index: 0,
        domain_load_handle: 1,
        entry_first: 0,
        call_binding_first: 0,
        create_type_set_ref: 0,
        bound_state_key_set_ref: 0,
        member_base_offset: 0,
        initial_sp_offset: 4096,
    }];
    let parts = TxExecutionInputPartsV1 {
        event_declarations: &[],
        root_contract_handle: 0,
        entry_id: 0,
        contract_imports: &contracts,
        call_bindings: &[],
        object_imports: &imports,
        bound_state_access: &[],
        root_argument_access: &[],
        block_height: 1,
        epoch: 0,
        timestamp: 0,
        entry_metadata: &metadata,
        root_arguments: &[0; 4],
        sender: &[],
        tx_identity: &[],
    };
    let mut bytes = vec![0; tx_execution_input_encoded_len(&parts).unwrap() as usize];
    encode_tx_execution_input_into(&mut bytes, &parts).unwrap();
    bytes
}
