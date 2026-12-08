//! Demo Entry-ABI builders and canonical encoding support.
//!
//! These helpers do not change the Entry ABI wire or its validity semantics and
//! therefore must not consume a protocol-family version.

use crate::suite::stable_v1::entry_abi::*;

/// Foundation acceptance export: `fn(u32) -> ()`.
#[inline]
pub const fn demo_u32_in_unit(contract_handle: u32, entry_id: u32) -> EntryAbiRecordV1 {
    EntryAbiRecordV1 {
        contract_handle,
        entry_id,
        param_type_count: 1,
        return_type_count: 0,
        param_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
            ABI_TY_U32, 0, 0, 0,
        ]),
        return_types: [0; ENTRY_ABI_MAX_TYPES],
        object_policy_ids: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
        object_policy_config_refs: [PolicyConfigRefV1::none(); ENTRY_ABI_MAX_OBJECT_SLOTS],
        object_sources: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
        object_bound_state_keys: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
        object_layout_constraint_refs: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
    }
}

/// Foundation acceptance export: packed handle chain in, no return payload.
#[inline]
pub const fn demo_u32_chain_in_unit(contract_handle: u32, entry_id: u32) -> EntryAbiRecordV1 {
    EntryAbiRecordV1 {
        contract_handle,
        entry_id,
        param_type_count: 1,
        return_type_count: 0,
        param_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
            ABI_TY_U32_CHAIN,
            0,
            0,
            0,
        ]),
        return_types: [0; ENTRY_ABI_MAX_TYPES],
        object_policy_ids: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
        object_policy_config_refs: [PolicyConfigRefV1::none(); ENTRY_ABI_MAX_OBJECT_SLOTS],
        object_sources: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
        object_bound_state_keys: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
        object_layout_constraint_refs: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
    }
}

/// Encode a table using its canonical little-endian wire representation.
#[must_use]
pub fn entry_abi_table_to_le_bytes(
    table: EntryAbiTableV1,
) -> [u8; EntryAbiTableV1::BYTE_LEN as usize] {
    let mut out = [0u8; EntryAbiTableV1::BYTE_LEN as usize];
    let mut cursor = 0usize;
    for word in [
        table.magic,
        table.version,
        table.entry_count,
        table._reserved,
    ] {
        put_word(&mut out, &mut cursor, word);
    }
    for record in &table.entries {
        let encoded = record.to_le_bytes();
        out[cursor..cursor + encoded.len()].copy_from_slice(&encoded);
        cursor += encoded.len();
    }
    out
}

fn put_word(output: &mut [u8], cursor: &mut usize, word: u32) {
    output[*cursor..*cursor + 4].copy_from_slice(&word.to_le_bytes());
    *cursor += 4;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn support_helpers_preserve_stable_wire() {
        // Host-only legacy fixed table; production imports counted records.
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let record = demo_u32_in_unit(7, 3);
                let table = EntryAbiTableV1::from_records(&[record]);
                let bytes = entry_abi_table_to_le_bytes(table);
                assert_eq!(&bytes[0..4], &ENTRY_ABI_TABLE_MAGIC.to_le_bytes());
                assert_eq!(&bytes[16..20], &7u32.to_le_bytes());
                assert!(EntryAbiAccessPlanV1::derive(&record).is_some());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn policy_config_references_use_the_canonical_record_encoder() {
        // Host-only legacy fixed table; production imports counted records.
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let mut record = demo_u32_in_unit(7, 3);
                record.object_policy_config_refs[0] = PolicyConfigRefV1 {
                    config_offset: 0x1234,
                    config_length: 0x20,
                };
                let table = EntryAbiTableV1::from_records(&[record]);
                let bytes = entry_abi_table_to_le_bytes(table);
                let encoded = &bytes[16..16 + EntryAbiRecordV1::BYTE_LEN as usize];
                assert_eq!(encoded, record.to_le_bytes());
                assert_eq!(EntryAbiRecordV1::from_le_bytes(encoded), Some(record));
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
