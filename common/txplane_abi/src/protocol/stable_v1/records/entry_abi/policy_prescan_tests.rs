//! Compare rejection boundaries and error order of the configuration reference prescan
//! against an independent full-decoding reference validator. Run
//! cargo test -p txplane_abi --lib policy_prescan_tests.
use super::*;
use crate::protocol::stable_v1::records::hook::{
    ENTRY_VISIBILITY_PUBLIC, EntryMetadataBundleHeaderV1, EntryMetadataRecordV1,
};
use alloc::{vec, vec::Vec};

const CONFIG_REFS_OFFSET: usize = EntryAbiRecordV1::BYTE_LEN as usize
    - ENTRY_ABI_MAX_OBJECT_SLOTS * PolicyConfigRefV1::BYTE_LEN as usize;

// Independent full-decoding reference; intentionally avoids the prescan's narrow reads.
fn validate_legacy_full_decode(
    bytes: &[u8],
) -> Result<
    crate::protocol::stable_v1::records::hook::EntryMetadataBundleHeaderV1,
    EntryMetadataAbiError,
> {
    use crate::protocol::stable_v1::records::hook::EntryMetadataRecordV1;
    use crate::protocol::stable_v1::records::hook::validate_entry_metadata_bundle_layout_with_extra_configs;

    // PolicyConfigRef belongs to the Suite 4 semantic Entry ABI record, not
    // the historical security-binding directory. Gather those ranges before
    // physical validation so the shared validator can consume the canonical
    // config tail without weakening the no-extra-bytes rule for other suites.
    let prelim = crate::protocol::stable_v1::records::hook::EntryMetadataBundleHeaderV1::from_le_bytes(
        bytes
            .get(..crate::protocol::stable_v1::records::hook::EntryMetadataBundleHeaderV1::BYTE_LEN)
            .ok_or(EntryMetadataAbiError::Layout)?,
    )
    .ok_or(EntryMetadataAbiError::Layout)?;
    if prelim.entry_record_count as usize > ENTRY_METADATA_MAX_ENTRIES {
        return Err(EntryMetadataAbiError::Layout);
    }
    let mut extra_configs = [(0u32, 0u32); ENTRY_METADATA_MAX_ENTRIES * ENTRY_ABI_MAX_OBJECT_SLOTS];
    let mut extra_count = 0usize;
    for index in 0..prelim.entry_record_count {
        let record_offset = prelim
            .entry_records_offset
            .checked_add(
                index
                    .checked_mul(EntryMetadataRecordV1::BYTE_LEN as u32)
                    .ok_or(EntryMetadataAbiError::Record)?,
            )
            .ok_or(EntryMetadataAbiError::Record)? as usize;
        let record_end = record_offset
            .checked_add(EntryMetadataRecordV1::BYTE_LEN)
            .ok_or(EntryMetadataAbiError::Record)?;
        let record = EntryMetadataRecordV1::from_le_bytes(
            bytes
                .get(record_offset..record_end)
                .ok_or(EntryMetadataAbiError::Record)?,
        )
        .ok_or(EntryMetadataAbiError::Record)?;
        let abi_start = record.entry_abi_offset as usize;
        let abi_end = abi_start
            .checked_add(EntryAbiRecordV1::BYTE_LEN as usize)
            .ok_or(EntryMetadataAbiError::Record)?;
        let abi = EntryAbiRecordV1::from_le_bytes(
            bytes
                .get(abi_start..abi_end)
                .ok_or(EntryMetadataAbiError::Record)?,
        )
        .ok_or(EntryMetadataAbiError::Record)?;
        for reference in abi.object_policy_config_refs {
            if reference.config_length != 0 {
                if extra_count == extra_configs.len() {
                    return Err(EntryMetadataAbiError::Layout);
                }
                extra_configs[extra_count] = (reference.config_offset, reference.config_length);
                extra_count += 1;
            }
        }
    }
    let header = validate_entry_metadata_bundle_layout_with_extra_configs(
        bytes,
        &extra_configs[..extra_count],
    )
    .map_err(|_| EntryMetadataAbiError::Layout)?;
    if header.entry_record_count == 0 {
        return Err(EntryMetadataAbiError::Empty);
    }
    let mut previous = None;
    for index in 0..header.entry_record_count {
        let record_offset = header
            .entry_records_offset
            .checked_add(
                index
                    .checked_mul(EntryMetadataRecordV1::BYTE_LEN as u32)
                    .ok_or(EntryMetadataAbiError::Record)?,
            )
            .ok_or(EntryMetadataAbiError::Record)? as usize;
        let record_end = record_offset
            .checked_add(EntryMetadataRecordV1::BYTE_LEN)
            .ok_or(EntryMetadataAbiError::Record)?;
        let record = EntryMetadataRecordV1::from_le_bytes(
            bytes
                .get(record_offset..record_end)
                .ok_or(EntryMetadataAbiError::Record)?,
        )
        .ok_or(EntryMetadataAbiError::Record)?;
        if record.entry_abi_length != EntryAbiRecordV1::BYTE_LEN
            || record.access_plan_length != EntryAbiAccessPlanV1::BYTE_LEN
        {
            return Err(EntryMetadataAbiError::Record);
        }
        let abi_start = record.entry_abi_offset as usize;
        let abi_end = abi_start
            .checked_add(EntryAbiRecordV1::BYTE_LEN as usize)
            .ok_or(EntryMetadataAbiError::Abi)?;
        let abi = EntryAbiRecordV1::from_le_bytes(
            bytes
                .get(abi_start..abi_end)
                .ok_or(EntryMetadataAbiError::Abi)?,
        )
        .ok_or(EntryMetadataAbiError::Abi)?;
        let plan_start = record.access_plan_offset as usize;
        let plan_end = plan_start
            .checked_add(EntryAbiAccessPlanV1::BYTE_LEN as usize)
            .ok_or(EntryMetadataAbiError::AccessPlan)?;
        let plan = EntryAbiAccessPlanV1::from_le_bytes(
            bytes
                .get(plan_start..plan_end)
                .ok_or(EntryMetadataAbiError::AccessPlan)?,
        )
        .ok_or(EntryMetadataAbiError::AccessPlan)?;
        if record.entry_id != abi.entry_id {
            return Err(EntryMetadataAbiError::Abi);
        }
        if EntryAbiAccessPlanV1::derive(&abi) != Some(plan) {
            return Err(EntryMetadataAbiError::DerivedPlanMismatch);
        }
        let key = (abi.contract_handle, abi.entry_id);
        if previous.is_some_and(|prior| prior >= key) {
            return Err(EntryMetadataAbiError::Order);
        }
        previous = Some(key);
    }
    Ok(header)
}

fn put_word(bytes: &mut [u8], offset: usize, word: u32) {
    bytes[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
}

fn fixture(entry_count: usize, with_configs: bool) -> Vec<u8> {
    let rows = EntryMetadataBundleHeaderV1::BYTE_LEN;
    let abi_base = rows + entry_count * EntryMetadataRecordV1::BYTE_LEN;
    let plans = abi_base + entry_count * EntryAbiRecordV1::BYTE_LEN as usize;
    let configs = plans + entry_count * EntryAbiAccessPlanV1::BYTE_LEN as usize;
    let total = configs
        + if with_configs {
            entry_count * ENTRY_ABI_MAX_OBJECT_SLOTS * 4
        } else {
            0
        };
    let header = EntryMetadataBundleHeaderV1 {
        header_size: rows as u32,
        total_size: total as u32,
        entry_records_offset: if entry_count == 0 { 0 } else { rows as u32 },
        entry_record_count: entry_count as u32,
        ..Default::default()
    };
    let mut bytes = vec![0; total];
    bytes[..rows].copy_from_slice(&header.to_le_bytes());
    for index in 0..entry_count {
        let mut abi = EntryAbiRecordV1::demo_u32_in_u32_out(7, index as u32);
        let per_direction = ENTRY_ABI_MAX_OBJECT_SLOTS / 2;
        abi.param_type_count = per_direction as u32;
        abi.return_type_count = per_direction as u32;
        abi.param_types = [0; ENTRY_ABI_MAX_TYPES];
        abi.return_types = [0; ENTRY_ABI_MAX_TYPES];
        abi.param_types[..per_direction].fill(ABI_TY_OBJECT);
        abi.return_types[..per_direction].fill(ABI_TY_OBJECT);
        abi.object_policy_ids = [OBJECT_POLICY_READ_ONLY; ENTRY_ABI_MAX_OBJECT_SLOTS];
        if with_configs {
            for slot in 0..ENTRY_ABI_MAX_OBJECT_SLOTS {
                let offset = configs + (index * ENTRY_ABI_MAX_OBJECT_SLOTS + slot) * 4;
                abi.object_policy_config_refs[slot] = PolicyConfigRefV1 {
                    config_offset: offset as u32,
                    config_length: 4,
                };
                bytes[offset..offset + 4].copy_from_slice(&[0x21, index as u8, slot as u8, 0x87]);
            }
        }
        let plan = EntryAbiAccessPlanV1::derive(&abi).expect("valid full-capacity object ABI");
        let abi_start = abi_base + index * EntryAbiRecordV1::BYTE_LEN as usize;
        let plan_start = plans + index * EntryAbiAccessPlanV1::BYTE_LEN as usize;
        let record = EntryMetadataRecordV1 {
            entry_id: index as u32,
            external_entry_offset: 4 * (index as u32 + 1),
            visibility: ENTRY_VISIBILITY_PUBLIC,
            entry_abi_offset: abi_start as u32,
            entry_abi_length: EntryAbiRecordV1::BYTE_LEN,
            access_plan_offset: plan_start as u32,
            access_plan_length: EntryAbiAccessPlanV1::BYTE_LEN,
            ..Default::default()
        };
        let record_start = rows + index * EntryMetadataRecordV1::BYTE_LEN;
        bytes[record_start..record_start + EntryMetadataRecordV1::BYTE_LEN]
            .copy_from_slice(&record.to_le_bytes());
        bytes[abi_start..abi_start + EntryAbiRecordV1::BYTE_LEN as usize]
            .copy_from_slice(&abi.to_le_bytes());
        bytes[plan_start..plan_start + EntryAbiAccessPlanV1::BYTE_LEN as usize]
            .copy_from_slice(&plan.to_le_bytes());
    }
    bytes
}

fn same(bytes: &[u8]) -> Result<EntryMetadataBundleHeaderV1, EntryMetadataAbiError> {
    let snapshot = bytes.to_vec();
    let expected = validate_legacy_full_decode(bytes);
    assert_eq!(
        validate_entry_metadata_bundle_v2(bytes),
        expected,
        "length={}",
        bytes.len()
    );
    assert_eq!(bytes, snapshot.as_slice(), "validation changed input");
    expected
}

fn record(bytes: &[u8], index: usize) -> EntryMetadataRecordV1 {
    let offset = EntryMetadataBundleHeaderV1::BYTE_LEN + index * EntryMetadataRecordV1::BYTE_LEN;
    EntryMetadataRecordV1::from_le_bytes(&bytes[offset..offset + EntryMetadataRecordV1::BYTE_LEN])
        .unwrap()
}

fn update_abi_and_plan(bytes: &mut [u8], index: usize, abi: EntryAbiRecordV1) {
    let mut row = record(bytes, index);
    row.entry_id = abi.entry_id;
    let row_start = EntryMetadataBundleHeaderV1::BYTE_LEN + index * EntryMetadataRecordV1::BYTE_LEN;
    bytes[row_start..row_start + EntryMetadataRecordV1::BYTE_LEN]
        .copy_from_slice(&row.to_le_bytes());
    let abi_start = row.entry_abi_offset as usize;
    bytes[abi_start..abi_start + EntryAbiRecordV1::BYTE_LEN as usize]
        .copy_from_slice(&abi.to_le_bytes());
    let plan = EntryAbiAccessPlanV1::derive(&abi).unwrap();
    let plan_start = row.access_plan_offset as usize;
    bytes[plan_start..plan_start + EntryAbiAccessPlanV1::BYTE_LEN as usize]
        .copy_from_slice(&plan.to_le_bytes());
}

#[test]
fn complete_bundles_and_each_byte_mutation_match_legacy_validator() {
    for count in [1, 2] {
        for configs in [false, true] {
            let original = fixture(count, configs);
            assert!(same(&original).is_ok());
            for index in 0..original.len() {
                for mask in [1, 0x80, 0xff] {
                    let mut bytes = original.clone();
                    bytes[index] ^= mask;
                    let _ = same(&bytes);
                }
            }
            // Deliberately unaligned base addresses remain supported by LE decoding.
            for prefix in 1..4 {
                let mut unaligned = vec![0xcc; prefix];
                unaligned.extend_from_slice(&original);
                assert!(same(&unaligned[prefix..]).is_ok());
            }
        }
    }
}

#[test]
fn every_truncation_and_extreme_range_matches_legacy_validator() {
    for configs in [false, true] {
        let original = fixture(2, configs);
        for end in 0..original.len() {
            assert!(same(&original[..end]).is_err());
            if end >= EntryMetadataBundleHeaderV1::BYTE_LEN {
                let mut bytes = original[..end].to_vec();
                put_word(&mut bytes, 4, end as u32);
                assert!(same(&bytes).is_err());
            }
        }
        // Every header and directory word, including offsets/counts and blob lengths.
        let fixed_end = EntryMetadataBundleHeaderV1::BYTE_LEN + 2 * EntryMetadataRecordV1::BYTE_LEN;
        for offset in (0..fixed_end).step_by(4) {
            for value in [
                0,
                1,
                3,
                4,
                16,
                17,
                u32::MAX - (EntryAbiRecordV1::BYTE_LEN - 1),
                u32::MAX - 3,
                u32::MAX,
            ] {
                let mut bytes = original.clone();
                put_word(&mut bytes, offset, value);
                let _ = same(&bytes);
            }
        }
    }
    // Fixed compatibility records still obey the independent metadata-byte
    // budget; 64 fully populated old records cannot fit in 256 KiB. Keep the
    // oracle comparison at the exact admissible byte boundary as well as both
    // entry-count boundaries. Counted compact 64-row admission is covered below.
    let max_bytes = crate::suite::stable_v1::resource_budget::ENTRY_METADATA_BYTES as usize;
    let row_bytes = EntryMetadataRecordV1::BYTE_LEN
        + EntryAbiRecordV1::BYTE_LEN as usize
        + EntryAbiAccessPlanV1::BYTE_LEN as usize
        + ENTRY_ABI_MAX_OBJECT_SLOTS * 4;
    let max_fixed = (max_bytes - EntryMetadataBundleHeaderV1::BYTE_LEN) / row_bytes;
    assert!(max_fixed >= 16 && max_fixed < ENTRY_METADATA_MAX_ENTRIES);
    assert!(same(&fixture(max_fixed, true)).is_ok());
    assert_eq!(
        same(&fixture(max_fixed + 1, true)),
        Err(EntryMetadataAbiError::Layout)
    );
    assert_eq!(
        same(&fixture(ENTRY_METADATA_MAX_ENTRIES, true)),
        Err(EntryMetadataAbiError::Layout)
    );
    assert_eq!(
        same(&fixture(ENTRY_METADATA_MAX_ENTRIES + 1, true)),
        Err(EntryMetadataAbiError::Layout)
    );
    assert_eq!(same(&fixture(0, false)), Err(EntryMetadataAbiError::Empty));
}

#[test]
fn all_four_config_refs_and_zero_length_offsets_keep_exact_errors() {
    let original = fixture(1, true);
    let abi_start = record(&original, 0).entry_abi_offset as usize;
    assert!(same(&original).is_ok());
    for slot in 0..ENTRY_ABI_MAX_OBJECT_SLOTS {
        let start = abi_start + CONFIG_REFS_OFFSET + slot * 8;
        for (delta, value) in [(0, 0), (0, 1), (0, u32::MAX), (4, 0), (4, 3), (4, u32::MAX)] {
            let mut bytes = original.clone();
            put_word(&mut bytes, start + delta, value);
            assert!(
                same(&bytes).is_err(),
                "slot={slot}, delta={delta}, value={value}"
            );
        }
    }
    // Reuse of the exact same canonical config range is valid in all object slots.
    let mut shared = original.clone();
    let mut abi = EntryAbiRecordV1::from_le_bytes(&shared[abi_start..]).unwrap();
    let first = abi.object_policy_config_refs[0];
    abi.object_policy_config_refs = [first; ENTRY_ABI_MAX_OBJECT_SLOTS];
    update_abi_and_plan(&mut shared, 0, abi);
    shared.truncate(first.config_offset as usize + first.config_length as usize);
    let length = shared.len() as u32;
    put_word(&mut shared, 4, length);
    assert!(same(&shared).is_ok());
    // A used slot with a nonzero offset and zero length must still be rejected
    // even though zero-length references are not added to the physical config list.
    let mut zero_length = fixture(1, false);
    let start = record(&zero_length, 0).entry_abi_offset as usize;
    put_word(&mut zero_length, start + CONFIG_REFS_OFFSET, 4);
    assert_eq!(
        same(&zero_length),
        Err(EntryMetadataAbiError::DerivedPlanMismatch)
    );
}

#[test]
fn combined_failures_and_entry_order_preserve_first_error() {
    let original = fixture(1, false);
    let abi_start = record(&original, 0).entry_abi_offset as usize;
    // The preliminary ABI bounds error precedes the physical header check.
    let mut short = original[..abi_start + EntryAbiRecordV1::BYTE_LEN as usize - 1].to_vec();
    put_word(&mut short, 0, 0);
    assert_eq!(same(&short), Err(EntryMetadataAbiError::Record));
    // Physical config errors precede semantic ABI/entry-id failures.
    for semantic_offset in [4, 8] {
        let mut bytes = fixture(1, true);
        let start = record(&bytes, 0).entry_abi_offset as usize;
        put_word(&mut bytes, start + semantic_offset, u32::MAX);
        put_word(&mut bytes, start + CONFIG_REFS_OFFSET, u32::MAX);
        assert_eq!(same(&bytes), Err(EntryMetadataAbiError::Layout));
    }
    let mut wrong_id = original.clone();
    put_word(&mut wrong_id, abi_start + 4, 99);
    put_word(&mut wrong_id, abi_start + 8, u32::MAX);
    assert_eq!(same(&wrong_id), Err(EntryMetadataAbiError::Abi));
    let mut invalid_type = original;
    put_word(&mut invalid_type, abi_start + 16, u32::MAX);
    assert_eq!(
        same(&invalid_type),
        Err(EntryMetadataAbiError::DerivedPlanMismatch)
    );
    for key in [(7, 0), (6, 99)] {
        let mut bytes = fixture(2, false);
        let start = record(&bytes, 1).entry_abi_offset as usize;
        let mut abi = EntryAbiRecordV1::from_le_bytes(&bytes[start..]).unwrap();
        abi.contract_handle = key.0;
        abi.entry_id = key.1;
        update_abi_and_plan(&mut bytes, 1, abi);
        assert_eq!(same(&bytes), Err(EntryMetadataAbiError::Order));
    }
}
