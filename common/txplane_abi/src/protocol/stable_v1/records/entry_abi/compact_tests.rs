use super::*;
use alloc::vec;

fn compact(record: &EntryAbiRecordV1) -> (alloc::vec::Vec<u8>, alloc::vec::Vec<u8>) {
    let old = record.to_le_bytes();
    let view = EntryAbiWireView::parse(&old).unwrap();
    let mut abi = vec![0; view.compact_abi_len()];
    let mut plan = vec![0; view.compact_plan_len()];
    view.write_compact_abi(|offset, bytes| {
        abi[offset..offset + bytes.len()].copy_from_slice(bytes)
    });
    view.write_compact_plan(|offset, bytes| {
        plan[offset..offset + bytes.len()].copy_from_slice(bytes)
    });
    (abi, plan)
}

#[test]
fn compact_size_tracks_real_signature_and_plan_preserves_value_paths() {
    let mut record = EntryAbiRecordV1::object_in_u32_out(7, 9, OBJECT_POLICY_READ_WRITE);
    record.param_type_count = 3;
    record.param_types[..3].copy_from_slice(&[ABI_TY_U32, ABI_TY_BYTES256, ABI_TY_OBJECT]);
    let (abi, plan) = compact(&record);
    assert_eq!(abi.len(), 24 + 4 * 4 + 24);
    assert_eq!(plan.len(), 32 + 36);
    assert_eq!(EntryAbiRecordV1::from_le_bytes(&abi), Some(record));
    let view = EntryAbiWireView::parse(&abi).unwrap();
    assert!(view.plan_matches(&plan));
    let planned = EntryAbiPlanWireView::from_validated(&plan).unwrap();
    assert_eq!(planned.value_path(0), Some(2));
    assert_eq!(planned.object_slot(0).unwrap().offset, 260);
    assert_eq!(
        planned.to_record(),
        EntryAbiAccessPlanV1::derive(&record).unwrap()
    );
    assert!(!view.plan_matches(&EntryAbiAccessPlanV1::derive(&record).unwrap().to_le_bytes()));
    assert!(
        !EntryAbiWireView::parse(&record.to_le_bytes())
            .unwrap()
            .plan_matches(&plan)
    );
}

#[test]
fn compact_zero_objects_variable_chain_and_return_only_keep_validation() {
    let mut return_only = EntryAbiRecordV1::object_in_u32_out(4, 0, OBJECT_POLICY_READ_ONLY);
    return_only.param_type_count = 0;
    return_only.param_types[0] = 0;
    return_only.return_types[0] = ABI_TY_OBJECT;
    for record in [
        EntryAbiRecordV1::default(),
        EntryAbiRecordV1::demo_u32_in_u32_out(2, 0),
        EntryAbiRecordV1::demo_u32_chain_in_u32_out(3, 0),
        return_only,
    ] {
        let (abi, plan) = compact(&record);
        let view = EntryAbiWireView::parse(&abi).unwrap();
        let compact = EntryAbiPlanWireView::from_validated(&plan).unwrap();
        let old = EntryAbiAccessPlanV1::derive(&record).unwrap();
        assert!(view.plan_matches(&plan));
        assert_eq!(compact.to_record(), old);
        for length in [0, 1, 4, 20, 24, 256, MAX_CALL_DATA_BYTES, u32::MAX] {
            for cap in [0, 4, 24, MAX_RETURN_BYTES, u32::MAX] {
                assert_eq!(
                    validate_call(&compact, length, cap, None),
                    validate_call(&old, length, cap, None)
                );
            }
            assert_eq!(
                validate_return(&compact, length),
                validate_return(&old, length)
            );
        }
    }
}

#[test]
fn compact_maximum_objects_have_no_reserved_slots_and_reject_malformed_extents() {
    let mut record = EntryAbiRecordV1::default();
    record.param_type_count = 128;
    record.return_type_count = 128;
    for types in [&mut record.param_types, &mut record.return_types] {
        for (i, kind) in types.iter_mut().enumerate() {
            *kind = if i % 2 == 0 {
                ABI_TY_U32
            } else {
                ABI_TY_OBJECT
            };
        }
    }
    record.object_policy_ids.fill(OBJECT_POLICY_READ_ONLY);
    record.object_sources.fill(OBJECT_SOURCE_SENDER_PROVIDED);
    let (abi, plan) = compact(&record);
    let view = EntryAbiWireView::parse(&abi).unwrap();
    assert_eq!(view.object_slot_count, 128);
    assert!(view.plan_matches(&plan));
    assert_eq!(EntryAbiRecordV1::from_le_bytes(&abi), Some(record));
    for end in 0..abi.len() {
        assert!(EntryAbiWireView::parse(&abi[..end]).is_none());
    }
    let mut extra = abi.clone();
    extra.extend_from_slice(&[0; 4]);
    assert!(EntryAbiWireView::parse(&extra).is_none());
    for position in [12, 16, 20] {
        let mut bad = abi.clone();
        bad[position..position + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(EntryAbiWireView::parse(&bad).is_none());
    }
    for position in 0..plan.len() {
        let mut bad = plan.clone();
        bad[position] ^= 1;
        assert!(!view.plan_matches(&bad), "plan byte {position}");
    }
}

#[test]
fn compact_bundle_validates_config_ranges_and_rejects_mixed_record_encodings() {
    use crate::protocol::stable_v1::records::hook::{
        ENTRY_VISIBILITY_PUBLIC, EntryMetadataBundleHeaderV1, EntryMetadataRecordV1,
    };
    fn bundle(record: EntryAbiRecordV1, use_fixed_plan: bool) -> alloc::vec::Vec<u8> {
        let (abi, mut plan) = compact(&record);
        if use_fixed_plan {
            plan = EntryAbiAccessPlanV1::derive(&record)
                .unwrap()
                .to_le_bytes()
                .to_vec();
        }
        let start = EntryMetadataBundleHeaderV1::BYTE_LEN + EntryMetadataRecordV1::BYTE_LEN;
        let total = start + abi.len() + plan.len();
        let header = EntryMetadataBundleHeaderV1 {
            header_size: 32,
            total_size: total as u32,
            entry_records_offset: 32,
            entry_record_count: 1,
            ..Default::default()
        };
        let row = EntryMetadataRecordV1 {
            entry_id: record.entry_id,
            visibility: ENTRY_VISIBILITY_PUBLIC,
            entry_abi_offset: start as u32,
            entry_abi_length: abi.len() as u32,
            access_plan_offset: (start + abi.len()) as u32,
            access_plan_length: plan.len() as u32,
            ..Default::default()
        };
        let mut bytes = vec![0; total];
        bytes[..32].copy_from_slice(&header.to_le_bytes());
        bytes[32..start].copy_from_slice(&row.to_le_bytes());
        bytes[start..start + abi.len()].copy_from_slice(&abi);
        bytes[start + abi.len()..].copy_from_slice(&plan);
        bytes
    }
    let mut record = EntryAbiRecordV1::object_in_u32_out(0, 0, OBJECT_POLICY_READ_ONLY);
    let clean = bundle(record, false);
    assert!(validate_entry_metadata_bundle_v2(&clean).is_ok());
    assert!(validate_entry_metadata_bundle_v2(&bundle(record, true)).is_err());
    record.object_policy_config_refs[0] = PolicyConfigRefV1 {
        config_offset: clean.len() as u32,
        config_length: 4,
    };
    let mut with_config = bundle(record, false);
    assert!(validate_entry_metadata_bundle_v2(&with_config).is_err());
    with_config.extend_from_slice(&[1, 2, 3, 4]);
    let length = with_config.len() as u32;
    with_config[4..8].copy_from_slice(&length.to_le_bytes());
    assert!(validate_entry_metadata_bundle_v2(&with_config).is_ok());
    for end in 0..with_config.len() {
        assert!(validate_entry_metadata_bundle_v2(&with_config[..end]).is_err());
    }
    // A policy config must never alias its ABI/plan or a directory record.
    record.object_policy_config_refs[0].config_offset = 32;
    assert!(validate_entry_metadata_bundle_v2(&bundle(record, false)).is_err());
}

#[test]
fn compact_entry_count_and_actual_metadata_bytes_are_independent_budgets() {
    use crate::protocol::stable_v1::records::hook::{
        ENTRY_VISIBILITY_PUBLIC, EntryMetadataBundleHeaderV1, EntryMetadataRecordV1,
    };
    fn bundle(count: usize) -> alloc::vec::Vec<u8> {
        let start = EntryMetadataBundleHeaderV1::BYTE_LEN + count * EntryMetadataRecordV1::BYTE_LEN;
        let records: alloc::vec::Vec<_> = (0..count)
            .map(|index| compact(&EntryAbiRecordV1::demo_u32_in_u32_out(0, index as u32)))
            .collect();
        let plans = start + records.iter().map(|(abi, _)| abi.len()).sum::<usize>();
        let total = plans + records.iter().map(|(_, plan)| plan.len()).sum::<usize>();
        let mut bytes = vec![0; total];
        let mut abi_offset = start;
        let mut plan_offset = plans;
        for (index, (abi, plan)) in records.into_iter().enumerate() {
            let row = EntryMetadataRecordV1 {
                entry_id: index as u32,
                visibility: ENTRY_VISIBILITY_PUBLIC,
                entry_abi_offset: abi_offset as u32,
                entry_abi_length: abi.len() as u32,
                access_plan_offset: plan_offset as u32,
                access_plan_length: plan.len() as u32,
                ..Default::default()
            };
            let offset =
                EntryMetadataBundleHeaderV1::BYTE_LEN + index * EntryMetadataRecordV1::BYTE_LEN;
            bytes[offset..offset + EntryMetadataRecordV1::BYTE_LEN]
                .copy_from_slice(&row.to_le_bytes());
            bytes[abi_offset..abi_offset + abi.len()].copy_from_slice(&abi);
            bytes[plan_offset..plan_offset + plan.len()].copy_from_slice(&plan);
            abi_offset += abi.len();
            plan_offset += plan.len();
        }
        let header = EntryMetadataBundleHeaderV1 {
            header_size: 32,
            total_size: bytes.len() as u32,
            entry_records_offset: 32,
            entry_record_count: count as u32,
            ..Default::default()
        };
        bytes[..32].copy_from_slice(&header.to_le_bytes());
        bytes
    }

    let full = bundle(ENTRY_METADATA_MAX_ENTRIES);
    assert!(full.len() < crate::suite::stable_v1::resource_budget::ENTRY_METADATA_BYTES as usize);
    assert!(validate_entry_metadata_bundle_v2(&full).is_ok());
    assert_eq!(
        validate_entry_metadata_bundle_v2(&bundle(ENTRY_METADATA_MAX_ENTRIES + 1)),
        Err(EntryMetadataAbiError::Layout)
    );
}
