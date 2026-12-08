use super::*;
use alloc::{vec, vec::Vec};

fn plans(params: &[u32], returns: &[u32]) -> (Vec<u8>, Vec<u8>) {
    let mut record = EntryAbiRecordV1::default();
    record.param_type_count = params.len() as u32;
    record.return_type_count = returns.len() as u32;
    record.param_types[..params.len()].copy_from_slice(params);
    record.return_types[..returns.len()].copy_from_slice(returns);
    let objects = params
        .iter()
        .chain(returns)
        .filter(|ty| **ty == ABI_TY_OBJECT)
        .count();
    record.object_policy_ids[..objects].fill(OBJECT_POLICY_READ_ONLY);
    let bytes = record.to_le_bytes();
    let view = EntryAbiWireView::parse(&bytes).unwrap();
    let mut abi = vec![0; view.compact_abi_len()];
    let mut plan = vec![0; view.compact_plan_len()];
    view.write_compact_abi(|at, bytes| abi[at..at + bytes.len()].copy_from_slice(bytes));
    view.write_compact_plan(|at, bytes| plan[at..at + bytes.len()].copy_from_slice(bytes));
    assert!(EntryAbiWireView::parse(&abi).unwrap().plan_matches(&plan));
    (abi, plan)
}

#[test]
fn parameterized_byte_types_are_bounded_and_do_not_alias_legacy_types() {
    assert_eq!(ordinary_type_tag("bytes256"), Some(ABI_TY_BYTES256));
    for length in [1, 255, 256, 257, 16384] {
        let fixed = fixed_bytes_type(length).unwrap();
        assert_eq!(EntryAbiRecordV1::type_size(fixed), Some(length));
        assert_ne!(fixed, ABI_TY_BYTES256);
        let dynamic = bounded_bytes_type(length).unwrap();
        assert_eq!(EntryAbiRecordV1::type_size(dynamic), Some(8));
        assert_eq!(type_parameter(dynamic), length);
    }
    assert_eq!(fixed_bytes_type(0), None);
    assert_eq!(bounded_bytes_type(0), Some(ABI_TY_BYTES));
    for name in [
        "fixed_bytes:0",
        "bytes:16385",
        "bytes:4294967295",
        "bytes:01",
        "bytes:+1",
        "fixed_bytes:-1",
        "bytes:",
    ] {
        assert_eq!(ordinary_type_tag(name), None, "{name}");
    }
    for word in [0x10001, 0x10004, 0xffff0005, 0xffff0006, 7] {
        assert_eq!(EntryAbiRecordV1::type_size(word), None);
    }
}

#[test]
fn dynamic_bytes_descriptor_counts_toward_both_directional_limits() {
    let (_, bytes) = plans(
        &[bounded_bytes_type(16384).unwrap()],
        &[bounded_bytes_type(16384).unwrap()],
    );
    let plan = EntryAbiPlanWireView::from_validated(&bytes).unwrap();
    for length in [0, 1, 255, 256, 257, 16375, 16376] {
        let payload = vec![0x39; length];
        let mut value = vec![0; length + 8];
        assert_eq!(
            encode_bounded_bytes(&payload, 16384, &mut value),
            Some(value.len())
        );
        assert_eq!(
            decode_bounded_bytes(&value, 16384),
            Some(payload.as_slice())
        );
        assert_eq!(
            validate_call(&plan, value.len() as u32, 16384, Some(&value)),
            Ok(())
        );
        assert_eq!(validate_return_object_slots(&plan, &value), Ok(()));
    }
    assert!(encode_bounded_bytes(&vec![0; 16377], 16384, &mut vec![0; 16385]).is_none());
    assert_eq!(
        validate_call(&plan, 16385, 16384, None),
        Err(EntryAbiError::CallDataTooLarge)
    );
    assert_eq!(
        validate_return_object_slots(&plan, &vec![0; 16385]),
        Err(EntryAbiError::ReturnPayloadTooLarge)
    );
    assert_eq!(
        validate_call(&plan, 8, 7, Some(&[8, 0, 0, 0, 0, 0, 0, 0])),
        Err(EntryAbiError::ReturnCapTooSmall)
    );
    assert_eq!(
        validate_call(&plan, 8, 8, None),
        Err(EntryAbiError::ParamLayout)
    );
    let (_, fixed_bytes) = plans(
        &[fixed_bytes_type(16384).unwrap()],
        &[fixed_bytes_type(16384).unwrap()],
    );
    let fixed = EntryAbiPlanWireView::from_validated(&fixed_bytes).unwrap();
    assert_eq!(validate_call(&fixed, 16384, 16384, None), Ok(()));
    assert_eq!(
        validate_return_object_slots(&fixed, &vec![0; 16384]),
        Ok(())
    );
}

#[test]
fn dynamic_tail_rejects_aliases_gaps_overflow_trailing_and_noncanonical_empty() {
    let (_, bytes) = plans(
        &[
            bounded_bytes_type(3).unwrap(),
            bounded_bytes_type(3).unwrap(),
        ],
        &[
            bounded_bytes_type(3).unwrap(),
            bounded_bytes_type(3).unwrap(),
        ],
    );
    let plan = EntryAbiPlanWireView::from_validated(&bytes).unwrap();
    let good = [
        16u32.to_le_bytes(),
        2u32.to_le_bytes(),
        18u32.to_le_bytes(),
        1u32.to_le_bytes(),
    ]
    .concat();
    let mut value = good;
    value.extend_from_slice(b"abc");
    assert_eq!(validate_call(&plan, 19, 22, Some(&value)), Ok(()));
    assert_eq!(validate_return_object_slots(&plan, &value), Ok(()));
    for (at, word) in [
        (0, 0),
        (0, 15),
        (0, 17),
        (0, u32::MAX),
        (4, 4),
        (4, u32::MAX),
        (8, 16),
        (8, 17),
        (8, 19),
        (12, 2),
    ] {
        let mut bad = value.clone();
        bad[at..at + 4].copy_from_slice(&word.to_le_bytes());
        assert!(
            validate_call(&plan, bad.len() as u32, 22, Some(&bad)).is_err(),
            "{at}/{word}"
        );
        assert!(
            validate_return_object_slots(&plan, &bad).is_err(),
            "{at}/{word}"
        );
    }
    let mut trailing = value.clone();
    trailing.push(0);
    assert!(validate_return_object_slots(&plan, &trailing).is_err());
    let empty = [
        16u32.to_le_bytes(),
        0u32.to_le_bytes(),
        16u32.to_le_bytes(),
        0u32.to_le_bytes(),
    ]
    .concat();
    assert_eq!(validate_return_object_slots(&plan, &empty), Ok(()));
    let mut bad_empty = empty;
    bad_empty[8..12].copy_from_slice(&0u32.to_le_bytes());
    assert!(validate_return_object_slots(&plan, &bad_empty).is_err());
}

#[test]
fn mixed_byte_object_layout_preserves_u32_offsets_paths_and_zero_padding() {
    let types = [
        fixed_bytes_type(257).unwrap(),
        bounded_bytes_type(3).unwrap(),
        ABI_TY_OBJECT,
    ];
    let (abi, bytes) = plans(&types, &types);
    let view = EntryAbiWireView::parse(&abi).unwrap();
    let plan = EntryAbiPlanWireView::from_validated(&bytes).unwrap();
    assert_eq!(view.param_exact_len, 292);
    assert_eq!(plan.value_path(0), Some(2));
    assert_eq!(plan.value_path(1), Some(2));
    assert_eq!(plan.object_slot(0).unwrap().offset, 268);
    assert_eq!(plan.object_slot(1).unwrap().offset, 268);
    let mut value = vec![0; 295];
    value[..257].fill(0x61);
    value[260..264].copy_from_slice(&292u32.to_le_bytes());
    value[264..268].copy_from_slice(&3u32.to_le_bytes());
    value[268..292].copy_from_slice(&ObjectValueSlotV1::return_ref(7).to_le_bytes());
    value[292..].copy_from_slice(b"xyz");
    assert_eq!(validate_return_object_slots(&plan, &value), Ok(()));
    assert!(validate_call(&plan, 295, 295, Some(&value)).is_err());
    for at in 257..260 {
        let mut bad = value.clone();
        bad[at] = 1;
        assert!(validate_return_object_slots(&plan, &bad).is_err());
    }
    let mut overlaps_object = value.clone();
    overlaps_object[260..264].copy_from_slice(&268u32.to_le_bytes());
    assert!(validate_return_object_slots(&plan, &overlaps_object).is_err());
    let mut view_forgery = value;
    view_forgery[268..292]
        .copy_from_slice(&ObjectValueSlotV1::view(7, 7, 0xf8000000, 4, GRANT_READ).to_le_bytes());
    assert!(validate_return_object_slots(&plan, &view_forgery).is_err());
}

#[test]
fn counted_value_plans_keep_small_records_small_and_reject_forged_rules() {
    let (abi, old) = plans(&[ABI_TY_U32], &[ABI_TY_U32]);
    assert_eq!(abi.len(), COMPACT_ABI_HEADER_BYTES + 8);
    assert_eq!(old.len(), COMPACT_PLAN_HEADER_BYTES);
    let (abi, bytes) = plans(&[bounded_bytes_type(16).unwrap()], &[ABI_TY_U32]);
    let view = EntryAbiWireView::parse(&abi).unwrap();
    assert_eq!(
        bytes.len(),
        COMPACT_PLAN_HEADER_BYTES + VALUE_PLAN_EXTENSION_HEADER_BYTES + VALUE_RULE_BYTES
    );
    for at in [
        COMPACT_PLAN_HEADER_BYTES,
        COMPACT_PLAN_HEADER_BYTES + 4,
        COMPACT_PLAN_HEADER_BYTES + 12,
        COMPACT_PLAN_HEADER_BYTES + 16,
    ] {
        let mut bad = bytes.clone();
        bad[at] ^= 1;
        assert!(!view.plan_matches(&bad));
    }
    assert!(EntryAbiAccessPlanV1::from_le_bytes(&bytes).is_none());
    let mut appended = old;
    appended.extend_from_slice(&VALUE_PLAN_EXTENSION_TAG.to_le_bytes());
    appended.extend_from_slice(&[0; 8]);
    assert!(EntryAbiPlanWireView::from_validated(&appended).is_none());
}

#[test]
fn dynamic_values_and_sixty_four_objects_have_independent_directional_positions() {
    let types: Vec<u32> = (0..128)
        .map(|n| {
            if n % 2 == 0 {
                bounded_bytes_type(0).unwrap()
            } else {
                ABI_TY_OBJECT
            }
        })
        .collect();
    let (_, bytes) = plans(&types, &types);
    let plan = EntryAbiPlanWireView::from_validated(&bytes).unwrap();
    assert_eq!(plan.lengths.object_slot_count, 128);
    assert_eq!(plan.lengths.param_exact_len, 2048);
    assert_eq!(plan.lengths.return_min_len, 2048);
    assert_eq!(plan.value_path(63), Some(127));
    assert_eq!(plan.value_path(127), Some(127));
    let mut value = vec![0; 2048];
    for n in 0..64 {
        value[n * 32..n * 32 + 4].copy_from_slice(&2048u32.to_le_bytes());
        value[n * 32 + 8..n * 32 + 32]
            .copy_from_slice(&ObjectValueSlotV1::return_ref(n as u32 + 1).to_le_bytes());
    }
    assert_eq!(validate_return_object_slots(&plan, &value), Ok(()));
    let mut bad = value;
    bad[63 * 32..63 * 32 + 4].copy_from_slice(&255u32.to_le_bytes());
    assert!(validate_return_object_slots(&plan, &bad).is_err());
}
