//! The chain compatibility facade checked against its `txplane_abi` source of truth.
//!
//! Fixed records and validation now live once in `txplane_abi`; the chain module only
//! materializes its borrowed view into host-owned collections. These cases make sure
//! that compatibility facade does not change the shared acceptance categories.
//!
//! `tests/ledger_abi_vectors.rs` does the same job through a file of golden bytes kept
//! in a third repository. That was the only option while the two implementations lived
//! in different repositories and neither could depend on the other. In one tree this is
//! the better instrument: it cannot go stale against the code, it needs nothing on disk,
//! and it runs by default rather than when someone remembers to point an environment
//! variable at a checkout.
//!
//! Only the *category* is normative. The two sides name their errors differently —
//! `InvalidField("CREATE object_type_id")` here against `InvalidField(CreateObjectTypeId)`
//! there — and matching wording was never the point.

use txplane_abi::suite::stable_v1::effect::{
    EffectStageError, validate_effect_stage_request as shared_validate,
};
use txplane_chain::ledger_abi::{
    AbiError, EffectStageRequestV1, EventMaterialV1, LEDGER_CREATE, LEDGER_DELETE, LEDGER_UPDATE,
    ObjectMaterialV1, OwnershipMaterialV1, RECIPIENT_CONTRACT, RECIPIENT_OBJECT,
    RootObjectProjectionV1, WriteEpochMaterialV1, decode_effect_stage_request,
    encode_effect_stage_request,
};

fn chain_category(error: Option<AbiError>) -> &'static str {
    match error {
        None => "Ok",
        Some(AbiError::WrongSize { .. }) => "WrongSize",
        Some(AbiError::Truncated) => "Truncated",
        Some(AbiError::TrailingBytes) => "TrailingBytes",
        Some(AbiError::IntegerOverflow) => "IntegerOverflow",
        Some(AbiError::InvalidField(_)) => "InvalidField",
        Some(AbiError::InvalidOffset(_)) => "InvalidOffset",
        Some(AbiError::InvalidReference(_)) => "InvalidReference",
        Some(AbiError::NonCanonicalOrder(_)) => "NonCanonicalOrder",
        Some(AbiError::NonZeroPadding) => "NonZeroPadding",
    }
}

fn shared_category(error: Option<EffectStageError>) -> &'static str {
    match error {
        None => "Ok",
        Some(EffectStageError::Truncated) => "Truncated",
        Some(EffectStageError::TrailingBytes) => "TrailingBytes",
        Some(EffectStageError::IntegerOverflow) => "IntegerOverflow",
        Some(EffectStageError::OutputTooSmall { .. }) => "WrongSize",
        Some(EffectStageError::InvalidOffset(_)) => "InvalidOffset",
        Some(
            EffectStageError::NonCanonicalObjectOrder
            | EffectStageError::NonCanonicalProjectionOrder,
        ) => "NonCanonicalOrder",
        Some(
            EffectStageError::InvalidEpochPartition | EffectStageError::InvalidOwnershipReference,
        ) => "InvalidReference",
        Some(_) => "InvalidField",
    }
}

/// Both decoders see the same bytes and must reach the same verdict.
#[track_caller]
fn agree(name: &str, bytes: &[u8], expected: &str) {
    let chain = chain_category(decode_effect_stage_request(bytes).err());
    let shared = shared_category(shared_validate(bytes).err());
    assert_eq!(
        chain, shared,
        "{name}: the chain says {chain}, the shared ABI says {shared}"
    );
    assert_eq!(
        chain, expected,
        "{name}: both sides agree, but not on {expected}"
    );
}

fn ownership() -> OwnershipMaterialV1 {
    OwnershipMaterialV1 {
        source_grant_id: 1,
        source_frame_id: 1,
        bound_state_key: 0,
        recipient_form: RECIPIENT_CONTRACT,
        // Patched by the encoder, which is the only thing that knows where the recipient
        // segment lands.
        recipient_offset: 0,
        recipient_length: 4,
    }
}

/// A request exercising every segment: two objects, a write-epoch partition across
/// them, ownership, an event, and a projected result.
fn full_request() -> EffectStageRequestV1 {
    EffectStageRequestV1 {
        object_materials: vec![
            ObjectMaterialV1 {
                object_id: 1,
                operation: LEDGER_CREATE,
                object_type_id: 7,
                materialization_ref: 9,
                logical_length: 64,
                write_epoch_first: 0,
                write_epoch_count: 2,
                ownership_ref: 1,
                lifecycle_grant_id: u32::MAX,
                lifecycle_frame_id: u32::MAX,
            },
            ObjectMaterialV1 {
                object_id: 5,
                operation: LEDGER_UPDATE,
                object_type_id: 0,
                materialization_ref: 11,
                logical_length: 32,
                write_epoch_first: 2,
                write_epoch_count: 1,
                ownership_ref: 0,
                lifecycle_grant_id: u32::MAX,
                lifecycle_frame_id: u32::MAX,
            },
        ],
        write_epochs: vec![epoch(10), epoch(11), epoch(12)],
        ownership_materials: vec![ownership()],
        event_materials: vec![EventMaterialV1 {
            source_frame_id: 1,
            emitter_contract_handle: 0,
            event_type: 3,
            topics_address: 0x2000,
            topics_length: 8,
            payload_address: 0x3000,
            payload_length: 16,
        }],
        root_memory_view_id: 3,
        result_address: 0x4000,
        result_length: 12,
        object_projections: vec![RootObjectProjectionV1 {
            value_path_id: 0,
            object_id: 5,
        }],
        recipient_bytes: vec![0xaa, 0xbb, 0xcc, 0xdd],
    }
}

fn epoch(grant_id: u32) -> WriteEpochMaterialV1 {
    WriteEpochMaterialV1 {
        grant_id,
        source_frame_id: 1,
    }
}

/// The smallest legal request: no objects, no events, an empty result.
fn empty_request() -> EffectStageRequestV1 {
    EffectStageRequestV1 {
        object_materials: Vec::new(),
        write_epochs: Vec::new(),
        ownership_materials: Vec::new(),
        event_materials: Vec::new(),
        root_memory_view_id: 3,
        result_address: 0,
        result_length: 0,
        object_projections: Vec::new(),
        recipient_bytes: Vec::new(),
    }
}

/// Gives each ownership material its slice of the recipient segment.
///
/// The encoder derives every other offset but checks these rather than assigning them:
/// a recipient offset is measured from the start of the whole request, so a producer
/// that got it wrong is naming bytes in some other segment, and that is a defect to
/// report rather than one to quietly correct.
fn place_recipients(request: &mut EffectStageRequestV1) {
    let mut offset = HEADER
        + request.object_materials.len() * OBJECT_STRIDE
        + request.write_epochs.len() * 8
        + request.ownership_materials.len() * 24
        + request.event_materials.len() * 28
        + 24
        + request.object_projections.len() * 8;
    for material in &mut request.ownership_materials {
        material.recipient_offset = u32::try_from(offset).expect("request fits in a word");
        offset += material.recipient_length as usize;
    }
}

fn encode(request: &EffectStageRequestV1) -> Vec<u8> {
    let mut request = request.clone();
    place_recipients(&mut request);
    encode_effect_stage_request(&request).expect("the chain encodes its own canonical request")
}

/// Where each record sits in the encoding of [`full_request`], for the mutations below.
const HEADER: usize = 48;
const OBJECT: usize = HEADER;
const OBJECT_STRIDE: usize = 40;

fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn both_sides_accept_the_canonical_encodings() {
    agree("full_success", &encode(&full_request()), "Ok");
    agree("empty_success", &encode(&empty_request()), "Ok");
}

/// The header describes the buffer, so a header that disagrees with it is the one defect
/// every other check depends on not being present.
#[test]
fn both_sides_reject_a_header_that_does_not_describe_the_buffer() {
    let canonical = encode(&full_request());

    let mut bytes = canonical.clone();
    put(&mut bytes, 0, 40);
    agree("header_size_not_forty_eight", &bytes, "InvalidField");

    let mut bytes = canonical.clone();
    put(&mut bytes, 4, canonical.len() as u32 - 4);
    agree("total_size_under_by_four", &bytes, "TrailingBytes");

    let mut bytes = canonical.clone();
    put(&mut bytes, 4, canonical.len() as u32 + 4);
    agree("total_size_over_by_four", &bytes, "Truncated");

    let mut bytes = canonical.clone();
    bytes.extend_from_slice(&[0; 4]);
    agree("trailing_bytes_appended", &bytes, "TrailingBytes");

    agree(
        "truncated_before_root_result",
        &canonical[..HEADER + OBJECT_STRIDE],
        "Truncated",
    );
}

/// Segments sit end to end in one order. Anything else would give the same request two
/// encodings, and a canonical layout exists so that it has one.
#[test]
fn both_sides_reject_a_segment_out_of_place() {
    let canonical = encode(&full_request());

    // write_epochs_offset back over the object materials.
    let mut bytes = canonical.clone();
    put(&mut bytes, 16, HEADER as u32);
    agree(
        "write_epochs_offset_overlaps_objects",
        &bytes,
        "InvalidOffset",
    );

    let mut bytes = canonical.clone();
    put(&mut bytes, 8, HEADER as u32 + 2);
    agree(
        "object_materials_offset_misaligned",
        &bytes,
        "InvalidOffset",
    );

    // ownership_materials_offset, the segment this format grew.
    let mut bytes = canonical.clone();
    put(&mut bytes, 24, HEADER as u32);
    agree(
        "ownership_materials_offset_overlaps_objects",
        &bytes,
        "InvalidOffset",
    );

    let mut bytes = canonical.clone();
    let root_result_offset = u32::from_le_bytes(canonical[40..44].try_into().expect("word"));
    put(&mut bytes, 40, root_result_offset + 4);
    agree("root_result_offset_moved", &bytes, "InvalidOffset");

    let mut bytes = canonical.clone();
    put(&mut bytes, 44, 20);
    agree("root_result_size_not_twenty_four", &bytes, "InvalidOffset");
}

/// Object materials are sorted by `ObjectID` and each object appears once, so a repeat
/// is as wrong as a swap.
#[test]
fn both_sides_reject_object_materials_out_of_canonical_order() {
    let canonical = encode(&full_request());

    let mut bytes = canonical.clone();
    put(&mut bytes, OBJECT, 9);
    agree("object_materials_out_of_order", &bytes, "NonCanonicalOrder");

    let mut bytes = canonical.clone();
    put(&mut bytes, OBJECT + OBJECT_STRIDE, 1);
    agree(
        "object_materials_duplicated_id",
        &bytes,
        "NonCanonicalOrder",
    );
}

/// Which fields an object material may set is decided by its operation, and the two
/// sides have to draw that line in the same place.
#[test]
fn both_sides_constrain_each_ledger_operation_the_same_way() {
    let canonical = encode(&full_request());

    let mut bytes = canonical.clone();
    put(&mut bytes, OBJECT + 8, u32::MAX);
    agree("create_without_object_type", &bytes, "InvalidField");

    let mut bytes = canonical.clone();
    put(&mut bytes, OBJECT + 12, 0);
    agree("create_without_materialization", &bytes, "InvalidField");

    let mut bytes = canonical.clone();
    put(&mut bytes, OBJECT + 12, 0xffff_ffff);
    agree(
        "create_materialization_out_of_range",
        &bytes,
        "InvalidField",
    );

    // Stable UPDATE carries its object type too; the invalid sentinel is forbidden.
    let mut bytes = canonical.clone();
    put(&mut bytes, OBJECT + OBJECT_STRIDE + 8, u32::MAX);
    agree("update_invalid_object_type", &bytes, "InvalidField");

    let mut bytes = canonical.clone();
    put(&mut bytes, OBJECT + 4, 99);
    agree("unknown_ledger_operation", &bytes, "InvalidField");
}

/// The write-epoch array is partitioned across the objects: contiguous, in object order,
/// starting at zero, with nothing left over.
#[test]
fn both_sides_require_the_write_epoch_partition_to_hold() {
    let canonical = encode(&full_request());

    // A gap: the first object gives up an epoch nobody takes.
    let mut bytes = canonical.clone();
    put(&mut bytes, OBJECT + 24, 1);
    agree("write_epoch_partition_gap", &bytes, "InvalidReference");

    // An orphan: the last epoch belongs to no object.
    let mut bytes = canonical.clone();
    put(&mut bytes, OBJECT + OBJECT_STRIDE + 24, 0);
    agree("write_epoch_orphan", &bytes, "InvalidReference");
}

/// Ownership is the block this format grew, and the half neither side had before, so it
/// is the one most likely to be read differently.
#[test]
fn both_sides_agree_on_who_may_move_ownership() {
    let canonical = encode(&full_request());

    // The CREATE stops naming its material, which also orphans it.
    let mut bytes = canonical.clone();
    put(&mut bytes, OBJECT + 28, 0);
    agree("create_without_ownership", &bytes, "InvalidField");

    // The UPDATE claims the material the CREATE already holds.
    let mut bytes = canonical.clone();
    put(&mut bytes, OBJECT + OBJECT_STRIDE + 28, 1);
    agree(
        "ownership_material_claimed_twice",
        &bytes,
        "InvalidReference",
    );

    // A reference past the end of a one-element array.
    let mut bytes = canonical.clone();
    put(&mut bytes, OBJECT + 28, 9);
    agree("ownership_ref_past_the_end", &bytes, "InvalidReference");

    // A DELETE cannot hand on an object it is removing.
    let mut deleting = full_request();
    deleting.object_materials[1].operation = LEDGER_DELETE;
    deleting.object_materials[1].lifecycle_grant_id = 1;
    deleting.object_materials[1].lifecycle_frame_id = 1;
    deleting.object_materials[1].object_type_id = 0;
    deleting.object_materials[1].materialization_ref = 0;
    deleting.object_materials[1].logical_length = 0;
    deleting.object_materials[1].write_epoch_first = 0;
    deleting.object_materials[1].write_epoch_count = 0;
    deleting.object_materials[0].write_epoch_count = 3;
    deleting.object_projections.clear();
    let mut bytes = encode(&deleting);
    put(&mut bytes, OBJECT + OBJECT_STRIDE + 28, 1);
    agree("delete_moves_ownership", &bytes, "InvalidField");
}

/// A recipient is an identity the host reads out of the request, so its slice has to
/// land in the segment that holds identities and nowhere else.
#[test]
fn both_sides_bound_the_recipient_slices() {
    let canonical = encode(&full_request());
    let ownership_at = u32::from_le_bytes(canonical[24..28].try_into().expect("word")) as usize;

    // Pointed at the header instead of the recipient segment.
    let mut bytes = canonical.clone();
    put(&mut bytes, ownership_at + 16, 0);
    agree("recipient_offset_outside_segment", &bytes, "InvalidOffset");

    // An object handle that is not one word.
    let mut bytes = canonical.clone();
    put(&mut bytes, ownership_at + 20, 2);
    agree("recipient_handle_length", &bytes, "InvalidField");

    let mut bytes = canonical.clone();
    put(&mut bytes, ownership_at + 12, 99);
    agree("recipient_form_unknown", &bytes, "InvalidField");

    let mut bytes = canonical.clone();
    put(&mut bytes, ownership_at + 12, RECIPIENT_OBJECT);
    agree("service_object_recipient", &bytes, "Ok");
    put(&mut bytes, ownership_at + 20, 2);
    agree(
        "service_object_recipient_wrong_length",
        &bytes,
        "InvalidField",
    );
}

/// A borrowed range has both ends or neither, and may not wrap.
#[test]
fn both_sides_reject_a_half_stated_range() {
    let canonical = encode(&full_request());
    let event_at = u32::from_le_bytes(canonical[32..36].try_into().expect("word")) as usize;

    let mut bytes = canonical.clone();
    put(&mut bytes, event_at + 12, 0);
    agree(
        "event_topics_length_without_address",
        &bytes,
        "InvalidField",
    );

    let root_at = u32::from_le_bytes(canonical[40..44].try_into().expect("word")) as usize;

    let mut bytes = canonical.clone();
    put(&mut bytes, root_at + 4, 0);
    agree("root_result_length_without_address", &bytes, "InvalidField");

    let mut bytes = canonical.clone();
    put(&mut bytes, root_at + 20, 1);
    agree("root_result_reserved_set", &bytes, "InvalidField");
}

/// Wire paths preserve ABI positions, including gaps for ordinary values.
/// Duplicate and descending paths are rejected here; the host return plan
/// separately rejects missing or undeclared positions.
#[test]
fn both_sides_require_projections_in_return_plan_order() {
    let mut request = full_request();
    request.object_projections = (0..64)
        .map(|index| RootObjectProjectionV1 {
            value_path_id: index * 2 + 1,
            object_id: 5,
        })
        .collect();
    let canonical = encode(&request);
    agree("projection_interleaved_128_positions", &canonical, "Ok");
    assert_eq!(
        decode_effect_stage_request(&canonical)
            .unwrap()
            .object_projections,
        request.object_projections
    );
    let root_at = u32::from_le_bytes(canonical[40..44].try_into().expect("word")) as usize;
    let projections_at = u32::from_le_bytes(
        canonical[root_at + 12..root_at + 16]
            .try_into()
            .expect("word"),
    ) as usize;

    for (name, path) in [
        ("projection_value_path_duplicate", 1),
        ("projection_value_path_out_of_order", 0),
    ] {
        let mut bytes = canonical.clone();
        put(&mut bytes, projections_at + 8, path);
        agree(name, &bytes, "NonCanonicalOrder");
    }
}
