//! L7 of the T4 acceptance plan: the first-hop effect ABI, checked against the
//! neutral vectors.
//!
//! Covered T4 effect ABI acceptance items:
//! - published golden bytes decode to their documented fields;
//! - every malformed vector is rejected in the documented category;
//! - the canonical physical order, the write-epoch partition and the zero rules for
//!   empty and reserved fields all hold.
//!
//! Independent Stable V1 vectors are in effect-stable-v1.vectors (Suite 7 / Effect V3). The header remains 48 bytes
//! and object/epoch/projection strides are 40/8/8. Retain negative cases, substituting an invalid source frame for
//! the removed epoch flags and rejecting the old full layout. Neither inputs nor expectations come from the encoder
//! or validator under test. Missing vectors fail the suite.

//! The Kernel constructs EffectStageRequestV1 / FailureMaterialV1 at the producer boundary. The interpreter
//! validates HCALL_EFFECT_* top-level buffers
//!   → txplane_abi::suite::stable_v1::effect validators
//!   then the Host reads structurally valid borrowed material while the Guest view is live (P3). Both sides must
//!   classify identical bytes identically. Diagnostic wording may differ.

use std::path::{Path, PathBuf};

use txplane_abi::suite::stable_v1::effect::{
    EffectAbiError, EffectStageError, validate_effect_stage_request, validate_failure_material,
};

/// Use the repository-owned frozen vectors unless an explicit conformance asset is
/// supplied. A missing/invalid override must fail, never fall back to the default.
fn vector_path() -> PathBuf {
    std::env::var_os("TXPLANE_ABI_VECTORS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../common/txplane_abi/test-vectors/effect-stable-v1.vectors")
        })
}

/// This acceptance target must not turn a missing external input into a Cargo PASS.
fn vectors() -> Vec<Vector> {
    let path = vector_path();
    assert!(
        path.is_file(),
        "neutral effect ABI vectors are missing at {}; set TXPLANE_ABI_VECTORS to the published effect-stable-v1.vectors",
        path.display()
    );
    parse(&path)
}

/// One vector: what to feed which validator, and the category both sides must report.
struct Vector {
    line: usize,
    kind: String,
    name: String,
    expected: String,
    bytes: Vec<u8>,
}

fn parse(path: &Path) -> Vec<Vector> {
    assert_eq!(
        txplane_abi::suite::stable_v1::EFFECT_VERSION,
        3,
        "these vectors require the effect family with declared root ValuePaths"
    );
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    for required in [
        "# txplane-effect-vectors-stable-v1".to_string(),
        "# suite_id=7; effect_version=3".to_string(),
        "# fixture_revision=2; stage_header_bytes=48; failure_bytes=32".to_string(),
    ] {
        assert!(
            text.lines().any(|line| line.trim() == required),
            "{}: missing or incompatible vector metadata: {required}",
            path.display()
        );
    }
    let mut vectors = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(kind), Some(name), Some(expected), Some(hex)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            panic!("line {line_number} is not <kind> <name> <category> <hex>: {line}");
        };
        assert!(
            fields.next().is_none(),
            "line {line_number} has trailing fields"
        );
        assert!(
            matches!(kind, "stage" | "abort"),
            "line {line_number}: unknown kind {kind}"
        );
        assert!(
            matches!(
                expected,
                "InvalidHeaderSize"
                    | "InvalidRecord"
                    | "InvalidRootResult"
                    | "InvalidEvent"
                    | "InvalidRecipient"
                    | "InvalidOwnershipReference"
                    | "InvalidEpochPartition"
                    | "NonCanonicalObjectOrder"
                    | "NonCanonicalProjectionOrder"
                    | "Ok"
                    | "WrongSize"
                    | "Truncated"
                    | "TrailingBytes"
                    | "IntegerOverflow"
                    | "InvalidField"
                    | "InvalidOffset"
                    | "InvalidReference"
                    | "NonCanonicalOrder"
            ),
            "line {line_number}: unknown category {expected}"
        );
        assert!(
            names.insert((kind, name)),
            "line {line_number}: duplicate {kind} {name}"
        );
        assert!(
            hex.len() % 2 == 0,
            "line {line_number}: {name} has an odd number of hex digits"
        );
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|at| {
                u8::from_str_radix(&hex[at..at + 2], 16)
                    .unwrap_or_else(|_| panic!("line {line_number}: {name} has non-hex bytes"))
            })
            .collect();
        vectors.push(Vector {
            line: line_number,
            kind: kind.to_string(),
            name: name.to_string(),
            expected: expected.to_string(),
            bytes,
        });
    }
    assert!(!vectors.is_empty(), "{} carries no vectors", path.display());
    vectors
}

/// The category this side reports, in the neutral vocabulary the vectors use.
fn category(error: Option<EffectAbiError>) -> &'static str {
    match error {
        None => "Ok",
        Some(EffectAbiError::WrongSize { .. }) => "WrongSize",
        Some(EffectAbiError::Truncated) => "Truncated",
        Some(EffectAbiError::TrailingBytes) => "TrailingBytes",
        Some(EffectAbiError::IntegerOverflow) => "IntegerOverflow",
        Some(EffectAbiError::InvalidField(_)) => "InvalidField",
        Some(EffectAbiError::InvalidOffset(_)) => "InvalidOffset",
        // Ownership is a reference failure in the neutral/chain vocabulary.
        // Only the diagnostic label is normalized; the validator still rejects it.
        Some(EffectAbiError::InvalidReference(_) | EffectAbiError::InvalidOwnership(_)) => {
            "InvalidReference"
        }
        Some(EffectAbiError::NonCanonicalOrder(_)) => "NonCanonicalOrder",
    }
}

fn stage_category(error: Option<EffectStageError>) -> &'static str {
    match error {
        None => "Ok",
        Some(EffectStageError::Truncated) => "Truncated",
        Some(EffectStageError::TrailingBytes) => "TrailingBytes",
        Some(EffectStageError::IntegerOverflow) => "IntegerOverflow",
        Some(EffectStageError::InvalidHeaderSize) => "InvalidHeaderSize",
        Some(EffectStageError::InvalidOffset(_)) => "InvalidOffset",
        Some(EffectStageError::InvalidRecord(_)) => "InvalidRecord",
        Some(EffectStageError::InvalidRootResult) => "InvalidRootResult",
        Some(EffectStageError::InvalidEvent) => "InvalidEvent",
        Some(EffectStageError::NonCanonicalObjectOrder) => "NonCanonicalObjectOrder",
        Some(EffectStageError::NonCanonicalProjectionOrder) => "NonCanonicalProjectionOrder",
        Some(EffectStageError::InvalidEpochPartition) => "InvalidEpochPartition",
        Some(EffectStageError::InvalidOwnershipReference) => "InvalidOwnershipReference",
        Some(EffectStageError::InvalidRecipient) => "InvalidRecipient",
        Some(
            EffectStageError::OutputTooSmall { .. } | EffectStageError::RecipientCountMismatch,
        ) => panic!("a decoder cannot report encoder-only errors"),
    }
}

/// Check one independently versioned half of the external vector set.
fn check_vectors(kind: &str) {
    let vectors = vectors();
    let mut checked = (0usize, 0usize);
    for vector in vectors.iter().filter(|vector| vector.kind == kind) {
        let actual = match vector.kind.as_str() {
            "stage" => stage_category(validate_effect_stage_request(&vector.bytes).err()),
            "abort" => category(validate_failure_material(&vector.bytes).err()),
            other => panic!("line {}: unknown vector kind {other}", vector.line),
        };
        assert_eq!(
            actual, vector.expected,
            "line {}: {} {} — the shared ABI says {actual}, the vectors say {}",
            vector.line, vector.kind, vector.name, vector.expected
        );
        if vector.expected == "Ok" {
            checked.0 += 1;
        } else {
            checked.1 += 1;
        }
    }

    // Revision 1 is a closed inventory: silently dropping negative vectors must
    // not make compatibility green. A new revision changes this contract explicitly.
    let expected = match kind {
        "stage" => (2, 23),
        "abort" => (4, 7),
        _ => unreachable!("test methods select a known kind"),
    };
    assert_eq!(
        checked, expected,
        "incomplete revision-2 {kind} vector inventory"
    );
}

/// Failure material did not change when ownership was added to success material.
#[test]
fn the_shared_abi_agrees_with_the_neutral_abort_vectors() {
    check_vectors("abort");
}

/// The 48-byte stage header includes the ownership-material offset/count pair;
/// the old 40-byte header survives only as a required rejection vector.
#[test]
fn the_shared_abi_agrees_with_the_neutral_stage_vectors() {
    check_vectors("stage");
}

/// The golden success request decodes to the published fixture fields, not merely to
/// *something*. A validator that accepted the bytes while reading them wrong would pass
/// the category check above.
#[test]
fn the_golden_request_decodes_to_the_fields_the_chain_encoded() {
    let vectors = vectors();
    let golden = vectors
        .iter()
        .find(|vector| vector.kind == "stage" && vector.name == "full_success")
        .expect("the vector set carries a full success request");

    let request = validate_effect_stage_request(&golden.bytes).expect("golden bytes are legal");

    // Fixed offsets independently pin the wire; deriving them from the codec's
    // current sizes would let a layout drift change both sides of this assertion.
    assert_eq!(request.header.header_size, 48);
    assert_eq!(request.header.total_size, 280);
    assert_eq!(request.header.object_materials_offset, 48);
    assert_eq!(request.header.write_epochs_offset, 168);
    assert_eq!(request.header.ownership_materials_offset, 184);
    assert_eq!(request.header.event_materials_offset, 208);
    assert_eq!(request.header.root_result_offset, 236);
    assert_eq!(request.header.root_result_size, 24);

    // Three objects, two write epochs, one ownership, one event, two projections,
    // and a twelve-byte root result in view 7.
    assert_eq!(request.header.object_material_count, 3);
    assert_eq!(request.header.write_epoch_count, 2);
    assert_eq!(request.header.ownership_material_count, 1);
    assert_eq!(request.header.event_material_count, 1);
    assert_eq!(request.root_result.root_memory_view_id, 7);
    assert_eq!(request.root_result.result_address, 0x3000);
    assert_eq!(request.root_result.result_length, 12);
    assert_eq!(request.root_result.object_projection_count, 2);

    let objects: Vec<_> = request.object_materials().collect();
    assert_eq!(objects.len(), 3);
    assert_eq!(
        objects.iter().map(|it| it.object_id).collect::<Vec<_>>(),
        vec![1, 2, 3],
        "object materials come back in ObjectID order"
    );
    assert_eq!(objects[0].object_type_id, 9, "the CREATE names its type");
    assert_eq!(objects[0].ownership_ref, 1);
    assert_eq!(objects[1].materialization_ref, 12);
    assert_eq!(
        (objects[2].materialization_ref, objects[2].logical_length),
        (0, 0),
        "the DELETE carries no materialization"
    );

    // The middle object owns both write epochs, and the interval is projectable.
    assert_eq!(
        request
            .epochs_of(&objects[1])
            .map(|epoch| epoch.grant_id)
            .collect::<Vec<_>>(),
        vec![1, 4]
    );

    let ownership = request
        .ownership_of(&objects[0])
        .expect("CREATE has an owner");
    assert_eq!(ownership.source_grant_id, 1);
    assert_eq!(ownership.source_frame_id, 8);
    assert_eq!(ownership.bound_state_key, 0);
    assert_eq!(
        ownership.recipient_form,
        txplane_abi::suite::stable_v1::effect::RECIPIENT_CONTRACT
    );
    assert_eq!(
        (ownership.recipient_offset, ownership.recipient_length),
        (276, 4)
    );
    assert_eq!(request.recipient_of(&ownership), &[9, 0, 0, 0]);

    let event = request
        .event_materials()
        .next()
        .expect("the fixture carries one event");
    assert_eq!(
        (event.topics_address, event.topics_length),
        (0x1000, 4),
        "the event's topics borrow survives decoding"
    );
    assert_eq!((event.payload_address, event.payload_length), (0x2000, 8));

    assert_eq!(
        request
            .object_projections()
            .map(|it| (it.value_path_id, it.object_id))
            .collect::<Vec<_>>(),
        vec![(0, 1), (1, 2)],
        "projections appear in return-plan order"
    );
}

/// The golden panic material decodes field for field as well.
#[test]
fn the_golden_failure_material_decodes_to_the_fields_the_chain_encoded() {
    let vectors = vectors();
    let golden = vectors
        .iter()
        .find(|vector| vector.kind == "abort" && vector.name == "panic_with_message")
        .expect("the vector set carries a panic material");

    let material = validate_failure_material(&golden.bytes).expect("golden bytes are legal");
    assert_eq!(
        material.kind,
        txplane_abi::suite::stable_v1::effect::FAILURE_USER_PANIC
    );
    assert_eq!(material.error_code, 7);
    assert_eq!(material.source_frame_id, 8);
    assert_eq!(material.source_contract_handle, 9);
    assert_eq!(
        (
            material.message_memory_view_id,
            material.message_address,
            material.message_length
        ),
        (10, 0x1000, 4),
        "the message borrow survives decoding as one triple"
    );
    assert_eq!(material.reserved, 0);
}
