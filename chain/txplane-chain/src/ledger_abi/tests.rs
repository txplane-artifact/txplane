use super::*;

fn contract(domain_id: u32, member_index: u32) -> ContractImportV1 {
    ContractImportV1 {
        host_contract_record_handle: 100 + member_index,
        domain_id,
        member_index,
        domain_load_handle: 200 + domain_id,
        entry_first: 0,
        call_binding_first: 0,
        create_type_set_ref: 400 + domain_id,
        bound_state_key_set_ref: 500 + domain_id,
        member_base_offset: member_index * 4096,
        initial_sp_offset: (member_index + 1) * 4096,
    }
}

fn entry_metadata() -> Vec<u8> {
    use txplane_abi::suite::stable_v1::{
        entry_abi::{EntryAbiAccessPlanV1, EntryAbiRecordV1},
        hook::{ENTRY_VISIBILITY_PUBLIC, EntryMetadataBundleHeaderV1, EntryMetadataRecordV1},
    };

    let records_offset = EntryMetadataBundleHeaderV1::BYTE_LEN as u32;
    let abi_offset = records_offset + EntryMetadataRecordV1::BYTE_LEN as u32;
    let plan_offset = abi_offset + EntryAbiRecordV1::BYTE_LEN;
    let total_size = plan_offset + EntryAbiAccessPlanV1::BYTE_LEN;
    let header = EntryMetadataBundleHeaderV1 {
        header_size: 32,
        total_size,
        entry_records_offset: records_offset,
        entry_record_count: 1,
        bindings_offset: 0,
        binding_count: 0,
        caller_handles_offset: 0,
        caller_handle_count: 0,
    };
    let abi = EntryAbiRecordV1::demo_u32_in_u32_out(1, 0x0102_0304);
    let plan = EntryAbiAccessPlanV1::derive(&abi).expect("valid fixture entry ABI");
    let record = EntryMetadataRecordV1 {
        entry_id: abi.entry_id,
        external_entry_offset: 4,
        visibility: ENTRY_VISIBILITY_PUBLIC,
        caller_first: 0,
        caller_count: 0,
        entry_abi_offset: abi_offset,
        entry_abi_length: EntryAbiRecordV1::BYTE_LEN,
        access_plan_offset: plan_offset,
        access_plan_length: EntryAbiAccessPlanV1::BYTE_LEN,
        binding_first: 0,
        binding_count: 0,
        reserved: 0,
    };
    let mut bytes = vec![0; total_size as usize];
    bytes[..EntryMetadataBundleHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
    bytes[records_offset as usize..abi_offset as usize].copy_from_slice(&record.to_le_bytes());
    bytes[abi_offset as usize..plan_offset as usize].copy_from_slice(&abi.to_le_bytes());
    bytes[plan_offset as usize..].copy_from_slice(&plan.to_le_bytes());
    bytes
}

fn tx_fixture() -> TxExecutionInputV1 {
    TxExecutionInputV1 {
        event_declarations: Vec::new(),
        root_contract_handle: 1,
        entry_id: 0x0102_0304,
        contract_imports: {
            let mut imports = vec![contract(0, 0), contract(0, 1), contract(1, 0)];
            // Contract handle 1 owns the only entry record: [0, 1).
            imports[2].entry_first = 1;
            imports
        },
        call_bindings: Vec::new(),
        object_imports: vec![
            ObjectImportV1 {
                host_object_handle: 10,
                page_span_handle: 11,
                object_type_id: 7,
                object_layout_ref: 12,
                logical_length: 13,
            },
            ObjectImportV1 {
                host_object_handle: 20,
                page_span_handle: 21,
                object_type_id: 8,
                object_layout_ref: 22,
                logical_length: 23,
            },
        ],
        bound_state_access: vec![
            BoundStateAccessV1 {
                object_import_ref: 0,
                contract_handle: 0,
                bound_state_key: 5,
                rights: 1,
            },
            BoundStateAccessV1 {
                object_import_ref: 1,
                contract_handle: 2,
                bound_state_key: 6,
                rights: 3,
            },
        ],
        root_argument_access: vec![
            RootArgumentAccessV1 {
                object_import_ref: 1,
                value_path_id: 0,
                rights: 1,
            },
            RootArgumentAccessV1 {
                object_import_ref: 0,
                value_path_id: 3,
                rights: 3,
            },
        ],
        block_height: 0x0102_0304_0506_0708,
        epoch: 0x1112_1314_1516_1718,
        timestamp: 0x2122_2324_2526_2728,
        entry_metadata: entry_metadata(),
        root_arguments: vec![0xaa],
        // Suite 4 carries the chain-native AddressV1 identity. Arbitrary-length
        // sender blobs belonged to the retired transaction-input draft.
        sender: vec![0xbb; 32],
        tx_identity: vec![0xdd, 0xee, 0xff],
    }
}

/// Unit fixtures use the real Stable encoder even when testing only HCALL registers.
pub(crate) fn test_input(objects: Vec<ObjectImportV1>) -> Vec<u8> {
    let mut value = tx_fixture();
    value.object_imports = objects;
    value.bound_state_access.clear();
    value.root_argument_access.clear();
    encode_tx_execution_input(&value).unwrap()
}

fn effect_fixture() -> EffectStageRequestV1 {
    EffectStageRequestV1 {
        object_materials: vec![
            ObjectMaterialV1 {
                object_id: 1,
                operation: LEDGER_CREATE,
                object_type_id: 9,
                materialization_ref: 10,
                logical_length: 11,
                write_epoch_first: 0,
                write_epoch_count: 0,
                ownership_ref: 1,
                lifecycle_grant_id: u32::MAX,
                lifecycle_frame_id: u32::MAX,
            },
            ObjectMaterialV1 {
                object_id: 2,
                operation: LEDGER_UPDATE,
                object_type_id: 0,
                materialization_ref: 12,
                logical_length: 13,
                write_epoch_first: 0,
                write_epoch_count: 2,
                ownership_ref: 0,
                lifecycle_grant_id: u32::MAX,
                lifecycle_frame_id: u32::MAX,
            },
            ObjectMaterialV1 {
                object_id: 3,
                operation: LEDGER_DELETE,
                object_type_id: 0,
                materialization_ref: 0,
                logical_length: 0,
                write_epoch_first: 0,
                write_epoch_count: 0,
                ownership_ref: 0,
                lifecycle_grant_id: 1,
                lifecycle_frame_id: 1,
            },
        ],
        write_epochs: vec![
            WriteEpochMaterialV1 {
                grant_id: 1,
                source_frame_id: 2,
            },
            WriteEpochMaterialV1 {
                grant_id: 4,
                source_frame_id: 5,
            },
        ],
        // A create always moves ownership, so the fixture has to carry the material the
        // create points at. The recipient is an in-transaction contract handle, which is
        // the four-byte form.
        ownership_materials: vec![OwnershipMaterialV1 {
            source_grant_id: 1,
            source_frame_id: 1,
            bound_state_key: 5,
            recipient_form: RECIPIENT_CONTRACT,
            recipient_offset: RECIPIENT_SEGMENT_START,
            recipient_length: 4,
        }],
        recipient_bytes: vec![2, 0, 0, 0],
        event_materials: vec![EventMaterialV1 {
            source_frame_id: 1,
            emitter_contract_handle: 2,
            event_type: 3,
            topics_address: 0x1000,
            topics_length: 4,
            payload_address: 0x2000,
            payload_length: 8,
        }],
        root_memory_view_id: 7,
        result_address: 0x3000,
        result_length: 12,
        object_projections: vec![
            RootObjectProjectionV1 {
                value_path_id: 0,
                object_id: 1,
            },
            RootObjectProjectionV1 {
                value_path_id: 1,
                object_id: 2,
            },
        ],
    }
}

/// Where the recipient bytes land in `effect_fixture`, spelled out segment by segment.
///
/// A literal would be shorter and would stop meaning anything the moment a record grows
/// a field, which is exactly what just happened to every record here.
const RECIPIENT_SEGMENT_START: u32 = (EFFECT_STAGE_REQUEST_V1_SIZE
    + 3 * OBJECT_MATERIAL_V1_SIZE
    + 2 * WRITE_EPOCH_MATERIAL_V1_SIZE
    + OWNERSHIP_MATERIAL_V1_SIZE
    + EVENT_MATERIAL_V1_SIZE
    + ROOT_RESULT_MATERIAL_V1_SIZE
    + 2 * ROOT_OBJECT_PROJECTION_V1_SIZE) as u32;

#[test]
#[allow(clippy::too_many_lines)]
fn fixed_records_have_exact_sizes_and_round_trip() {
    fn check_value<T: FixedWireV1 + core::fmt::Debug + Eq>(value: &T, size: usize) {
        let bytes = value.encode_fixed();
        assert_eq!(bytes.len(), size);
        assert_eq!(&T::decode_fixed(&bytes).unwrap(), value);
    }

    macro_rules! check {
        ($value:expr, $size:expr) => {
            check_value(&$value, $size)
        };
    }

    check!(
        GasPaymentV1 {
            host_gas_object_handle: 1,
            fee_terms_handle: 2,
            gas_limit_lo: 3,
            gas_limit_hi: 4,
        },
        16
    );
    check!(
        TxExecutionInputHeaderV1 {
            event_declaration_count: 0,
            event_declarations_offset: 0,
            header_size: 1,
            total_size: 2,
            flags: 3,
            root_call_offset: 4,
            contract_imports_offset: 5,
            contract_import_count: 6,
            object_imports_offset: 7,
            object_import_count: 8,
            bound_state_access_offset: 9,
            bound_state_access_count: 10,
            root_argument_access_offset: 11,
            root_argument_access_count: 12,
            environment_offset: 13,
            environment_size: 14,
            entry_metadata_offset: 15,
            entry_metadata_size: 16,
            call_bindings_offset: 17,
            call_binding_count: 18,
        },
        80
    );
    check!(
        RootCallV1 {
            root_contract_handle: 1,
            entry_id: 2,
            args_offset: 3,
            args_length: 4,
        },
        16
    );
    check!(contract(0, 0), 40);
    check!(tx_fixture().object_imports[0], 20);
    check!(tx_fixture().bound_state_access[0], 16);
    check!(tx_fixture().root_argument_access[0], 12);
    check!(
        EnvironmentV1 {
            block_height_lo: 1,
            block_height_hi: 2,
            epoch_lo: 3,
            epoch_hi: 4,
            timestamp_lo: 5,
            timestamp_hi: 6,
            sender_offset: 7,
            sender_length: 8,
            tx_identity_offset: 9,
            tx_identity_length: 10,
            flags: 11,
            reserved: 12,
        },
        48
    );
    check!(effect_fixture().object_materials[0], 40);
    check!(effect_fixture().write_epochs[0], 8);
    check!(effect_fixture().ownership_materials[0], 24);
    check!(effect_fixture().event_materials[0], 28);
    check!(effect_fixture().object_projections[0], 8);
    check!(
        RootResultMaterialV1 {
            root_memory_view_id: 1,
            result_address: 2,
            result_length: 3,
            object_projections_offset: 4,
            object_projection_count: 5,
            reserved: 6,
        },
        24
    );
    check!(
        EffectStageRequestHeaderV1 {
            header_size: 1,
            total_size: 2,
            object_materials_offset: 3,
            object_material_count: 4,
            write_epochs_offset: 5,
            write_epoch_count: 6,
            ownership_materials_offset: 7,
            ownership_material_count: 8,
            event_materials_offset: 9,
            event_material_count: 10,
            root_result_offset: 11,
            root_result_size: 12,
        },
        48
    );
    check!(
        FailureMaterialV1 {
            kind: 1,
            error_code: 2,
            source_frame_id: 3,
            source_contract_handle: 4,
            message_memory_view_id: 5,
            message_address: 6,
            message_length: 7,
            reserved: 8,
        },
        32
    );
}

#[test]
fn fixed_records_are_little_endian_golden_bytes() {
    let gas = GasPaymentV1 {
        host_gas_object_handle: 0x0102_0304,
        fee_terms_handle: 0x1112_1314,
        gas_limit_lo: 0x2122_2324,
        gas_limit_hi: 0x3132_3334,
    };
    assert_eq!(
        gas.encode_fixed(),
        [
            0x04, 0x03, 0x02, 0x01, 0x14, 0x13, 0x12, 0x11, 0x24, 0x23, 0x22, 0x21, 0x34, 0x33,
            0x32, 0x31,
        ]
    );
    assert_eq!(gas.gas_limit(), 0x3132_3334_2122_2324);
}

#[test]
fn transaction_codec_is_canonical_and_round_trips() {
    let value = tx_fixture();
    let bytes = encode_tx_execution_input(&value).unwrap();
    let header =
        TxExecutionInputHeaderV1::decode_fixed(&bytes[..TX_EXECUTION_INPUT_HEADER_V1_SIZE])
            .unwrap();
    assert_eq!(header.header_size, 80);
    assert_eq!(header.total_size as usize, bytes.len());
    assert_eq!(header.root_call_offset, 80);
    assert_eq!(header.contract_imports_offset, 96);
    assert_eq!(header.environment_size, 48);
    assert_eq!(decode_tx_execution_input(&bytes).unwrap(), value);

    let root = RootCallV1::decode_fixed(&bytes[80..96]).unwrap();
    assert_eq!(&bytes[root.args_offset as usize..][..1], &[0xaa]);
    assert_eq!(root.entry_id.to_le_bytes(), [4, 3, 2, 1]);
}

#[test]
fn empty_transaction_arrays_and_bytes_use_zero_pairs() {
    let mut value = tx_fixture();
    value.object_imports.clear();
    value.bound_state_access.clear();
    value.root_argument_access.clear();
    value.root_arguments.clear();
    value.sender.clear();
    value.tx_identity.clear();
    let bytes = encode_tx_execution_input(&value).unwrap();
    let header = TxExecutionInputHeaderV1::decode_fixed(&bytes[..80]).unwrap();
    assert_eq!(
        (header.object_imports_offset, header.object_import_count),
        (0, 0)
    );
    assert_eq!(
        (
            header.root_argument_access_offset,
            header.root_argument_access_count
        ),
        (0, 0)
    );
    let root = RootCallV1::decode_fixed(&bytes[80..96]).unwrap();
    assert_eq!((root.args_offset, root.args_length), (0, 0));
    assert_eq!(decode_tx_execution_input(&bytes).unwrap(), value);
}

#[test]
fn transaction_decoder_rejects_layout_padding_and_tail_mutations() {
    let bytes = encode_tx_execution_input(&tx_fixture()).unwrap();

    let mut wrong_order = bytes.clone();
    wrong_order[16..20].copy_from_slice(&84_u32.to_le_bytes());
    assert!(matches!(
        decode_tx_execution_input(&wrong_order),
        Err(AbiError::InvalidOffset(_))
    ));

    let root = RootCallV1::decode_fixed(&bytes[80..96]).unwrap();
    let mut nonzero_padding = bytes.clone();
    nonzero_padding[root.args_offset as usize + 1] = 1;
    assert_eq!(
        decode_tx_execution_input(&nonzero_padding),
        Err(AbiError::NonZeroPadding)
    );

    let mut overflow_offset = bytes.clone();
    overflow_offset[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        decode_tx_execution_input(&overflow_offset),
        Err(AbiError::InvalidField(_) | AbiError::InvalidOffset(_))
    ));

    let mut trailing = bytes;
    trailing.extend_from_slice(&[0]);
    assert_eq!(
        decode_tx_execution_input(&trailing),
        Err(AbiError::TrailingBytes)
    );
}

#[test]
fn transaction_validation_rejects_bad_references_and_order() {
    let mut value = tx_fixture();
    value.root_argument_access[1].value_path_id = 0;
    assert!(matches!(
        validate_tx_execution_input(&value),
        Err(AbiError::NonCanonicalOrder(_))
    ));

    let mut value = tx_fixture();
    value.bound_state_access[0].object_import_ref = 9;
    assert!(matches!(
        validate_tx_execution_input(&value),
        Err(AbiError::InvalidReference(_))
    ));

    let mut value = tx_fixture();
    value.contract_imports[1].member_index = 0;
    assert!(matches!(
        validate_tx_execution_input(&value),
        Err(AbiError::NonCanonicalOrder(_))
    ));
}

#[test]
fn transaction_validation_accepts_interleaved_domain_members() {
    let mut value = tx_fixture();
    value.contract_imports = vec![contract(0, 0), contract(1, 0), contract(0, 1)];
    value.contract_imports[2].entry_first = 1;
    assert!(validate_tx_execution_input(&value).is_ok());
}

#[test]
fn final_variable_segment_has_no_trailing_padding() {
    let mut value = tx_fixture();
    value.sender.clear();
    value.tx_identity.clear();
    let bytes = encode_tx_execution_input(&value).unwrap();
    let root = RootCallV1::decode_fixed(&bytes[80..96]).unwrap();
    assert_eq!(bytes.len(), root.args_offset as usize + 1);
    assert_eq!(decode_tx_execution_input(&bytes).unwrap(), value);
}

#[test]
fn effect_codec_round_trips_in_physical_order() {
    let value = effect_fixture();
    let bytes = encode_effect_stage_request(&value).unwrap();
    let head = u32::try_from(EFFECT_STAGE_REQUEST_V1_SIZE).unwrap();
    let header =
        EffectStageRequestHeaderV1::decode_fixed(&bytes[..EFFECT_STAGE_REQUEST_V1_SIZE]).unwrap();
    assert_eq!(header.object_materials_offset, head);
    assert_eq!(
        header.write_epochs_offset,
        head + 3 * u32::try_from(OBJECT_MATERIAL_V1_SIZE).unwrap()
    );
    assert_eq!(
        header.ownership_materials_offset,
        header.write_epochs_offset + 2 * u32::try_from(WRITE_EPOCH_MATERIAL_V1_SIZE).unwrap()
    );
    assert_eq!(
        header.event_materials_offset,
        header.ownership_materials_offset + u32::try_from(OWNERSHIP_MATERIAL_V1_SIZE).unwrap()
    );
    assert_eq!(
        header.root_result_offset,
        header.event_materials_offset + u32::try_from(EVENT_MATERIAL_V1_SIZE).unwrap()
    );
    assert_eq!(header.total_size as usize, bytes.len());
    assert_eq!(decode_effect_stage_request(&bytes).unwrap(), value);
}

#[test]
fn effect_validation_rejects_gaps_overlaps_orphans_and_bad_operations() {
    let mut value = effect_fixture();
    value.object_materials[1].write_epoch_first = 1;
    assert_eq!(
        validate_effect_stage_request(&value),
        Err(AbiError::InvalidReference("effect stage"))
    );

    let mut value = effect_fixture();
    value.object_materials[1].write_epoch_count = 1;
    assert_eq!(
        validate_effect_stage_request(&value),
        Err(AbiError::InvalidReference("effect stage"))
    );

    let mut value = effect_fixture();
    value.object_materials[2].operation = LEDGER_UPDATE;
    value.object_materials[2].object_type_id = 1;
    assert_eq!(
        validate_effect_stage_request(&value),
        Err(AbiError::InvalidField("effect stage"))
    );

    let mut value = effect_fixture();
    value.object_projections[1].value_path_id = 0;
    assert_eq!(
        validate_effect_stage_request(&value),
        Err(AbiError::NonCanonicalOrder("effect stage"))
    );
}

#[test]
fn effect_decoder_rejects_wrong_offsets_and_trailing_bytes() {
    let bytes = encode_effect_stage_request(&effect_fixture()).unwrap();
    let mut overlap = bytes.clone();
    overlap[16..20].copy_from_slice(&40_u32.to_le_bytes());
    assert!(matches!(
        decode_effect_stage_request(&overlap),
        Err(AbiError::InvalidOffset("effect stage"))
    ));

    let mut tail = bytes;
    tail.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(
        decode_effect_stage_request(&tail),
        Err(AbiError::TrailingBytes)
    );
}

#[test]
fn ownership_is_required_where_it_moves_and_refused_where_it_cannot() {
    // A create hands the object to whoever created it, so it cannot decline to say who.
    let mut value = effect_fixture();
    value.object_materials[0].ownership_ref = 0;
    assert_eq!(
        validate_effect_stage_request(&value),
        Err(AbiError::InvalidField("effect stage"))
    );

    // A deleted object has no owner left to name.
    let mut value = effect_fixture();
    value.object_materials[2].ownership_ref = 1;
    assert_eq!(
        validate_effect_stage_request(&value),
        Err(AbiError::InvalidField("effect stage"))
    );

    // Two objects cannot have been handed over by one act.
    let mut value = effect_fixture();
    value.object_materials[1].ownership_ref = 1;
    assert_eq!(
        validate_effect_stage_request(&value),
        Err(AbiError::InvalidReference("effect stage"))
    );

    // A transfer with no object it applies to.
    let mut value = effect_fixture();
    value.ownership_materials.push(value.ownership_materials[0]);
    value.recipient_bytes.extend_from_slice(&[3, 0, 0, 0]);
    assert_eq!(
        validate_effect_stage_request(&value),
        Err(AbiError::InvalidReference("effect stage"))
    );

    let mut value = effect_fixture();
    value.object_materials[0].ownership_ref = 2;
    assert_eq!(
        validate_effect_stage_request(&value),
        Err(AbiError::InvalidReference("effect stage"))
    );
}

#[test]
fn a_recipient_must_be_a_known_form_of_the_right_length() {
    let mut value = effect_fixture();
    value.ownership_materials[0].recipient_form = 0;
    assert_eq!(
        validate_effect_stage_request(&value),
        Err(AbiError::InvalidField("effect stage"))
    );

    // An in-transaction handle is one `u32`. Any other length means the two sides would
    // read a different span as the identity.
    let mut value = effect_fixture();
    value.ownership_materials[0].recipient_length = 8;
    assert_eq!(
        validate_effect_stage_request(&value),
        Err(AbiError::InvalidReference("recipient bytes"))
    );

    let mut value = effect_fixture();
    value.ownership_materials[0].recipient_form = RECIPIENT_ADDRESS;
    value.ownership_materials[0].recipient_length = 0;
    assert_eq!(
        validate_effect_stage_request(&value),
        Err(AbiError::InvalidReference("recipient bytes"))
    );
}

#[test]
fn recipient_offsets_are_derived_and_bytes_must_be_fully_claimed() {
    // The shared encoder is the sole offset authority and replaces a caller-supplied
    // offset with the canonical tail position.
    let mut value = effect_fixture();
    value.ownership_materials[0].recipient_offset =
        u32::try_from(EFFECT_STAGE_REQUEST_V1_SIZE).unwrap();
    let encoded = encode_effect_stage_request(&value).unwrap();
    assert_eq!(
        decode_effect_stage_request(&encoded)
            .unwrap()
            .ownership_materials[0]
            .recipient_offset,
        RECIPIENT_SEGMENT_START
    );

    // Bytes past the end of the request.
    let mut value = effect_fixture();
    value.ownership_materials[0].recipient_length = 64;
    value.ownership_materials[0].recipient_form = RECIPIENT_ADDRESS;
    assert_eq!(
        encode_effect_stage_request(&value),
        Err(AbiError::InvalidReference("recipient bytes"))
    );

    // A segment carrying bytes no material claims: the host cannot tell those from a
    // slice it failed to notice.
    let mut value = effect_fixture();
    value.recipient_bytes.extend_from_slice(&[0; 4]);
    assert_eq!(
        encode_effect_stage_request(&value),
        Err(AbiError::InvalidReference("recipient bytes"))
    );
}

#[test]
fn the_recipient_segment_survives_the_round_trip() {
    let value = effect_fixture();
    let bytes = encode_effect_stage_request(&value).unwrap();
    let header =
        EffectStageRequestHeaderV1::decode_fixed(&bytes[..EFFECT_STAGE_REQUEST_V1_SIZE]).unwrap();
    assert_eq!(header.ownership_material_count, 1);

    let start = value.ownership_materials[0].recipient_offset as usize;
    let end = start + value.ownership_materials[0].recipient_length as usize;
    assert_eq!(&bytes[start..end], &value.recipient_bytes[..]);
    assert_eq!(decode_effect_stage_request(&bytes).unwrap(), value);
}

#[test]
fn failure_codec_enforces_kind_message_and_reserved_rules() {
    let panic = FailureMaterialV1 {
        kind: FAILURE_USER_PANIC,
        error_code: 7,
        source_frame_id: 8,
        source_contract_handle: 9,
        message_memory_view_id: 10,
        message_address: 0x1000,
        message_length: 4,
        reserved: 0,
    };
    let bytes = encode_failure_material(&panic).unwrap();
    assert_eq!(bytes.len(), FAILURE_MATERIAL_V1_SIZE);
    assert_eq!(decode_failure_material(&bytes).unwrap(), panic);

    let mut trap = panic;
    trap.kind = FAILURE_USER_TRAP;
    assert_eq!(
        encode_failure_material(&trap),
        Err(AbiError::InvalidField("non-panic message"))
    );

    let mut reserved = panic;
    reserved.reserved = 1;
    assert_eq!(
        encode_failure_material(&reserved),
        Err(AbiError::InvalidField("failure reserved"))
    );
}

#[test]
fn fixed_decoder_rejects_every_wrong_length() {
    for len in 0..GAS_PAYMENT_V1_SIZE {
        assert!(matches!(
            GasPaymentV1::decode_fixed(&vec![0; len]),
            Err(AbiError::WrongSize { .. })
        ));
    }
    assert!(matches!(
        GasPaymentV1::decode_fixed(&[0; GAS_PAYMENT_V1_SIZE + 1]),
        Err(AbiError::WrongSize { .. })
    ));
}

#[test]
fn create_and_update_require_nonzero_materialization() {
    let mut create = effect_fixture();
    create.object_materials[0].object_type_id = u32::MAX;
    assert_eq!(
        validate_effect_stage_request(&create),
        Err(AbiError::InvalidField("effect stage"))
    );

    let mut create = effect_fixture();
    create.object_materials[0].materialization_ref = 0;
    assert_eq!(
        validate_effect_stage_request(&create),
        Err(AbiError::InvalidField("effect stage"))
    );

    let mut update = effect_fixture();
    update.object_materials[1].materialization_ref = 0;
    assert_eq!(
        validate_effect_stage_request(&update),
        Err(AbiError::InvalidField("effect stage"))
    );
}

#[test]
fn object_import_handles_and_rights_are_structurally_checked() {
    let mut value = tx_fixture();
    value.object_imports[0].host_object_handle = 0;
    assert!(matches!(
        validate_tx_execution_input(&value),
        Err(AbiError::InvalidReference(_))
    ));

    // Zero is a hole, not a malformation: a span names pages the host has not built at
    // encoding time, so a record has to be encodable without one. What keeps an unbound
    // import away from the kernel is the import gate, not this validator.
    let mut value = tx_fixture();
    value.object_imports[0].page_span_handle = 0;
    assert_eq!(validate_tx_execution_input(&value), Ok(()));

    let mut value = tx_fixture();
    value.object_imports[0].page_span_handle = PAGE_SPAN_HANDLE_MAX + 1;
    assert!(matches!(
        validate_tx_execution_input(&value),
        Err(AbiError::InvalidReference(_))
    ));

    let mut value = tx_fixture();
    value.bound_state_access[0].rights = GRANT_WRITE;
    assert_eq!(
        validate_tx_execution_input(&value),
        Err(AbiError::InvalidField("grant rights"))
    );

    let mut value = tx_fixture();
    value.root_argument_access[0].rights = 4 /* retired DELETE grant bit */;
    assert_eq!(
        validate_tx_execution_input(&value),
        Err(AbiError::InvalidField("grant rights"))
    );

    let mut value = tx_fixture();
    value.bound_state_access[0].rights = GRANT_RIGHTS_MASK | 8;
    assert_eq!(
        validate_tx_execution_input(&value),
        Err(AbiError::InvalidField("grant rights"))
    );
}

#[test]
fn changing_one_host_handle_only_rewrites_that_field() {
    let original = encode_tx_execution_input(&tx_fixture()).unwrap();
    let header =
        TxExecutionInputHeaderV1::decode_fixed(&original[..TX_EXECUTION_INPUT_HEADER_V1_SIZE])
            .unwrap();

    let mut changed = tx_fixture();
    changed.object_imports[0].host_object_handle = 99;
    let updated = encode_tx_execution_input(&changed).unwrap();
    assert_eq!(original.len(), updated.len());
    let differing: Vec<usize> = original
        .iter()
        .zip(updated.iter())
        .enumerate()
        .filter(|(_, (left, right))| left != right)
        .map(|(index, _)| index)
        .collect();
    let field = header.object_imports_offset as usize;
    assert!(!differing.is_empty());
    assert!(
        differing
            .iter()
            .all(|index| (field..field + 4).contains(index)),
        "only host_object_handle bytes may change, got {differing:?}"
    );

    let mut page = tx_fixture();
    page.object_imports[0].page_span_handle = 0x1122_3344;
    let updated = encode_tx_execution_input(&page).unwrap();
    let differing: Vec<usize> = original
        .iter()
        .zip(updated.iter())
        .enumerate()
        .filter(|(_, (left, right))| left != right)
        .map(|(index, _)| index)
        .collect();
    assert!(!differing.is_empty());
    assert!(
        differing
            .iter()
            .all(|index| (field + 4..field + 8).contains(index)),
        "only page_span_handle bytes may change, got {differing:?}"
    );
}
