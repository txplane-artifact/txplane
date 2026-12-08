use txplane_chain::{
    abi::{
        EffectAuthority, EventMaterial, FailureKind, FailureMaterial, FeeSettlement, FeeTerms,
        LedgerObject, LedgerOperation, NativeUnit, ObjectImport, ObjectMaterial, ObjectType,
        OwnerIdentity, OwnershipMaterial, OwnershipRecipient, ReceiptStatus, ResourceUsage,
        TransactionReceipt, decode_receipt, encode_receipt,
    },
    chain::ledger::{GasObject, MemoryLedger},
    error::ErrorCode,
};

fn import(handle: u32, object: &LedgerObject) -> ObjectImport {
    ObjectImport {
        host_object_handle: handle,
        ledger_object_id: object.id,
        input_version: object.version,
        page_span_handle: handle + 1,
        object_type_id: object.object_type_id,
        object_layout_ref: 9,
        logical_length: u32::try_from(object.data.len()).expect("fixture length"),
    }
}

fn material(object_id: u32, operation: LedgerOperation, data: &[u8]) -> ObjectMaterial {
    ObjectMaterial {
        object_id,
        operation,
        object_type_id: None,
        logical_length: u32::try_from(data.len()).expect("fixture length"),
        data: data.to_vec(),
        ownership: None,
        write_epochs: Vec::new(),
    }
}

#[test]
fn create_update_delete_and_fee_commit_atomically() {
    let mut ledger = MemoryLedger::new();
    ledger
        .register_object_type(ObjectType {
            id: 7,
            layout_ref: 9,
            max_logical_length: 32,
            transfer_policy: Default::default(),
        })
        .expect("object type");
    ledger
        .register_fee_terms(FeeTerms {
            id: 3,
            gas_price: 2,
            fee_asset: 1,
        })
        .expect("fee terms");
    ledger
        .put_gas_object(GasObject {
            id: 90,
            version: 0,
            owner: 42,
            balance: 1_000,
            object_type_id: 0,
        })
        .expect("gas object");

    let update = LedgerObject {
        id: 10,
        version: 4,
        owner: OwnerIdentity::Account(42),
        object_type_id: 7,
        data: b"before".to_vec(),
    };
    let delete = LedgerObject {
        id: 11,
        version: 2,
        owner: OwnerIdentity::Account(42),
        object_type_id: 7,
        data: b"remove".to_vec(),
    };
    ledger
        .put_genesis_object(update.clone())
        .expect("update input");
    ledger
        .put_genesis_object(delete.clone())
        .expect("delete input");

    let payment = ledger
        .lock_gas_object(90, 42, 100, 3, 0)
        .expect("lock payment");
    let fee = ledger
        .fee_settlement(payment.gas_object_id, payment.fee_terms_handle, 20)
        .expect("fee");
    let imports = vec![import(0, &update), import(1, &delete)];
    let mut create = material(2, LedgerOperation::Create, b"new");
    create.object_type_id = Some(7);
    create.ownership = Some(OwnershipMaterial {
        source_grant_id: 1,
        source_frame_id: 1,
        source_contract_handle: None,
        source_grant_status: None,
        bound_state_key: 0,
        recipient: OwnershipRecipient::Encoded(42_u64.to_le_bytes().to_vec()),
    });

    let outcome = ledger
        .commit_materials(
            &imports,
            &[
                material(0, LedgerOperation::Update, b"after"),
                material(1, LedgerOperation::Delete, b""),
                create,
            ],
            Some(&fee),
        )
        .expect("atomic commit");

    assert_eq!(ledger.object(10).expect("updated").data, b"after");
    assert_eq!(ledger.object(10).expect("updated").version, 5);
    assert_eq!(
        ledger.object(11).expect_err("deleted").code,
        ErrorCode::ObjectNotFound
    );
    assert_eq!(outcome.created_objects, vec![12]);
    assert_eq!(ledger.object(12).expect("created").data, b"new");
    assert_eq!(ledger.gas_object(90).expect("gas").balance, 960);
}

#[test]
fn failed_material_validation_changes_neither_state_nor_fee() {
    let mut ledger = MemoryLedger::new();
    ledger
        .register_fee_terms(FeeTerms {
            id: 1,
            gas_price: 1,
            fee_asset: 1,
        })
        .expect("fee terms");
    ledger
        .put_gas_object(GasObject {
            id: 90,
            version: 0,
            owner: 7,
            balance: 100,
            object_type_id: 0,
        })
        .expect("gas object");
    let object = LedgerObject {
        id: 3,
        version: 1,
        owner: OwnerIdentity::Account(7),
        object_type_id: 0,
        data: b"stable".to_vec(),
    };
    ledger
        .put_genesis_object(object.clone())
        .expect("ledger object");
    ledger
        .lock_gas_object(90, 7, 50, 1, 0)
        .expect("lock payment");
    let fee = ledger.fee_settlement(90, 1, 10).expect("fee");
    let mut stale = import(0, &object);
    stale.input_version = 0;

    assert_eq!(
        ledger
            .commit_materials(
                &[stale],
                &[material(0, LedgerOperation::Update, b"changed")],
                Some(&fee),
            )
            .expect_err("stale input")
            .code,
        ErrorCode::ObjectVersionMismatch
    );
    assert_eq!(ledger.object(3).expect("unchanged").data, b"stable");
    assert_eq!(ledger.gas_object(90).expect("unsettled").balance, 100);
}

#[test]
fn gas_objects_are_not_ordinary_ledger_objects() {
    let mut ledger = MemoryLedger::new();
    ledger
        .put_gas_object(GasObject {
            id: 5,
            version: 0,
            owner: 1,
            balance: 10,
            object_type_id: 0,
        })
        .expect("gas object");
    assert_eq!(
        ledger.object(5).expect_err("not importable").code,
        ErrorCode::ObjectNotFound
    );
}

#[test]
fn structured_failure_fee_and_events_survive_receipt_codec() {
    let receipt = TransactionReceipt {
        transaction_id: 8,
        status: ReceiptStatus::Rejected(ErrorCode::InvalidEffect),
        effect_authority: EffectAuthority::TxPlaneGuestSealed,
        changed_objects: Vec::new(),
        created_objects: vec![12],
        deleted_objects: vec![4],
        events: Vec::new(),
        event_materials: vec![EventMaterial {
            emitter_artifact_id: None,
            source_frame_id: 2,
            emitter_contract_handle: 1,
            event_type: 9,
            topics: b"topic".to_vec(),
            payload: b"payload".to_vec(),
        }],
        failure: Some(FailureMaterial {
            kind: FailureKind::UserPanic,
            error_code: 77,
            source_frame_id: 2,
            source_contract_handle: 1,
            message: b"abort".to_vec(),
        }),
        fee_settlement: Some(FeeSettlement {
            gas_object_id: 90,
            gas_used: 4,
            fee_amount: 8,
        }),
        resource_usage: ResourceUsage {
            native_unit: NativeUnit::RiscvInstruction,
            gas_consumed: 4,
            ..ResourceUsage::default()
        },
        trace: Vec::new(),
    };
    let bytes = encode_receipt(&receipt).expect("encode");
    assert_eq!(decode_receipt(&bytes).expect("decode"), receipt);
}

#[test]
fn gas_lock_checks_version_and_type_and_survives_snapshot() {
    let mut ledger = MemoryLedger::new();
    ledger
        .register_fee_terms(FeeTerms {
            id: 1,
            gas_price: 1,
            fee_asset: 1,
        })
        .expect("fee terms");
    ledger
        .put_gas_object(GasObject {
            id: 90,
            version: 3,
            owner: 7,
            balance: 100,
            object_type_id: 9,
        })
        .expect("gas object");
    assert_eq!(
        ledger
            .lock_gas_object(90, 7, 10, 1, 0)
            .expect_err("stale version")
            .code,
        ErrorCode::ObjectVersionMismatch
    );
    assert_eq!(
        ledger
            .lock_gas_object(90, 7, 10, 1, 3)
            .expect_err("unknown type")
            .code,
        ErrorCode::InvalidTransaction
    );
    ledger
        .register_object_type(ObjectType {
            id: 9,
            layout_ref: 1,
            max_logical_length: 8,
            transfer_policy: Default::default(),
        })
        .expect("object type");
    ledger
        .lock_gas_object(90, 7, 10, 1, 3)
        .expect("lock after type registration");
    let snapshot = ledger.snapshot();
    ledger.unlock_gas_object(90);
    ledger.restore(&snapshot);
    assert_eq!(
        ledger
            .lock_gas_object(90, 7, 10, 1, 3)
            .expect_err("lock restored")
            .code,
        ErrorCode::ProfileBusy
    );
}

#[test]
fn conflict_retry_after_restore_does_not_double_charge() {
    let mut ledger = MemoryLedger::new();
    ledger
        .register_fee_terms(FeeTerms {
            id: 1,
            gas_price: 2,
            fee_asset: 1,
        })
        .expect("fee terms");
    ledger
        .put_gas_object(GasObject {
            id: 90,
            version: 0,
            owner: 7,
            balance: 100,
            object_type_id: 0,
        })
        .expect("gas object");
    let snapshot = ledger.snapshot();
    ledger.lock_gas_object(90, 7, 10, 1, 0).expect("lock");
    let fee = ledger.fee_settlement(90, 1, 10).expect("fee");
    ledger
        .commit_materials(&[], &[], Some(&fee))
        .expect("first charge");
    assert_eq!(ledger.gas_object(90).expect("charged").balance, 80);
    ledger.restore(&snapshot);
    assert_eq!(ledger.gas_object(90).expect("restored").balance, 100);
    ledger.lock_gas_object(90, 7, 10, 1, 0).expect("retry lock");
    let fee = ledger.fee_settlement(90, 1, 10).expect("retry fee");
    ledger
        .commit_materials(&[], &[], Some(&fee))
        .expect("retry charge");
    assert_eq!(ledger.gas_object(90).expect("retried").balance, 80);
    assert_eq!(ledger.gas_object(90).expect("retried").version, 1);
}

#[test]
fn empty_create_type_set_is_zero_and_registered_types_are_interned() {
    let mut ledger = MemoryLedger::new();
    assert_eq!(ledger.intern_create_type_set(&[]).expect("empty"), 0);
    ledger
        .register_object_type(ObjectType {
            id: 7,
            layout_ref: 9,
            max_logical_length: 32,
            transfer_policy: Default::default(),
        })
        .expect("object type");
    let first = ledger.intern_create_type_set(&[7]).expect("intern");
    assert_ne!(first, 0);
    assert_eq!(ledger.intern_create_type_set(&[7]).expect("reuse"), first);
}
