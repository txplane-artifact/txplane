//! T5 chain security semantics cover native ownership, stable state slots and atomic commit.

use txplane_chain::{
    ErrorCode,
    abi::{
        AccessMode, Artifact, ArtifactFormat, ArtifactKind, BoundStateSlot, ContractManifest,
        EntryAbi, EntryAbiAccessPlan, Environment, ExecutionPackage, ExecutionProfile,
        FeeSettlement, FeeTerms, LedgerObject, LedgerOperation, ObjectImport, ObjectMaterial,
        ObjectPolicyBinding, ObjectSnapshot, ObjectSource, ObjectTransferPolicy, ObjectType,
        OwnerIdentity, OwnerKind, OwnershipMaterial, OwnershipRecipient, PolicySetEntry,
        TraceLevel, WriteEpochMaterial,
    },
    chain::ledger::{GasObject, MemoryLedger},
};

const CONTRACT_ID: u64 = 10;
const OBJECT_TYPE_ID: u32 = 7;
const LAYOUT_REF: u32 = 9;

fn transfer_type() -> ObjectType {
    ObjectType {
        id: OBJECT_TYPE_ID,
        layout_ref: LAYOUT_REF,
        max_logical_length: 64,
        transfer_policy: ObjectTransferPolicy {
            transferable: true,
            allowed_recipient_kinds: vec![
                OwnerKind::Account,
                OwnerKind::Contract,
                OwnerKind::Object,
                OwnerKind::Address,
            ],
            allowed_recipient_object_types: vec![OBJECT_TYPE_ID],
            policy_id: None,
        },
    }
}

fn manifest(entry_abi: EntryAbi) -> ContractManifest {
    ContractManifest {
        event_types: Vec::new(),
        contract_artifact_id: CONTRACT_ID,
        entry_abi,
        dependencies: Vec::new(),
        entry_hooks: Vec::new(),
        effect_bindings: Vec::new(),
        bound_state_slots: vec![BoundStateSlot {
            bound_state_key: 1,
            object_type_id: OBJECT_TYPE_ID,
            access_mode: AccessMode::Write,
        }],
        bound_objects: Vec::new(),
        creatable_object_types: vec![OBJECT_TYPE_ID],
        prelink_entry_signatures: Vec::new(),
        call_imports: Vec::new(),
    }
}

fn setup() -> (MemoryLedger, Artifact, ContractManifest, ExecutionProfile) {
    let mut ledger = MemoryLedger::new();
    ledger
        .register_object_type(transfer_type())
        .expect("register object type");
    let artifact = Artifact::new(
        CONTRACT_ID,
        ArtifactKind::UserContract,
        ArtifactFormat::FakeBytesV1,
        b"contract".to_vec(),
    );
    ledger
        .register_artifact(artifact.clone())
        .expect("register contract");
    let manifest = manifest(EntryAbi::default());
    ledger
        .register_contract_manifest(manifest.clone())
        .expect("register manifest");
    let profile = ExecutionProfile {
        id: 1,
        ..ExecutionProfile::default()
    };
    ledger
        .register_profile(profile.clone())
        .expect("register profile");
    ledger
        .activate_profile(profile.id)
        .expect("activate profile");
    (ledger, artifact, manifest, profile)
}

fn object_import(object: &LedgerObject) -> ObjectImport {
    ObjectImport {
        host_object_handle: u32::try_from(object.id).expect("test object id fits") + 1,
        ledger_object_id: object.id,
        input_version: object.version,
        page_span_handle: 1,
        object_type_id: object.object_type_id,
        object_layout_ref: LAYOUT_REF,
        logical_length: u32::try_from(object.data.len()).expect("test object length fits"),
    }
}

fn package(
    artifact: &Artifact,
    manifest: &ContractManifest,
    profile: &ExecutionProfile,
    objects: &[LedgerObject],
) -> ExecutionPackage {
    ExecutionPackage {
        transaction_id: 1,
        caller: 42,
        abi_suite_id: txplane_abi::suite::stable_v1::SUITE_ID,
        kernel_config: None,
        profile: profile.clone(),
        kernel_artifact: None,
        entry_artifact: artifact.clone(),
        referenced_artifacts: Vec::new(),
        domain_load_plans: Vec::new(),
        contract_manifests: vec![manifest.clone()],
        object_inputs: objects
            .iter()
            .map(|object| ObjectSnapshot {
                id: object.id,
                version: object.version,
                owner: object.owner,
                data: object.data.clone().into(),
                access_mode: AccessMode::WriteDelete,
            })
            .collect(),
        contract_imports: Vec::new(),
        call_binding_imports: Vec::new(),
        entry_runtime_records: Vec::new(),
        entry_metadata: Vec::new(),
        object_imports: objects.iter().map(object_import).collect(),
        bound_state_access: Vec::new(),
        root_argument_access: Vec::new(),
        environment: Environment::default(),
        gas_payment: None,
        arguments: Vec::new(),
        resource_limit: 1_000,
    }
}

fn ownership(recipient: OwnershipRecipient, bound_state_key: u32) -> OwnershipMaterial {
    OwnershipMaterial {
        source_grant_id: 1,
        source_frame_id: 0,
        source_contract_handle: Some(0),
        source_grant_status: Some(txplane_abi::suite::stable_v1::ledger::GRANT_STATUS_CONSUMED),
        bound_state_key,
        recipient,
    }
}

#[test]
fn host_wire_projection_rejects_unknown_rights_in_both_root_sources() {
    use txplane_chain::{
        abi::{BoundStateAccess, ObjectRights, RootArgumentAccess},
        ledger_abi::TxExecutionInputV1,
    };
    let (_, artifact, manifest, profile) = setup();
    let mut p = package(&artifact, &manifest, &profile, &[]);
    p.root_argument_access.push(RootArgumentAccess {
        object_import_ref: 0,
        value_path_id: 0,
        rights: ObjectRights(0x80000001),
    });
    assert!(
        format!("{:?}", TxExecutionInputV1::try_from(&p).unwrap_err())
            .contains("non-canonical host object rights")
    );
    p.root_argument_access.clear();
    p.bound_state_access.push(BoundStateAccess {
        object_import_ref: 0,
        contract_handle: 0,
        bound_state_key: 1,
        rights: ObjectRights(0x80000001),
    });
    assert!(
        format!("{:?}", TxExecutionInputV1::try_from(&p).unwrap_err())
            .contains("non-canonical host object rights")
    );
    p.bound_state_access[0].rights = ObjectRights(7);
    // Chain DELETE is legal host authority, deliberately omitted from PTE bits.
    let encoded = TxExecutionInputV1::try_from(&p).unwrap();
    assert_eq!(encoded.bound_state_access[0].rights, 3);
}

fn create(local_id: u32, bytes: &[u8], bound_state_key: u32) -> ObjectMaterial {
    ObjectMaterial {
        object_id: local_id,
        operation: LedgerOperation::Create,
        object_type_id: Some(OBJECT_TYPE_ID),
        logical_length: u32::try_from(bytes.len()).expect("test object length fits"),
        data: bytes.to_vec(),
        ownership: Some(OwnershipMaterial {
            source_grant_status: Some(txplane_abi::suite::stable_v1::ledger::GRANT_STATUS_ACTIVE),
            ..ownership(OwnershipRecipient::Contract(0), bound_state_key)
        }),
        write_epochs: Vec::new(),
    }
}

#[test]
fn create_transfer_and_forward_object_recipient_update_all_native_state() {
    let (mut ledger, artifact, manifest, profile) = setup();
    ledger
        .put_genesis_object(LedgerObject {
            id: 10,
            version: 0,
            owner: OwnerIdentity::Account(42),
            object_type_id: OBJECT_TYPE_ID,
            data: b"seed".to_vec(),
        })
        .expect("put seed object");

    let seed = ledger.object(10).expect("seed").clone();
    let first_package = package(&artifact, &manifest, &profile, &[seed]);
    let outcome = ledger
        .commit_execution_materials(&first_package, &[create(1, b"state", 1)], None)
        .expect("create bound state");
    let state_id = outcome.created_objects[0];
    assert_eq!(ledger.object(state_id).expect("created").data, b"state");
    assert_eq!(
        ledger.object(state_id).expect("created").owner,
        OwnerIdentity::Contract(CONTRACT_ID)
    );
    assert_eq!(ledger.bound_state_binding(CONTRACT_ID, 1), Some(state_id));

    let state = ledger.object(state_id).expect("state").clone();
    let transfer_package = package(&artifact, &manifest, &profile, &[state]);
    let transfer = ObjectMaterial {
        object_id: 0,
        operation: LedgerOperation::Update,
        object_type_id: None,
        logical_length: 7,
        data: b"updated".to_vec(),
        ownership: Some(ownership(
            OwnershipRecipient::Encoded(99_u64.to_le_bytes().to_vec()),
            0,
        )),
        write_epochs: vec![WriteEpochMaterial {
            grant_id: 2,
            source_frame_id: 0,
        }],
    };
    ledger
        .commit_execution_materials(&transfer_package, &[transfer], None)
        .expect("transfer to account");
    assert_eq!(
        ledger.object(state_id).expect("transferred").owner,
        OwnerIdentity::Account(99)
    );
    assert_eq!(ledger.bound_state_binding(CONTRACT_ID, 1), None);

    let source = ledger.object(state_id).expect("source").clone();
    let forward_package = package(&artifact, &manifest, &profile, &[source]);
    let materials = vec![
        ObjectMaterial {
            object_id: 0,
            operation: LedgerOperation::Update,
            object_type_id: None,
            logical_length: 5,
            data: b"moved".to_vec(),
            ownership: Some(ownership(OwnershipRecipient::Object(2), 0)),
            write_epochs: vec![WriteEpochMaterial {
                grant_id: 2,
                source_frame_id: 0,
            }],
        },
        create(1, b"first", 0),
        create(2, b"target", 0),
    ];
    let outcome = ledger
        .commit_execution_materials(&forward_package, &materials, None)
        .expect("transfer to a later-created object");
    let target_id = outcome.created_objects[1];
    assert_eq!(
        ledger
            .object(state_id)
            .expect("source after transfer")
            .owner,
        OwnerIdentity::Object(target_id)
    );
}

#[test]
fn suite4_address_recipient_becomes_the_persistent_owner() {
    let (mut ledger, artifact, manifest, profile) = setup();
    let mut execution = package(&artifact, &manifest, &profile, &[]);
    execution.abi_suite_id = txplane_abi::suite::stable_v1::SUITE_ID;
    let address = txplane_chain::abi::account_address_v1(99);
    let mut material = create(0, b"address-owned", 0);
    material.ownership.as_mut().unwrap().recipient = OwnershipRecipient::Encoded(address.to_vec());

    let outcome = ledger
        .commit_execution_materials(&execution, &[material], None)
        .expect("address ownership must commit");
    assert_eq!(
        ledger.object(outcome.created_objects[0]).unwrap().owner,
        OwnerIdentity::Address(address)
    );
}

#[test]
fn host_context_rejects_read_only_update_and_write_only_delete() {
    let (mut ledger, artifact, manifest, profile) = setup();
    ledger
        .put_genesis_object(LedgerObject {
            id: 50,
            version: 0,
            owner: OwnerIdentity::Account(42),
            object_type_id: OBJECT_TYPE_ID,
            data: b"before".to_vec(),
        })
        .unwrap();
    let object = ledger.object(50).unwrap().clone();

    let mut read_only = package(
        &artifact,
        &manifest,
        &profile,
        core::slice::from_ref(&object),
    );
    read_only.object_inputs[0].access_mode = AccessMode::Read;
    let update = ObjectMaterial {
        object_id: 0,
        operation: LedgerOperation::Update,
        object_type_id: None,
        logical_length: 5,
        data: b"after".to_vec(),
        ownership: None,
        write_epochs: vec![WriteEpochMaterial {
            grant_id: 7,
            source_frame_id: 0,
        }],
    };
    let error = ledger
        .commit_execution_materials(&read_only, &[update], None)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidEffect);
    assert_eq!(ledger.object(50).unwrap().data, b"before");

    let mut write_only = package(&artifact, &manifest, &profile, &[object]);
    write_only.object_inputs[0].access_mode = AccessMode::Write;
    let delete = ObjectMaterial {
        object_id: 0,
        operation: LedgerOperation::Delete,
        object_type_id: None,
        logical_length: 0,
        data: Vec::new(),
        ownership: None,
        write_epochs: Vec::new(),
    };
    let error = ledger
        .commit_execution_materials(&write_only, &[delete], None)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidEffect);
    assert_eq!(ledger.object(50).unwrap().data, b"before");
}

#[test]
fn transfer_cannot_leave_an_owner_reference_to_an_object_deleted_in_the_same_commit() {
    let (mut ledger, artifact, manifest, profile) = setup();
    for id in [70, 80] {
        ledger
            .put_genesis_object(LedgerObject {
                id,
                version: 0,
                owner: OwnerIdentity::Account(42),
                object_type_id: OBJECT_TYPE_ID,
                data: vec![id as u8],
            })
            .unwrap();
    }
    let source = ledger.object(70).unwrap().clone();
    let recipient = ledger.object(80).unwrap().clone();
    let execution = package(&artifact, &manifest, &profile, &[source, recipient]);
    let before = ledger.snapshot();
    let materials = [
        ObjectMaterial {
            object_id: 0,
            operation: LedgerOperation::Update,
            object_type_id: None,
            logical_length: 1,
            data: vec![70],
            ownership: Some(ownership(OwnershipRecipient::Object(1), 0)),
            write_epochs: Vec::new(),
        },
        ObjectMaterial {
            object_id: 1,
            operation: LedgerOperation::Delete,
            object_type_id: None,
            logical_length: 0,
            data: Vec::new(),
            ownership: None,
            write_epochs: Vec::new(),
        },
    ];

    let error = ledger
        .commit_execution_materials(&execution, &materials, None)
        .expect_err("recipient deletion must reject the whole commit");

    assert_eq!(error.code, ErrorCode::InvalidEffect);
    assert_eq!(ledger.snapshot(), before);
}

#[test]
fn occupied_slot_failure_rolls_back_object_ids_bindings_and_fee() {
    let (mut ledger, artifact, manifest, profile) = setup();
    let empty_package = package(&artifact, &manifest, &profile, &[]);
    let occupied_id = ledger
        .commit_execution_materials(&empty_package, &[create(0, b"occupied", 1)], None)
        .expect("occupy slot")
        .created_objects[0];
    assert_eq!(
        ledger.bound_state_binding(CONTRACT_ID, 1),
        Some(occupied_id)
    );

    ledger
        .register_fee_terms(FeeTerms {
            id: 1,
            gas_price: 1,
            fee_asset: 1,
        })
        .expect("fee terms");
    ledger
        .put_gas_object(GasObject {
            id: 900,
            version: 0,
            owner: 42,
            balance: 100,
            object_type_id: 0,
        })
        .expect("gas object");
    ledger.lock_gas_object(900, 42, 10, 1, 0).expect("lock gas");
    let before = ledger.snapshot();
    let error = ledger
        .commit_execution_materials(
            &empty_package,
            &[create(0, b"conflict", 1)],
            Some(&FeeSettlement {
                gas_object_id: 900,
                gas_used: 3,
                fee_amount: 3,
            }),
        )
        .expect_err("occupied slot must fail");
    assert_eq!(error.code, ErrorCode::InvalidEffect);
    assert_eq!(ledger.snapshot(), before);

    ledger.unlock_gas_object(900);
    let next_id = ledger
        .commit_execution_materials(&empty_package, &[create(0, b"next", 0)], None)
        .expect("id reservation was rolled back")
        .created_objects[0];
    assert_eq!(next_id, occupied_id + 1);
}

#[test]
fn profile_rejects_insufficient_trace_and_unadmitted_entry_policy() {
    let mut ledger = MemoryLedger::new();
    let error = ledger
        .register_profile(ExecutionProfile {
            id: 1,
            policy_set: vec![PolicySetEntry {
                policy_id: 1,
                artifact_id: None,
                abi_version: 1,
                entry_offset: 0,
                stack_budget: 0,
                trace_requirement: TraceLevel::Lineage,
            }],
            trace_level: TraceLevel::Effect,
            ..ExecutionProfile::default()
        })
        .expect_err("trace level is too low");
    assert_eq!(error.code, ErrorCode::InvalidTransaction);

    ledger
        .register_object_type(transfer_type())
        .expect("object type");
    ledger
        .register_artifact(Artifact::new(
            CONTRACT_ID,
            ArtifactKind::UserContract,
            ArtifactFormat::FakeBytesV1,
            b"contract".to_vec(),
        ))
        .expect("contract");
    let entry_abi = EntryAbi {
        access_plan: EntryAbiAccessPlan {
            argument_object_paths: vec![0],
            return_object_paths: Vec::new(),
            object_bindings: vec![ObjectPolicyBinding {
                policy_id: 1,
                source: ObjectSource::SenderProvided,
                bound_state_key: 0,
                layout_constraint_ref: LAYOUT_REF,
            }],
        },
        ..EntryAbi::default()
    };
    ledger
        .register_contract_manifest(manifest(entry_abi))
        .expect("manifest can be stored before profile activation");
    ledger
        .register_profile(ExecutionProfile {
            id: 2,
            ..ExecutionProfile::default()
        })
        .expect("profile");
    let error = ledger
        .activate_profile(2)
        .expect_err("entry policy is not admitted");
    assert_eq!(error.code, ErrorCode::InvalidAbi);
}
