use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use txplane_chain::{
    RunnerConfig, TransactionRunner,
    abi::{
        AccessMode, ArgumentLayout, Artifact, ArtifactFormat, ArtifactKind, BoundObject,
        ContractManifest, EffectAuthority, EntryAbi, ExecutionPackage, ExecutionProfile,
        ExecutionResult, ExecutionTarget, HcallRequest, HcallResponse, LedgerObject, NativeUnit,
        ReceiptStatus, ResourceUsage, SealedEffectSet, SealedWrite, VmKind, VmStatus,
        decode_artifact, decode_contract_manifest, decode_execution_package,
        decode_execution_profile, decode_execution_result, decode_hcall_response,
        decode_ledger_object, decode_receipt, decode_transaction, encode_artifact,
        encode_contract_manifest, encode_execution_profile, encode_execution_result,
        encode_hcall_request, encode_ledger_object, encode_receipt,
    },
    error::{ChainError, ErrorCode},
    ledger_abi::{TxExecutionInputV1, decode_tx_execution_input, encode_tx_execution_input},
    sdk::TransactionBuilder,
    vm::{HostBackend, VmFactory, VmInstance, VmRouter},
};

#[derive(Clone)]
enum Script {
    Write { object_id: u64, data: Vec<u8> },
    Fail(ErrorCode),
    SuccessWithoutSeal,
    Noop,
    PanicExecute,
    CleanupError,
    CleanupPanic,
    WrongAuthority,
}

#[derive(Clone, Default)]
struct Lifecycle {
    created: Arc<AtomicUsize>,
    cleaned: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
    profiles: Arc<Mutex<Vec<u64>>>,
    packages: Arc<Mutex<Vec<ExecutionPackage>>>,
}

struct TestFactory {
    scripts: VecDeque<Script>,
    lifecycle: Lifecycle,
}

impl TestFactory {
    fn new(scripts: impl IntoIterator<Item = Script>) -> (Self, Lifecycle) {
        let lifecycle = Lifecycle::default();
        (
            Self {
                scripts: scripts.into_iter().collect(),
                lifecycle: lifecycle.clone(),
            },
            lifecycle,
        )
    }
}

impl VmFactory for TestFactory {
    fn create(&mut self, _package: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError> {
        self.lifecycle.created.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(TestVm {
            script: self.scripts.pop_front().unwrap_or(Script::Noop),
            lifecycle: self.lifecycle.clone(),
        }))
    }
}

struct TestVm {
    script: Script,
    lifecycle: Lifecycle,
}

impl VmInstance for TestVm {
    fn execute(
        &mut self,
        encoded_package: &[u8],
        host: &mut dyn HostBackend,
    ) -> Result<Vec<u8>, ChainError> {
        if matches!(self.script, Script::PanicExecute) {
            panic!("injected VM panic");
        }
        let package = decode_execution_package(encoded_package)?;
        self.lifecycle
            .profiles
            .lock()
            .expect("profile recorder lock")
            .push(package.profile.id);
        self.lifecycle
            .packages
            .lock()
            .expect("package recorder lock")
            .push(package.clone());

        if matches!(self.script, Script::WrongAuthority) {
            return encoded_result_with_authority(
                &package,
                VmStatus::Success,
                false,
                EffectAuthority::HostCollected,
            );
        }
        let (status, effects_submitted) = match &self.script {
            Script::Write { object_id, data } => {
                let object = match dispatch(
                    host,
                    &HcallRequest::GetObject {
                        object_id: *object_id,
                        expected_version: package.object_inputs[0].version,
                    },
                )? {
                    HcallResponse::Object(object) => object,
                    HcallResponse::Error(code) => {
                        return encoded_result(&package, VmStatus::Failed(code), false);
                    }
                    _ => panic!("unexpected object response"),
                };
                match dispatch(
                    host,
                    &HcallRequest::SubmitEffects {
                        effects: SealedEffectSet {
                            transaction_id: package.transaction_id,
                            writes: vec![SealedWrite {
                                object_id: *object_id,
                                expected_version: object.version,
                                data: data.clone(),
                            }],
                        },
                    },
                )? {
                    HcallResponse::EffectsSubmitted => (VmStatus::Success, true),
                    HcallResponse::Error(code) => (VmStatus::Failed(code), false),
                    _ => panic!("unexpected effect response"),
                }
            }
            Script::Fail(code) => (VmStatus::Failed(*code), false),
            Script::SuccessWithoutSeal => (VmStatus::Success, false),
            Script::Noop | Script::CleanupError | Script::CleanupPanic => {
                let response = dispatch(
                    host,
                    &HcallRequest::SubmitEffects {
                        effects: SealedEffectSet {
                            transaction_id: package.transaction_id,
                            writes: Vec::new(),
                        },
                    },
                )?;
                assert_eq!(response, HcallResponse::EffectsSubmitted);
                (VmStatus::Success, true)
            }
            Script::PanicExecute | Script::WrongAuthority => unreachable!(),
        };
        encoded_result(&package, status, effects_submitted)
    }

    fn cleanup(&mut self) -> Result<(), ChainError> {
        self.lifecycle.cleaned.fetch_add(1, Ordering::SeqCst);
        match self.script {
            Script::CleanupError => Err(ChainError::new(
                ErrorCode::VmCleanupFailed,
                "injected cleanup error",
            )),
            Script::CleanupPanic => panic!("injected cleanup panic"),
            _ => Ok(()),
        }
    }
}

impl Drop for TestVm {
    fn drop(&mut self) {
        self.lifecycle.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

fn dispatch(
    host: &mut dyn HostBackend,
    request: &HcallRequest,
) -> Result<HcallResponse, ChainError> {
    let encoded = encode_hcall_request(request)?;
    decode_hcall_response(&host.dispatch(&encoded)?)
}

fn encoded_result(
    package: &ExecutionPackage,
    status: VmStatus,
    effects_submitted: bool,
) -> Result<Vec<u8>, ChainError> {
    encoded_result_with_authority(
        package,
        status,
        effects_submitted,
        package.profile.target.effect_authority,
    )
}

fn encoded_result_with_authority(
    package: &ExecutionPackage,
    status: VmStatus,
    effects_submitted: bool,
    effect_authority: EffectAuthority,
) -> Result<Vec<u8>, ChainError> {
    encode_execution_result(&ExecutionResult {
        transaction_id: package.transaction_id,
        status,
        effect_authority,
        effects_submitted,
        returned: Vec::new(),
        events: Vec::new(),
        object_materials: Vec::new(),
        event_materials: Vec::new(),
        failure: None,
        root_object_projections: Vec::new(),
        resource_usage: ResourceUsage {
            native_unit: NativeUnit::FakeStep,
            native_instructions: 10,
            gas_consumed: 10,
            kcalls: 1,
            hcalls: 1,
            copied_bytes: 0,
            cross_domain_calls: 0,
            peak_memory_bytes: 0,
        },
        trace: vec!["test-vm".to_owned()],
    })
}

fn profile(id: u64, kernel_artifact_id: u64) -> ExecutionProfile {
    ExecutionProfile {
        id,
        target: ExecutionTarget {
            vm_kind: VmKind::FakeTest,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::FakeTest,
        },

        kernel_artifact_id: Some(kernel_artifact_id),
        service_artifact_ids: Vec::new(),
        security_module_ids: Vec::new(),
        kcall_catalog: BTreeMap::new(),
        error_catalog: BTreeMap::new(),
        cost_schedule: BTreeMap::new(),
        ..ExecutionProfile::default()
    }
}

fn manifest(
    contract_artifact_id: u64,
    dependencies: Vec<u64>,
    bound_objects: Vec<BoundObject>,
    argument_layout: ArgumentLayout,
) -> ContractManifest {
    ContractManifest {
        contract_artifact_id,
        event_types: Vec::new(),
        entry_abi: EntryAbi {
            abi_version: 1,
            argument_layout,
            loader: txplane_chain::abi::EntryLoader::SingleElf,
            ..EntryAbi::default()
        },
        dependencies,
        entry_hooks: Vec::new(),
        effect_bindings: Vec::new(),
        bound_state_slots: Vec::new(),
        bound_objects,
        creatable_object_types: Vec::new(),
        prelink_entry_signatures: Vec::new(),
        call_imports: Vec::new(),
    }
}

fn suite4_entry_metadata(contract_handle: u32, entry_id: u32) -> Vec<u8> {
    use txplane_abi::suite::stable_v1::{
        entry_abi::{EntryAbiAccessPlanV1, EntryAbiRecordV1},
        hook::{ENTRY_VISIBILITY_PUBLIC, EntryMetadataBundleHeaderV1, EntryMetadataRecordV1},
    };

    let records_offset = EntryMetadataBundleHeaderV1::BYTE_LEN as u32;
    let abi_offset = records_offset + EntryMetadataRecordV1::BYTE_LEN as u32;
    let access_offset = abi_offset + EntryAbiRecordV1::BYTE_LEN;
    let total_size = access_offset + EntryAbiAccessPlanV1::BYTE_LEN;
    let abi = EntryAbiRecordV1 {
        contract_handle,
        entry_id,
        ..EntryAbiRecordV1::default()
    };
    let access = EntryAbiAccessPlanV1::derive(&abi).expect("access plan");
    let header = EntryMetadataBundleHeaderV1 {
        header_size: EntryMetadataBundleHeaderV1::BYTE_LEN as u32,
        total_size,
        entry_records_offset: records_offset,
        entry_record_count: 1,
        bindings_offset: 0,
        binding_count: 0,
        caller_handles_offset: 0,
        caller_handle_count: 0,
    };
    let record = EntryMetadataRecordV1 {
        entry_id,
        external_entry_offset: 4,
        visibility: ENTRY_VISIBILITY_PUBLIC,
        caller_first: 0,
        caller_count: 0,
        entry_abi_offset: abi_offset,
        entry_abi_length: EntryAbiRecordV1::BYTE_LEN,
        access_plan_offset: access_offset,
        access_plan_length: EntryAbiAccessPlanV1::BYTE_LEN,
        binding_first: 0,
        binding_count: 0,
        reserved: 0,
    };
    let mut bytes = vec![0; total_size as usize];
    bytes[..EntryMetadataBundleHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
    bytes[records_offset as usize..abi_offset as usize].copy_from_slice(&record.to_le_bytes());
    bytes[abi_offset as usize..access_offset as usize].copy_from_slice(&abi.to_le_bytes());
    bytes[access_offset as usize..].copy_from_slice(&access.to_le_bytes());
    bytes
}

fn runner(
    scripts: impl IntoIterator<Item = Script>,
) -> (TransactionRunner<TestFactory>, Lifecycle) {
    let (factory, lifecycle) = TestFactory::new(scripts);
    let mut runner = TransactionRunner::new(
        factory,
        RunnerConfig {
            max_resource_limit: 10_000,
            ..RunnerConfig::default()
        },
    )
    .expect("create runner");
    runner
        .register_artifact(Artifact::new(
            1,
            ArtifactKind::KernelImage,
            ArtifactFormat::FakeBytesV1,
            b"kernel".to_vec(),
        ))
        .expect("register kernel");
    runner
        .register_artifact(Artifact::new(
            2,
            ArtifactKind::UserContract,
            ArtifactFormat::FakeBytesV1,
            b"contract".to_vec(),
        ))
        .expect("register contract");
    runner
        .register_contract_manifest(manifest(
            2,
            Vec::new(),
            Vec::new(),
            ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 1024,
            },
        ))
        .expect("register manifest");
    runner
        .register_profile(profile(1, 1))
        .expect("register profile");
    runner.activate_profile(1).expect("activate profile");
    runner
        .put_genesis_object(LedgerObject {
            id: 7,
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(42),
            object_type_id: 0,
            data: b"initial".to_vec(),
        })
        .expect("put object");
    (runner, lifecycle)
}

fn transaction(id: u64, version: u64, access_mode: AccessMode) -> Vec<u8> {
    TransactionBuilder::new(id, 2)
        .caller(42)
        .object(7, version, access_mode)
        .resource_limit(1_000)
        .encode()
        .expect("encode transaction")
}

#[test]
fn executes_fifo_with_one_fresh_vm_per_transaction() {
    let (mut runner, lifecycle) = runner([
        Script::Write {
            object_id: 7,
            data: b"first".to_vec(),
        },
        Script::Write {
            object_id: 7,
            data: b"second".to_vec(),
        },
    ]);
    runner
        .submit_transaction(&transaction(10, 0, AccessMode::Write))
        .expect("submit first");
    runner
        .submit_transaction(&transaction(11, 1, AccessMode::Write))
        .expect("submit second");
    let receipts = runner.run_all();
    assert_eq!(receipts[0].transaction_id, 10);
    assert_eq!(receipts[1].transaction_id, 11);
    assert_eq!(runner.object(7).expect("object").version, 2);
    assert_eq!(runner.object(7).expect("object").data, b"second");
    assert_eq!(lifecycle.created.load(Ordering::SeqCst), 2);
    assert_eq!(lifecycle.cleaned.load(Ordering::SeqCst), 2);
    assert_eq!(lifecycle.dropped.load(Ordering::SeqCst), 2);
}

#[test]
fn failures_and_unsealed_effects_do_not_change_ledger() {
    for (script, expected) in [
        (
            Script::Fail(ErrorCode::VmExecutionFailed),
            ErrorCode::VmExecutionFailed,
        ),
        (Script::SuccessWithoutSeal, ErrorCode::UnsealedEffect),
    ] {
        let (mut runner, _) = runner([script]);
        runner
            .submit_transaction(&transaction(20, 0, AccessMode::Write))
            .expect("submit");
        let receipt = runner.run_next().expect("receipt");
        assert_eq!(receipt.status, ReceiptStatus::Rejected(expected));
        assert_eq!(runner.object(7).expect("object").version, 0);
    }
}

#[test]
fn host_rejects_write_to_read_only_object() {
    let (mut runner, _) = runner([Script::Write {
        object_id: 7,
        data: b"forbidden".to_vec(),
    }]);
    runner
        .submit_transaction(&transaction(40, 0, AccessMode::Read))
        .expect("submit");
    let receipt = runner.run_next().expect("receipt");
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidEffect)
    );
    assert_eq!(runner.object(7).expect("object").data, b"initial");
}

#[test]
fn caller_cannot_claim_an_object_owned_by_another_account_as_a_root_argument() {
    let (mut runner, lifecycle) = runner([Script::Noop]);
    let encoded = TransactionBuilder::new(41, 2)
        .caller(99)
        .object(7, 0, AccessMode::Read)
        .resource_limit(1_000)
        .encode()
        .expect("encode transaction");
    runner.submit_transaction(&encoded).expect("submit");
    let receipt = runner.run_next().expect("receipt");
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidTransaction)
    );
    assert_eq!(lifecycle.created.load(Ordering::SeqCst), 0);
    assert_eq!(runner.object(7).expect("object").version, 0);
}

#[test]
fn profile_is_frozen_when_transaction_starts() {
    let (mut runner, lifecycle) = runner([Script::Noop, Script::Noop]);
    runner
        .register_artifact(Artifact::new(
            3,
            ArtifactKind::KernelImage,
            ArtifactFormat::FakeBytesV1,
            b"kernel-v2".to_vec(),
        ))
        .expect("register kernel v2");
    runner
        .register_profile(profile(2, 3))
        .expect("register profile v2");
    runner
        .submit_transaction(&transaction(50, 0, AccessMode::Read))
        .expect("submit v1");
    runner.run_next().expect("v1 receipt");
    runner.activate_profile(2).expect("activate v2");
    runner
        .submit_transaction(&transaction(51, 0, AccessMode::Read))
        .expect("submit v2");
    runner.run_next().expect("v2 receipt");
    assert_eq!(*lifecycle.profiles.lock().expect("profiles"), vec![1, 2]);
}

#[test]
fn transaction_encoding_is_canonical_and_rejects_unknown_versions() {
    let encoded = transaction(60, 0, AccessMode::Read);
    assert_eq!(&encoded[4..6], &8_u16.to_be_bytes());
    assert_eq!(decode_transaction(&encoded).expect("decode").id, 60);
    let mut malformed = encoded.clone();
    malformed.push(0);
    assert_eq!(
        decode_transaction(&malformed)
            .expect_err("trailing byte")
            .code,
        ErrorCode::CodecError
    );

    for version in [9_u16, u16::MAX] {
        let mut unsupported = encoded.clone();
        unsupported[4..6].copy_from_slice(&version.to_be_bytes());
        assert_eq!(
            decode_transaction(&unsupported)
                .expect_err("unsupported transaction version")
                .code,
            ErrorCode::CodecError
        );
    }
}

#[test]
fn duplicate_transaction_id_is_rejected_at_submission() {
    let (mut runner, _) = runner([Script::Noop]);
    let encoded = transaction(70, 0, AccessMode::Read);
    runner.submit_transaction(&encoded).expect("first submit");
    assert_eq!(
        runner
            .submit_transaction(&encoded)
            .expect_err("duplicate transaction")
            .code,
        ErrorCode::DuplicateTransaction
    );
}

#[test]
fn manifest_dependency_closure_loads_all_user_contracts() {
    let (factory, lifecycle) = TestFactory::new([Script::Noop]);
    let mut runner = TransactionRunner::new(
        factory,
        RunnerConfig {
            max_resource_limit: 10_000,
            ..RunnerConfig::default()
        },
    )
    .expect("runner");
    for artifact in [
        Artifact::new(
            1,
            ArtifactKind::KernelImage,
            ArtifactFormat::FakeBytesV1,
            b"kernel".to_vec(),
        ),
        Artifact::new(
            2,
            ArtifactKind::UserContract,
            ArtifactFormat::FakeBytesV1,
            b"A".to_vec(),
        ),
        Artifact::new(
            3,
            ArtifactKind::UserContract,
            ArtifactFormat::FakeBytesV1,
            b"B".to_vec(),
        ),
    ] {
        runner.register_artifact(artifact).expect("artifact");
    }
    runner
        .register_contract_manifest(manifest(
            2,
            vec![3],
            Vec::new(),
            ArgumentLayout::FixedBytes { len: 0 },
        ))
        .expect("A manifest");
    runner
        .register_contract_manifest(manifest(
            3,
            vec![2],
            Vec::new(),
            ArgumentLayout::FixedBytes { len: 0 },
        ))
        .expect("B manifest");
    runner.register_profile(profile(1, 1)).expect("profile");
    runner.activate_profile(1).expect("activate");
    let encoded = TransactionBuilder::new(80, 2)
        .contract_dependency(3)
        .encode()
        .expect("transaction");
    runner.submit_transaction(&encoded).expect("submit");
    assert_eq!(
        runner.run_next().expect("receipt").status,
        ReceiptStatus::Committed
    );
    let packages = lifecycle.packages.lock().expect("packages");
    assert_eq!(
        packages[0]
            .contract_manifests
            .iter()
            .map(|item| item.contract_artifact_id)
            .collect::<Vec<_>>(),
        vec![2, 3]
    );
    assert!(
        packages[0]
            .referenced_artifacts
            .iter()
            .any(|item| item.id == 3)
    );
}

#[test]
fn bound_state_and_explicit_state_share_one_object_input_path() {
    let (mut runner, lifecycle) = runner([Script::Write {
        object_id: 7,
        data: b"bound".to_vec(),
    }]);
    let snapshot = runner.snapshot();
    runner.restore(&snapshot).expect("restore");
    // Replace the immutable setup with a fresh runner whose manifest binds object 7.
    let (factory, bound_lifecycle) = TestFactory::new([Script::Write {
        object_id: 7,
        data: b"bound".to_vec(),
    }]);
    let mut bound_runner = TransactionRunner::new(
        factory,
        RunnerConfig {
            max_resource_limit: 10_000,
            ..RunnerConfig::default()
        },
    )
    .expect("runner");
    bound_runner
        .register_artifact(Artifact::new(
            1,
            ArtifactKind::KernelImage,
            ArtifactFormat::FakeBytesV1,
            b"kernel".to_vec(),
        ))
        .expect("kernel");
    bound_runner
        .register_artifact(Artifact::new(
            2,
            ArtifactKind::UserContract,
            ArtifactFormat::FakeBytesV1,
            b"contract".to_vec(),
        ))
        .expect("contract");
    bound_runner
        .register_contract_manifest(manifest(
            2,
            Vec::new(),
            vec![BoundObject {
                object_id: 7,
                bound_state_key: 1,
                access_mode: AccessMode::Write,
            }],
            ArgumentLayout::FixedBytes { len: 0 },
        ))
        .expect("manifest");
    bound_runner
        .register_profile(profile(1, 1))
        .expect("profile");
    bound_runner.activate_profile(1).expect("activate");
    bound_runner
        .put_genesis_object(LedgerObject {
            id: 7,
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(42),
            object_type_id: 0,
            data: b"initial".to_vec(),
        })
        .expect("object");
    let encoded = TransactionBuilder::new(90, 2)
        .encode()
        .expect("transaction");
    bound_runner.submit_transaction(&encoded).expect("submit");
    assert_eq!(
        bound_runner.run_next().expect("receipt").status,
        ReceiptStatus::Committed
    );
    assert_eq!(bound_runner.object(7).expect("object").data, b"bound");
    let packages = bound_lifecycle.packages.lock().expect("packages");
    assert_eq!(packages[0].object_inputs.len(), 1);
    assert_eq!(packages[0].object_imports.len(), 1);
    assert_eq!(packages[0].bound_state_access.len(), 1);
    // The public ledger_abi facade intentionally represents Suite 4. Build an
    // explicit Suite 4 projection here instead of silently feeding it the
    // package's legacy Suite 1 metadata.
    let mut suite4_package = packages[0].clone();
    suite4_package.abi_suite_id = txplane_abi::suite::stable_v1::SUITE_ID;
    suite4_package.entry_metadata =
        suite4_entry_metadata(0, suite4_package.contract_manifests[0].entry_abi.entry_id);
    let ledger_input = TxExecutionInputV1::try_from(&suite4_package).expect("ledger input");
    let encoded_input = encode_tx_execution_input(&ledger_input).expect("ledger input encoding");
    assert_eq!(
        decode_tx_execution_input(&encoded_input).expect("ledger input decoding"),
        ledger_input
    );
    drop((runner, lifecycle));
}

#[test]
fn restore_starts_new_batch_and_allows_same_transaction_id() {
    let (mut runner, _) = runner([Script::Noop, Script::Noop]);
    let snapshot = runner.snapshot();
    let encoded = transaction(100, 0, AccessMode::Read);
    runner.submit_transaction(&encoded).expect("first submit");
    runner.run_next().expect("first receipt");
    assert!(runner.receipt(100).is_some());
    runner.restore(&snapshot).expect("restore batch");
    assert!(runner.receipt(100).is_none());
    runner.submit_transaction(&encoded).expect("replay submit");
    assert_eq!(
        runner.run_next().expect("replay receipt").status,
        ReceiptStatus::Committed
    );
}

#[test]
fn vm_panics_and_cleanup_failures_are_deterministic_rejections() {
    for (script, expected, expected_cleanup_attempts) in [
        (Script::PanicExecute, ErrorCode::VmExecutionFailed, 1),
        (Script::CleanupError, ErrorCode::VmCleanupFailed, 2),
        (Script::CleanupPanic, ErrorCode::VmCleanupFailed, 2),
    ] {
        let (mut runner, lifecycle) = runner([script]);
        runner
            .submit_transaction(&transaction(110, 0, AccessMode::Read))
            .expect("submit");
        assert_eq!(
            runner.run_next().expect("receipt").status,
            ReceiptStatus::Rejected(expected)
        );
        assert_eq!(runner.object(7).expect("object").version, 0);
        assert_eq!(
            lifecycle.cleaned.load(Ordering::SeqCst),
            expected_cleanup_attempts
        );
        runner.activate_profile(1).expect("running was reset");
    }
}

#[test]
fn validates_entry_abi_resource_limit_and_profile_kinds() {
    let (mut runner, _) = runner([Script::Noop, Script::Noop]);
    let bad_arguments = TransactionBuilder::new(120, 2)
        .arguments(vec![0; 1025])
        .encode()
        .expect("encode");
    runner
        .submit_transaction(&bad_arguments)
        .expect("submit bad ABI");
    assert_eq!(
        runner.run_next().expect("receipt").status,
        ReceiptStatus::Rejected(ErrorCode::InvalidAbi)
    );

    let excessive = TransactionBuilder::new(121, 2)
        .resource_limit(10_001)
        .encode()
        .expect("encode");
    runner
        .submit_transaction(&excessive)
        .expect("submit excessive");
    assert_eq!(
        runner.run_next().expect("receipt").status,
        ReceiptStatus::Rejected(ErrorCode::ResourceLimitExceeded)
    );

    runner
        .register_artifact(Artifact::new(
            9,
            ArtifactKind::UserContract,
            ArtifactFormat::FakeBytesV1,
            b"not-a-service".to_vec(),
        ))
        .expect("artifact");
    let mut bad_profile = profile(9, 1);
    bad_profile.service_artifact_ids.push(9);
    assert_eq!(
        runner
            .register_profile(bad_profile)
            .expect_err("wrong service kind")
            .code,
        ErrorCode::InvalidTransaction
    );
}

#[test]
fn validates_multi_vm_profiles_and_entry_formats() {
    let (mut runner, _) = runner([]);
    let mut unsupported_abi = profile(19, 1);
    unsupported_abi.target.vm_abi_version = 2;
    assert_eq!(
        runner
            .register_profile(unsupported_abi)
            .expect_err("unsupported VM ABI")
            .code,
        ErrorCode::InvalidAbi
    );

    let txplane_without_kernel = ExecutionProfile {
        id: 21,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },

        kernel_artifact_id: None,
        service_artifact_ids: Vec::new(),
        security_module_ids: Vec::new(),
        kcall_catalog: BTreeMap::new(),
        error_catalog: BTreeMap::new(),
        cost_schedule: BTreeMap::new(),
        ..ExecutionProfile::default()
    };
    assert_eq!(
        runner
            .register_profile(txplane_without_kernel)
            .expect_err("TxPlane RV32 kernel is required")
            .code,
        ErrorCode::InvalidTransaction
    );

    let wrong_authority = ExecutionProfile {
        id: 22,
        target: ExecutionTarget {
            vm_kind: VmKind::FakeTest,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::HostCollected,
        },

        kernel_artifact_id: Some(1),
        service_artifact_ids: Vec::new(),
        security_module_ids: Vec::new(),
        kcall_catalog: BTreeMap::new(),
        error_catalog: BTreeMap::new(),
        cost_schedule: BTreeMap::new(),
        ..ExecutionProfile::default()
    };
    assert_eq!(
        runner
            .register_profile(wrong_authority)
            .expect_err("authority mismatch")
            .code,
        ErrorCode::InvalidTransaction
    );
}

#[test]
fn every_contract_dependency_format_must_match_the_target() {
    let (mut runner, _) = runner([]);
    for (id, format, dependencies) in [
        (11, ArtifactFormat::RiscvElf32Le, Vec::new()),
        (10, ArtifactFormat::FakeBytesV1, vec![11]),
    ] {
        runner
            .register_artifact(Artifact::new(id, ArtifactKind::UserContract, format, vec![1]))
            .expect("register contract");
        runner
            .register_contract_manifest(manifest(
                id, dependencies, Vec::new(), ArgumentLayout::RawBytes { min_len: 0, max_len: 1024 },
            ))
            .expect("register manifest");
    }
    let dependency_mismatch = TransactionBuilder::new(130, 10)
        .contract_dependency(11)
        .resource_limit(10_000)
        .encode()
        .expect("transaction");
    runner
        .submit_transaction(&dependency_mismatch)
        .expect("submit dependency mismatch");
    assert_eq!(
        runner.run_next().expect("receipt").status,
        ReceiptStatus::Rejected(ErrorCode::InvalidTransaction),
        "every contract dependency format must match the target"
    );
}

#[test]
fn runner_rejects_result_authority_mismatch() {
    let (mut runner, _) = runner([Script::WrongAuthority]);
    runner
        .submit_transaction(&transaction(130, 0, AccessMode::Read))
        .expect("submit");
    assert_eq!(
        runner.run_next().expect("receipt").status,
        ReceiptStatus::Rejected(ErrorCode::InvalidEffect)
    );
}

#[test]
fn vm_router_reports_unregistered_backend_stably() {
    let (mut runner, lifecycle) = runner([Script::Noop]);
    runner
        .submit_transaction(&transaction(140, 0, AccessMode::Read))
        .expect("submit");
    runner.run_next().expect("receipt");
    let package = lifecycle.packages.lock().expect("packages")[0].clone();
    let error = VmRouter::new()
        .create(&package)
        .err()
        .expect("Fake backend is not registered");
    assert_eq!(error.code, ErrorCode::VmBackendUnavailable);
}

#[test]
fn all_cross_component_models_have_round_trip_codecs() {
    let artifact = Artifact::new(
        2,
        ArtifactKind::UserContract,
        ArtifactFormat::FakeBytesV1,
        b"code".to_vec(),
    );
    assert_eq!(
        decode_artifact(&encode_artifact(&artifact).expect("encode")).expect("decode"),
        artifact
    );
    let manifest = manifest(
        2,
        Vec::new(),
        Vec::new(),
        ArgumentLayout::FixedBytes { len: 0 },
    );
    assert_eq!(
        decode_contract_manifest(&encode_contract_manifest(&manifest).expect("encode"))
            .expect("decode"),
        manifest
    );
    let profile = profile(1, 1);
    assert_eq!(
        decode_execution_profile(&encode_execution_profile(&profile).expect("encode"))
            .expect("decode"),
        profile
    );
    let object = LedgerObject {
        id: 7,
        version: 0,
        owner: txplane_chain::abi::OwnerIdentity::Account(42),
        object_type_id: 0,
        data: b"state".to_vec(),
    };
    assert_eq!(
        decode_ledger_object(&encode_ledger_object(&object).expect("encode")).expect("decode"),
        object
    );
    let receipt = txplane_chain::abi::TransactionReceipt {
        transaction_id: 1,
        status: ReceiptStatus::Committed,
        effect_authority: EffectAuthority::FakeTest,
        changed_objects: vec![7],
        created_objects: Vec::new(),
        deleted_objects: Vec::new(),
        events: vec![b"event".to_vec()],
        event_materials: Vec::new(),
        failure: None,
        fee_settlement: None,
        resource_usage: ResourceUsage::default(),
        trace: vec!["trace".to_owned()],
    };
    assert_eq!(
        decode_receipt(&encode_receipt(&receipt).expect("encode")).expect("decode"),
        receipt
    );
    let result = ExecutionResult {
        transaction_id: 1,
        status: VmStatus::Success,
        effect_authority: EffectAuthority::FakeTest,
        effects_submitted: true,
        returned: b"return payload".to_vec(),
        events: Vec::new(),
        object_materials: Vec::new(),
        event_materials: Vec::new(),
        failure: None,
        root_object_projections: Vec::new(),
        resource_usage: ResourceUsage::default(),
        trace: Vec::new(),
    };
    assert_eq!(
        decode_execution_result(&encode_execution_result(&result).expect("encode"))
            .expect("decode"),
        result
    );
}

// ENG-002: deterministic VM fixtures exercise the production scheduler and
// shared execution/commit rules. Real RV32 evidence is generated by the bench.
struct ParallelTestFactory {
    rendezvous: Option<Arc<std::sync::Barrier>>,
    successor: Option<Arc<(Mutex<bool>, std::sync::Condvar)>>,
}
impl VmFactory for ParallelTestFactory {
    fn create(&mut self, package: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError> {
        if package.arguments.first() == Some(&4) {
            return Err(ChainError::new(
                ErrorCode::VmExecutionFailed,
                "injected Host bring-up fault",
            ));
        }
        Ok(Box::new(ParallelTestVm {
            script: if package.arguments.first() == Some(&1) {
                Script::Noop
            } else if package.arguments.first() == Some(&2) {
                Script::Fail(ErrorCode::InvalidTransaction)
            } else if package.arguments.first() == Some(&3) {
                Script::PanicExecute
            } else if package.arguments.first() == Some(&5) {
                Script::Fail(ErrorCode::VmExecutionFailed)
            } else {
                Script::Write {
                    object_id: package.object_inputs[0].id,
                    data: b"parallel-update".to_vec(),
                }
            },
            rendezvous: self.rendezvous.clone(),
            successor: self.successor.clone(),
        }))
    }
}
struct ParallelTestVm {
    script: Script,
    rendezvous: Option<Arc<std::sync::Barrier>>,
    successor: Option<Arc<(Mutex<bool>, std::sync::Condvar)>>,
}
impl VmInstance for ParallelTestVm {
    fn execute(&mut self, bytes: &[u8], host: &mut dyn HostBackend) -> Result<Vec<u8>, ChainError> {
        let package = decode_execution_package(bytes)?;
        if let Some(barrier) = &self.rendezvous {
            barrier.wait();
        }
        if let Some(sync) = &self.successor {
            if package.transaction_id == 101 {
                let (completed, timeout) = sync
                    .1
                    .wait_timeout_while(
                        sync.0.lock().unwrap(),
                        std::time::Duration::from_secs(5),
                        |v| !*v,
                    )
                    .unwrap();
                assert!(
                    *completed && !timeout.timed_out(),
                    "T2 must finish while unrelated T1 is executing"
                );
            }
            if package.transaction_id == 102 {
                *sync.0.lock().unwrap() = true;
                sync.1.notify_all();
            }
        }
        TestVm {
            script: self.script.clone(),
            lifecycle: Lifecycle::default(),
        }
        .execute(bytes, host)
    }
    fn cleanup(&mut self) -> Result<(), ChainError> {
        Ok(())
    }
}
fn parallel_initial() -> txplane_chain::chain::ledger::LedgerSnapshot {
    let (mut r, _) = runner([]);
    for id in 8..40 {
        r.put_genesis_object(LedgerObject {
            id,
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(42),
            object_type_id: 0,
            data: b"initial".to_vec(),
        })
        .unwrap();
    }
    r.snapshot()
}
fn parallel_tx(id: u64, object: u64, version: u64, operation: u8, access: AccessMode) -> Vec<u8> {
    TransactionBuilder::new(id, 2)
        .caller(42)
        .object(object, version, access)
        .arguments(vec![operation])
        .resource_limit(1000)
        .encode()
        .unwrap()
}
fn parallel_factory(_: usize) -> Result<ParallelTestFactory, ChainError> {
    Ok(ParallelTestFactory {
        rendezvous: None,
        successor: None,
    })
}
fn parallel_config(workers: usize, window: usize) -> txplane_chain::ParallelRunnerConfig {
    txplane_chain::ParallelRunnerConfig {
        workers,
        window_size: window,
        execution: RunnerConfig {
            max_resource_limit: 10000,
            ..Default::default()
        },
        ..txplane_chain::ParallelRunnerConfig::from_runtime(
            txplane_chain::chain::runtime_config::FrozenRuntimeConfig::project().unwrap(),
        )
    }
}

#[test]
fn parallel_admission_errors_preserve_state_and_allow_resubmitting_the_valid_prefix() {
    let initial = parallel_initial();
    let first = parallel_tx(700, 7, 0, 0, AccessMode::Write);
    let second = parallel_tx(701, 8, 0, 0, AccessMode::Write);
    for malformed in [false, true] {
        let mut parallel = txplane_chain::ParallelTransactionRunner::new(
            initial.clone(),
            parallel_config(2, 8),
            parallel_factory,
        )
        .unwrap();
        let invalid = if malformed { vec![0xff] } else { first.clone() };
        assert!(parallel.run(&[first.clone(), invalid]).is_err());
        assert!(initial.durable_eq(&parallel.snapshot().unwrap()));
        assert_eq!(
            parallel.run(&[first.clone()]).unwrap().receipts[0].status,
            ReceiptStatus::Committed
        );
        let committed = parallel.snapshot().unwrap();
        // A duplicate from an earlier successful call must also leave a valid
        // prefix unconsumed, while retaining replay protection for the old ID.
        assert_eq!(
            parallel
                .run(&[second.clone(), first.clone()])
                .err()
                .unwrap()
                .code,
            ErrorCode::DuplicateTransaction
        );
        assert!(committed.durable_eq(&parallel.snapshot().unwrap()));
        assert_eq!(
            parallel.run(&[second.clone()]).unwrap().receipts[0].status,
            ReceiptStatus::Committed
        );
    }
}

#[test]
fn parallel_serial_equivalence_versions_rw_no_write_failure_and_full_window() {
    let initial = parallel_initial();
    let mut txs = vec![
        parallel_tx(1, 7, 0, 1, AccessMode::Write), // RW with no write keeps version 0.
        parallel_tx(2, 7, 0, 0, AccessMode::Write),
        parallel_tx(3, 7, 0, 0, AccessMode::Write), // stale, no rewriting.
        parallel_tx(4, 7, 9, 0, AccessMode::Write), // future, no retry.
        parallel_tx(5, 7, 1, 2, AccessMode::Write), // business failure.
        parallel_tx(6, 7, 1, 0, AccessMode::Write),
    ];
    for id in 8..40 {
        txs.push(parallel_tx(id + 100, id, 0, 0, AccessMode::Write));
    }
    let mut serial = TransactionRunner::new(
        parallel_factory(0).unwrap(),
        parallel_config(1, 3).execution,
    )
    .unwrap();
    serial.restore(&initial).unwrap();
    for tx in &txs {
        serial.submit_transaction(tx).unwrap();
    }
    let receipts = serial.run_all();
    assert_eq!(
        receipts
            .iter()
            .filter(|r| r.status == ReceiptStatus::Committed)
            .count(),
        txs.len() - 3
    );
    for workers in [1, 2, 4] {
        let mut parallel = txplane_chain::ParallelTransactionRunner::new(
            initial.clone(),
            parallel_config(workers, 3),
            parallel_factory,
        )
        .unwrap();
        let result = parallel.run(&txs).unwrap();
        assert_eq!(receipts, result.receipts);
        assert!(serial.snapshot().durable_eq(&parallel.snapshot().unwrap()));
        assert_eq!(result.timings.len(), txs.len());
    }
}
#[test]
fn independent_vm_execution_really_overlaps() {
    let sync = Arc::new(std::sync::Barrier::new(2));
    let mut parallel = txplane_chain::ParallelTransactionRunner::new(
        parallel_initial(),
        parallel_config(2, 2),
        |_| {
            Ok(ParallelTestFactory {
                rendezvous: Some(sync.clone()),
                successor: None,
            })
        },
    )
    .unwrap();
    let run = parallel
        .run(&[
            parallel_tx(1, 7, 0, 0, AccessMode::Write),
            parallel_tx(2, 8, 0, 0, AccessMode::Write),
        ])
        .unwrap();
    assert_eq!(run.max_active, 2);
    assert!(
        run.timings[0].execute_start_ns < run.timings[1].execute_end_ns
            && run.timings[1].execute_start_ns < run.timings[0].execute_end_ns
    );
}
#[test]
fn shared_readers_execute_together() {
    let sync = Arc::new(std::sync::Barrier::new(2));
    let mut parallel = txplane_chain::ParallelTransactionRunner::new(
        parallel_initial(),
        parallel_config(2, 2),
        |_| {
            Ok(ParallelTestFactory {
                rendezvous: Some(sync.clone()),
                successor: None,
            })
        },
    )
    .unwrap();
    let run = parallel
        .run(&[
            parallel_tx(1, 7, 0, 1, AccessMode::Read),
            parallel_tx(2, 7, 0, 1, AccessMode::Read),
        ])
        .unwrap();
    assert!(
        run.receipts
            .iter()
            .all(|r| r.status == ReceiptStatus::Committed)
    );
}
#[test]
fn dependent_successor_does_not_wait_for_unrelated_slow_vm() {
    let sync = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let mut parallel = txplane_chain::ParallelTransactionRunner::new(
        parallel_initial(),
        parallel_config(2, 3),
        |_| {
            Ok(ParallelTestFactory {
                rendezvous: None,
                successor: Some(sync.clone()),
            })
        },
    )
    .unwrap();
    let run = parallel
        .run(&[
            parallel_tx(100, 7, 0, 0, AccessMode::Write),
            parallel_tx(101, 8, 0, 0, AccessMode::Write),
            parallel_tx(102, 7, 1, 0, AccessMode::Write),
        ])
        .unwrap();
    assert!(
        run.receipts
            .iter()
            .all(|r| r.status == ReceiptStatus::Committed)
    );
    assert!(run.timings[2].execute_start_ns < run.timings[1].execute_end_ns);
}
#[test]
fn single_hot_writer_is_serial_and_panic_invalidates_the_round() {
    let mut failed_factory = txplane_chain::ParallelTransactionRunner::new(
        parallel_initial(),
        parallel_config(2, 8),
        parallel_factory,
    )
    .unwrap();
    assert!(
        failed_factory
            .run(&[parallel_tx(300, 8, 0, 4, AccessMode::Write)])
            .is_err()
    );
    assert!(
        failed_factory
            .run(&[parallel_tx(301, 9, 0, 0, AccessMode::Write)])
            .is_err()
    );
    let mut parallel = txplane_chain::ParallelTransactionRunner::new(
        parallel_initial(),
        parallel_config(4, 64),
        parallel_factory,
    )
    .unwrap();
    let txs: Vec<_> = (0..50)
        .map(|i| parallel_tx(200 + i, 7, i, 0, AccessMode::Write))
        .collect();
    let result = parallel.run(&txs).unwrap();
    assert_eq!(result.max_active, 1);
    for pair in result.timings.windows(2) {
        assert!(pair[0].terminal_ns <= pair[1].execute_start_ns);
    }
    assert!(
        parallel
            .run(&[parallel_tx(300, 8, 0, 3, AccessMode::Write)])
            .is_err()
    );
    assert!(
        parallel
            .run(&[parallel_tx(301, 9, 0, 0, AccessMode::Write)])
            .is_err()
    );
}

#[test]
fn parallel_shared_gas_failure_then_success_preserves_fee_and_rejection_order() {
    let mut setup = TransactionRunner::new(
        parallel_factory(0).unwrap(),
        parallel_config(1, 8).execution,
    )
    .unwrap();
    setup.restore(&parallel_initial()).unwrap();
    setup
        .register_fee_terms(txplane_chain::abi::FeeTerms {
            id: 1,
            gas_price: 2,
            fee_asset: 1,
        })
        .unwrap();
    setup
        .put_gas_object(txplane_chain::chain::ledger::GasObject {
            id: 90,
            version: 0,
            owner: 42,
            balance: 10000,
            object_type_id: 0,
        })
        .unwrap();
    let initial = setup.snapshot();
    let specs = [
        (7, 0, 2, 0),
        (8, 0, 0, 1),
        (9, 0, 0, 0),
        (9, 0, 0, 2),
        (10, 0, 5, 3),
    ];
    let txs: Vec<_> = specs
        .into_iter()
        .enumerate()
        .map(|(i, (id, version, op, gas_version))| {
            TransactionBuilder::new(500 + i as u64, 2)
                .caller(42)
                .object(id, version, AccessMode::Write)
                .arguments(vec![op])
                .gas_payment(90, 1)
                .expected_gas_version(gas_version)
                .resource_limit(100)
                .encode()
                .unwrap()
        })
        .collect();
    for tx in &txs {
        setup.submit_transaction(tx).unwrap();
    }
    let expected = setup.run_all();
    assert!(expected[0].fee_settlement.is_some());
    assert!(expected[2].fee_settlement.is_none());
    assert_eq!(
        expected[4].status,
        ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
    );
    assert!(
        expected[4].fee_settlement.is_some(),
        "encoded Guest trap is a charged business failure"
    );
    for workers in [1, 4] {
        let mut parallel = txplane_chain::ParallelTransactionRunner::new(
            initial.clone(),
            parallel_config(workers, 8),
            parallel_factory,
        )
        .unwrap();
        assert_eq!(parallel.run(&txs).unwrap().receipts, expected);
        assert!(setup.snapshot().durable_eq(&parallel.snapshot().unwrap()));
    }
}

#[test]
fn parallel_deployment_is_an_explicit_barrier_and_refreshes_worker_catalogs() {
    let initial = parallel_initial();
    let deploy = TransactionBuilder::deploy(
        601,
        3,
        ArtifactFormat::FakeBytesV1,
        b"published".to_vec(),
        EntryAbi {
            abi_version: 1,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 1024,
            },
            loader: txplane_chain::abi::EntryLoader::SingleElf,
            ..Default::default()
        },
    )
    .caller(42)
    .resource_limit(1000)
    .encode()
    .unwrap();
    let invoke = TransactionBuilder::new(602, 3)
        .caller(42)
        .object(8, 0, AccessMode::Write)
        .resource_limit(1000)
        .encode()
        .unwrap();
    let txs = vec![
        parallel_tx(600, 7, 0, 0, AccessMode::Write),
        deploy,
        invoke,
        parallel_tx(603, 7, 1, 0, AccessMode::Write),
    ];
    let mut serial = TransactionRunner::new(
        parallel_factory(0).unwrap(),
        parallel_config(1, 8).execution,
    )
    .unwrap();
    serial.restore(&initial).unwrap();
    for tx in &txs {
        serial.submit_transaction(tx).unwrap();
    }
    let receipts = serial.run_all();
    assert!(
        receipts
            .iter()
            .all(|r| r.status == ReceiptStatus::Committed)
    );
    let mut parallel = txplane_chain::ParallelTransactionRunner::new(
        initial,
        parallel_config(4, 8),
        parallel_factory,
    )
    .unwrap();
    let run = parallel.run(&txs).unwrap();
    assert_eq!(run.receipts, receipts);
    assert!(serial.snapshot().durable_eq(&parallel.snapshot().unwrap()));
    assert!(run.timings[0].terminal_ns <= run.timings[1].execute_start_ns);
    assert!(run.timings[1].terminal_ns <= run.timings[2].execute_start_ns);
    parallel.set_block_height(2).unwrap();
    serial.set_block_height(2).unwrap();
    assert!(serial.snapshot().durable_eq(&parallel.snapshot().unwrap()));
}
