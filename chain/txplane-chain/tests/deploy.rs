//! Deployment as a transaction.
//!
//! These use the fake backend, because publishing code neither creates a VM nor depends
//! on which one would run it. Executing what was published is covered by
//! `tests/static_contract.rs`, which needs a real interpreter.

use chain_vm_mock::NeverRuns;
use std::collections::BTreeMap;

use txplane_chain::{
    ErrorCode, RunnerConfig, TransactionRunner,
    abi::{
        AccessMode, ArgumentLayout, ArtifactFormat, EffectAuthority, EntryAbi, EntryLoader,
        ExecutionProfile, ExecutionTarget, ObjectTransferPolicy, ObjectType, ReceiptStatus, VmKind,
    },
    chain::ledger::LedgerObject,
    sdk::TransactionBuilder,
};

const CONTRACT_ID: u64 = 100;
const PROFILE_ID: u64 = 1;
const OBJECT_ID: u64 = 7;
const LIMIT: u64 = 1_000;

fn runner() -> TransactionRunner<NeverRuns> {
    let mut runner = TransactionRunner::new(
        NeverRuns,
        RunnerConfig {
            max_resource_limit: LIMIT,
            ..RunnerConfig::default()
        },
    )
    .expect("runner");
    runner
        .register_profile(ExecutionProfile {
            id: PROFILE_ID,
            target: ExecutionTarget {
                vm_kind: VmKind::FakeTest,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::FakeTest,
            },

            kernel_artifact_id: None,
            service_artifact_ids: Vec::new(),
            security_module_ids: Vec::new(),
            kcall_catalog: BTreeMap::new(),
            error_catalog: BTreeMap::new(),
            cost_schedule: BTreeMap::new(),
            ..ExecutionProfile::default()
        })
        .expect("profile");
    runner.activate_profile(PROFILE_ID).expect("activate");
    runner
        .register_object_type(ObjectType {
            id: 1,
            layout_ref: 1,
            max_logical_length: 64,
            transfer_policy: ObjectTransferPolicy::default(),
        })
        .expect("object type");
    runner
        .put_genesis_object(LedgerObject {
            id: OBJECT_ID,
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(42),
            object_type_id: 1,
            data: b"genesis".to_vec(),
        })
        .expect("object");
    runner
}

fn deploy_bytes(transaction_id: u64, code: &[u8]) -> Vec<u8> {
    TransactionBuilder::deploy(
        transaction_id,
        CONTRACT_ID,
        ArtifactFormat::FakeBytesV1,
        code.to_vec(),
        EntryAbi {
            abi_version: 1,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 64,
            },

            loader: EntryLoader::SingleElf,
            ..EntryAbi::default()
        },
    )
    .caller(42)
    .bound_object(OBJECT_ID, 1, AccessMode::Write)
    .resource_limit(LIMIT)
    .encode()
    .expect("encode")
}

fn run_one(runner: &mut TransactionRunner<NeverRuns>, bytes: &[u8]) -> ReceiptStatus {
    runner.submit_transaction(bytes).expect("submit");
    runner.run_next().expect("receipt").status
}

#[test]
fn a_deploy_transaction_publishes_code_and_its_manifest() {
    let mut runner = runner();
    let receipt = {
        runner
            .submit_transaction(&deploy_bytes(1, b"contract-code"))
            .expect("submit");
        runner.run_next().expect("receipt")
    };

    assert_eq!(receipt.status, ReceiptStatus::Committed);
    // Publishing changes no object, and the copied bytes are the code itself.
    assert!(receipt.changed_objects.is_empty());
    assert_eq!(receipt.resource_usage.copied_bytes, 13);

    // The contract is now callable, which is only true if both the artifact and the
    // manifest landed.
    let invoke = TransactionBuilder::new(2, CONTRACT_ID)
        .caller(42)
        .arguments(b"hello".to_vec())
        .resource_limit(LIMIT)
        .encode()
        .expect("encode");
    assert_eq!(
        run_one(&mut runner, &invoke),
        // The backend refuses to run; reaching it at all proves the lookup succeeded.
        ReceiptStatus::Rejected(ErrorCode::VmCreateFailed)
    );
}

#[test]
fn redeploying_identical_code_is_accepted() {
    let mut runner = runner();
    assert_eq!(
        run_one(&mut runner, &deploy_bytes(1, b"contract-code")),
        ReceiptStatus::Committed
    );
    assert_eq!(
        run_one(&mut runner, &deploy_bytes(2, b"contract-code")),
        ReceiptStatus::Committed
    );
}

#[test]
fn redeploying_different_code_under_one_id_is_refused() {
    let mut runner = runner();
    assert_eq!(
        run_one(&mut runner, &deploy_bytes(1, b"contract-code")),
        ReceiptStatus::Committed
    );
    assert_eq!(
        run_one(&mut runner, &deploy_bytes(2, b"different-code")),
        ReceiptStatus::Rejected(ErrorCode::ArtifactConflict)
    );
}

#[test]
fn an_empty_contract_is_refused() {
    let runner = runner();
    // The builder rejects it before a transaction can even be encoded.
    let error = TransactionBuilder::deploy(
        1,
        CONTRACT_ID,
        ArtifactFormat::FakeBytesV1,
        Vec::new(),
        EntryAbi {
            abi_version: 1,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 0,
            },

            loader: EntryLoader::SingleElf,
            ..EntryAbi::default()
        },
    )
    .resource_limit(LIMIT)
    .encode()
    .expect_err("empty code");
    assert_eq!(error.code, ErrorCode::InvalidTransaction);
    assert_eq!(runner.pending_len(), 0);
}

#[test]
fn code_that_is_not_an_elf_is_refused_for_an_elf_target() {
    let mut runner = TransactionRunner::new(
        NeverRuns,
        RunnerConfig {
            max_resource_limit: LIMIT,
            ..RunnerConfig::default()
        },
    )
    .expect("runner");
    runner.register_artifact(txplane_chain::abi::Artifact::new(
        99, txplane_chain::abi::ArtifactKind::KernelImage, ArtifactFormat::FakeBytesV1, vec![1],
    )).expect("register fixture kernel");
    runner
        .register_profile(ExecutionProfile {
            id: PROFILE_ID,
            target: ExecutionTarget {
                vm_kind: VmKind::TxPlaneRv32,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
            },

            kernel_artifact_id: Some(99),
            service_artifact_ids: Vec::new(),
            security_module_ids: Vec::new(),
            kcall_catalog: BTreeMap::new(),
            error_catalog: BTreeMap::new(),
            cost_schedule: BTreeMap::new(),
            ..ExecutionProfile::default()
        })
        .expect("profile");
    runner.activate_profile(PROFILE_ID).expect("activate");

    let bytes = TransactionBuilder::deploy(
        1,
        CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        b"this is not an ELF image at all".to_vec(),
        EntryAbi {
            abi_version: 1,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 0,
            },

            loader: EntryLoader::SingleElf,
            ..EntryAbi::default()
        },
    )
    .resource_limit(LIMIT)
    .encode()
    .expect("encode");

    assert_eq!(
        run_one(&mut runner, &bytes),
        ReceiptStatus::Rejected(ErrorCode::InvalidTransaction)
    );
}

#[test]
fn a_format_the_active_vm_cannot_load_is_refused() {
    // The profile is a fake-VM target, so an RV32 ELF has no business being published
    // against it, however well formed it is.
    let mut runner = runner();
    let bytes = TransactionBuilder::deploy(
        1,
        CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        b"\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xf3\x00".to_vec(),
        EntryAbi {
            abi_version: 1,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 0,
            },

            loader: EntryLoader::SingleElf,
            ..EntryAbi::default()
        },
    )
    .resource_limit(LIMIT)
    .encode()
    .expect("encode");

    assert_eq!(
        run_one(&mut runner, &bytes),
        ReceiptStatus::Rejected(ErrorCode::InvalidTransaction)
    );
}

#[test]
fn a_rejected_deploy_leaves_the_identifier_free() {
    // A deploy registers code and its manifest. If the manifest is refused after the code
    // has landed, the identifier would be occupied by a contract that cannot be called and
    // cannot be replaced -- a rejected transaction that changed the ledger anyway.
    let mut runner = runner();
    let bad_manifest = TransactionBuilder::deploy(
        1,
        CONTRACT_ID,
        ArtifactFormat::FakeBytesV1,
        b"first-code".to_vec(),
        EntryAbi {
            // Rejected by the ledger, and the builder does not pre-empt it.
            abi_version: 0,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 0,
            },

            loader: EntryLoader::SingleElf,
            ..EntryAbi::default()
        },
    )
    .resource_limit(LIMIT)
    .encode()
    .expect("encode");
    assert_eq!(
        run_one(&mut runner, &bad_manifest),
        ReceiptStatus::Rejected(ErrorCode::InvalidAbi)
    );

    // Deploying different code under that identifier must still be possible.
    assert_eq!(
        run_one(&mut runner, &deploy_bytes(2, b"second-code")),
        ReceiptStatus::Committed
    );
}

#[test]
fn a_deploy_transaction_survives_the_canonical_codec() {
    let bytes = deploy_bytes(1, b"contract-code");
    let decoded = txplane_chain::abi::decode_transaction(&bytes).expect("decode");
    assert!(decoded.is_deploy());
    assert_eq!(decoded.contract_id(), CONTRACT_ID);
    assert_eq!(
        txplane_chain::abi::encode_transaction(&decoded).expect("re-encode"),
        bytes
    );
}
