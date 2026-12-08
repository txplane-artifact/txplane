//! T1 real-engine checks cover BPA deployment, object import, termination classification and atomic charging. Use
//! the source-built T10 object contract. Mode 0 reads the bound object without writing. Recorder observes real
//! execution packages without replacing the kernel or synthesizing results.

#![cfg(feature = "riscv32-vm")]

use chain_vm_mock::{Recorder, Recording};
use std::path::{Path, PathBuf};

use txplane_chain::{
    ErrorCode, RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        ArgumentLayout, ArtifactFormat, EffectAuthority, EntryAbi, ExecutionProfile,
        ExecutionTarget, FeeTerms, LedgerObject, ObjectTransferPolicy, ObjectType, OwnerIdentity,
        ReceiptStatus, VmKind,
    },
    chain::ledger::GasObject,
    encode_prelink_call_arguments,
    ledger_runtime::LedgerHcallRuntime,
    sdk::TransactionBuilder,
};

const CONTRACT_ID: u64 = 1;
const KERNEL_ID: u64 = 2;
const PROFILE_ID: u64 = 1;
const GAS_ID: u64 = 90;
const STATE_ID: u64 = 1_000;

/// Body of the imported object. Recognisable rather than uniform, so that a span built
/// over the wrong bytes would not look like a span built over the right ones.
const STATE_BYTES: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
const CALLER: u64 = 42;
const FEE_TERMS: u32 = 1;
const OBJECT_TYPE: u32 = 1;

/// A real guest retires real instructions, and the interpreter charges gas per
/// instruction, so both budgets have to be sized for executed work rather than for a
/// script that retires nothing.
const RESOURCE_LIMIT: u64 = 50_000_000;
const GAS_BALANCE: u64 = 100_000_000;

/// Reads an artifact named by `env_key`, or from the first `candidates` path that exists.
///
/// Candidates are source-build outputs relative to this crate. Strict acceptance
/// supplies explicit paths from its validated Stable artifact manifest.
fn artifact(env_key: &str, candidates: &[&str]) -> Vec<u8> {
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let paths: Vec<PathBuf> = std::env::var_os(env_key).map_or_else(
        || {
            candidates
                .iter()
                .map(|relative| crate_root.join(relative))
                .collect()
        },
        |from_env| vec![PathBuf::from(from_env)],
    );
    if let Some(bytes) = paths.iter().find_map(|path| std::fs::read(path).ok()) {
        return bytes;
    }
    let tried = paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    panic!("required T1 artifact {env_key} was not found; tried {tried}")
}

fn kernel_bytes() -> Vec<u8> {
    artifact("TXPLANE_KERNEL_ELF", &["../../kernel/kernel.elf"])
}

fn contract_bytes() -> Vec<u8> {
    artifact(
        "TXPLANE_T10_OBJECT_BPA",
        &["../../contract-examples/txplane_t10_acceptance/out/txplane_t10_acceptance.bpa"],
    )
}

fn profile() -> ExecutionProfile {
    ExecutionProfile {
        id: PROFILE_ID,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(KERNEL_ID),
        ..ExecutionProfile::default()
    }
}

fn recorded_runner(
    kernel: Vec<u8>,
    contract: Vec<u8>,
    recorder: &Recorder,
) -> TransactionRunner<Recording<TxPlaneRv32Factory>> {
    let mut runner = TransactionRunner::new(
        // The default engine is the interpreter wherever it is available, so this is the
        // production path rather than a test-only one.
        recorder.wrap(TxPlaneRv32Factory::from_environment().expect("selected memory backend")),
        RunnerConfig {
            max_resource_limit: RESOURCE_LIMIT,
            block_height: 11,
            epoch: 22,
            timestamp: 33,
        },
    )
    .expect("runner");
    runner
        .register_object_type(ObjectType {
            id: OBJECT_TYPE,
            layout_ref: 1,
            max_logical_length: 8192,
            transfer_policy: ObjectTransferPolicy::default(),
        })
        .expect("object type");
    runner
        .register_fee_terms(FeeTerms {
            id: FEE_TERMS,
            gas_price: 1,
            fee_asset: 1,
        })
        .expect("fee terms");
    runner
        .put_gas_object(GasObject {
            id: GAS_ID,
            version: 0,
            owner: CALLER,
            balance: GAS_BALANCE,
            object_type_id: OBJECT_TYPE,
        })
        .expect("gas object");
    let state_type = runner
        .register_genesis_type_definition(CONTRACT_ID, OBJECT_TYPE)
        .expect("state defining member");
    assert_ne!(state_type, OBJECT_TYPE);
    runner
        .put_genesis_object(LedgerObject {
            id: STATE_ID,
            version: 0,
            owner: OwnerIdentity::Account(CALLER),
            object_type_id: state_type,
            data: STATE_BYTES.to_vec(),
        })
        .expect("state object");
    txplane_chain::runtime_bootstrap::install_kernel_domain(
        &mut runner,
        &kernel,
        CALLER,
        OBJECT_TYPE,
        txplane_chain::runtime_bootstrap::BootstrapIds {
            kernel_artifact: KERNEL_ID,
            ..txplane_chain::runtime_bootstrap::BootstrapIds::STANDALONE
        },
    )
    .expect("install Stable kernel configuration and transaction ABI");
    runner.register_profile(profile()).expect("profile");
    runner.activate_profile(PROFILE_ID).expect("activate");
    let deploy = TransactionBuilder::deploy(
        0,
        CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        contract,
        EntryAbi {
            entry_id: u32::MAX,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: u32::MAX,
            },
            ..EntryAbi::default()
        },
    )
    .caller(CALLER)
    .resource_limit(RESOURCE_LIMIT)
    .encode()
    .unwrap();
    runner
        .submit_transaction(&deploy)
        .expect("deploy source-built object BPA");
    let receipt = runner.run_next().expect("deployment receipt");
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
    runner
}

fn runner(kernel: Vec<u8>, contract: Vec<u8>) -> TransactionRunner<Recording<TxPlaneRv32Factory>> {
    recorded_runner(kernel, contract, &Recorder::new())
}

fn invoke() -> Vec<u8> {
    invoke_with_limit(RESOURCE_LIMIT)
}

fn invoke_with_limit(resource_limit: u64) -> Vec<u8> {
    TransactionBuilder::new(1, CONTRACT_ID)
        .caller(CALLER)
        .arguments(encode_prelink_call_arguments(
            "cache_probe",
            "object_work",
            &0u32.to_le_bytes(),
        ))
        .resource_limit(resource_limit)
        .gas_payment(GAS_ID, FEE_TERMS)
        .encode()
        .expect("encode invoke")
}

/// The production Guest must expose consumption before rollback, while the
/// simulator leaves the source ledger and pending queue untouched. A terminal
/// counter snapshot is not manufactured for an early host-side OOG.
#[test]
fn real_guest_simulation_observes_pre_rollback_capacity() {
    use chain_vm_api::{CapacityObservationSource, CapacityTerminalBoundary};

    let runner = runner(kernel_bytes(), contract_bytes());
    let before = runner.snapshot();
    for (mode, boundary) in [
        (5u32, CapacityTerminalBoundary::Stage),
        (6u32, CapacityTerminalBoundary::Abort),
    ] {
        let transaction = TransactionBuilder::new(10 + u64::from(mode), CONTRACT_ID)
            .caller(CALLER)
            .arguments(encode_prelink_call_arguments(
                "cache_probe",
                "object_work",
                &mode.to_le_bytes(),
            ))
            .resource_limit(RESOURCE_LIMIT)
            .gas_payment(GAS_ID, FEE_TERMS)
            .build()
            .unwrap();
        let report = runner
            .simulate_invoke(
                &transaction,
                TxPlaneRv32Factory::from_environment().unwrap(),
            )
            .unwrap();
        assert_eq!(
            report.observed.terminal_boundary,
            Some(boundary),
            "{report:?}"
        );
        assert_eq!(
            report.observed.source,
            Some(CapacityObservationSource::GuestTerminalSnapshot)
        );
        assert_eq!(report.observed.frames, Some(1));
        assert!(
            report.observed.write_epochs.is_some_and(|n| n > 0),
            "{report:?}"
        );
        assert_eq!(report.observed.events, Some(1));
        assert_eq!(report.observed.event_bytes, Some(8));
        let json = report.to_json();
        assert_eq!(json["events"]["used"], 1);
        assert_eq!(json["event_bytes"]["used"], 8);
        if mode == 5 {
            assert_eq!(
                report.receipt.status,
                ReceiptStatus::Committed,
                "{report:?}"
            );
            assert_eq!(json["retained_event_bytes"], 8);
        } else {
            assert!(
                matches!(report.receipt.status, ReceiptStatus::Rejected(_)),
                "{report:?}"
            );
            assert!(report.receipt.event_materials.is_empty());
            assert_eq!(json["retained_event_bytes"], 0);
        }
        assert_eq!(runner.snapshot(), before);
        assert_eq!(runner.pending_len(), 0);
        assert!(runner.receipt(transaction.id).is_none());
    }
    let low = TransactionBuilder::new(20, CONTRACT_ID)
        .caller(CALLER)
        .arguments(encode_prelink_call_arguments(
            "cache_probe",
            "object_work",
            &5u32.to_le_bytes(),
        ))
        .resource_limit(1)
        .gas_payment(GAS_ID, FEE_TERMS)
        .build()
        .unwrap();
    let report = runner
        .simulate_invoke(&low, TxPlaneRv32Factory::from_environment().unwrap())
        .unwrap();
    assert_eq!(
        report.receipt.status,
        ReceiptStatus::Rejected(ErrorCode::ResourceExhausted),
        "{report:?}"
    );
    assert!(
        report
            .receipt
            .trace
            .iter()
            .any(|step| step == "txplane-rv32:out-of-gas"),
        "{report:?}"
    );
    assert_eq!(
        report.observed,
        chain_vm_api::CapacityObservation::default()
    );
    assert!(report.to_json()["event_bytes"]["used"].is_null());
    assert_eq!(runner.snapshot(), before);
}

/// T1 TC-18: the chain must consume the real interpreter result, and only a genuine
/// success terminal may commit.  Keep the matrix deliberately small: one normal run
/// and one exact low-budget run cover the two basic commit-policy branches.  Both are
/// evaluated before the assertion so one broken branch cannot hide the other.
#[test]
fn t1_chain_real_engine_terminal_matrix() {
    let kernel = kernel_bytes();
    let contract = contract_bytes();
    let mut failures = Vec::new();

    let mut success = runner(kernel.clone(), contract.clone());
    success
        .submit_transaction(&invoke())
        .expect("submit normal T1 transaction");
    let normal = success.run_next().expect("normal T1 receipt");
    if normal.status != ReceiptStatus::Committed
        || normal.failure.is_some()
        || normal.resource_usage.native_instructions == 0
        || !normal
            .trace
            .starts_with(&["txplane-rv32".to_owned(), "txplane-rv32:stage".to_owned()])
    {
        failures.push(format!(
            "normal: expected committed real-engine stage; status={:?}, failure={:?}, \
             native_instructions={}, trace={:?}",
            normal.status, normal.failure, normal.resource_usage.native_instructions, normal.trace,
        ));
    }

    let mut exhausted = runner(kernel, contract);
    exhausted
        .submit_transaction(&invoke_with_limit(1))
        .expect("submit one-unit T1 transaction");
    let low = exhausted.run_next().expect("low-budget T1 receipt");
    if low.status != ReceiptStatus::Rejected(ErrorCode::ResourceExhausted)
        || low.failure.is_some()
        || !low.changed_objects.is_empty()
        || !low.created_objects.is_empty()
        || !low.deleted_objects.is_empty()
        || !low.events.is_empty()
        || !low.trace.starts_with(&[
            "txplane-rv32".to_owned(),
            "txplane-rv32:out-of-gas".to_owned(),
        ])
    {
        failures.push(format!(
            "one-unit: expected side-effect-free ResourceExhausted; status={:?}, \
             failure={:?}, changed={:?}, created={:?}, deleted={:?}, events={}, trace={:?}",
            low.status,
            low.failure,
            low.changed_objects,
            low.created_objects,
            low.deleted_objects,
            low.events.len(),
            low.trace,
        ));
    }

    assert!(
        failures.is_empty(),
        "T1 real-engine terminal matrix failed:\n  - {}",
        failures.join("\n  - ")
    );
}

/// Execute a transaction in the guest and settle fees in the same atomic commit.
///
/// The shared ABI now lives in txplane_abi, resolving the earlier size mismatch. Missing kernel or contract
/// artifacts must fail the test rather than return early.
#[test]
fn an_executed_transaction_commits_and_settles_fees() {
    let kernel = kernel_bytes();
    let contract = contract_bytes();
    let mut runner = runner(kernel, contract);
    runner.submit_transaction(&invoke()).expect("submit");
    let receipt = runner.run_next().expect("receipt");

    assert_eq!(
        receipt.status,
        ReceiptStatus::Committed,
        "the transaction must commit: {:?}",
        receipt.failure
    );
    assert!(receipt.failure.is_none());

    // Executed, not scripted: the guest retired instructions and burned gas for them.
    //
    // The bound is what makes this assertion worth having. Billing used to come from the
    // chain's own accounting, which counts nothing but boundary crossings, so an
    // executed transaction was priced at a single unit and every retired instruction was
    // free. The fee base is now the interpreter's balance, so the charge has to be at
    // least of the order of the work done (T4 §8.1).
    let instructions = receipt.resource_usage.native_instructions;
    assert!(
        instructions > 0,
        "an executed transaction retires RV32 instructions"
    );
    assert!(
        receipt.resource_usage.gas_consumed >= instructions,
        "gas {} must cover the {instructions} instructions retired, not just the HCALL",
        receipt.resource_usage.gas_consumed
    );

    let fee = receipt
        .fee_settlement
        .expect("a committed transaction settles its fee");
    assert_eq!(fee.gas_object_id, GAS_ID);
    assert_eq!(
        fee.gas_used, receipt.resource_usage.gas_consumed,
        "the fee and the receipt must read one number, not two accumulators"
    );
    assert_eq!(
        runner.gas_object(GAS_ID).expect("gas").balance,
        GAS_BALANCE - fee.fee_amount,
        "the fee left the gas object in the same commit"
    );

    assert!(
        receipt
            .trace
            .starts_with(&["txplane-rv32".to_owned(), "txplane-rv32:stage".to_owned()]),
        "the guest ended the transaction through HCALL_EFFECT_STAGE"
    );

    // The import is held closed until every object's span has been reported (§4.3), so a
    // committed transaction could not have happened unless the round trip closed: this
    // chain described the object, the interpreter built its canonical pages, and the
    // span came back and was written into the transaction input.
    assert_eq!(
        runner.object(STATE_ID).expect("state object").version,
        0,
        "an actual read without a write leaves the object's version alone"
    );
    assert_eq!(runner.object(STATE_ID).unwrap().data, STATE_BYTES);
}

/// Without the span the transaction must not start at all.
///
/// This is the half that the committing case cannot show. If an unbound object were
/// allowed through, the kernel would receive a `page_span_handle` of zero and fault
/// somewhere in its memory layer, far from the cause — so the gate has to be here, at
/// the import, rather than left to the kernel to trip over.
#[test]
fn an_object_whose_span_was_never_reported_holds_the_import_closed() {
    use txplane_chain::ledger_abi::{TxExecutionInputV1, encode_tx_execution_input};
    let recorder = Recorder::new();
    let mut runner = recorded_runner(kernel_bytes(), contract_bytes(), &recorder);
    runner.submit_transaction(&invoke()).unwrap();
    assert_eq!(runner.run_next().unwrap().status, ReceiptStatus::Committed);
    let packages = recorder.packages();
    assert_eq!(packages.len(), 1);
    let input = TxExecutionInputV1::try_from(&packages[0]).expect("real prepared input");
    assert_eq!(input.object_imports.len(), 1);
    assert_eq!(input.object_imports[0].page_span_handle, 0);
    let object = input.object_imports[0];
    let mut runtime = LedgerHcallRuntime::new(encode_tx_execution_input(&input).unwrap(), 1_000);
    runtime.set_object_inputs(vec![(
        object.host_object_handle,
        object.object_layout_ref,
        STATE_BYTES.to_vec(),
    )]);

    assert!(!runtime.can_import());
    runtime.bind_object_span(0, 4).expect("report the span");
    assert!(runtime.can_import());
    assert!(
        runtime.bind_object_span(0, 5).is_err(),
        "span cannot be rebound"
    );
}
