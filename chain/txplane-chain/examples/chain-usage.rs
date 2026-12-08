//! Example covering deployment, static preflight, simulation on a copy and submission. From the repository root,
//! pass explicit paths to the kernel ELF and txplane_fib_entry BPA. All ledger state stays in this process, with no
//! network or persistent writes.

use std::{error::Error, fs};
use txplane_chain::{
    ErrorCode, RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        ArgumentLayout, ArtifactFormat, EffectAuthority, EntryAbi, ExecutionProfile,
        ExecutionTarget, FeeTerms, ObjectTransferPolicy, ObjectType, ReceiptStatus,
        TransactionReceipt, VmKind, encode_transaction,
    },
    chain::ledger::GasObject,
    encode_prelink_call_arguments,
    sdk::TransactionBuilder,
    runtime_bootstrap::{BootstrapIds, install_kernel_domain},
};

const CALLER: u64 = 42;
const CONTRACT: u64 = 100;
const GAS: u64 = 90;
const RESOURCE_LIMIT: u64 = 5_000_000;

fn invocation(id: u64, n: u32) -> TransactionBuilder {
    TransactionBuilder::new(id, CONTRACT)
        .caller(CALLER)
        .resource_limit(RESOURCE_LIMIT)
        .gas_payment(GAS, 1)
        .arguments(encode_prelink_call_arguments(
            "fib",
            "fib_boot_with_params",
            &n.to_le_bytes(),
        ))
}

fn check_fib(receipt: &TransactionReceipt) {
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
    // Observation from the actual adapter. It adds neither a wire interface nor a business event.
    assert!(
        receipt
            .trace
            .iter()
            .any(|line| { line == "txplane-suite4-result-v1;returned=37000000" }),
        "expected Fib(10) to return 55 as a u32: {receipt:#?}"
    );
    assert!(receipt.resource_usage.gas_consumed > 0);
    assert!(receipt.fee_settlement.is_some());
}

#[expect(
    clippy::too_many_lines,
    reason = "the example walks through setup, isolation checks, and commit in order"
)]
fn main() -> Result<(), Box<dyn Error>> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() != 2 {
        return Err("Usage: chain-usage <Kernel ELF> <txplane_fib_entry BPA>".into());
    }
    let kernel = fs::read(&args[0])?;
    let bpa = fs::read(&args[1])?;
    let factory = TxPlaneRv32Factory::from_environment()?;
    println!("Requested memory backend: {:?}", factory.memory_backend_kind());
    let mut runner = TransactionRunner::new(
        factory,
        RunnerConfig {
            max_resource_limit: RESOURCE_LIMIT,
            block_height: 1,
            epoch: 1,
            timestamp: 1,
        },
    )?;
    runner.register_object_type(ObjectType {
        id: 7,
        layout_ref: 1,
        max_logical_length: u32::MAX,
        transfer_policy: ObjectTransferPolicy::default(),
    })?;
    runner.register_fee_terms(FeeTerms {
        id: 1,
        gas_price: 1,
        fee_asset: 1,
    })?;
    // Use separate gas objects for both calls so a queued call cannot advance the other's fee-object version.
    for id in [GAS, 89] {
        runner.put_gas_object(GasObject {
            id,
            version: 0,
            owner: CALLER,
            balance: 100_000_000,
            object_type_id: 7,
        })?;
    }
    install_kernel_domain(
        &mut runner,
        &kernel,
        CALLER,
        7,
        BootstrapIds::STANDALONE,
    )?;
    runner.register_profile(ExecutionProfile {
        id: 1,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(BootstrapIds::STANDALONE.kernel_artifact),
        ..ExecutionProfile::default()
    })?;
    runner.activate_profile(1)?;

    // The BPA's own metadata declares its members and entries. A host entry description cannot override it.
    let deploy = TransactionBuilder::deploy(
        0,
        CONTRACT,
        ArtifactFormat::RiscvElf32Le,
        bpa,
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
    .encode()?;
    runner.submit_transaction(&deploy)?;
    let deployed = runner.run_next().ok_or("missing deployment receipt")?;
    assert_eq!(deployed.status, ReceiptStatus::Committed, "{deployed:#?}");
    println!("Deployment: {:?}", deployed.status);

    // Leave a transaction pending to check that simulation preserves the original queue.
    let queued = invocation(9, 10)
        .gas_payment(89, 1)
        .build_with_preflight(&runner)?
        .0;
    runner.submit_transaction(&encode_transaction(&queued)?)?;
    let original = runner.snapshot();
    let original_gas = runner.gas_object(GAS).cloned();
    let original_deploy = runner.receipt(0).cloned();

    let (transaction, preflight) = invocation(1, 10).build_with_preflight(&runner)?;
    assert!(preflight.static_capacity_fits);
    assert_eq!(preflight, runner.preflight_invoke(&transaction)?);
    assert_eq!(runner.snapshot(), original);
    assert_eq!(runner.pending_len(), 1);
    println!("Static preflight: {}", serde_json::to_string_pretty(&preflight)?);

    let simulated =
        runner.simulate_invoke(&transaction, TxPlaneRv32Factory::from_environment()?)?;
    check_fib(&simulated.receipt);
    println!(
        "Simulation on a copy: {}",
        serde_json::to_string_pretty(&simulated.to_json())?
    );
    assert_eq!(runner.snapshot(), original);
    assert_eq!(runner.gas_object(GAS).cloned(), original_gas);
    assert_eq!(runner.receipt(0).cloned(), original_deploy);
    assert_eq!(runner.pending_len(), 1);
    assert!(runner.receipt(1).is_none());
    assert!(runner.receipt(9).is_none());

    // Static capacity checks cannot guarantee execution success. Early OOG with no terminal observation remains
    // unknown.
    let low = invocation(2, 10)
        .resource_limit(1)
        .build_with_preflight(&runner)?
        .0;
    let low_report = runner.simulate_invoke(&low, TxPlaneRv32Factory::from_environment()?)?;
    assert_eq!(
        low_report.receipt.status,
        ReceiptStatus::Rejected(ErrorCode::ResourceExhausted)
    );
    assert!(low_report.to_json()["event_bytes"]["used"].is_null());
    assert_eq!(runner.snapshot(), original);
    println!("Low-gas simulation: Rejected(ResourceExhausted). Unobserved usage remains null.");

    // Neither preflight nor simulation consumed a transaction ID. Submission still runs all admission checks.
    runner.submit_transaction(&encode_transaction(&transaction)?)?;
    let pending_receipt = runner.run_next().ok_or("missing receipt for the originally queued transaction")?;
    assert_eq!(pending_receipt.transaction_id, 9);
    check_fib(&pending_receipt);
    let committed = runner.run_next().ok_or("missing commit receipt")?;
    assert_eq!(committed.transaction_id, 1);
    check_fib(&committed);
    assert_eq!(runner.pending_len(), 0);
    assert_eq!(runner.receipt(1), Some(&committed));
    assert!(runner.gas_object(GAS).unwrap().balance < original_gas.unwrap().balance);
    assert_eq!(
        runner
            .submit_transaction(&encode_transaction(&transaction)?)
            .unwrap_err()
            .code,
        ErrorCode::DuplicateTransaction
    );
    println!(
        "Committed Fib(10)=55, gas={}, fee={:?}",
        committed.resource_usage.gas_consumed, committed.fee_settlement
    );
    println!("CHAIN_USAGE_PASS: preflight, simulation, queue isolation, unobserved usage, commit, and deduplication checks passed");
    Ok(())
}
