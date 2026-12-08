//! E2 ordinary-release controlled workload. Not the Fib TPS protocol.
use riscv32_vm::core::MemoryBackendKind;
use serde_json::json;
use std::{error::Error, path::PathBuf, time::Instant};
use txplane_chain::{
    TransactionRunner,
    abi::{AccessMode, ArgumentLayout, ArtifactFormat, EntryAbi, ReceiptStatus},
    encode_prelink_call_arguments,
    sdk::TransactionBuilder,
    vm::VmRouter,
};
#[path = "support/orthogonal.rs"]
mod orthogonal;
use orthogonal::{
    CALLER, FEE_TERMS_ID, FIRST_OBJECT_ID, GAS_OBJECT_ID, OBJECT_TYPE_ID, Options, SEED,
    build_runner, checksum, returned_checksum,
};

fn execute(
    runner: &mut TransactionRunner<VmRouter>,
    bytes: Vec<u8>,
    k: Option<u32>,
    backend: MemoryBackendKind,
) -> Result<(), Box<dyn Error>> {
    // Match the existing loadgen timing scope: submit/encode and output are
    // outside; factory, Guest/HCALL and ordered cleanup within run_next are in.
    runner.submit_transaction(&bytes)?;
    let started = Instant::now();
    let receipt = runner.run_next().ok_or("missing receipt")?;
    let elapsed_ns = started.elapsed().as_nanos();
    let returned = if k.is_some() && receipt.status == ReceiptStatus::Committed {
        Some(returned_checksum(&receipt)?)
    } else {
        None
    };
    println!(
        "ORTHOGONAL_MEASURE_ROW {}",
        json!({
            "transaction_id": receipt.transaction_id, "iterations": k, "seed": SEED,
            "backend": backend.to_string(), "status": format!("{:?}", receipt.status),
            "checksum": returned, "gas": receipt.resource_usage.gas_consumed,
            "instructions": receipt.resource_usage.native_instructions,
            "hcalls": receipt.resource_usage.hcalls, "copied_bytes": receipt.resource_usage.copied_bytes,
            "peak_memory": receipt.resource_usage.peak_memory_bytes,
            "fee": receipt.fee_settlement.as_ref().map_or(0, |f| f.fee_amount),
            "elapsed_ns": elapsed_ns, "trace": receipt.trace,
            "events": receipt.events.len(), "changed": receipt.changed_objects,
            "created": receipt.created_objects, "deleted": receipt.deleted_objects
        })
    );
    if receipt.status != ReceiptStatus::Committed {
        return Err("transaction rejected".into());
    }
    if let Some(k) = k {
        if returned != Some(checksum(k, SEED)?) {
            return Err("Guest checksum mismatch".into());
        }
    }
    Ok(())
}

fn run() -> Result<(), Box<dyn Error>> {
    if cfg!(any(
        feature = "host-mmu-diagnostics",
        feature = "host-mmu-lifecycle-counts",
        feature = "foundation-e2e"
    )) {
        return Err("diagnostic/test features are forbidden for E2".into());
    }
    if std::env::var("TXPLANE_VM_QUIET").as_deref() != Ok("1")
        || std::env::var("TXPLANE_REPORT_MEMORY_BACKEND").as_deref() != Ok("1")
    {
        return Err("explicit quiet and actual-backend reporting required".into());
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 8
        || args[0] != "--memory-backend"
        || args[2] != "--bpa"
        || args[4] != "--iterations"
        || args[6] != "--count"
    {
        return Err("usage: txplane-orthogonal-measure --memory-backend BACKEND --bpa PATH --iterations K --count N".into());
    }
    let k: u32 = args[5].parse()?;
    let count: usize = args[7].parse()?;
    validate_grid(k, count)?;
    let backend: MemoryBackendKind = args[1].parse()?;
    let options = Options {
        memory_backend: backend,
        resource_limit: 50_000_000,
        object_bytes: 256,
    };
    let mut runner = build_runner(&options)?;
    let code = std::fs::read(PathBuf::from(&args[3]))?;
    let deploy = TransactionBuilder::deploy(
        1,
        200,
        ArtifactFormat::RiscvElf32Le,
        code,
        EntryAbi::prelink_dynamic(
            String::new(),
            String::new(),
            String::new(),
            ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 256,
            },
        ),
    )
    .caller(CALLER)
    .resource_limit(options.resource_limit)
    .bound_object(FIRST_OBJECT_ID, OBJECT_TYPE_ID, AccessMode::Write)
    .encode()?;
    execute(&mut runner, deploy, None, backend)?;
    for index in 0..count {
        let mut args = k.to_le_bytes().to_vec();
        args.extend_from_slice(&SEED.to_le_bytes());
        let gas_version = runner
            .gas_object(GAS_OBJECT_ID)
            .ok_or("gas object missing")?
            .version;
        let invoke = TransactionBuilder::new(index as u64 + 2, 200)
            .caller(CALLER)
            .resource_limit(options.resource_limit)
            .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
            .expected_gas_version(gas_version)
            .arguments(encode_prelink_call_arguments(
                "orthogonal",
                "compute",
                &args,
            ))
            .encode()?;
        execute(&mut runner, invoke, Some(k), backend)?;
    }
    println!(
        "ORTHOGONAL_MEASURE_RESULT {}",
        json!({"status":"PASS", "backend":backend.to_string(),
        "transactions":count + 1, "invocations":count, "iterations":k,
        "fallback_count":0, "timing":"run_next_wall_ns", "quiet":true})
    );
    Ok(())
}
fn validate_grid(k: u32, count: usize) -> Result<(), &'static str> {
    if ![0, 16384, 65536].contains(&k) || ![1, 4, 16].contains(&count) {
        return Err("outside frozen E2 grid; count=1 reserved for warmup");
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("ORTHOGONAL_MEASURE_ERROR {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frozen_grid_rejects_unplanned_work() {
        assert!(validate_grid(65536, 16).is_ok());
        assert!(validate_grid(65536, 1).is_ok());
        assert!(validate_grid(10, 4).is_err());
        assert!(validate_grid(0, 200).is_err());
    }

    #[test]
    fn reference_is_bounded_and_has_known_results() {
        assert_eq!(checksum(0, SEED), Ok(SEED));
        assert_eq!(checksum(1, 0), Ok(0));
        assert_eq!(checksum(2, 0), Ok(1));
        assert_eq!(checksum(65537, SEED), Err("iteration limit"));
        assert_ne!(checksum(16384, SEED), checksum(65536, SEED));
    }
}
