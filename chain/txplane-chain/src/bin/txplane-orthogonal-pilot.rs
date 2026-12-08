//! E1 identity/counter pilot, not a throughput benchmark. Explicit artifacts only.
use riscv32_vm::core::{MemoryBackendKind, host_mmu::lifecycle_counts};
use serde_json::json;
use std::{error::Error, path::PathBuf};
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
    let before = lifecycle_counts::snapshot();
    runner.submit_transaction(&bytes)?;
    let receipt = runner.run_next().ok_or("missing receipt")?;
    let after = lifecycle_counts::snapshot();
    if before.overflowed || after.overflowed {
        return Err("lifecycle count overflow".into());
    }
    let mut counts = std::collections::BTreeMap::new();
    for (i, name) in lifecycle_counts::NAMES.iter().enumerate() {
        counts.insert(
            *name,
            after.counts[i]
                .checked_sub(before.counts[i])
                .ok_or("counter regressed")?,
        );
    }
    let returned = if k.is_some() && receipt.status == ReceiptStatus::Committed {
        Some(returned_checksum(&receipt)?)
    } else {
        None
    };
    println!(
        "ORTHOGONAL_ROW {}",
        json!({
            "transaction_id": receipt.transaction_id, "iterations": k, "seed": SEED,
            "backend": backend.to_string(), "status": format!("{:?}", receipt.status),
            "checksum": returned, "gas": receipt.resource_usage.gas_consumed,
            "instructions": receipt.resource_usage.native_instructions,
            "hcalls": receipt.resource_usage.hcalls, "copied_bytes": receipt.resource_usage.copied_bytes,
            "peak_memory": receipt.resource_usage.peak_memory_bytes,
            "fee": receipt.fee_settlement.as_ref().map_or(0, |f| f.fee_amount),
            "counts": counts, "trace": receipt.trace,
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
    if cfg!(feature = "host-mmu-diagnostics") {
        return Err("per-access diagnostics are forbidden for E1".into());
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 4 || args[0] != "--memory-backend" || args[2] != "--bpa" {
        return Err("usage: txplane-orthogonal-pilot --memory-backend software-mmu|host-mmu --bpa PATH; TXPLANE_RISCV32_KERNEL required".into());
    }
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
    for (index, k) in [0u32, 16384, 65536].into_iter().enumerate() {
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
        "ORTHOGONAL_RESULT {}",
        json!({"status":"PASS", "backend":backend.to_string(),
        "transactions":4, "invocations":3, "fallback_count":0, "timing":"NOT_MEASURED"})
    );
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("ORTHOGONAL_ERROR {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reference_is_bounded_and_has_known_results() {
        assert_eq!(checksum(0, SEED), Ok(SEED));
        assert_eq!(checksum(1, 0), Ok(0));
        assert_eq!(checksum(2, 0), Ok(1));
        assert_eq!(checksum(65537, SEED), Err("iteration limit"));
        assert_ne!(checksum(16384, SEED), checksum(65536, SEED));
    }
}
