//! G2 drives real deployment, object authorization, cross-domain calls and receipts.
use super::evidence::execute_next;
use super::private_reset::thread_cpu_now;
use super::*;
use serde_json::{Value, json};
use std::{fs::OpenOptions, io::Write};

/// Both calibration runtimes expose the active directory through the public ledger.
pub(super) fn published_type_rule(runner: &TransactionRunner<VmRouter>, id: u32) -> Result<Value, DynError> {
    use txplane_abi::suite::stable_v1::execution_profile::ObjectTypeRuntimeEntryV1;
    let object = runner.object(BootstrapIds::STANDALONE.object_type_directory)
        .ok_or("published object type directory missing")?;
    let rows = object.data.chunks_exact(ObjectTypeRuntimeEntryV1::BYTE_LEN);
    if !rows.remainder().is_empty() {
        return Err("truncated object type directory".into());
    }
    let mut result = None;
    for bytes in rows {
        let row = ObjectTypeRuntimeEntryV1::from_le_bytes(bytes).ok_or("invalid object type rule")?;
        if row.object_type_id == id {
            if result.is_some() {
                return Err("duplicate published object type rule".into());
            }
            result = Some(json!({"object_type_id":id,"layout_ref":row.object_layout_ref,
                "max_logical_length":row.max_logical_length,"capacity_length":row.capacity_length}));
        }
    }
    result.ok_or_else(|| "published object type missing from active directory".into())
}
pub(super) fn build_info() -> Value {
    #[cfg(any(
        feature = "e07-ipc-copy",
        feature = "e07-ipc-share-ro",
        feature = "e07-ipc-cow-rw",
        feature = "e07-ipc-handoff-rw",
        feature = "e07-transport-isolated"
    ))]
    return json!({"reference_paths":true,"transport_mode":riscv32_vm::e07_transport::transport_name(),
        "probe_mode":riscv32_vm::e07_cleanup::PROBE_MODE,"cleanup_policy":"dirty-pages",
        "phase_timing":cfg!(feature = "e07-phase-timing")});
    #[cfg(not(any(
        feature = "e07-ipc-copy",
        feature = "e07-ipc-share-ro",
        feature = "e07-ipc-cow-rw",
        feature = "e07-ipc-handoff-rw",
        feature = "e07-transport-isolated"
    )))]
    json!({"reference_paths":false,"transport_mode":"production","probe_mode":"off","cleanup_policy":"dirty-pages"})
}
pub(super) fn execute(
    runner: &mut TransactionRunner<VmRouter>,
    clock: Instant,
) -> Result<(u64, u64, u64, crate::abi::TransactionReceipt, Value), DynError> {
    #[cfg(all(
        any(feature = "e07-probe-count", feature = "e07-probe-trace"),
        any(
            feature = "e07-ipc-copy",
            feature = "e07-ipc-share-ro",
            feature = "e07-ipc-cow-rw",
            feature = "e07-ipc-handoff-rw",
            feature = "e07-transport-isolated"
        )
    ))]
    riscv32_vm::e07_transport::reset();
    #[cfg(all(
        any(
            feature = "e07-ipc-copy",
            feature = "e07-ipc-share-ro",
            feature = "e07-ipc-cow-rw",
            feature = "e07-ipc-handoff-rw",
            feature = "e07-transport-isolated"
        ),
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    riscv32_vm::opt008_probe::reset();
    #[cfg(feature = "e07-phase-timing")]
    riscv32_vm::e07_phase::reset();
    let cpu = thread_cpu_now()?;
    let (start, end, receipt) = execute_next(runner, clock)?;
    let cpu = thread_cpu_now()?
        .checked_sub(cpu)
        .ok_or("CPU clock moved backwards")?;
    #[cfg(all(
        any(feature = "e07-probe-count", feature = "e07-probe-trace"),
        any(
            feature = "e07-ipc-copy",
            feature = "e07-ipc-share-ro",
            feature = "e07-ipc-cow-rw",
            feature = "e07-ipc-handoff-rw",
            feature = "e07-transport-isolated"
        )
    ))]
    let probe = riscv32_vm::e07_transport::snapshot();
    #[cfg(not(all(
        any(feature = "e07-probe-count", feature = "e07-probe-trace"),
        any(
            feature = "e07-ipc-copy",
            feature = "e07-ipc-share-ro",
            feature = "e07-ipc-cow-rw",
            feature = "e07-ipc-handoff-rw",
            feature = "e07-transport-isolated"
        )
    )))]
    let probe = Value::Null;
    #[cfg(all(
        any(
            feature = "e07-ipc-copy",
            feature = "e07-ipc-share-ro",
            feature = "e07-ipc-cow-rw",
            feature = "e07-ipc-handoff-rw",
            feature = "e07-transport-isolated"
        ),
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    let probe = {
        let mut p = probe;
        p["opt008"] = riscv32_vm::opt008_probe::snapshot();
        p
    };
    #[cfg(feature = "e07-phase-timing")]
    let probe = {
        let mut value = if probe.is_null() { json!({}) } else { probe };
        value["phases"] = riscv32_vm::e07_phase::snapshot();
        value
    };
    Ok((start, end, cpu, receipt, probe))
}
pub(super) fn main(args: &[String]) -> Result<(), DynError> {
    if args == ["--capabilities"] {
        println!(
            "{}",
            json!({"schema":"txplane.ipc-object.capabilities.v1","compiled":build_info()})
        );
        return Ok(());
    }
    if args.len() != 2 {
        return Err("usage: --ipc-object-sequence REQUEST.json NEW-OUTPUT.json".into());
    }
    let bytes = std::fs::read(&args[0])?;
    let request = serde_json::from_slice(&bytes)?;
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[1])?;
    let mut result = super::ipc_object_scale::produce(request)?;
    result["request_sha256"] = json!(hex_bytes(&Sha256::digest(&bytes)));
    serde_json::to_writer_pretty(&mut out, &result)?;
    out.write_all(b"\n")?;
    if result["terminal_status"] != "completed" {
        return Err("G2 sequence failed; raw retained".into());
    }
    Ok(())
}
