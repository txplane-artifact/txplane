//! Receipt decoding and timing shared by all real workload sequence frontends.
use super::{BTreeMap, Digest, DynError, Instant, PathBuf, ReceiptStatus, Sha256, hex_bytes};
use crate::abi::TransactionReceipt;
use serde_json::{Value, json};

/// Every sequence uses the same service boundary. Transaction preparation and
/// output encoding stay outside it; the outer sequence clock includes preparation.
pub(super) fn execute_next(
    runner: &mut super::TransactionRunner<super::VmRouter>,
    clock: Instant,
) -> Result<(u64, u64, TransactionReceipt), DynError> {
    if runner.pending_len() != 1 {
        return Err("sequence must have exactly one submitted transaction".into());
    }
    #[cfg(feature = "workload-measurement")]
    crate::workload_stages::begin(clock);
    #[cfg(all(feature = "workload-measurement", target_os = "linux"))]
    let host_start = super::host_execution_diagnostics::begin()?;
    #[cfg(feature = "workload-measurement")]
    let cpu_start = super::cost_measurement::begin()?;
    #[cfg(all(feature = "workload-measurement", feature = "mmu-flow-profile"))]
    super::mmu_sequence_profile::begin();
    let start = ns(clock);
    let receipt = runner
        .run_next()
        .ok_or("missing submitted transaction receipt")?;
    let end = ns(clock);
    #[cfg(all(feature = "workload-measurement", feature = "mmu-flow-profile"))]
    super::mmu_sequence_profile::finish(receipt.transaction_id);
    #[cfg(feature = "workload-measurement")]
    super::cost_measurement::finish(cpu_start, receipt.transaction_id)?;
    #[cfg(all(feature = "workload-measurement", target_os = "linux"))]
    super::host_execution_diagnostics::finish(host_start, receipt.transaction_id)?;
    #[cfg(feature = "workload-measurement")]
    crate::workload_stages::finish(receipt.transaction_id, start, end);
    Ok((start, end, receipt))
}

/// Share optional function-cost collection between ordinary and trust-group diagnostics.
/// Session setup and JSON assembly remain outside the measured service window.
pub(super) fn execute_observed(
    runner: &mut super::TransactionRunner<super::VmRouter>,
    clock: Instant,
    diagnostic: bool,
) -> Result<(u64, u64, TransactionReceipt, Value), DynError> {
    #[cfg(feature = "workload-measurement")]
    let session = diagnostic.then(riscv32_vm::core::host_cost::Session::start);
    #[cfg(feature = "jump-target-counts")]
    let jump_session = diagnostic.then(riscv32_vm::core::jump_target_diagnostics::Session::start);
    #[cfg(feature = "restore-lookup-diagnostics")]
    let restore_session =
        diagnostic.then(riscv32_vm::core::restore_lookup_diagnostics::Session::start);
    #[cfg(feature = "page-restore-copy-diagnostics")]
    let page_copy_session =
        diagnostic.then(riscv32_vm::core::page_restore_copy_diagnostics::Session::start);
    #[cfg(feature = "g5-metadata-diagnostics")]
    let metadata_session = diagnostic.then(riscv32_vm::core::metadata_diagnostics::Session::start);
    let (start, end, receipt) = execute_next(runner, clock)?;
    #[cfg(feature = "workload-measurement")]
    let cost = session
        .map(|s| {
            json!({"schema": "txplane.host-cost.v1", "rows": s.finish(),
                "boundary": "synchronous run_next; diagnostic only; named observer-only snapshots/translations excluded; inclusive timings overlap",
                "unavailable": ["all allocator releases", "all hash sites", "hardware MMU"]})
        })
        .unwrap_or(Value::Null);
    #[cfg(not(feature = "workload-measurement"))]
    let cost = {
        let _ = diagnostic;
        Value::Null
    };
    #[cfg(feature = "jump-target-counts")]
    let cost = if let Some(session) = jump_session {
        let mut cost = cost;
        cost["jump_targets"] = session.finish();
        cost
    } else {
        cost
    };
    #[cfg(feature = "restore-lookup-diagnostics")]
    let cost = if let Some(session) = restore_session {
        let mut cost = cost;
        cost["restore_lookup"] = session.finish();
        cost
    } else {
        cost
    };
    #[cfg(feature = "g5-metadata-diagnostics")]
    let cost = if let Some(session) = metadata_session {
        let mut cost = cost;
        cost["g5_metadata"] = session.finish();
        cost
    } else {
        cost
    };
    #[cfg(feature = "page-restore-copy-diagnostics")]
    let cost = if let Some(session) = page_copy_session {
        let mut cost = cost;
        cost["page_restore_copy"] = session.finish();
        cost
    } else {
        cost
    };
    Ok((start, end, receipt, cost))
}

pub(super) fn ns(clock: Instant) -> u64 {
    u64::try_from(clock.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

pub(super) fn checked_bytes(path: &PathBuf, expected: &str) -> Result<Vec<u8>, DynError> {
    let bytes = std::fs::read(path)?;
    if hex_bytes(&Sha256::digest(&bytes)) != expected {
        return Err(format!("frozen artifact changed: {}", path.display()).into());
    }
    Ok(bytes)
}

fn trace_field<'a>(
    receipt: &'a TransactionReceipt,
    prefix: &str,
    key: &str,
) -> Result<&'a str, DynError> {
    let values: Vec<_> = receipt
        .trace
        .iter()
        .filter(|row| row.starts_with(prefix))
        .flat_map(|row| row.split(';').skip(1))
        .filter_map(|field| field.split_once('='))
        .filter(|(name, _)| *name == key)
        .map(|(_, value)| value)
        .collect();
    if values.len() != 1 {
        return Err(format!("missing/duplicate observation {prefix}:{key}").into());
    }
    Ok(values[0])
}

pub(super) fn receipt_json(
    receipt: &TransactionReceipt,
    ids: &BTreeMap<u64, usize>,
    dependencies: usize,
    deploy: bool,
) -> Result<Value, DynError> {
    let committed = matches!(receipt.status, ReceiptStatus::Committed);
    #[cfg(feature = "workload-measurement")]
    let mut loaded: Vec<usize> = Vec::new();
    #[cfg(not(feature = "workload-measurement"))]
    let loaded: Vec<usize> = Vec::new();
    let returned = if !deploy && committed {
        #[cfg(feature = "workload-measurement")]
        {
            for id in trace_field(receipt, "txplane-loaded-artifacts-v1;", "artifacts")?.split(',')
            {
                loaded.push(
                    *ids.get(&id.parse::<u64>()?)
                        .ok_or("unknown loaded artifact")?,
                );
            }
            loaded.sort_unstable();
            if loaded.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err("duplicate loaded artifact".into());
            }
        }
        let returned = trace_field(receipt, "txplane-suite4-result-v1;", "returned")?;
        if returned == "-" {
            String::new()
        } else {
            returned.to_owned()
        }
    } else {
        String::new()
    };
    let metrics = &receipt.resource_usage;
    let cache = if !deploy && committed {
        let mut result = serde_json::Map::new();
        for key in ["cache_hits", "cache_misses", "parse_ns", "prelink_ns"] {
            result.insert(
                key.into(),
                json!(trace_field(receipt, "txplane-suite4-cache-v1;", key)?.parse::<u64>()?),
            );
        }
        Value::Object(result)
    } else {
        Value::Null
    };
    let loaded = if cfg!(feature = "workload-measurement") {
        json!(loaded)
    } else {
        Value::Null
    };
    Ok(json!({"transaction_id": receipt.transaction_id,
        "status": if committed { "Committed" } else { "Rejected" },
        "raw_status": format!("{:?}", receipt.status),
        "instruction_verification": if deploy && committed && receipt.trace.iter().any(|row| row.contains("policy=")) { "passed" } else { "not-applicable" },
        "returned_hex": returned, "native_instructions": metrics.native_instructions,
        "gas_consumed": metrics.gas_consumed, "kcalls": metrics.kcalls, "hcalls": metrics.hcalls,
        "cross_domain_calls": metrics.cross_domain_calls, "copied_bytes": metrics.copied_bytes,
        "peak_memory_bytes": metrics.peak_memory_bytes,
        "object_effect_count": receipt.changed_objects.len() + receipt.created_objects.len() + receipt.deleted_objects.len(),
        "changed_objects": receipt.changed_objects, "created_objects": receipt.created_objects,
        "deleted_objects": receipt.deleted_objects, "events_hex": receipt.events.iter().map(|v| hex_bytes(v)).collect::<Vec<_>>(),
        "events": receipt.event_materials.iter().map(|e| json!({"frame_id": e.source_frame_id,
            "contract_handle": e.emitter_contract_handle, "event_type": e.event_type,
            "topics_hex": hex_bytes(&e.topics), "payload_hex": hex_bytes(&e.payload)})).collect::<Vec<_>>(),
        "failure": receipt.failure.as_ref().map(|f| json!({"kind": format!("{:?}", f.kind),
            "error_code": f.error_code, "source_frame_id": f.source_frame_id,
            "source_contract_handle": f.source_contract_handle, "message_hex": hex_bytes(&f.message)})),
        "package_member_count": ids.len(), "dependency_count": dependencies, "loaded_members": loaded,
        "loaded_members_source": if cfg!(feature = "workload-measurement") {
            "successful VM image registry resolution; BPA unit indexes"
        } else { "not-compiled" },
        "cache": cache, "trace": receipt.trace,
        "canonical_receipt_hex": hex_bytes(&crate::abi::encode_receipt(receipt)?)}))
}
