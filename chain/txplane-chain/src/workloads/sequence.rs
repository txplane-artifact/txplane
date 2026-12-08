//! One bounded, real ledger sequence per process. JSON work is outside timing.
use super::evidence::{checked_bytes, execute_observed, ns, receipt_json};
use super::protocol::{self, ExecutionRequest};
use super::{
    AccessMode, ArtifactFormat, CALLER, DEFAULT_CONTRACT_ID, DEFAULT_RESOURCE_LIMIT, Digest,
    DynError, FALLBACK_COUNT, GAS_OBJECT_ID, Instant, LedgerObject, OwnerIdentity,
    PERFORMANCE_OBJECT_ID, PathBuf, ReceiptStatus, Sha256,
    TransactionBuilder, TransactionRunner, VmRouter, bpa, bpa_artifact_ids,
    build_runner_with_genesis, contract_closure, ensure_deployed_selected_entry, hex_bytes,
    metadata_placeholder_abi, submit_contract_with_objects,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::SystemTime;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    execution: ExecutionRequest,
    #[serde(default)]
    diagnostic: bool,
    sequence_id: String,
    cell_id: String,
    seed: i64,
    repetition: u32,
    bpa: PathBuf,
    kernel: PathBuf,
    bpa_sha256: String,
    kernel_sha256: String,
    module: String,
    function: String,
    entry_id: u32,
    calls: u32,
    object_bytes: u32,
    warmup_transactions: u32,
    measured_transactions: u32,
    resource_limit: u64,
}

impl Request {
    fn validate(&self) -> Result<(), DynError> {
        self.execution.validate(CALLER, self.diagnostic)?;
        if self.schema != "txplane.t6-sequence.request.v2"
            || self.sequence_id.is_empty()
            || self.cell_id.is_empty()
            || !matches!(self.calls, 1 | 8)
            || !matches!(self.object_bytes, 4 | 4096)
            || self.warmup_transactions > 64
            || self.measured_transactions == 0
            || 1 + u64::from(self.warmup_transactions) + u64::from(self.measured_transactions)
                > 4096
            || self.resource_limit != DEFAULT_RESOURCE_LIMIT
            || !matches!(
                (self.module.as_str(), self.function.as_str()),
                ("call_router", "call_capability")
                    | ("group_caller", "performance")
                    | ("group_isolated", "performance_full")
                    | ("group_callee", "performance_static")
            )
        {
            return Err("invalid trust-group sequence request, target, sample bound or budget".into());
        }
        Ok(())
    }
}

fn object(runner: &TransactionRunner<VmRouter>) -> Result<Value, DynError> {
    let value = runner
        .object(PERFORMANCE_OBJECT_ID)
        .ok_or("scan object disappeared")?;
    let OwnerIdentity::Account(owner) = value.owner else {
        return Err("scan object owner is not an account".into());
    };
    Ok(
        json!({"object_id": value.id, "owner_account": owner, "version": value.version,
        "object_type_id": value.object_type_id, "length": value.data.len(),
        "sha256": hex_bytes(&Sha256::digest(&value.data))}),
    )
}

// Keep the two timing boundaries and their before/after observations together
// so a refactor cannot silently move serialisation/readback into the hot loop.
#[allow(clippy::too_many_lines)]
fn produce(request: &Request) -> Result<Value, DynError> {
    request.validate()?;
    let code = checked_bytes(&request.bpa, &request.bpa_sha256)?;
    let kernel = protocol::checked_kernel(&request.kernel, &request.kernel_sha256)?;
    let package = bpa::read_verified_package(&code)?;
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let member = package
        .modules
        .iter()
        .find(|m| m.name == request.module)
        .ok_or("missing selected member")?;
    let entry = member
        .contract_manifest
        .entries
        .iter()
        .find(|e| e.name == request.function)
        .ok_or("missing selected entry")?;
    if entry.entry_id != request.entry_id
        || entry.parameters != ["u32"]
        || entry.returns != ["u32"]
        || entry.object_slots.len() != 1
        || !member.contract_manifest.bound_objects.is_empty()
    {
        return Err("frozen entry metadata mismatch".into());
    }
    let dependencies = contract_closure(&package, &artifacts, &request.module)?;
    let selected_id = artifacts[&request.module];
    let indexes = package
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| (artifacts[&m.name], i))
        .collect();
    let mut runner = build_runner_with_genesis(
        &kernel,
        request.resource_limit,
        CALLER,
        true,
        None,
        false,
        &[],
        request.diagnostic,
        request.execution.formal_loop()?,
        request.execution.static_validation()?,
        |_| Ok(()),
    )?;
    let mut data = vec![0; request.object_bytes as usize];
    *data.last_mut().ok_or("empty object")? = 7;
    let object_type_id = super::seed_input_type(&mut runner,
        &package, &artifacts, &request.module, entry.object_slots[0].object_type_id,
    )?;
    runner.put_genesis_object(LedgerObject {
        id: PERFORMANCE_OBJECT_ID,
        version: 0,
        owner: OwnerIdentity::Account(CALLER),
        object_type_id,
        data,
    })?;
    let before = object(&runner)?;
    let clock = Instant::now();
    let deployment = TransactionBuilder::deploy(
        1,
        DEFAULT_CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        code,
        metadata_placeholder_abi(),
    )
    .caller(CALLER)
    .resource_limit(request.resource_limit)
    .encode()?;
    runner.submit_transaction(&deployment)?;
    let diagnostic = cfg!(feature = "workload-measurement");
    let (start, end, deployed, cost) = execute_observed(&mut runner, clock, diagnostic)?;
    // Retain receipts in a bounded vector, with no serialisation/readback in the hot loop.
    let total = request.warmup_transactions + request.measured_transactions;
    let mut rows = Vec::with_capacity(total as usize + 1);
    let mut states = Vec::new();
    let mut ok = matches!(deployed.status, ReceiptStatus::Committed);
    let local = entry.object_slots[0].object_type_id;
    let input_type_binding = if ok {
        let defining = package.modules.iter().find(|candidate| {
            candidate.contract_manifest.creatable_object_types.contains(&local)
                && runner.declared_object_type(artifacts[&candidate.name], local) == Some(object_type_id)
        }).ok_or("sequence input type has no published defining member")?;
        let code_id = artifacts[&defining.name];
        let manifest = runner.contract_manifest(code_id).ok_or("defining contract manifest missing")?;
        json!({"defining_member": defining.name, "defining_artifact": code_id,
            "local_type_id":local, "deployed_type_id":object_type_id,
            "create_set":manifest.creatable_object_types})
    } else {
        Value::Null
    };
    rows.push(("deploy", start, end, deployed, cost));
    let mut measurement_start = 0;
    let mut measurement_end = 0;
    let mut measurement_state = Value::Null;
    let payload = request.calls.to_le_bytes();
    if ok {
        ensure_deployed_selected_entry(&runner, selected_id, &request.module, &request.function)?;
        for index in 0..total {
            if index == request.warmup_transactions {
                measurement_state = json!({"object": object(&runner)?,
                    "gas_version": runner.gas_object(GAS_OBJECT_ID).ok_or("missing gas object")?.version});
                measurement_start = ns(clock);
            }
            let version = runner
                .object(PERFORMANCE_OBJECT_ID)
                .ok_or("missing scan object")?
                .version;
            submit_contract_with_objects(
                &mut runner,
                u64::from(index) + 2,
                selected_id,
                CALLER,
                request.resource_limit,
                &request.module,
                &request.function,
                &payload,
                &dependencies,
                &[(PERFORMANCE_OBJECT_ID, version, AccessMode::Read)],
            )?;
            let before = request.diagnostic.then(|| object(&runner)).transpose()?;
            let (start, end, receipt, cost) = execute_observed(&mut runner, clock, diagnostic)?;
            let after = request.diagnostic.then(|| object(&runner)).transpose()?;
            if request.diagnostic {
                states.push((before, after));
            }
            let role = if index < request.warmup_transactions {
                "warmup"
            } else {
                "measure"
            };
            if role == "measure" {
                measurement_end = end;
            }
            ok = matches!(receipt.status, ReceiptStatus::Committed);
            rows.push((role, start, end, receipt, cost));
            if !ok {
                break;
            }
        }
    }
    let after = object(&runner)?;
    let transactions = rows.iter().enumerate().map(|(i, (role, start, end, receipt, cost))| {
        // A missing observation invalidates admission, but must never discard
        // the original execution evidence needed to diagnose that failure.
        let mut recorded = receipt_json(receipt, &indexes, dependencies.len(), *role == "deploy")
            .unwrap_or_else(|error| json!({"observation_error": error.to_string(),
                "raw_status": format!("{:?}", receipt.status), "trace": receipt.trace,
                "canonical_receipt_hex": crate::abi::encode_receipt(receipt)
                    .map(|bytes| hex_bytes(&bytes)).ok()}));
        if request.diagnostic {
            if let Some(trace) = receipt.trace.iter().find_map(|s| s.strip_prefix("txplane-workload-observation-v1;")) {
                recorded["workload_observation"] = serde_json::from_str(trace).unwrap_or(Value::Null);
            }
        }
        json!({
        "object_before": i.checked_sub(1).and_then(|j| states.get(j)).and_then(|s| s.0.as_ref()),
        "object_after": i.checked_sub(1).and_then(|j| states.get(j)).and_then(|s| s.1.as_ref()),
        "role": role, "service_start_ns": start, "service_end_ns": end,
        "module": request.module, "function": request.function, "payload_hex": hex_bytes(&payload),
        "lifecycle_phase": if *role == "deploy" { "deploy" } else if receipt.transaction_id == 2 { "first-invoke" } else { "materials-reused-new-session" },
        "receipt": recorded, "host_cost": cost
    })}).collect::<Vec<_>>();
    let process = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos()
    );
    Ok(
        json!({"schema": protocol::SCHEMA, "workload_id": "W-T6-SCAN", "type_identity_scheme": "code-local-v1",
        "type_protocol":protocol::DEFINED_WRITER,
        "test_only": false, "diagnostic": request.diagnostic, "sequence_id": request.sequence_id,
        "cell_id": request.cell_id, "seed": request.seed, "repetition": request.repetition,
        "terminal_status": if ok { "completed" } else { "unexpected-rejection" },
        "process_instance_id": process, "ledger_instance_id": format!("{process}:ledger"),
        "factory_instance_id": format!("{process}:factory"),
        "backend": "TxPlaneRv32", "fallback_count": FALLBACK_COUNT,
        "kernel_sha256": request.kernel_sha256, "bpa_sha256": request.bpa_sha256,
        "driver_sha256": hex_bytes(&Sha256::digest(std::fs::read(std::env::current_exe()?)?)),
        "entry_id": entry.entry_id, "resource_limit": request.resource_limit,
        "input_type_binding":input_type_binding,
        "object_before": before, "object_after": after, "measurement_start_state": measurement_state,
        "measure_start_ns": measurement_start, "measure_end_ns": measurement_end,
        "transactions": transactions, "clock": "process-relative std::time::Instant nanoseconds",
        "unavailable_metrics": {"vm_ns": "not-collected", "exclusive_stages": "not-collected", "host_rss": "not-collected"}}),
    )
}

pub(super) fn main(args: &[String]) -> Result<(), DynError> {
    if args == ["--capabilities"] {
        println!("{}", protocol::capabilities("t6"));
        return Ok(());
    }
    if args.len() != 2 {
        return Err("usage: --t6-sequence REQUEST.json NEW-OUTPUT.json".into());
    }
    let bytes = std::fs::read(&args[0])?;
    let request: Request = serde_json::from_slice(&bytes)?;
    request.validate()?;
    protocol::publish(
        std::path::Path::new(&args[1]),
        &bytes,
        &request.execution,
        "t6",
        || produce(&request),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unbounded_and_non_t6_requests() {
        let value = json!({"schema":"txplane.t6-sequence.request.v2","sequence_id":"s","cell_id":"c",
            "seed":0,"repetition":0,"execution": {"logical_sequence_id":"unit","attempt_id":1,"configuration":protocol::configuration(42,false)},"bpa":"x","kernel":"k","bpa_sha256":"x","kernel_sha256":"k",
            "module":"group_callee","function":"performance_static","entry_id":1,"calls":1,
            "object_bytes":4,"warmup_transactions":3,"measured_transactions":20,"resource_limit":5000000});
        let good: Request = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            good.validate().is_ok(),
            protocol::test_sequence_profile_available()
        );
        let mut diagnostic = value.clone();
        diagnostic["diagnostic"] = json!(true);
        assert!(
            serde_json::from_value::<Request>(diagnostic.clone())
                .unwrap()
                .validate()
                .is_err()
        );
        diagnostic["execution"]["configuration"] = protocol::configuration(42, true);
        assert_eq!(
            serde_json::from_value::<Request>(diagnostic)
                .unwrap()
                .validate()
                .is_ok(),
            cfg!(feature = "workload-measurement")
        );
        for measured in [2000, 4092] {
            let mut candidate = value.clone();
            candidate["measured_transactions"] = json!(measured);
            assert_eq!(
                serde_json::from_value::<Request>(candidate)
                    .unwrap()
                    .validate()
                    .is_ok(),
                protocol::test_sequence_profile_available()
            );
        }
        for (key, bad) in [
            ("calls", json!(2)),
            ("object_bytes", json!(8192)),
            ("measured_transactions", json!(0)),
            ("measured_transactions", json!(4093)),
            ("measured_transactions", json!(u32::MAX)),
            ("warmup_transactions", json!(65)),
            ("resource_limit", json!(1)),
            ("function", json!("other")),
        ] {
            let mut candidate = value.clone();
            candidate[key] = bad;
            assert!(
                serde_json::from_value::<Request>(candidate)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        let mut extra = value;
        extra["fake_receipt"] = json!(true);
        assert!(serde_json::from_value::<Request>(extra).is_err());
    }
}
