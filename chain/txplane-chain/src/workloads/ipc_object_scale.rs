//! G2 object-scale-v2: real CREATE, full object data and evolving transactions.
//! Uses the existing runner, transport builds, grants, receipts and service clock.
use super::evidence::{checked_bytes, ns, receipt_json};
use super::ipc_object::{build_info, execute, published_type_rule};
use super::private_reset::{calibrate_clocks, process_memory};
use super::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::SystemTime;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactInput {
    path: PathBuf,
    sha256: String,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum RangePattern {
    CycleWindows,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    schema: String,
    sequence_id: String,
    bpa: ArtifactInput,
    kernel: ArtifactInput,
    semantic: String,
    size: u32,
    calls: u32,
    write_bytes: u32,
    #[serde(default)]
    pattern: Option<RangePattern>,
    #[serde(default)]
    distinct_windows: Option<u32>,
    seed: u32,
    scenario: String,
    resource_limit: u64,
    max_effect_material_bytes: u32,
    warmup_transactions: u32,
    measured_transactions: u32,
}

impl Request {
    fn validate(&self) -> Result<(), DynError> {
        let valid_work = match (self.schema.as_str(), self.pattern) {
            ("txplane.ipc-object.request.v3", None) if self.distinct_windows.is_none() => {
                [0, self.size / 4, self.size].contains(&self.write_bytes)
            }
            ("txplane.ipc-object.request.v5", Some(RangePattern::CycleWindows)) => {
                self.semantic == "rw"
                    && self.write_bytes >= 4096 && self.write_bytes % 4096 == 0
                    && self.distinct_windows.is_some_and(|windows| {
                        windows > 0 && windows <= self.calls && self.calls % windows == 0
                            && self.write_bytes.checked_mul(windows)
                                .is_some_and(|span| span <= self.size.min(128 * 1024))
                    })
            }
            _ => false,
        };
        if !valid_work || self.sequence_id.is_empty()
            || !matches!(self.semantic.as_str(), "ro" | "rw")
            || !matches!(self.size, 4096 | 16384 | 65536 | 262144 | 1048576)
            || !matches!(self.calls, 1 | 2 | 4 | 8 | 16)
            || (self.semantic == "ro" && self.write_bytes != 0)
            || self.seed == 0
            || self.resource_limit == 0
            || self.max_effect_material_bytes <= self.size
            || self.warmup_transactions > 2
            || !(1..=100).contains(&self.measured_transactions)
            || !matches!(
                self.scenario.as_str(),
                "normal"
                    | "user-fail"
                    | "oog"
                    | "fault"
                    | "unauthorized"
                    | "ro-write"
                    | "router-write"
            )
            || (self.scenario == "ro-write" && self.semantic != "ro")
            || (self.scenario == "router-write" && self.semantic != "rw")
            || (matches!(self.scenario.as_str(), "user-fail" | "oog" | "fault")
                && self.write_bytes == 0)
            || (self.scenario != "normal"
                && (self.warmup_transactions != 0 || self.measured_transactions != 1))
        {
            return Err("invalid G2 object-scale-v2 request".into());
        }
        if !cfg!(feature = "e07-object-source") {
            return Err("G2 object-scale requires the common immutable-source build policy".into());
        }
        let mode = build_info();
        match mode["transport_mode"].as_str() {
            Some("ipc-share-ro") if self.semantic == "rw" => return Err("RO transport cannot execute RW workload".into()),
            Some("ipc-handoff-rw") if self.semantic == "ro" => return Err("RW transport cannot execute RO workload".into()),
            _ => (),
        }
        Ok(())
    }
}

/// Preallocated storage for independent snapshots of the real committed object.
/// Hex and JSON encoding happen once the last service interval has ended.
struct ObjectReadbacks {
    bytes: Vec<u8>,
    object_len: usize,
    next_offset: usize,
}

struct CapturedObject {
    offset: usize,
    id: u64,
    version: u64,
    owner: OwnerIdentity,
    object_type_id: u32,
}

impl ObjectReadbacks {
    fn new(object_len: usize, snapshots: usize) -> Self {
        // A nonzero fill touches the evidence buffer during fixture setup.
        // All measured modes capture the same number of complete object states.
        Self {
            bytes: vec![0xa5; object_len * snapshots],
            object_len,
            next_offset: 0,
        }
    }

    fn capture(
        &mut self,
        runner: &TransactionRunner<VmRouter>,
        id: u64,
    ) -> Result<CapturedObject, DynError> {
        let object = runner.object(id).ok_or("G2 created object disappeared")?;
        if object.data.len() != self.object_len {
            return Err("G2 committed object length changed".into());
        }
        let offset = self.next_offset;
        self.next_offset += self.object_len;
        self.bytes[offset..self.next_offset].copy_from_slice(&object.data);
        Ok(CapturedObject {
            offset,
            id: object.id,
            version: object.version,
            owner: object.owner,
            object_type_id: object.object_type_id,
        })
    }

    fn json(&self, object: CapturedObject) -> Value {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let data = &self.bytes[object.offset..object.offset + self.object_len];
        let mut encoded = String::with_capacity(data.len() * 2);
        for &byte in data {
            encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
            encoded.push(char::from(DIGITS[usize::from(byte & 15)]));
        }
        let mut value = json!({"id":object.id,"version":object.version,
            "owner":format!("{:?}",object.owner),"object_type_id":object.object_type_id});
        value["data_hex"] = Value::String(encoded);
        value
    }
}

pub(super) fn produce(req: Request) -> Result<Value, DynError> {
    req.validate()?;
    let measurement = calibrate_clocks()?;
    let preparation = Instant::now();
    let code = checked_bytes(&req.bpa.path, &req.bpa.sha256)?;
    let kernel = protocol::checked_kernel(&req.kernel.path, &req.kernel.sha256)?;
    let package = bpa::read_verified_package(&code)?;
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let dependencies = contract_closure(&package, &artifacts, "ipc_a")?;
    let indexes = package
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| (artifacts[&m.name], i))
        .collect();
    let mut runner = build_runner_with_type_capacity(
        &kernel,
        req.resource_limit,
        CALLER,
        true,
        None,
        false,
        &[],
        false,
        "reference-with-step-quiet",
        "full",
        None,
        req.size,
        req.max_effect_material_bytes,
        |_| Ok(()),
    )?;
    let engine = TxPlaneRv32Factory::interpreter_configuration();
    if engine.get("memory_backend").map(String::as_str) != Some("software-mmu") {
        return Err("G2 object-scale requires software MMU".into());
    }
    let clock = Instant::now();
    let preparation_ns = u64::try_from(clock.duration_since(preparation).as_nanos())?;
    let deployment = TransactionBuilder::deploy(
        1,
        DEFAULT_CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        code,
        metadata_placeholder_abi(),
    )
    .caller(CALLER)
    .resource_limit(req.resource_limit)
    .encode()?;
    runner.submit_transaction(&deployment)?;
    let (start, end, cpu, receipt, probe) = execute(&mut runner, clock)?;
    if receipt.status != ReceiptStatus::Committed {
        return Err("G2 deployment rejected".into());
    }
    let mut rows = vec![
        json!({"role":"deploy","service_ns":end-start,"thread_cpu_ns":cpu,
        "receipt":receipt_json(&receipt,&indexes,0,true)?,"probe":probe}),
    ];
    let b = artifacts["ipc_b"];
    let types = &runner
        .contract_manifest(b)
        .ok_or("G2 defining member missing")?
        .creatable_object_types;
    let &[deployed_type] = types.as_slice() else {
        return Err("G2 expects one declared type".into());
    };
    let rule = published_type_rule(&runner, deployed_type)?;
    // The only initial-object producer is a real guest CREATE transaction.
    let mut init = Vec::with_capacity(8);
    init.extend_from_slice(&req.size.to_le_bytes());
    init.extend_from_slice(&req.seed.to_le_bytes());
    let b_dependencies = contract_closure(&package, &artifacts, "ipc_b")?;
    submit_contract_with_objects(
        &mut runner,
        2,
        b,
        CALLER,
        req.resource_limit,
        "ipc_b",
        "prepare",
        &init,
        &b_dependencies,
        &[],
    )?;
    let (start, end, cpu, receipt, probe) = execute(&mut runner, clock)?;
    if receipt.status != ReceiptStatus::Committed || receipt.created_objects.len() != 1 {
        return Err(format!("G2 guest preparation failed: {:?}", receipt).into());
    }
    let object_id = receipt.created_objects[0];
    let mut roles = vec!["cold"];
    if req.scenario == "normal" {
        roles.extend(std::iter::repeat_n(
            "warmup",
            req.warmup_transactions as usize,
        ));
        roles.extend(std::iter::repeat_n(
            "measure",
            req.measured_transactions as usize,
        ));
    } else {
        roles.extend(["failure", "recovery"]);
    }
    let mut readbacks = ObjectReadbacks::new(req.size as usize, 1 + 2 * roles.len());
    let mut invocation_states = Vec::with_capacity(roles.len());
    let prepared = readbacks.capture(&runner, object_id)?;
    rows.push(json!({"role":"prepare","service_ns":end-start,"thread_cpu_ns":cpu,
        "receipt":receipt_json(&receipt,&indexes,b_dependencies.len(),false)?,"probe":probe}));
    let fixture_setup_ns = ns(clock);
    let function = if req.semantic == "ro" {
        "scale_ro"
    } else {
        "scale_rw"
    };
    ensure_deployed_selected_entry(&runner, artifacts["ipc_a"], "ipc_a", function)?;
    let mut ok = true;
    for (i, role) in roles.iter().enumerate() {
        let scenario = if *role != "failure" {
            0
        } else {
            match req.scenario.as_str() {
                "user-fail" => 1,
                "oog" => 2,
                "fault" => 3,
                "unauthorized" => 4,
                "router-write" => 6,
                _ => 5,
            }
        };
        let transaction_index = i as u32 + 1;
        let first = req.distinct_windows.unwrap_or(req.size);
        let args = [
            first,
            req.calls,
            req.write_bytes,
            req.seed,
            transaction_index,
            scenario,
        ];
        let payload: Vec<_> = args.into_iter().flat_map(u32::to_le_bytes).collect();
        let before = readbacks.capture(&runner, object_id)?;
        let version = before.version;
        let access = if req.semantic == "rw" {
            AccessMode::Write
        } else {
            AccessMode::Read
        };
        submit_contract_with_objects(
            &mut runner,
            i as u64 + 3,
            artifacts["ipc_a"],
            CALLER,
            req.resource_limit,
            "ipc_a",
            function,
            &payload,
            &dependencies,
            &[(object_id, version, access)],
        )?;
        let (start, end, cpu, receipt, probe) = execute(&mut runner, clock)?;
        ok = if *role == "failure" {
            receipt.status != ReceiptStatus::Committed
        } else {
            receipt.status == ReceiptStatus::Committed
        };
        let after = readbacks.capture(&runner, object_id)?;
        invocation_states.push((before, after, receipt));
        rows.push(json!({"role":role,"transaction_index":transaction_index,"arguments":args,
            "service_start_ns":start,"service_end_ns":end,"service_ns":end-start,"thread_cpu_ns":cpu,
            "probe":probe}));
        if !ok {
            break;
        }
    }
    let prepared = readbacks.json(prepared);
    rows[1]["state"] = prepared.clone();
    // Keep the canonical receipt encoder's per-byte allocations out of the gaps
    // between measured transactions.
    for (row, (before, after, receipt)) in rows[2..].iter_mut().zip(invocation_states) {
        row["receipt"] = receipt_json(&receipt, &indexes, dependencies.len(), false)?;
        row["fee_settlement"] = json!(receipt.fee_settlement.as_ref().map(|f|
            json!({"gas_used":f.gas_used, "fee_amount":f.fee_amount})));
        row["before"] = readbacks.json(before);
        row["state"] = readbacks.json(after);
    }
    let state_readback_bytes = readbacks.next_offset;
    drop(readbacks);
    let sequence_ns = ns(clock);
    let process = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos()
    );
    let mut output = json!({"schema":"txplane.ipc-object.sequence.v3","protocol":"object-scale-v2",
        "sequence_id":req.sequence_id,"workload_id":"W-IPC-OBJECT","fixture_setup":"guest-create-committed",
        "terminal_status":if ok {"completed"} else {"unexpected-outcome"},"compiled":build_info(),
        "bpa_sha256":req.bpa.sha256,"kernel_sha256":req.kernel.sha256,
        "driver_sha256":hex_bytes(&Sha256::digest(std::fs::read(std::env::current_exe()?)?)),
        "semantic":req.semantic,"size":req.size,"calls":req.calls,"write_bytes":req.write_bytes,
        "seed":req.seed,"scenario":req.scenario,"resource_limit":req.resource_limit,
        "max_effect_material_bytes":req.max_effect_material_bytes,
        "object_id":object_id,"object_type_rule":rule,
        "member_artifact_ids":artifacts,
        "process_instance_id":process,"factory_instance_id":format!("{process}:factory"),
        "ledger_instance_id":format!("{process}:ledger"),"preparation_ns":preparation_ns,
        "fixture_setup_ns":fixture_setup_ns,"sequence_ns":sequence_ns,
        "full_sequence_ns":preparation_ns+sequence_ns,"measurement":measurement,"process_memory":process_memory(),
        "engine":engine,"service_boundary":"run_next only; excludes guest preparation",
        "state_readbacks":"outside service, included in sequence",
        "state_readback_encoding":"full-before-after-deferred-hex-v1",
        "invocation_receipt_encoding":"after-final-service-v1",
        "state_readback_bytes":state_readback_bytes,
        "source_policy":"immutable-ledger-pages-lazy-private-v1"});
    output["prepared_state"] = prepared;
    output["transactions"] = Value::Array(rows);
    if let Some(windows) = req.distinct_windows {
        output["pattern"] = json!(req.pattern);
        output["schema"] = json!("txplane.ipc-object.sequence.v5");
        output["protocol"] = json!("object-write-locality-v2");
        output["distinct_windows"] = json!(windows);
    }
    Ok(output)
}
