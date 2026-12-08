//! E03 real-ledger sequences. Semantic acceptance lives in the independent
//! Python oracle; this producer preserves successful and rejected receipts.
use super::evidence::{checked_bytes, execute_next, ns, receipt_json};
use super::protocol::{self, ExecutionRequest};
use super::*;
use crate::{abi::TransactionReceipt, chain::ledger::LedgerSnapshot};
#[cfg(feature = "foundation-e2e")]
use riscv32_vm::core::test_support::TxPlaneObservationKind;
use riscv32_vm::workload_clock::process_cpu_ns;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::SystemTime;

fn fresh_deploy() -> String {
    "fresh-deploy".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    execution: ExecutionRequest,
    sequence_id: String,
    cell_id: String,
    bpa: PathBuf,
    kernel: PathBuf,
    bpa_sha256: String,
    kernel_sha256: String,
    command: u32,
    declared_members: Vec<String>,
    access: String,
    probe: String,
    temperature: String,
    #[serde(default = "fresh_deploy")]
    cold_setup: String,
    warmup_transactions: u32,
    measured_transactions: u32,
    recovery: bool,
    resource_limit: u64,
    #[serde(default)]
    material_mutation: Option<String>,
    #[serde(default)]
    input_type_definer: Option<String>,
}

impl Request {
    fn validate(&self) -> Result<(), DynError> {
        self.execution.validate_domain(&self.probe)?;
        if self.schema != "txplane.domain-sequence.request.v1"
            || self.input_type_definer.as_ref().is_some_and(|name| {
                name != "e03_a"
                    // The host validator captures the ordinary depth-two business call.
                    || (self.material_mutation.is_some() && self.command != (2 << 8))
            })
            || self.sequence_id.is_empty()
            || self.cell_id.is_empty()
            || self.command & !0x77ff != 0
            || self.command & 0xff > 16
            || !matches!((self.command >> 8) & 7, 1 | 2 | 4)
            || ((self.command >> 12) & 3) > 2
            || (self.command & (1 << 14) != 0 && (self.command >> 8) & 7 < 2)
            || !matches!(self.probe.as_str(), "off" | "count" | "trace")
            || !matches!(self.temperature.as_str(), "cold" | "warm")
            || !matches!(self.cold_setup.as_str(), "fresh-deploy" | "ledger-snapshot")
            || (self.cold_setup == "ledger-snapshot"
                && (self.temperature != "cold"
                    || self.probe != "off"
                    || self.recovery
                    || self.material_mutation.is_some()))
            || !matches!(self.access.as_str(), "read" | "write")
            || self.warmup_transactions > 64
            || !(1..=1024).contains(&self.measured_transactions)
            || (self.temperature == "cold" && self.warmup_transactions != 0)
            || (self.temperature == "cold" && self.measured_transactions > 500)
            || self.warmup_transactions + self.measured_transactions + u32::from(self.recovery) + 1
                > 1089
            || self.resource_limit != DEFAULT_RESOURCE_LIMIT
            || self.declared_members.len() > 9
            || self.declared_members.iter().collect::<BTreeSet<_>>().len()
                != self.declared_members.len()
            || (self.material_mutation.is_some()
                && (self.probe != "trace"
                    || !self.recovery
                    || self.measured_transactions != 1
                    || self.warmup_transactions != 0
                    || self.temperature != "warm"
                    || !cfg!(feature = "foundation-e2e")))
        {
            return Err("invalid frozen E03 sequence request".into());
        }
        Ok(())
    }
}

fn state(runner: &TransactionRunner<VmRouter>) -> Result<Value, DynError> {
    let object = runner
        .object(PERFORMANCE_OBJECT_ID)
        .ok_or("business object missing")?;
    let gas = runner
        .gas_object(GAS_OBJECT_ID)
        .ok_or("gas object missing")?;
    Ok(
        json!({"object_id": object.id, "object_version": object.version,
        "object_owner": format!("{:?}", object.owner), "object_type_id": object.object_type_id,
        "object_hex": hex_bytes(&object.data), "gas_version": gas.version,
        "gas_balance": gas.balance}),
    )
}

fn genesis_runner(
    request: &Request,
    kernel: &[u8],
    probe: WorkloadProbe,
    package: Option<(&bpa::VerifiedBpaPackage, &BTreeMap<String, ArtifactId>)>,
) -> Result<TransactionRunner<VmRouter>, DynError> {
    let mut runner = build_runner_with_genesis(
        kernel,
        request.resource_limit,
        CALLER,
        true,
        None,
        false,
        &[],
        probe,
        request.execution.formal_loop()?,
        request.execution.static_validation()?,
        |_| Ok(()),
    )?;
    let mut data = vec![0; 4096];
    data[4095] = 7;
    let object_type_id = match package {
        Some((verified, artifacts)) => {
            super::seed_input_type(&mut runner, verified, artifacts, "e03_a", PERFORMANCE_OBJECT_TYPE_ID)?
        }
        None => PERFORMANCE_OBJECT_TYPE_ID,
    };
    runner.put_genesis_object(LedgerObject {
        id: PERFORMANCE_OBJECT_ID,
        version: 0,
        owner: OwnerIdentity::Account(CALLER),
        object_type_id,
        data,
    })?;
    Ok(runner)
}

// A snapshot contains owned ledger data, never a runner or a VM/factory handle.
// Always allocate a new factory: restore() alone does not empty its engine pool.
fn restored_runner(
    request: &Request,
    snapshot: &LedgerSnapshot,
    seed_sha256: &str,
) -> Result<(TransactionRunner<VmRouter>, Value), DynError> {
    let factory = TxPlaneRv32Factory::default()
        .with_formal_loop(request.execution.formal_loop()?)?
        .with_static_validation(request.execution.static_validation()?)?;
    let engines = factory.engine_counts();
    let pages = factory.image_page_counts();
    let links = factory.module_link_count();
    if engines != (0, 0) || pages != (0, 0, 0) || links != 0 {
        return Err("cold factory was not created with empty caches".into());
    }
    let router = VmRouter::new().with_backend(VmKind::TxPlaneRv32, factory);
    let mut runner = TransactionRunner::new_with_runtime(
        router,
        RunnerConfig {
            max_resource_limit: request.resource_limit,
            block_height: 1,
            epoch: 1,
            timestamp: 1,
        },
        super::runtime_configuration::selected()?,
    )?;
    runner.restore(snapshot)?;
    let equal = runner.snapshot() == *snapshot;
    let preparation = runner.preparation_build_counts();
    if !equal || preparation != (0, 0) || runner.pending_len() != 0 {
        return Err("cold ledger restore changed its full snapshot or prepared a cache".into());
    }
    Ok((
        runner,
        json!({"mode": "ledger-snapshot", "seed_sha256": seed_sha256,
        "snapshot_equal": equal, "preparation_build_counts": preparation,
        "factory_engine_counts": engines, "factory_image_page_counts": pages,
        "factory_module_links": links}),
    ))
}

fn deploy(
    runner: &mut TransactionRunner<VmRouter>,
    request: &Request,
    code: &[u8],
    id: u64,
    instance_id: &str,
    role: &str,
    clock: Instant,
) -> Result<(Value, TransactionReceipt, bool), DynError> {
    let transaction = TransactionBuilder::deploy(
        id,
        DEFAULT_CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        code.to_vec(),
        metadata_placeholder_abi(),
    )
    .caller(CALLER)
    .resource_limit(request.resource_limit)
    .encode()?;
    runner.submit_transaction(&transaction)?;
    let cpu = process_cpu_ns()?;
    let (start, end, receipt) = execute_next(runner, clock)?;
    let cpu_ns = process_cpu_ns()?
        .checked_sub(cpu)
        .ok_or("CPU clock reversed")?;
    if receipt.status != ReceiptStatus::Committed {
        return Err("valid E03 bundle deployment rejected".into());
    }
    Ok((
        json!({"role": role, "instance_id": instance_id,
        "service_start_ns": start, "service_end_ns": end, "cpu_ns": cpu_ns}),
        receipt,
        true,
    ))
}

fn json_sha256(value: &Value) -> Result<String, DynError> {
    // serde_json::Map uses sorted keys; this is compact UTF-8 without a newline.
    Ok(hex_bytes(&Sha256::digest(serde_json::to_vec(value)?)))
}

// Use the same clocks and bracket order as the service measurements. Retain
// every observation; these are uncertainty bounds, never subtracted from data.
fn calibrate(clock: Instant) -> Result<Value, DynError> {
    let mut wall = Vec::new();
    let mut cpu = Vec::new();
    let mut loops = Vec::new();
    for _ in 0..64 {
        let c = process_cpu_ns()?;
        let start = ns(clock);
        std::hint::black_box(());
        let end = ns(clock);
        wall.push(end - start);
        cpu.push(process_cpu_ns()? - c);
        let start = ns(clock);
        for i in 0..256 {
            std::hint::black_box(i);
        }
        loops.push(ns(clock) - start);
    }
    Ok(json!({"empty_brackets_ns": wall, "cpu_brackets_ns": cpu,
        "empty_loops_ns": loops, "loop_iterations": 256}))
}

#[cfg(any(test, feature = "foundation-e2e"))]
fn corrupt_abi_parameter_count(bytes: &mut [u8]) -> Result<(usize, Vec<u8>), DynError> {
    use txplane_abi::suite::stable_v1::entry_abi::EntryAbiWireView;
    let view = EntryAbiWireView::parse(bytes).ok_or("invalid baseline entry ABI")?;
    // Compact EAC2 inserts its format tag before the parameter count. Keep
    // the encoding/identity valid so this negative reaches semantic derivation.
    let offset = if view.is_compact() { 12 } else { 8 };
    let before = bytes[offset..offset + 4].to_vec();
    bytes[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    Ok((offset, before))
}

#[cfg(feature = "foundation-e2e")]
fn material_probe(
    original: &crate::abi::ExecutionPackage,
    bpa_bytes: &[u8],
    mutation: &str,
) -> Result<Value, DynError> {
    use crate::abi::encode_execution_package;
    use txplane_abi::suite::stable_v1::entry_abi::validate_entry_metadata_bundle_v2;
    let canonical = encode_execution_package(original)?;
    let mut changed = original.clone();
    let plan = changed
        .domain_load_plans
        .iter_mut()
        .find(|p| p.members.len() >= 3)
        .ok_or("material probe requires actual group plan")?;
    let (layer, before, after, error) = match mutation {
        "member-hash-changed" => {
            let valid = bpa::read_verified_package(bpa_bytes)?;
            let member = &valid.modules[0];
            let needle = &member.elf;
            let offset = bpa_bytes
                .windows(needle.len())
                .position(|w| w == needle)
                .ok_or("verified ELF is not present verbatim in BPA")?
                + needle.len()
                - 1;
            let mut corrupt = bpa_bytes.to_vec();
            corrupt[offset] ^= 1;
            let error = bpa::read_verified_package(&corrupt)
                .err()
                .ok_or("corrupt member hash accepted")?;
            (
                "bpa::read_verified_package",
                json!({"offset": offset, "byte": bpa_bytes[offset]}),
                json!({"offset": offset, "byte": corrupt[offset]}),
                format!("{error}"),
            )
        }
        "entry-abi-mismatch" => {
            use txplane_abi::suite::stable_v1::hook::EntryMetadataRecordV1;
            let header = validate_entry_metadata_bundle_v2(&original.entry_metadata)
                .map_err(|e| format!("valid ABI rejected: {e:?}"))?;
            let start = header.entry_records_offset as usize;
            let record = EntryMetadataRecordV1::from_le_bytes(
                &original.entry_metadata[start..start + EntryMetadataRecordV1::BYTE_LEN],
            )
            .ok_or("valid ABI record absent")?;
            let abi = record.entry_abi_offset as usize;
            let end = abi + record.entry_abi_length as usize;
            let (relative, before) =
                corrupt_abi_parameter_count(&mut changed.entry_metadata[abi..end])?;
            let offset = abi + relative;
            let error = validate_entry_metadata_bundle_v2(&changed.entry_metadata)
                .err()
                .ok_or("corrupt entry ABI accepted")?;
            (
                "validate_entry_metadata_bundle_v2",
                json!({"offset":offset,"bytes":hex_bytes(&before)}),
                json!({"offset":offset,"bytes":"ffffffff"}),
                format!("{error:?}"),
            )
        }
        _ => {
            let before = format!("{plan:?}");
            match mutation {
                "member-list-missing" => {
                    plan.members.pop();
                }
                "import-id-mismatch" => plan.link_bindings[0].import_id = u32::MAX,
                "declaration-not-closed" => plan.load_member_set = vec![0],
                "slot-overflow" => {
                    plan.members[0].layout.heap_size =
                        txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1.slot_span
                }
                "link-table-tamper" => plan.link_bindings[0].callee_member_index = u32::MAX,
                "full-layout-tamper" => plan.members[1].member_base_offset += 4096,
                _ => return Err("unknown material mutation".into()),
            }
            let after = format!("{plan:?}");
            let error = encode_execution_package(&changed)
                .err()
                .ok_or("corrupt domain material accepted")?;
            (
                "encode_execution_package/domain_load_plans",
                json!(before),
                json!(after),
                format!("{error}"),
            )
        }
    };
    Ok(
        json!({"schema":"txplane.domain-material-rejection.v1", "mutation": mutation,
        "scope":"production-validator replay of captured real preload-boundary input",
        "original_execution_package_sha256": hex_bytes(&Sha256::digest(&canonical)),
        "original_execution_package_hex": hex_bytes(&canonical),
        "baseline_accepted":true, "rejected":true, "rejection_layer":layer,
        "error":error, "before":before, "after":after,
        "mutated_input_entered_user":false, "mutated_input_vm_instances":0}),
    )
}

fn produce(request: &Request) -> Result<Value, DynError> {
    request.validate()?;
    let code = checked_bytes(&request.bpa, &request.bpa_sha256)?;
    let kernel = protocol::checked_kernel(&request.kernel, &request.kernel_sha256)?;
    let package = bpa::read_verified_package(&code)?;
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let selected = *artifacts.get("e03_a").ok_or("missing A")?;
    let registered = request
        .input_type_definer
        .as_ref()
        .map(|_| (&package, &artifacts));
    let mut input_type_binding = Value::Null;
    let dependencies = request
        .declared_members
        .iter()
        .map(|name| {
            artifacts
                .get(name)
                .copied()
                .ok_or_else(|| format!("unknown declared member {name}").into())
        })
        .collect::<Result<Vec<_>, DynError>>()?;
    if dependencies.contains(&selected) {
        return Err("root must not be repeated in dependencies".into());
    }
    let indexes = package
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| (artifacts[&m.name], i))
        .collect();
    let process = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos()
    );
    let clock = Instant::now();
    let calibration_before = calibrate(clock)?;
    let mut transactions = Vec::new();
    let mut instances = Vec::new();
    let blocks = if request.temperature == "cold" {
        request.measured_transactions
    } else {
        1
    };
    let mut next_id = 1u64;
    let mut measurement_start = None;
    let mut measurement_end = 0;
    let material_probes = Vec::<Value>::new();
    #[cfg(feature = "foundation-e2e")]
    let mut material_probes = material_probes;
    let mut initialization_seed = Value::Null;
    let snapshot = if request.cold_setup == "ledger-snapshot" {
        let mut seed_runner = genesis_runner(request, &kernel, WorkloadProbe::Off, registered)?;
        let before = state(&seed_runner)?;
        let seed_id = format!("{process}:seed");
        let transaction = deploy(
            &mut seed_runner,
            request,
            &code,
            1,
            &seed_id,
            "seed-deploy",
            clock,
        )?;
        ensure_deployed_selected_entry(&seed_runner, selected, "e03_a", "run")?;
        let after = state(&seed_runner)?;
        let preparation = seed_runner.preparation_build_counts();
        if before != after || preparation != (0, 0) || seed_runner.pending_len() != 0 {
            return Err(
                "seed deployment changed business/gas state or prepared execution caches".into(),
            );
        }
        initialization_seed = json!({"schema": "txplane.domain-cold-seed.v1",
            "instance_id": seed_id, "bpa_sha256": request.bpa_sha256,
            "kernel_sha256": request.kernel_sha256, "deployment_transaction_id": 1,
            "deployment_receipt_sha256": hex_bytes(&Sha256::digest(crate::abi::encode_receipt(&transaction.1)?)),
            "state_before": before, "state_after": after, "state_sha256": json_sha256(&after)?,
            "preparation_build_counts": preparation, "snapshot_verification": "producer-LedgerSnapshot-Eq"});
        // This digest binds deployment and initial-state provenance. It is NOT
        // a serialization or independent oracle reconstruction of the full ledger.
        initialization_seed["seed_sha256"] = json!(json_sha256(&initialization_seed)?);
        transactions.push(transaction);
        Some(seed_runner.snapshot())
        // The seed runner/factory and their caches are dropped before samples.
    } else {
        None
    };
    for block in 0..blocks {
        let setup_start = ns(clock);
        let probe = match request.probe.as_str() {
            "trace" => WorkloadProbe::Trace,
            "count" => WorkloadProbe::Count,
            _ => WorkloadProbe::Off,
        };
        #[cfg(feature = "foundation-e2e")]
        let observer = crate::vm::TxPlaneRv32Observer::new();
        #[cfg(feature = "foundation-e2e")]
        let probe = if request.probe == "trace" {
            WorkloadProbe::Capture(observer.clone())
        } else {
            probe
        };
        let instance_id = format!("{process}:instance:{block}");
        let (mut runner, initialization) = if let Some(snapshot) = &snapshot {
            // Keep the same invocation IDs as fresh-deploy for paired checks.
            // The unused odd IDs are not synthetic deployment transactions.
            next_id = u64::from(block) * 2 + 2;
            restored_runner(
                request,
                snapshot,
                initialization_seed["seed_sha256"]
                    .as_str()
                    .ok_or("seed digest missing")?,
            )?
        } else {
            (
                genesis_runner(request, &kernel, probe, registered)?,
                json!({"mode": "fresh-deploy", "deployment_transaction_id": next_id}),
            )
        };
        let before = state(&runner)?;
        if snapshot.is_none() {
            transactions.push(deploy(
                &mut runner,
                request,
                &code,
                next_id,
                &instance_id,
                "deploy",
                clock,
            )?);
            next_id += 1;
        }
        ensure_deployed_selected_entry(&runner, selected, "e03_a", "run")?;
        if registered.is_some() {
            let deployed = runner
                .declared_object_type(selected, PERFORMANCE_OBJECT_TYPE_ID)
                .ok_or("E03 writer declaration was not published")?;
            let mut create_sets = BTreeMap::new();
            for (name, code) in &artifacts {
                let manifest = runner
                    .contract_manifest(*code)
                    .ok_or("missing E03 member manifest")?;
                create_sets.insert(name, manifest.creatable_object_types.clone());
            }
            let binding = json!({"defining_member":"e03_a","defining_artifact":selected,
                "local_type_id":PERFORMANCE_OBJECT_TYPE_ID,"deployed_type_id":deployed,
                "member_create_sets":create_sets});
            if runner
                .object(PERFORMANCE_OBJECT_ID)
                .map(|obj| obj.object_type_id)
                != Some(deployed)
                || (!input_type_binding.is_null() && input_type_binding != binding)
            {
                return Err("E03 object/instance differs from its published type".into());
            }
            input_type_binding = binding;
        }
        let count = if request.temperature == "cold" {
            1
        } else {
            request.warmup_transactions + request.measured_transactions
        };
        let mut measured_before = Value::Null;
        for index in 0..(count + u32::from(request.recovery)) {
            #[cfg(feature = "foundation-e2e")]
            observer.clear();
            let recovery = index == count;
            let role = if recovery {
                "recovery"
            } else if index < request.warmup_transactions {
                "warmup"
            } else {
                "measure"
            };
            if index == request.warmup_transactions {
                measured_before = state(&runner)?;
            }
            let command = if recovery {
                (2 << 8) | (request.command & (1 << 14))
            } else {
                request.command
            };
            if role == "measure" {
                measurement_start.get_or_insert(ns(clock));
            }
            let version = runner
                .object(PERFORMANCE_OBJECT_ID)
                .ok_or("business object missing")?
                .version;
            let before_tx = (request.probe == "trace" || request.recovery)
                .then(|| state(&runner))
                .transpose()?;
            submit_contract_with_objects(
                &mut runner,
                next_id,
                selected,
                CALLER,
                request.resource_limit,
                "e03_a",
                "run",
                &command.to_le_bytes(),
                &dependencies,
                &[(
                    PERFORMANCE_OBJECT_ID,
                    version,
                    if request.access == "write" || recovery {
                        AccessMode::Write
                    } else {
                        AccessMode::Read
                    },
                )],
            )?;
            let cpu = process_cpu_ns()?;
            let (start, end, receipt) = execute_next(&mut runner, clock)?;
            let cpu_ns = process_cpu_ns()?
                .checked_sub(cpu)
                .ok_or("CPU clock reversed")?;
            #[cfg(feature = "foundation-e2e")]
            let cleanup = if request.probe == "trace" {
                Some(
                    json!({"vm": observer.vm_events().iter().filter(|e| matches!(e.kind,
                        TxPlaneObservationKind::Reclaimed | TxPlaneObservationKind::MemoryViewDestroyed))
                    .map(|e| json!({"transaction_id":e.transaction_id,"kind":format!("{:?}",e.kind),
                        "sequence":e.sequence,"reset_counts":e.reset_counts,"released_views":e.object_ids,
                        "view_invalidated":e.write_bits,"memory_view":e.memory_view,
                        "owner_slot":e.owner_slot,"generation":e.generation})).collect::<Vec<_>>(),
                    "host": observer.host_events().iter().map(|e| json!({"transaction_id":e.transaction_id,
                        "kind":format!("{:?}",e.kind),"sequence":e.sequence})).collect::<Vec<_>>()}),
                )
            } else {
                None
            };
            #[cfg(not(feature = "foundation-e2e"))]
            let cleanup: Option<Value> = None;
            if role == "measure" {
                measurement_end = end;
            }
            transactions.push((json!({"role": role, "instance_id": instance_id,
                "service_start_ns": start, "service_end_ns": end, "cpu_ns": cpu_ns,
                "command": command, "state_before": before_tx,
                "cleanup": cleanup,
                "state_after": if request.probe == "trace" || request.recovery { Some(state(&runner)?) } else { None },
                }), receipt, false));
            next_id += 1;
            #[cfg(feature = "foundation-e2e")]
            if !recovery && let Some(mutation) = &request.material_mutation {
                let before_probe = state(&runner)?;
                let package = observer
                    .prepared_input()
                    .ok_or("no actual preload-boundary input")?;
                let mut record = material_probe(&package, &code, mutation)?;
                record["state_before"] = before_probe.clone();
                record["state_after"] = state(&runner)?;
                if record["state_after"] != before_probe {
                    return Err("material validation changed ledger state".into());
                }
                material_probes.push(record);
            }
        }
        instances.push(json!({"instance_id": instance_id, "ledger_instance_id": format!("{instance_id}:ledger"),
            "factory_instance_id": format!("{instance_id}:factory"), "setup_start_ns": setup_start,
            "initialization": initialization,
            "state_before": before, "measurement_start_state": measured_before, "state_after": state(&runner)?,
            "pending_transactions_after": runner.pending_len()}));
        // runner, ledger, factory and their image caches drop here, including in
        // a cold block. No cached package/image handle crosses this boundary.
    }
    let calibration_after = calibrate(clock)?;
    let transactions = transactions
        .into_iter()
        .map(|(mut row, receipt, deploy)| {
            row["receipt"] = receipt_json(&receipt, &indexes, dependencies.len(), deploy)?;
            Ok(row)
        })
        .collect::<Result<Vec<Value>, DynError>>()?;
    let rss = std::fs::read_to_string("/proc/self/status")?
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmHWM:")
                .map(str::trim)
                .map(str::to_owned)
        });
    Ok(json!({"workload_id": "W-DOMAIN-TRADEOFF", "caller": CALLER,
        "diagnostic": request.probe == "trace", "test_only": false, "terminal_status": "completed",
        "sequence_id": request.sequence_id, "cell_id": request.cell_id, "process_instance_id": process,
        "backend": "TxPlaneRv32", "fallback_count": FALLBACK_COUNT,
        "kernel_sha256": request.kernel_sha256, "bpa_sha256": request.bpa_sha256,
        "driver_sha256": hex_bytes(&Sha256::digest(std::fs::read(std::env::current_exe()?)?)),
        "resource_limit": request.resource_limit, "members": artifacts,
        "declared_members": request.declared_members, "instances": instances, "input_type_binding":input_type_binding,
        "cold_setup": request.cold_setup, "initialization_seed": initialization_seed,
        "measure_start_ns": measurement_start, "measure_end_ns": measurement_end,
        "transactions": transactions, "host_peak_rss": rss, "material_probes": material_probes,
        "timing_calibration": {"before": calibration_before, "after": calibration_after},
        "cpu_clock": "CLOCK_PROCESS_CPUTIME_ID; all process threads; execute_next wrapper including stage bookkeeping",
        "cold_scope": "new ledger/factory/image cache/object instance; OS page cache uncontrolled",
        "unavailable_metrics": {"pmu": "optional; not collected", "exclusive_stages": "not-collected"}}))
}

pub(super) fn main(args: &[String]) -> Result<(), DynError> {
    if args == ["--capabilities"] {
        println!("{}", protocol::capabilities("domain"));
        return Ok(());
    }
    if args.len() != 2 {
        return Err("usage: --domain-sequence REQUEST.json NEW-OUTPUT.json".into());
    }
    let bytes = std::fs::read(&args[0])?;
    let request: Request = serde_json::from_slice(&bytes)?;
    request.validate()?;
    protocol::publish(
        std::path::Path::new(&args[1]),
        &bytes,
        &request.execution,
        "domain",
        || produce(&request),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_negative_changes_parameter_count_without_destroying_compact_identity() {
        use txplane_abi::suite::stable_v1::entry_abi::{EntryAbiRecordV1, EntryAbiWireView};
        let fixed = EntryAbiRecordV1::demo_u32_in_u32_out(2, 7).to_le_bytes();
        let view = EntryAbiWireView::parse(&fixed).unwrap();
        let mut compact = vec![0; view.compact_abi_len()];
        view.write_compact_abi(|offset, bytes| {
            compact[offset..offset + bytes.len()].copy_from_slice(bytes)
        });
        for (original, count_offset) in [(fixed.to_vec(), 8), (compact, 12)] {
            let mut changed = original.clone();
            let (offset, before) = corrupt_abi_parameter_count(&mut changed).unwrap();
            assert_eq!(offset, count_offset);
            assert_eq!(before, 1u32.to_le_bytes());
            assert_eq!(&changed[..offset], &original[..offset]);
            assert_eq!(&changed[offset + 4..], &original[offset + 4..]);
            assert_eq!(&changed[offset..offset + 4], &u32::MAX.to_le_bytes());
            assert!(EntryAbiWireView::parse(&changed).is_none());
        }
        assert!(corrupt_abi_parameter_count(&mut [0; 3]).is_err());
    }

    fn kernel_fixture() -> Vec<u8> {
        crate::runtime_bootstrap::configuration_identity_test_elf()
    }

    fn request_value() -> Value {
        json!({"schema": "txplane.domain-sequence.request.v1",
            "execution": {"logical_sequence_id": "cold-test", "attempt_id": 1,
                "configuration": protocol::configuration(CALLER, false)},
            "sequence_id": "cold-test:1", "cell_id": "cold-test", "bpa": "unused.bpa",
            "kernel": "unused.elf", "bpa_sha256": "unused", "kernel_sha256": "unused",
            "command": 512, "declared_members": [], "access": "write", "probe": "off",
            "temperature": "cold", "warmup_transactions": 0, "measured_transactions": 2,
            "recovery": false, "resource_limit": DEFAULT_RESOURCE_LIMIT})
    }

    #[cfg(feature = "foundation-e2e")]
    #[test]
    fn registered_material_check_uses_the_ordinary_business_input_and_recovery() {
        let mut value = request_value();
        value["execution"]["configuration"] = protocol::configuration(CALLER, true);
        value["probe"] = json!("trace");
        value["temperature"] = json!("warm");
        value["measured_transactions"] = json!(1);
        value["recovery"] = json!(true);
        value["input_type_definer"] = json!("e03_a");
        value["material_mutation"] = json!("member-list-missing");
        serde_json::from_value::<Request>(value.clone())
            .unwrap()
            .validate()
            .unwrap();
        for (key, invalid) in [
            ("input_type_definer", json!("e03_b")),
            ("command", json!(513)),
            ("recovery", json!(false)),
        ] {
            let mut altered = value.clone();
            altered[key] = invalid;
            assert!(
                serde_json::from_value::<Request>(altered)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
    }

    #[test]
    fn registered_runtime_boundaries_preserve_the_frozen_command_range() {
        let mut value = request_value();
        value["input_type_definer"] = json!("e03_a");
        for mode in 0..=16 {
            value["command"] = json!(512 | mode);
            serde_json::from_value::<Request>(value.clone())
                .unwrap()
                .validate()
                .unwrap();
        }
        value["command"] = json!(512 | 17);
        assert!(
            serde_json::from_value::<Request>(value)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn snapshot_setup_is_explicit_and_restricted_to_untraced_cold_samples() {
        let old: Request = serde_json::from_value(request_value()).unwrap();
        assert_eq!(old.cold_setup, "fresh-deploy");
        old.validate().unwrap();
        let mut valid = request_value();
        valid["cold_setup"] = json!("ledger-snapshot");
        serde_json::from_value::<Request>(valid.clone())
            .unwrap()
            .validate()
            .unwrap();
        for (key, value) in [
            ("temperature", json!("warm")),
            ("recovery", json!(true)),
            ("probe", json!("trace")),
            ("probe", json!("count")),
            ("material_mutation", json!("member-hash-changed")),
            ("cold_setup", json!("reuse-runner")),
            ("warmup_transactions", json!(1)),
        ] {
            let mut changed = valid.clone();
            changed[key] = value;
            assert!(
                serde_json::from_value::<Request>(changed)
                    .unwrap()
                    .validate()
                    .is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn restored_ledger_is_owned_complete_and_has_new_empty_preparation_caches() {
        let request: Request = serde_json::from_value(request_value()).unwrap();
        let seed = genesis_runner(&request, &kernel_fixture(), WorkloadProbe::Off, None).unwrap();
        let snapshot = seed.snapshot();
        let (mut first, evidence) = restored_runner(&request, &snapshot, "seed-digest").unwrap();
        let (second, _) = restored_runner(&request, &snapshot, "seed-digest").unwrap();
        assert_eq!(first.snapshot(), snapshot);
        assert_eq!(second.snapshot(), snapshot);
        assert_eq!(state(&first).unwrap(), state(&seed).unwrap());
        assert_eq!(
            evidence,
            json!({"mode": "ledger-snapshot", "seed_sha256": "seed-digest",
            "snapshot_equal": true, "preparation_build_counts": [0, 0],
            "factory_engine_counts": [0, 0], "factory_image_page_counts": [0, 0, 0],
            "factory_module_links": 0})
        );
        assert_ne!(
            first.object(PERFORMANCE_OBJECT_ID).unwrap().data.as_ptr(),
            second.object(PERFORMANCE_OBJECT_ID).unwrap().data.as_ptr()
        );
        first
            .put_genesis_object(LedgerObject {
                id: 98,
                version: 0,
                owner: OwnerIdentity::Account(CALLER),
                object_type_id: PERFORMANCE_OBJECT_TYPE_ID,
                data: vec![9],
            })
            .unwrap();
        // Full equality detects state omitted from the 4096-byte business projection.
        assert_eq!(state(&first).unwrap(), state(&second).unwrap());
        assert_ne!(first.snapshot(), snapshot);
        assert_eq!(second.snapshot(), snapshot);
        assert_eq!(seed.snapshot(), snapshot);
    }

    #[test]
    fn restored_factory_rejects_unknown_execution_modes() {
        let mut request: Request = serde_json::from_value(request_value()).unwrap();
        let snapshot = genesis_runner(&request, &kernel_fixture(), WorkloadProbe::Off, None)
            .unwrap()
            .snapshot();
        request.execution.configuration["engine"]["interpreter_loop"] = json!("unsupported-loop");
        assert!(restored_runner(&request, &snapshot, "seed").is_err());
    }

    #[test]
    fn seed_digest_uses_compact_sorted_utf8_json() {
        let value: Value = serde_json::from_str(r#"{"z":"\u79cd\u5b50","a":{"z":2,"a":1}}"#).unwrap();
        assert_eq!(
            json_sha256(&value).unwrap(),
            hex_bytes(&Sha256::digest(
                "{\"a\":{\"a\":1,\"z\":2},\"z\":\"\u{79cd}\u{5b50}\"}".as_bytes()
            ))
        );
    }
}
