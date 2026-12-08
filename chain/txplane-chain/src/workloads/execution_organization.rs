//! G7's versioned input and real-ledger workload. Shares clocks and receipt codecs with G2.
use super::evidence::{checked_bytes, ns, receipt_json};
use super::private_reset::{calibrate_clocks, process_memory};
use super::*;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fs::OpenOptions, io::Write};
use txplane_abi::suite::stable_v1::ledger::MAX_GRANTS;

const OBJECT: u64 = 70701;
const GAS: u64 = 50_000_000;
const GRANT_LIMIT: u32 = MAX_GRANTS as u32;
const GRANT_BOUNDARY_CALLS: u32 = (GRANT_LIMIT - 8 + 7) / 8;

// Expand to the original return expression in clean. An unconditional local
// result changes the driver's generated code even when its G7 fields are absent.
#[cfg(not(feature = "e07-execution"))]
macro_rules! execution_result {
    ($value:expr, $resources:ident) => {
        Ok($value)
    };
}
#[cfg(feature = "e07-execution")]
macro_rules! execution_result {
    ($value:expr, $resources:ident) => {{
        let mut value = $value;
        value["resources_after_factory_drop"] = $resources;
        Ok(value)
    }};
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactInput {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    sequence_id: String,
    bpa: ArtifactInput,
    kernel: ArtifactInput,
    semantic: String,
    size: u32,
    calls: u32,
    depth: u32,
    write_pages: u32,
    scenario: String,
    warmup_transactions: u32,
    measured_transactions: u32,
    #[serde(default)]
    diagnostics: bool,
    #[serde(default)]
    grant_boundary: u32,
}
impl Request {
    fn validate(&self) -> Result<(), DynError> {
        if self.diagnostics
            && !cfg!(all(
                feature = "foundation-e2e",
                feature = "workload-measurement"
            ))
        {
            return Err(
                "G7 diagnostics require a separate foundation-e2e,workload-measurement build"
                    .into(),
            );
        }
        if self.schema != "txplane.execution-organization.request.v2"
            || self.sequence_id.is_empty()
            || !matches!(self.semantic.as_str(), "ro" | "rw")
            || !matches!(self.size, 256 | 4096 | 65536)
            || !(matches!(self.calls, 1 | 2 | 3 | 8 | 15 | 16 | 32 | 63 | 64 | 65)
                || (self.grant_boundary != 0 && self.calls == GRANT_BOUNDARY_CALLS))
            || !matches!((self.depth, self.calls), (2, _) | (3, 2) | (4, 3))
            || self.write_pages > (self.size + 4095) / 4096
            || (self.semantic == "ro" && self.write_pages != 0)
            || (self.semantic == "rw" && (self.depth != 2 || self.calls > 32))
            || !matches!(
                self.scenario.as_str(),
                "normal"
                    | "user-fail"
                    | "oog"
                    | "fault"
                    | "unauthorized"
                    | "ro-write"
                    | "frame-limit"
                    | "grant-limit"
                    | "frame-reuse"
                    | "grant-reuse"
            )
            || (matches!(self.scenario.as_str(), "frame-limit" | "frame-reuse")
                && (self.calls != 64 || self.depth != 2 || self.semantic != "ro"))
            || ![0, GRANT_LIMIT - 1, GRANT_LIMIT].contains(&self.grant_boundary)
            || (self.grant_boundary != 0
                && (GRANT_LIMIT < 16
                    || GRANT_LIMIT % 8 != 0
                    || self.calls != GRANT_BOUNDARY_CALLS
                    || self.depth != 2
                    || self.size != 4096
                    || self.semantic != "ro"
                    || !matches!(
                        self.scenario.as_str(),
                        "normal" | "grant-limit" | "grant-reuse"
                    )))
            || (matches!(self.scenario.as_str(), "grant-limit" | "grant-reuse")
                && self.grant_boundary != GRANT_LIMIT)
            || self.warmup_transactions > 2
            || !(1..=100).contains(&self.measured_transactions)
            || (self.scenario != "normal"
                && (self.warmup_transactions != 0 || self.measured_transactions != 1))
        {
            return Err("invalid G7 workload request".into());
        }
        Ok(())
    }
}
fn object_by_id(runner: &TransactionRunner<VmRouter>, id: u64) -> Result<Value, DynError> {
    let o = runner.object(id).ok_or("G7 object disappeared")?;
    Ok(
        json!({"id":o.id,"version":o.version,"owner":format!("{:?}",o.owner),
        "object_type_id":o.object_type_id,"data_hex":hex_bytes(&o.data)}),
    )
}
fn object(runner: &TransactionRunner<VmRouter>) -> Result<Value, DynError> {
    object_by_id(runner, OBJECT)
}
fn all_objects(runner: &TransactionRunner<VmRouter>, count: u64) -> Result<Vec<Value>, DynError> {
    (OBJECT..OBJECT + count)
        .map(|id| object_by_id(runner, id))
        .collect()
}
pub(super) fn build_info() -> Value {
    #[cfg(feature = "e07-execution")]
    {
        use riscv32_vm::core::execution_organization::{ORGANIZATION, Organization};
        let mode = match ORGANIZATION {
            Organization::TransactionVm => "transaction-vm",
            Organization::FrameFresh => "frame-fresh",
            Organization::FramePool => "frame-pool",
            Organization::HostFrames => "host-frames",
        };
        json!({"reference_paths":true,"execution_mode":mode,
            "probe_mode":riscv32_vm::e07_cleanup::PROBE_MODE,
            "cleanup_policy":riscv32_vm::e07_cleanup::CLEANUP_POLICY,
            "formal_loop":"reference-with-step-quiet","memory_backend":TxPlaneRv32Factory::default().memory_backend_kind().as_str()})
    }
    #[cfg(not(feature = "e07-execution"))]
    json!({"reference_paths":false,"execution_mode":"production","probe_mode":"off"})
}
fn produce(req: &Request) -> Result<Value, DynError> {
    #[cfg(all(feature = "foundation-e2e", feature = "workload-measurement"))]
    let observer = crate::vm::TxPlaneRv32Observer::default();
    let measurement = calibrate_clocks()?;
    let sequence_clock = Instant::now();
    let code = checked_bytes(&req.bpa.path, &req.bpa.sha256)?;
    let kernel = protocol::checked_kernel(&req.kernel.path, &req.kernel.sha256)?;
    let package = bpa::read_verified_package(&code)?;
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let dependencies = contract_closure(&package, &artifacts, "g7_a")?;
    let indexes = package
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| (artifacts[&m.name], i))
        .collect();
    let mut initial = vec![0x5a; req.size as usize];
    for (page, chunk) in initial.chunks_mut(4096).enumerate() {
        chunk[..4].copy_from_slice(&(0x11220000u32 + page as u32).to_le_bytes());
    }
    let object_count = if req.grant_boundary == 0 { 1 } else { 8 };
    let entry = if req.grant_boundary == 0 {
        req.semantic.as_str()
    } else if req.grant_boundary == GRANT_LIMIT - 1 {
        "grants_partial"
    } else {
        "grants"
    };
    let new_runner = || {
        #[cfg(all(feature = "foundation-e2e", feature = "workload-measurement"))]
        let probe = if req.diagnostics {
            WorkloadProbe::Capture(observer.clone())
        } else {
            WorkloadProbe::Off
        };
        #[cfg(not(all(feature = "foundation-e2e", feature = "workload-measurement")))]
        let probe = WorkloadProbe::Off;
        build_runner_with_type_capacity(
            &kernel,
            GAS,
            CALLER,
            true,
            None,
            false,
            &[],
            probe,
            "reference-with-step-quiet",
            "full",
            None,
            req.size.max(SMALL_OBJECT_CAPACITY),
            DEFAULT_MAX_EFFECT_MATERIAL_BYTES,
            |runner| {
                runner.register_genesis_package_types(&package, &artifacts)?;
                let object_type_id = runner
                    .declared_object_type(artifacts["g7_a"], OBJECT_TYPE_ID)
                    .ok_or("G7 input type must be declared by g7_a")?;
                for id in OBJECT..OBJECT + object_count {
                    runner.put_genesis_object(LedgerObject {
                        id,
                        version: 1,
                        owner: OwnerIdentity::Account(CALLER),
                        object_type_id,
                        data: initial.clone(),
                    })?;
                }
                Ok(())
            },
        )
    };
    let mut deployment_runner = new_runner()?;
    let engine = TxPlaneRv32Factory::interpreter_configuration();
    if engine.get("memory_backend").map(String::as_str)
        != Some(TxPlaneRv32Factory::default().memory_backend_kind().as_str())
    {
        return Err("G7 runtime differs from the compiled backend".into());
    }
    let deployment = TransactionBuilder::deploy(
        1,
        DEFAULT_CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        code,
        metadata_placeholder_abi(),
    )
    .caller(CALLER)
    .resource_limit(GAS)
    .encode()?;
    deployment_runner.submit_transaction(&deployment)?;
    let (start, end, cpu, receipt, _) =
        super::ipc_object::execute(&mut deployment_runner, sequence_clock)?;
    let mut rows = vec![
        json!({"role":"deploy","service_ns":end-start,"thread_cpu_ns":cpu,
        "receipt":receipt_json(&receipt,&indexes,0,true)?,"state":object(&deployment_runner)?,"objects":all_objects(&deployment_runner,object_count)?}),
    ];
    if receipt.status != ReceiptStatus::Committed {
        return Err("G7 deployment failed".into());
    }
    let deployed_type = deployment_runner
        .declared_object_type(artifacts["g7_a"], OBJECT_TYPE_ID)
        .ok_or("G7 type binding missing after deployment")?;
    let mut definitions = std::collections::BTreeMap::new();
    for (name, id) in &artifacts {
        let manifest = deployment_runner
            .contract_manifest(*id)
            .ok_or("G7 deployed manifest missing")?;
        definitions.insert(name, &manifest.creatable_object_types);
    }
    let binding = json!({"local_type_id": OBJECT_TYPE_ID, "defining_member": "g7_a",
        "defining_artifact": artifacts["g7_a"], "deployed_type_id": deployed_type,
        "member_create_sets": definitions});
    // Freeze the same input type on clean/T/F/P/H, independently of the
    // execution organization. Read it back from the actual published catalog.
    let object_type_rule = ipc_object::published_type_rule(&deployment_runner, deployed_type)?;
    ensure_deployed_selected_entry(&deployment_runner, artifacts["g7_a"], "g7_a", entry)?;
    // A fresh Factory owns no execution resource. Snapshot contains ledger state only.
    let snapshot = deployment_runner.snapshot();
    drop(deployment_runner);
    let mut runner = new_runner()?;
    runner.restore(&snapshot)?;
    let preparation_ns = ns(sequence_clock);
    let clock = Instant::now();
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
    } else if matches!(req.scenario.as_str(), "frame-reuse" | "grant-reuse") {
        roles.extend(["measure", "recovery"]);
    } else {
        roles.extend(["failure", "recovery"]);
    }
    let mut ok = true;
    for (i, role) in roles.iter().enumerate() {
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        riscv32_vm::e07_execution_probe::reset();
        #[cfg(all(feature = "foundation-e2e", feature = "workload-measurement"))]
        observer.clear();
        let scenario = if *role != "failure" {
            0
        } else {
            match req.scenario.as_str() {
                "user-fail" => 1,
                "oog" => 2,
                "fault" => 3,
                "unauthorized" => 4,
                "frame-limit" | "grant-limit" => 0,
                _ => 5,
            }
        };
        let words = [
            0x4737_0002,
            if *role == "failure" && req.scenario == "frame-limit" {
                65
            } else if req.scenario == "frame-reuse" && *role != "measure" {
                1
            } else {
                req.calls
            },
            if req.grant_boundary != 0 {
                if *role == "failure" {
                    GRANT_LIMIT + 1
                } else {
                    req.grant_boundary
                }
            } else {
                req.depth
                    | (req.write_pages << 3)
                    | (scenario << 8)
                    | (u32::from(req.depth == 3) << 22)
            },
        ];
        let payload: Vec<u8> = if req.grant_boundary == 0 {
            words.iter().flat_map(|w| w.to_le_bytes()).collect()
        } else {
            Vec::new()
        };
        let before = object(&runner)?;
        let before_objects = all_objects(&runner, object_count)?;
        let objects: Vec<_> = (OBJECT..OBJECT + object_count)
            .map(|id| {
                (
                    id,
                    runner.object(id).unwrap().version,
                    if req.semantic == "rw" {
                        AccessMode::Write
                    } else {
                        AccessMode::Read
                    },
                )
            })
            .collect();
        let gas_budget = GAS;
        submit_contract_with_objects(
            &mut runner,
            i as u64 + 2,
            artifacts["g7_a"],
            CALLER,
            gas_budget,
            "g7_a",
            if req.scenario == "grant-reuse" && *role != "measure" {
                "grants_small"
            } else if req.grant_boundary != 0 && *role == "failure" {
                "grants_limit"
            } else {
                entry
            },
            &payload,
            &dependencies,
            &objects,
        )?;
        let (start, end, cpu, receipt, _) = super::ipc_object::execute(&mut runner, clock)?;
        #[cfg(not(all(feature = "foundation-e2e", feature = "workload-measurement")))]
        let diagnostics = Value::Null;
        #[cfg(all(feature = "foundation-e2e", feature = "workload-measurement"))]
        let diagnostics = if req.diagnostics {
            let snapshots = observer.grant_snapshots();
            let snapshot = snapshots.last();
            let stages = observer.effect_stages();
            json!({
                "frames": snapshot.map(|s| s.frames.as_ref().map(|rows| rows.len()).map_err(Clone::clone)),
                "frame_history": snapshot.and_then(|s| s.frames.as_ref().ok()).map(|rows|
                    rows.iter().map(|(frame, _)| json!([frame.parent_frame_id, frame.contract_handle,
                        frame.entry_id, frame.final_state])).collect::<Vec<_>>()),
                "epoch_sources": stages.last().map(|stage| stage.object_materials.iter()
                    .flat_map(|object| object.write_epochs.iter().map(|epoch| epoch.source_frame_id))
                    .collect::<Vec<_>>()),
                "grants": snapshot.map(|s| s.records.as_ref().map(|rows| rows.len()).map_err(Clone::clone)),
                "sealed_write_epochs": stages.last().map(|stage| stage.object_materials.iter().map(|object| object.write_epochs.len()).sum::<usize>()),
                "terminations": observer.terminations().iter().map(|item| format!("{item:?}")).collect::<Vec<_>>(),
            })
        } else {
            Value::Null
        };
        #[cfg(all(
            feature = "e07-execution",
            any(feature = "e07-probe-count", feature = "e07-probe-trace")
        ))]
        let resources = riscv32_vm::e07_execution_probe::snapshot();
        #[cfg(all(
            feature = "e07-execution",
            not(any(feature = "e07-probe-count", feature = "e07-probe-trace"))
        ))]
        let resources = Value::Null;
        ok = (receipt.status == ReceiptStatus::Committed) == (*role != "failure");
        rows.push(json!({"role":role,"argument_words":if req.grant_boundary == 0 { words.to_vec() } else { Vec::new() },"gas_budget":gas_budget,"service_start_ns":start,"service_end_ns":end,
            "service_ns":end-start,"thread_cpu_ns":cpu,"receipt":receipt_json(&receipt,&indexes,dependencies.len(),false)?,
            "before":before,"state":object(&runner)?,"before_objects":before_objects,"objects":all_objects(&runner,object_count)?,"diagnostics":diagnostics,
            "fee_settlement":receipt.fee_settlement.as_ref().map(|f|json!({"gas_used":f.gas_used,"fee_amount":f.fee_amount}))}));
        #[cfg(feature = "e07-execution")]
        {
            rows.last_mut().expect("receipt row just appended")["execution_resources"] = resources;
        }
        if !ok {
            break;
        }
    }
    let sequence_ns = ns(clock);
    // Include prescribed destruction in the full sequence, outside per-receipt service.
    let cleanup = Instant::now();
    drop(runner);
    let deferred_cleanup_ns = ns(cleanup);
    #[cfg(all(
        feature = "e07-execution",
        any(feature = "e07-probe-count", feature = "e07-probe-trace")
    ))]
    let resources_after_factory_drop = riscv32_vm::e07_execution_probe::snapshot();
    #[cfg(all(
        feature = "e07-execution",
        not(any(feature = "e07-probe-count", feature = "e07-probe-trace"))
    ))]
    let resources_after_factory_drop = Value::Null;
    execution_result!(
        json!({"schema":"txplane.execution-organization.sequence.v3","sequence_id":req.sequence_id,
        "process_instance_id":format!("{}:{}",std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH)?.as_nanos()),
        "object_type_rule":object_type_rule,"type_binding":binding,
        "terminal_status":if ok {"completed"} else {"unexpected-outcome"},"compiled":build_info(),
        "bpa_sha256":req.bpa.sha256,"kernel_sha256":req.kernel.sha256,
        "driver_sha256":hex_bytes(&Sha256::digest(std::fs::read(std::env::current_exe()?)?)),
        "semantic":req.semantic,"size":req.size,"calls":req.calls,"depth":req.depth,
        "write_pages":req.write_pages,"scenario":req.scenario,"gas_budget":GAS,"grant_boundary":req.grant_boundary,
        "diagnostics_enabled":req.diagnostics,
        "public_capacity":{"frames":txplane_abi::suite::stable_v1::frame_history::FRAME_HISTORY_CAPACITY,
            "grants":txplane_abi::suite::stable_v1::ledger::MAX_GRANTS,
            "profile_version":txplane_abi::suite::stable_v1::execution_profile::EXECUTION_PROFILE_VERSION},
        "member_artifact_ids":artifacts,"initial_data_hex":hex_bytes(&initial),"transactions":rows,"preparation_ns":preparation_ns,
        "sequence_ns":sequence_ns,"deferred_cleanup_ns":deferred_cleanup_ns,
        "full_sequence_ns":preparation_ns+sequence_ns+deferred_cleanup_ns,
        "measurement":measurement,"process_memory":process_memory(),"engine":engine,
        "cold_factory":"new-after-deployment-ledger-snapshot","readonly_preparation":"empty-factory-caches",
        "service_boundary":"common run_next entry through receipt return; commit and fees included"}),
        resources_after_factory_drop
    )
}
pub(super) fn main(args: &[String]) -> Result<(), DynError> {
    if args == ["--capabilities"] {
        println!(
            "{}",
            json!({"schema":"txplane.execution-organization.capabilities.v1","compiled":build_info()})
        );
        return Ok(());
    }
    if args.len() != 2 {
        return Err("usage: --execution-organization-sequence REQUEST.json NEW-OUTPUT.json".into());
    }
    let bytes = std::fs::read(&args[0])?;
    let req: Request = serde_json::from_slice(&bytes)?;
    req.validate()?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[1])?;
    let mut result = produce(&req)?;
    result["request_sha256"] = json!(hex_bytes(&Sha256::digest(&bytes)));
    serde_json::to_writer_pretty(&mut output, &result)?;
    output.write_all(b"\n")?;
    if result["terminal_status"] != "completed" {
        return Err("G7 sequence failed; raw retained".into());
    }
    Ok(())
}
