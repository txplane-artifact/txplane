//! Frozen real RV32 workloads shared by serial and independent parallel execution.
use super::*;
use crate::{
    abi::{
        TransactionPayload, TransactionReceipt, decode_receipt, decode_transaction, encode_receipt,
    },
    chain::{
        ledger::LedgerSnapshot,
        parallel_ledger::ParallelLedger,
        parallel_runner::{ParallelRunnerConfig, ParallelTransactionRunner, TransactionTiming},
    },
};
use riscv32_vm::core::MemoryBackendKind;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;

mod conflicts;
use conflicts::conflict_stats;
mod resource_check;
pub use resource_check::verify_empty_host_cache;

/// Host execution placement; transaction scheduling and the authoritative ledger
/// stay in the coordinator process in both modes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WorkerModel {
    /// Use processes for parallel Host MMU with multiple workers, threads otherwise.
    #[default]
    Auto,
    Threads,
    Processes,
}

impl WorkerModel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Threads => "threads",
            Self::Processes => "processes",
        }
    }

    fn resolve(self, parallel: bool, backend: MemoryBackendKind, workers: usize) -> Self {
        match self {
            Self::Auto if parallel && workers > 1 && backend == MemoryBackendKind::HostMmu => {
                Self::Processes
            }
            Self::Auto => Self::Threads,
            explicit => explicit,
        }
    }
}

impl std::str::FromStr for WorkerModel {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "auto" => Ok(Self::Auto),
            "threads" => Ok(Self::Threads),
            "processes" => Ok(Self::Processes),
            _ => Err("worker-model must be auto, threads or processes"),
        }
    }
}

const FIRST: u64 = 1_000_000;
const GAS_FIRST: u64 = 10_000_000;
pub const LIMIT: u64 = 50_000_000;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkloadConfig {
    pub seed: u64,
    pub count: usize,
    pub conflict_rate: f64,
    pub hot_objects: usize,
    pub version_mode: String,
    pub shared_gas: bool,
    pub workload: String,
    pub object_bytes: usize,
}
impl Default for WorkloadConfig {
    fn default() -> Self {
        Self {
            seed: 42,
            count: 2000,
            conflict_rate: 0.,
            hot_objects: 1,
            version_mode: "ordered-version".into(),
            shared_gas: false,
            workload: "object-update".into(),
            object_bytes: 4096,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct InitialState {
    pub kernel_hex: String,
    pub bpa_hex: String,
    pub objects: Vec<u64>,
    pub gas: Vec<u64>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: String,
    pub config: WorkloadConfig,
    pub input_sha256: String,
    pub initial_sha256: String,
    pub kernel_sha256: String,
    pub bpa_sha256: String,
    pub hotspot_transactions: usize,
    pub plans: Vec<Value>,
    pub conflicts: Value,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct WorkloadInput {
    pub initial_state: InitialState,
    pub ordered_transactions: Vec<String>,
    pub expected_outcomes: Vec<String>,
    pub expected_effects: Vec<Value>,
    pub expected_state: Value,
    pub manifest: Manifest,
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(text: &str) -> Result<Vec<u8>, DynError> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return Err("invalid hex".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(Into::into))
        .collect()
}
fn hash(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
pub fn config() -> RunnerConfig {
    RunnerConfig {
        max_resource_limit: LIMIT,
        block_height: 1,
        epoch: 1,
        timestamp: 1,
    }
}
pub fn factory(backend: MemoryBackendKind) -> Result<VmRouter, crate::ChainError> {
    Ok(VmRouter::new().with_backend(
        VmKind::TxPlaneRv32,
        TxPlaneRv32Factory::new_with_memory_backend(backend)?.without_candidate_background(),
    ))
}
pub fn default_bpa(workload: &str) -> &'static str {
    if workload.starts_with("foundation") {
        "contract-examples/txplane_foundation_acceptance/out/txplane_foundation_acceptance.bpa"
    } else if workload == "fib10" {
        "contract-examples/txplane_fib_entry1/out/txplane_fib_entry1.bpa"
    } else if workload.starts_with("create") {
        "contract-examples/txplane_t7_object_effect_probe/out/txplane_t7_object_effect_probe.bpa"
    } else if workload.starts_with("transfer")
        || matches!(workload, "minimal" | "ipc-forward" | "callback-failure")
    {
        "contract-examples/txplane_perf_sensitive/out/txplane_perf_sensitive.bpa"
    } else {
        "contract-examples/txplane_perf_sensitive/out/txplane_parallel_update.bpa"
    }
}
fn initialize(
    initial: &InitialState,
    settings: &WorkloadConfig,
    backend: MemoryBackendKind,
) -> Result<TransactionRunner<VmRouter>, DynError> {
    let kernel = unhex(&initial.kernel_hex)?;
    let bpa_bytes = unhex(&initial.bpa_hex)?;
    let package = bpa::read_verified_package(&bpa_bytes)?;
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let foundation = settings.workload.starts_with("foundation");
    let caller = if foundation { 0xA11CE } else { CALLER };
    let extra = if foundation { vec![0xF007] } else { vec![] };
    let mut runner = build_ledger_with_factory(
        TxPlaneRv32Factory::new_with_memory_backend(backend)?.without_candidate_background(),
        &kernel,
        LIMIT,
        caller,
        None,
        &extra,
        // Freeze the explicitly selected capacity before importing workload objects.
        u32::try_from(settings.object_bytes)?,
        |r| {
            if foundation {
                r.register_object_type(ObjectType {
                    id: 0xF007,
                    layout_ref: 1,
                    max_logical_length: 4096,
                    transfer_policy: ObjectTransferPolicy {
                        transferable: true,
                        allowed_recipient_kinds: vec![OwnerKind::Contract],
                        allowed_recipient_object_types: vec![],
                        policy_id: Some(3),
                    },
                })?;
            }
            r.register_genesis_package_types(&package, &artifacts)?;
            let input_type = if foundation || !initial.objects.is_empty() {
                let (member, local) = if foundation {
                    ("root_a", 0xF007)
                } else if matches!(
                    settings.workload.as_str(),
                    "ipc-forward" | "callback-failure"
                ) {
                    ("depth3", 1)
                } else if settings.workload.starts_with("transfer") {
                    ("state", 7)
                } else {
                    ("parallel_update", 7)
                };
                let defining = artifacts
                    .get(member)
                    .ok_or("input defining member absent")?;
                Some(
                    r.declared_object_type(*defining, local)
                        .ok_or("parallel input type was not defined by its actual writer")?,
                )
            } else {
                None
            };
            if foundation {
                r.put_genesis_object(LedgerObject {
                    id: 0xF005,
                    version: 0,
                    owner: OwnerIdentity::Account(caller),
                    object_type_id: input_type.expect("foundation input type"),
                    data: b"foundation-bound-state-v0".to_vec(),
                })?;
            }
            for &id in &initial.objects {
                r.put_genesis_object(LedgerObject {
                    id,
                    version: 0,
                    owner: OwnerIdentity::Account(caller),
                    object_type_id: input_type.expect("nonempty parallel input type"),
                    data: if foundation {
                        b"foundation-state-v0".to_vec()
                    } else if settings.workload.starts_with("transfer")
                        || settings.workload == "transfer-failure"
                    {
                        [400u64, id % 3]
                            .iter()
                            .flat_map(|n| n.to_le_bytes())
                            .collect()
                    } else {
                        vec![0; settings.object_bytes]
                    },
                })?;
            }
            for &id in &initial.gas {
                r.put_gas_object(GasObject {
                    id,
                    version: 0,
                    owner: caller,
                    balance: u64::MAX,
                    object_type_id: 7,
                })?;
            }
            Ok(())
        },
    )?;
    let tx = TransactionBuilder::deploy(
        1,
        DEFAULT_CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        bpa_bytes,
        metadata_placeholder_abi(),
    )
    .caller(caller)
    .resource_limit(LIMIT)
    .encode()?;
    runner.submit_transaction(&tx)?;
    let receipt = runner.run_next().ok_or("deploy receipt missing")?;
    if receipt.status != ReceiptStatus::Committed {
        return Err(format!("workload deployment rejected: {receipt:?}").into());
    }
    if settings.workload == "minimal" {
        let package = bpa::read_verified_package(&unhex(&initial.bpa_hex)?)?;
        let ids = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
        let contract = *ids.get("bench").ok_or("minimal BPA has no bench member")?;
        let manifest = runner
            .contract_manifest(contract)
            .ok_or("minimal deployment manifest absent")?;
        let entries: Vec<_> = manifest
            .prelink_entry_signatures
            .iter()
            .filter(|entry| entry.module == "bench" && entry.function == "minimal")
            .collect();
        if entries.len() != 1
            || entries[0].entry_id != 0
            || !entries[0].params.is_empty()
            || !entries[0].returns.is_empty()
            || entries[0].access_plan != crate::abi::EntryAbiAccessPlan::default()
            || !entries[0].security_bindings.is_empty()
        {
            return Err(
                "minimal requires entry 0 with no parameters, returns, objects or entry hooks"
                    .into(),
            );
        }
        let dependencies = contract_closure(&package, &ids, "bench")?;
        if dependencies
            .iter()
            .chain(std::iter::once(&contract))
            .any(|id| {
                runner.contract_manifest(*id).is_none_or(|m| {
                    !m.bound_state_slots.is_empty()
                        || !m.bound_objects.is_empty()
                        || !m.creatable_object_types.is_empty()
                })
            })
        {
            return Err(
                "minimal requires a BPA closure without bound objects or creation authority".into(),
            );
        }
    }
    Ok(runner)
}

/// Business oracle independent of serial/parallel equivalence. All checks run
/// during reference generation or after the measured transaction interval.
fn validate_minimal_execution(
    receipts: &[TransactionReceipt],
    gas_ids: &[u64],
    initial: &LedgerSnapshot,
    final_state: &LedgerSnapshot,
) -> Result<(), DynError> {
    if receipts.len() != gas_ids.len() || !initial.rollback_state_eq(final_state) {
        return Err("minimal changed non-Gas ledger state or omitted transactions".into());
    }
    let state = final_state.durable_evidence();
    let gas: BTreeMap<_, _> = state["gas"]
        .as_array()
        .ok_or("minimal final Gas evidence absent")?
        .iter()
        .map(|row| (row["id"].as_u64(), row))
        .collect();
    for (receipt, &gas_id) in receipts.iter().zip(gas_ids) {
        let returns: Vec<_> = receipt
            .trace
            .iter()
            .filter(|row| row.starts_with("txplane-suite4-result-v1;"))
            .flat_map(|row| row.split(';').skip(1))
            .filter_map(|field| field.strip_prefix("returned="))
            .collect();
        if receipt.status != ReceiptStatus::Committed
            || receipt.failure.is_some()
            || !receipt.changed_objects.is_empty()
            || !receipt.created_objects.is_empty()
            || !receipt.deleted_objects.is_empty()
            || !receipt.events.is_empty()
            || !receipt.event_materials.is_empty()
            || receipt.resource_usage.native_instructions == 0
            || receipt.resource_usage.gas_consumed > LIMIT
            || returns != ["-"]
        {
            return Err(format!(
                "minimal business oracle failed for transaction {}",
                receipt.transaction_id
            )
            .into());
        }
        let fee = receipt
            .fee_settlement
            .as_ref()
            .ok_or("minimal Gas settlement absent")?;
        // build_ledger_with_factory installs FEE_TERMS_ID with gas_price = 1;
        // initialize gives each independent Gas object version 0 and MAX balance.
        if fee.gas_object_id != gas_id
            || fee.gas_used != receipt.resource_usage.gas_consumed
            || fee.fee_amount != fee.gas_used
            || gas.get(&Some(gas_id)).copied()
                != Some(&json!({
                    "id":gas_id,"version":1,"owner":CALLER,"type":7,
                    "balance":u64::MAX-fee.fee_amount,
                }))
        {
            return Err(format!(
                "minimal Gas oracle failed for transaction {}",
                receipt.transaction_id
            )
            .into());
        }
    }
    Ok(())
}

fn validate_minimal_config(settings: &WorkloadConfig) -> Result<(), DynError> {
    if settings.conflict_rate != 0.
        || settings.shared_gas
        || settings.version_mode != "ordered-version"
    {
        return Err(
            "minimal requires zero conflicts and independent gas in ordered-version mode".into(),
        );
    }
    Ok(())
}

fn validate_minimal_input(input: &WorkloadInput) -> Result<(), DynError> {
    validate_minimal_config(&input.manifest.config)?;
    if !input.initial_state.objects.is_empty() {
        return Err("minimal input must not contain business objects".into());
    }
    let gas = &input.initial_state.gas;
    if gas.len() != input.ordered_transactions.len()
        || gas.iter().copied().collect::<BTreeSet<_>>().len() != gas.len()
    {
        return Err("minimal input requires one independent Gas object per transaction".into());
    }
    let package = bpa::read_verified_package(&unhex(&input.initial_state.bpa_hex)?)?;
    let ids = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let contract = *ids.get("bench").ok_or("minimal BPA has no bench member")?;
    let dependencies = contract_closure(&package, &ids, "bench")?;
    let arguments = encode_prelink_call_arguments("bench", "minimal", &[]);
    for ((encoded, &gas_id), plan) in input
        .ordered_transactions
        .iter()
        .zip(gas)
        .zip(&input.manifest.plans)
    {
        let tx = decode_transaction(&unhex(encoded)?)?;
        if !matches!(&tx.payload, TransactionPayload::Invoke {
            entry_contract, contract_dependencies, arguments: actual, object_inputs,
        } if *entry_contract == contract && *contract_dependencies == dependencies
            && *actual == arguments && object_inputs.is_empty())
        {
            return Err("minimal transaction must invoke bench::minimal with empty arguments and no objects".into());
        }
        if tx.caller != CALLER
            || tx.resource_limit != LIMIT
            || tx.gas_payment
                != Some(crate::abi::GasPaymentRequest {
                    gas_object_id: gas_id,
                    fee_terms_handle: FEE_TERMS_ID,
                    expected_version: 0,
                })
        {
            return Err(
                "minimal transaction has inconsistent Gas authority or resource limit".into(),
            );
        }
        if *plan
            != json!({"business":[],"gas":[[format!("Gas({gas_id})"),"Write"]],
            "binding":[],"allocator":[],"may_create":false,"barrier":false})
        {
            return Err("minimal resource plan must contain only its independent Gas write".into());
        }
    }
    Ok(())
}
/// Diagnostic cache counters, timings and view generations are not receipt semantics.
/// Keep all other trace entries, including early rejection explanations and root results.
fn semantic_receipt(receipt: &crate::abi::TransactionReceipt) -> Result<String, crate::ChainError> {
    let mut normalized = receipt.clone();
    normalized.trace.retain(|s| {
        ![
            "txplane-suite4-cache-v1;",
            "txplane-suite4-observation-v1;",
            "txplane-suite4-observer-v1;",
            "txplane-workload-observation-v1;",
            "txplane-loaded-artifacts-v1;",
        ]
        .iter()
        .any(|prefix| s.starts_with(prefix))
    });
    Ok(hex(&encode_receipt(&normalized)?))
}
fn random(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e3779b97f4a7c15);
    let mut n = *state;
    n = (n ^ (n >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    n = (n ^ (n >> 27)).wrapping_mul(0x94d049bb133111eb);
    n ^ (n >> 31)
}
pub fn process_resources() -> Value {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    #[cfg(feature="host-mmu")]
    let host_resources=riscv32_vm::core::host_mmu::resources::process_usage().ok().map(|r|json!({"reserved_bytes":r.reserved_bytes,"windows":r.windows,"stores":r.stores,"pages":r.pages,"aliases":r.aliases}));
    #[cfg(not(feature = "host-mmu"))]
    let host_resources: Option<Value> = None;
    #[cfg(feature = "host-mmu")]
    let (empty_cache, empty_cache_detail) = {
        use riscv32_vm::core::host_mmu::state::{
            process_empty_canonical_window_usage, process_empty_execution_window_usage,
        };
        let canonical = process_empty_canonical_window_usage();
        let execution = process_empty_execution_window_usage();
        let usage = |r: riscv32_vm::core::host_mmu::resources::ResourceUsage|
            json!({"reserved_bytes":r.reserved_bytes,"windows":r.windows,"stores":r.stores,"pages":r.pages,"aliases":r.aliases});
        (Some(json!({"reserved_bytes":canonical.reserved_bytes+execution.reserved_bytes,
            "windows":canonical.windows+execution.windows,"stores":canonical.stores+execution.stores,
            "pages":canonical.pages+execution.pages,"aliases":canonical.aliases+execution.aliases})),
         Some(json!({"execution":usage(execution),"canonical":usage(canonical)})))
    };
    #[cfg(not(feature = "host-mmu"))]
    let empty_cache: Option<Value> = None;
    #[cfg(not(feature = "host-mmu"))]
    let empty_cache_detail: Option<Value> = None;
    json!({"host_resources":host_resources,"host_empty_cache":empty_cache,"host_empty_cache_detail":empty_cache_detail,"maps_detail":maps,"host_memfd_maps":maps.lines().filter(|l|l.contains("memfd:") && l.contains("txplane")).count(),"rss_kib":status.lines().find_map(|l|l.strip_prefix("VmRSS:")).and_then(|v|v.split_whitespace().next()).and_then(|v|v.parse::<u64>().ok()),
        "fds":std::fs::read_dir("/proc/self/fd").map(|r|r.count()).ok(),
        "maps":std::fs::read_to_string("/proc/self/maps").map(|s|s.lines().count()).ok(),
        "threads":std::fs::read_dir("/proc/self/task").map(|r|r.count()).ok()})
}
fn select_objects(settings: &WorkloadConfig) -> (Vec<u64>, usize) {
    let mut rng = settings.seed;
    let hotspot_count = (settings.conflict_rate * settings.count as f64).round() as usize;
    let mut hot = vec![false; settings.count];
    let mut order: Vec<_> = (0..settings.count).collect();
    for i in (1..order.len()).rev() {
        let j = (random(&mut rng) % (i + 1) as u64) as usize;
        order.swap(i, j);
    }
    for &index in &order[..hotspot_count] {
        hot[index] = true;
    }
    let selected: Vec<u64> = (0..settings.count)
        .map(|i| {
            FIRST
                + if hot[i] {
                    random(&mut rng) % settings.hot_objects as u64
                } else {
                    settings.hot_objects as u64 + i as u64
                }
        })
        .collect();
    (selected, hotspot_count)
}
fn input_digest(input: &WorkloadInput) -> Result<String, DynError> {
    let mut frozen = serde_json::to_value(input)?;
    frozen["manifest"]["input_sha256"] = Value::Null;
    Ok(hash(&serde_json::to_vec(&frozen)?))
}

/// Validate all frozen evidence and recount conflicts outside the timed run.
fn validate_input(input: &WorkloadInput) -> Result<Value, DynError> {
    if input.manifest.schema != "ENG-002/defined-writers-v3" {
        return Err(
            "unsupported frozen input schema; regenerate with the current generate command".into(),
        );
    }
    if input.manifest.input_sha256 != input_digest(input)? {
        return Err("frozen input hash mismatch".into());
    }
    let count = input.ordered_transactions.len();
    if count == 0
        || count != input.manifest.config.count
        || input.expected_outcomes.len() != count
        || input.expected_effects.len() != count
        || input.manifest.plans.len() != count
    {
        return Err("incomplete frozen transaction stream or evidence".into());
    }
    for plan in &input.manifest.plans {
        for category in ["business", "gas", "binding", "allocator"] {
            if !plan[category].as_array().is_some_and(|entries| {
                entries.iter().all(|entry| {
                    matches!(entry.as_array().map(Vec::as_slice),
                        Some([Value::String(_), Value::String(mode)])
                        if matches!(mode.as_str(), "Read" | "Write"))
                })
            }) {
                return Err("invalid frozen resource plan".into());
            }
        }
    }
    let conflicts = conflict_stats(&input.manifest.plans);
    if conflicts != input.manifest.conflicts {
        return Err("frozen conflict statistics do not match resource plans".into());
    }
    if input.manifest.config.workload == "minimal" {
        validate_minimal_input(input)?;
    }
    Ok(conflicts)
}

pub fn generate(
    settings: WorkloadConfig,
    kernel: &Path,
    bpa_path: &Path,
) -> Result<WorkloadInput, DynError> {
    if !settings.conflict_rate.is_finite()
        || !(0.0..=1.0).contains(&settings.conflict_rate)
        || settings.hot_objects == 0
        || settings.hot_objects > 100_000
        || settings.count == 0
        || settings.count > 100_000
        || ![4096, 16384, 65536, 262144].contains(&settings.object_bytes)
        || !["ordered-version", "shared-version"].contains(&settings.version_mode.as_str())
    {
        return Err("invalid workload configuration".into());
    }
    let minimal = settings.workload == "minimal";
    if minimal {
        validate_minimal_config(&settings)?;
    }
    let (module, entry, arg, access, writes) =
        match settings.workload.as_str() {
            "minimal" => ("bench", "minimal", 0, None, false),
            "object-update" => (
                "parallel_update",
                "update",
                1,
                Some(AccessMode::Write),
                true,
            ),
            "rw-no-write" => (
                "parallel_update",
                "rw_no_write",
                0,
                Some(AccessMode::Write),
                false,
            ),
            "scan-read" => ("parallel_update", "read", 0, Some(AccessMode::Read), false),
            "create" => ("object_effect_probe", "create_object", 1, None, false),
            "create-delete" => ("object_effect_probe", "delete_object", 1, None, false),
            "create-failure" => ("object_effect_probe", "create_then_fail", 1, None, false),
            "create-mixed" => ("object_effect_probe", "create_object", 1, None, false),
            "foundation-callback" => ("root_a", "call_worker_rw", 5, Some(AccessMode::Write), true),
            "foundation" => ("root_a", "call_worker_rw", 4, Some(AccessMode::Write), true),
            "foundation-bind" => ("root_a", "object_lifecycle", 6, None, false),
            "foundation-delete" => (
                "root_a",
                "object_lifecycle_delete",
                7,
                Some(AccessMode::WriteDelete),
                true,
            ),
            "callback-failure" => ("state", "ipc_forward", 1, Some(AccessMode::Write), false),
            "transfer-failure" => (
                "state",
                "transfer_three",
                1,
                Some(AccessMode::WriteDelete),
                false,
            ),
            "ipc-forward" => ("state", "ipc_forward", 0, Some(AccessMode::Write), true),
            "transfer" => (
                "state",
                "transfer_three",
                0,
                Some(AccessMode::WriteDelete),
                true,
            ),
            "fib10" => ("fib", "fib_boot_with_argument", 10, None, false),
            _ => return Err(
                "unsupported workload (minimal/object-update/rw-no-write/create/callback/transfer/fib10)"
                    .into(),
            ),
        };
    let bpa_bytes = std::fs::read(bpa_path)?;
    let kernel_bytes = std::fs::read(kernel)?;
    let package = bpa::read_verified_package(&bpa_bytes)?;
    let ids = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let dependencies = contract_closure(&package, &ids, module)?;
    let contract = *ids.get(module).ok_or("workload member absent")?;

    let (selected, hotspot_count) = select_objects(&settings);
    let objects: BTreeSet<_> = (FIRST..FIRST + settings.hot_objects as u64 + settings.count as u64)
        .flat_map(|id| {
            if settings.workload.starts_with("transfer") {
                vec![id * 3, id * 3 + 1, id * 3 + 2]
            } else {
                vec![id]
            }
        })
        .collect();
    let gas: Vec<_> = if settings.shared_gas {
        vec![GAS_FIRST]
    } else {
        (0..settings.count).map(|i| GAS_FIRST + i as u64).collect()
    };
    let initial = InitialState {
        kernel_hex: hex(&kernel_bytes),
        bpa_hex: hex(&bpa_bytes),
        objects: if access.is_none() {
            Vec::new()
        } else {
            objects.into_iter().collect()
        },
        gas,
    };
    let mut reference = initialize(&initial, &settings, MemoryBackendKind::SoftwareMmu)?;
    if settings.workload == "object-update"
        && dependencies
            .iter()
            .chain(std::iter::once(&contract))
            .any(|id| {
                reference
                    .contract_manifest(*id)
                    .is_none_or(|m| !m.bound_state_slots.is_empty())
            })
    {
        return Err("main curve requires a BPA without mutable bound slots".into());
    }
    let initial_hash = hash(&serde_json::to_vec(
        &reference.snapshot().durable_evidence(),
    )?);
    let minimal_initial = minimal.then(|| reference.snapshot());
    let mut minimal_receipts = Vec::new();
    let mut transactions = Vec::new();
    let mut outcomes = Vec::new();
    let mut effects = Vec::new();
    let mut plans = Vec::new();
    for (i, &object) in selected.iter().enumerate() {
        let gas_id = if settings.shared_gas {
            GAS_FIRST
        } else {
            GAS_FIRST + i as u64
        };
        let entry = if settings.workload == "create-mixed" {
            match i % 3 {
                0 => "create_object",
                1 => "create_then_fail",
                _ => "delete_object",
            }
        } else {
            entry
        };
        let argument = (arg as u32).to_le_bytes();
        let mut tx = TransactionBuilder::new(100 + i as u64, contract)
            .caller(if settings.workload.starts_with("foundation") {
                0xA11CE
            } else {
                CALLER
            })
            .resource_limit(LIMIT)
            .gas_payment(gas_id, FEE_TERMS_ID)
            .expected_gas_version(reference.gas_object(gas_id).ok_or("gas absent")?.version)
            .arguments(encode_prelink_call_arguments(
                module,
                entry,
                if minimal { &[] } else { &argument },
            ));
        for &id in &dependencies {
            tx = tx.contract_dependency(id);
        }
        if let Some(access) = access {
            let objects = if settings.workload.starts_with("transfer") {
                vec![object * 3, object * 3 + 1, object * 3 + 2]
            } else {
                vec![object]
            };
            for id in objects {
                let version = if settings.version_mode == "shared-version" {
                    0
                } else {
                    reference.object(id).map_or(0, |o| o.version)
                };
                tx = tx.object(id, version, access);
            }
        }
        let bytes = tx.encode()?;
        let ledger = ParallelLedger::new(reference.snapshot(), 64)?;
        let plan = ledger.resource_plan(&decode_transaction(&bytes)?)?;
        let mut evidence = json!({"business":[],"gas":[],"binding":[],"allocator":[],"may_create":plan.may_create,"barrier":plan.configuration_barrier});
        use crate::chain::parallel_scheduler::ResourceKey;
        for (key, mode) in plan.resources {
            let category = match key {
                ResourceKey::Object(_) => "business",
                ResourceKey::Gas(_) => "gas",
                ResourceKey::Binding(..) | ResourceKey::BindingDirectory(_) => "binding",
                ResourceKey::ConfigEpoch => continue,
            };
            evidence[category]
                .as_array_mut()
                .unwrap()
                .push(json!([format!("{key:?}"), format!("{mode:?}")]));
        }
        reference.submit_transaction(&bytes)?;
        let receipt = reference.run_next().ok_or("reference receipt absent")?;
        if i == 0
            && ["transfer", "foundation-delete"].contains(&settings.workload.as_str())
            && receipt.status != ReceiptStatus::Committed
        {
            return Err(format!(
                "lifecycle reference has no successful initial transaction: {receipt:?}"
            )
            .into());
        }
        if settings.version_mode == "ordered-version"
            && [
                "object-update",
                "minimal",
                "rw-no-write",
                "scan-read",
                "create",
                "create-delete",
                "ipc-forward",
                "fib10",
                "foundation-callback",
            ]
            .contains(&settings.workload.as_str())
            && receipt.status != ReceiptStatus::Committed
        {
            return Err(format!("ordered reference rejected at {i}: {receipt:?}").into());
        }
        if !receipt.created_objects.is_empty() {
            evidence["allocator"] = json!([["global-id", "Write"]]);
        }
        if writes
            && receipt.status == ReceiptStatus::Committed
            && receipt.changed_objects.is_empty()
            && receipt.deleted_objects.is_empty()
        {
            return Err("write workload produced no write".into());
        }
        effects.push(reference.receipt_effects(&receipt));
        transactions.push(hex(&bytes));
        outcomes.push(semantic_receipt(&receipt)?);
        plans.push(evidence);
        if minimal {
            minimal_receipts.push(receipt);
        }
    }
    if let Some(before) = minimal_initial {
        validate_minimal_execution(
            &minimal_receipts,
            &initial.gas,
            &before,
            &reference.snapshot(),
        )?;
    }
    let manifest = Manifest {
        schema: "ENG-002/defined-writers-v3".into(),
        input_sha256: String::new(),
        initial_sha256: initial_hash,
        kernel_sha256: hash(&kernel_bytes),
        bpa_sha256: hash(&bpa_bytes),
        hotspot_transactions: hotspot_count,
        conflicts: conflict_stats(&plans),
        plans,
        config: settings,
    };
    let mut input = WorkloadInput {
        initial_state: initial,
        ordered_transactions: transactions,
        expected_outcomes: outcomes,
        expected_effects: effects,
        expected_state: reference.snapshot().durable_evidence(),
        manifest,
    };
    input.manifest.input_sha256 = input_digest(&input)?;
    if minimal {
        validate_minimal_input(&input)?;
    }
    Ok(input)
}
#[derive(Serialize)]
pub struct RunOutput {
    pub manifest: Value,
    pub receipts: Vec<String>,
    pub raw_receipts: Vec<String>,
    pub effects: Vec<Value>,
    pub state: Value,
    pub timings: Vec<TransactionTiming>,
    /// Readable receipt fields exported after the timed interval.
    pub outcomes: Vec<Value>,
    pub summary: Value,
}
/// In-process compatibility entry point for callers without a child-worker main.
pub fn run(
    input: &WorkloadInput,
    parallel: bool,
    backend: MemoryBackendKind,
    options: ParallelRunnerConfig,
    warm: bool,
) -> Result<(RunOutput, LedgerSnapshot), DynError> {
    run_with_worker_model(
        input,
        parallel,
        backend,
        options,
        warm,
        WorkerModel::Threads,
    )
}

/// Select execution placement for this batch. Process workers (including Auto
/// with parallel Host MMU and multiple workers) exec the current executable,
/// whose main must dispatch `--process-vm-worker` like txplane-parallel-bench.
pub fn run_with_worker_model(
    input: &WorkloadInput,
    parallel: bool,
    backend: MemoryBackendKind,
    mut options: ParallelRunnerConfig,
    warm: bool,
    worker_model: WorkerModel,
) -> Result<(RunOutput, LedgerSnapshot), DynError> {
    let backend = MemoryBackendKind::resolve_requested(backend)?;
    let requested_worker_model = worker_model;
    let worker_model = worker_model.resolve(parallel, backend, options.workers);
    if !parallel && worker_model == WorkerModel::Processes {
        return Err("process workers require parallel mode".into());
    }
    let worker_pids = std::sync::Mutex::new(Vec::<(usize, u32)>::new());
    let evidence_check = Instant::now();
    let conflicts = validate_input(input)?;
    let input_verification_ns = evidence_check.elapsed().as_nanos() as u64;
    let setup = Instant::now();
    let mut serial = initialize(&input.initial_state, &input.manifest.config, backend)?;
    let initial = serial.snapshot();
    let minimal_initial = (input.manifest.config.workload == "minimal").then(|| initial.clone());
    if hash(&serde_json::to_vec(&initial.durable_evidence())?) != input.manifest.initial_sha256 {
        return Err("initial state mismatch".into());
    }
    let bytes = input
        .ordered_transactions
        .iter()
        .map(|s| unhex(s))
        .collect::<Result<Vec<_>, _>>()?;
    let warmup = if warm {
        &bytes[..bytes.len().min(8)]
    } else {
        &[]
    };
    let setup_ns = setup.elapsed().as_nanos() as u64;
    options.execution = config();
    let (
        receipts,
        effects,
        timings,
        elapsed,
        init_ns,
        max_active,
        shard_contentions,
        state,
        snapshot_ns,
    ) = if parallel {
        drop(serial);
        let executable = if worker_model == WorkerModel::Processes {
            Some(std::env::current_exe()?)
        } else {
            None
        };
        let mut runner =
            ParallelTransactionRunner::new(
                initial,
                options.clone(),
                |worker| match worker_model {
                    WorkerModel::Threads => factory(backend),
                    WorkerModel::Processes => {
                        #[cfg(target_os = "linux")]
                        {
                            let remote =
                                crate::vm::process_pool::ProcessVmFactory::spawn_with_runtime(
                                    executable.as_deref().expect("process worker executable"),
                                    backend,
                                    &options.runtime,
                                )?;
                            worker_pids
                                .lock()
                                .map_err(|_| {
                                    crate::ChainError::new(
                                        crate::ErrorCode::VmBackendUnavailable,
                                        "worker PID collection poisoned",
                                    )
                                })?
                                .push((worker, remote.worker_pid()));
                            Ok(VmRouter::new().with_backend(VmKind::TxPlaneRv32, remote))
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let _ = (&executable, worker);
                            Err(crate::ChainError::new(
                                crate::ErrorCode::VmBackendUnavailable,
                                "process workers currently require Linux",
                            ))
                        }
                    }
                    WorkerModel::Auto => unreachable!("worker model was resolved before setup"),
                },
            )?;
        let result = runner.run_with_warmup(&bytes, warmup)?;
        let snapshot_started = Instant::now();
        let state = runner.snapshot()?;
        let snapshot_ns = snapshot_started.elapsed().as_nanos() as u64;
        (
            result.receipts,
            result.effects,
            result.timings,
            result.elapsed_ns,
            setup_ns + result.initialization_ns,
            result.max_active,
            result.shard_contentions,
            state,
            snapshot_ns,
        )
    } else {
        if let Some(cpu) = options.cpu_set.first() {
            crate::chain::parallel_runner::pin_current_thread(*cpu)?;
        }
        let warm_started = Instant::now();
        serial.warmup(warmup)?;
        let serial_init_ns = setup_ns + warm_started.elapsed().as_nanos() as u64;
        let mut timings = Vec::new();
        let start = Instant::now();
        let mut receipts = Vec::new();
        let mut effects = Vec::new();
        // Same frozen arrival stream; queue delay is measured from its initial arrival.
        let mut entered = Vec::new();
        for tx in &bytes {
            entered.push(start.elapsed().as_nanos() as u64);
            serial.submit_transaction(tx)?;
        }
        for (seq, _) in bytes.iter().enumerate() {
            let began = start.elapsed().as_nanos() as u64;
            let receipt = serial.run_next().ok_or("receipt absent")?;
            let end = start.elapsed().as_nanos() as u64;
            let costs = serial.last_execution_costs();
            timings.push(TransactionTiming {
                seq,
                transaction_id: receipt.transaction_id,
                entered_ns: entered[seq],
                registered_ns: began,
                execute_start_ns: began,
                execute_end_ns: end.saturating_sub(costs.commit_ns),
                commit_start_ns: end.saturating_sub(costs.commit_ns),
                commit_end_ns: end,
                terminal_ns: end,
                prepare_ns: costs.prepare_ns,
                vm_ns: costs.execute_ns,
                vm_start_ns: serial
                    .last_vm_interval()
                    .map(|(begin, _)| begin.duration_since(start).as_nanos() as u64),
                vm_end_ns: serial
                    .last_vm_interval()
                    .map(|(_, end)| end.duration_since(start).as_nanos() as u64),
                cleanup_ns: costs.cleanup_ns,
                validate_ns: costs.validate_ns,
                ..Default::default()
            });
            effects.push(if options.capture_effects {
                serial.receipt_effects(&receipt)
            } else {
                Value::Null
            });
            receipts.push(receipt);
        }
        let elapsed_ns = start.elapsed().as_nanos() as u64;
        let snapshot_started = Instant::now();
        let state = serial.snapshot();
        let snapshot_ns = snapshot_started.elapsed().as_nanos() as u64;
        (
            receipts,
            effects,
            timings,
            elapsed_ns,
            serial_init_ns,
            1,
            Vec::<u64>::new(),
            state,
            snapshot_ns,
        )
    };
    let verification_started = Instant::now();
    if let Some(before) = &minimal_initial {
        validate_minimal_execution(&receipts, &input.initial_state.gas, before, &state)?;
    }
    let expected_receipts = input
        .expected_outcomes
        .iter()
        .map(|r| decode_receipt(&unhex(r)?).map_err(Into::into))
        .collect::<Result<Vec<_>, DynError>>()?;
    let raw_receipts = receipts
        .iter()
        .map(|r| encode_receipt(r).map(|v| hex(&v)))
        .collect::<Result<Vec<_>, _>>()?;
    let outcomes = receipts.iter().enumerate().map(|(seq, r)| json!({
        "seq":seq,
        "status":if r.status == ReceiptStatus::Committed {"committed"} else {"rejected"},
        "expected_status":format!("{:?}",expected_receipts[seq].status),
        "reject_reason":match &r.status {ReceiptStatus::Committed=>None,ReceiptStatus::Rejected(code)=>Some(format!("{code:?}"))},
        "failure":r.failure.as_ref().map(|f|format!("{f:?}")),
        "gas_object_id":r.fee_settlement.as_ref().map(|f|f.gas_object_id),
        "gas_used":r.fee_settlement.as_ref().map(|f|f.gas_used),
        "gas_consumed":r.resource_usage.gas_consumed,
        "fee_amount":r.fee_settlement.as_ref().map(|f|f.fee_amount),
        "changed_objects":r.changed_objects,"created_objects":r.created_objects,"deleted_objects":r.deleted_objects,
        "events":r.events.iter().map(|e|hex(e)).collect::<Vec<_>>()
    })).collect();
    let encoded = receipts
        .iter()
        .map(semantic_receipt)
        .collect::<Result<Vec<_>, _>>()?;
    let effects_match = !options.capture_effects || effects == input.expected_effects;
    let receipt_match = encoded == input.expected_outcomes;
    let evidence = state.durable_evidence();
    let state_match = evidence == input.expected_state;
    let committed = receipts
        .iter()
        .filter(|r| r.status == ReceiptStatus::Committed)
        .count();
    let mut latency: Vec<_> = timings
        .iter()
        .map(|t| t.terminal_ns - t.entered_ns)
        .collect();
    latency.sort_unstable();
    let quantile = |p: f64| latency[((latency.len() - 1) as f64 * p).round() as usize];
    let manifest = json!({"input_sha256":input.manifest.input_sha256,"mode":if parallel{"parallel"}else{"serial"},"memory_backend":backend.to_string(),"workers":if parallel{options.workers}else{1},"shards":options.ledger_shards,"window":options.window_size,"worker_cpus":options.cpu_set,"control_cpu":options.control_cpu,"background_candidate_threads":0,"warmup_transactions_per_worker":warmup.len(),"thermal_state":if warm{"warm"}else{"cold"},"diagnostic_build":cfg!(feature="workload-measurement"),"suite":7,"conflicts":conflicts,"config":input.manifest.config});
    let summary = json!({"status":if receipt_match && state_match && effects_match{"PASS"}else{"FAIL"},"receipt_match":receipt_match,"effects_checked":options.capture_effects,"effects_match":effects_match,"state_match":state_match,"first_receipt_mismatch":encoded.iter().zip(&input.expected_outcomes).position(|(a,b)|a!=b),"elapsed_ns":elapsed,"initialization_ns":init_ns,"transactions":bytes.len(),"committed":committed,"rejected":bytes.len()-committed,"success_tps":committed as f64*1e9/elapsed as f64,"rejection_tps":(bytes.len()-committed) as f64*1e9/elapsed as f64,"total_tps":bytes.len() as f64*1e9/elapsed as f64,"latency_p50_ns":quantile(0.5),"latency_p95_ns":quantile(0.95),"latency_p99_ns":quantile(0.99),"max_active_workers":max_active,"worker_first_transactions":(0..if parallel{options.workers}else{1}).map(|worker|timings.iter().filter(|t|t.worker==worker).min_by_key(|t|t.execute_start_ns).map(|t|json!({"seq":t.seq,"service_ns":t.terminal_ns-t.execute_start_ns,"prepare_ns":t.prepare_ns,"vm_ns":t.vm_ns,"cleanup_ns":t.cleanup_ns}))).collect::<Vec<_>>(),"blocked_fraction":timings.iter().filter(|t|t.predecessors>0).count() as f64/timings.len() as f64,"shard_contentions":shard_contentions,"storage_wait_ns":timings.iter().map(|t|t.storage_wait_ns).sum::<u64>()});
    let mut manifest = manifest;
    let mut pids = worker_pids
        .into_inner()
        .map_err(|_| "worker PID collection poisoned")?;
    pids.sort_unstable_by_key(|&(worker, _)| worker);
    if worker_model == WorkerModel::Processes {
        let unique: BTreeSet<_> = pids.iter().map(|&(_, pid)| pid).collect();
        if pids.len() != options.workers
            || unique.len() != options.workers
            || unique.contains(&std::process::id())
        {
            return Err("process worker identity mismatch".into());
        }
    }
    manifest["worker_model"] = json!(worker_model.as_str());
    manifest["worker_model_requested"] = json!(requested_worker_model.as_str());
    manifest["coordinator_pid"] = json!(std::process::id());
    manifest["worker_pids"] = json!(pids.iter().map(|&(_, pid)| pid).collect::<Vec<_>>());
    manifest["runtime_configuration"] = serde_json::to_value(&options.runtime)?;
    let execution_workers = if parallel { options.workers } else { 1 };
    manifest["cache_budget"] = json!({
        "execution_core_count": execution_workers,
        "per_execution_core": options.runtime.cache(),
        "additional_child_cache_count": pids.len(),
        "child_object_backing_mib": options.runtime.cache().object_backing_mib,
        "child_domain_template_entries": options.runtime.cache().domain_template_entries,
        "coin_memo_scope": "per parent execution thread; child VM does not own coin configuration lookup",
        "scope": "configured capacities, not resident usage; process workers add their own VM preparation caches"
    });
    #[cfg(feature = "host-mmu")]
    {
        use riscv32_vm::core::host_mmu::{resources, state};
        let limits = resources::process_limits();
        let (engine_pages, process_pages, engine_stores, process_stores) =
            resources::material_cache_limits();
        let (empty_execution, empty_canonical) = state::process_empty_window_limits();
        manifest["host_resource_limits"] = json!({
            "process_count_including_coordinator": 1 + pids.len(),
            "per_process": {"reserved_bytes": limits.reserved_bytes, "windows": limits.windows,
                "stores": limits.stores, "pages": limits.pages, "aliases": limits.aliases},
            "material_cache": {"max_pages_per_engine": engine_pages, "max_pages_per_process": process_pages,
                "max_stores_per_engine": engine_stores, "max_stores_per_process": process_stores},
            "empty_execution_windows_per_process": empty_execution,
            "empty_canonical_windows_per_process": empty_canonical,
            "scope": "per OS process; pooled ceilings multiply by process count, not shared across workers"
        });
    }
    let mut summary = summary;
    summary["minimal_oracle_passed"] = if minimal_initial.is_some() {
        json!(true)
    } else {
        Value::Null
    };
    summary["input_verification_ns"] = json!(input_verification_ns);
    summary["verification_export_ns"] = json!(verification_started.elapsed().as_nanos() as u64);
    summary["final_snapshot_ns"] = json!(snapshot_ns);
    summary["process_rss_kib_after"] = process_resources()["rss_kib"].clone();
    summary["latency_samples"] = json!(latency.len());
    summary["p99_sufficient_samples"] = json!(latency.len() >= 1000);
    summary["aggregate_phase_service_ns"] = json!({
        "prepare":timings.iter().map(|t|t.prepare_ns).sum::<u64>(),
        "vm":timings.iter().map(|t|t.vm_ns).sum::<u64>(),
        "cleanup":timings.iter().map(|t|t.cleanup_ns).sum::<u64>(),
        "validate":timings.iter().map(|t|t.validate_ns).sum::<u64>(),
        "commit":timings.iter().map(|t|t.commit_end_ns-t.commit_start_ns).sum::<u64>()
    });
    Ok((
        RunOutput {
            manifest,
            receipts: encoded,
            raw_receipts,
            effects,
            state: evidence,
            timings,
            outcomes,
            summary,
        },
        state,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frozen_hotspot_selection_has_exact_fraction_independent_cold_resources_and_seed() {
        for hot in [1, 4] {
            for rate in [0., 0.25, 0.5, 0.75, 1.] {
                let config = WorkloadConfig {
                    conflict_rate: rate,
                    hot_objects: hot,
                    ..Default::default()
                };
                let (objects, count) = select_objects(&config);
                assert_eq!(count, (rate * 2000.) as usize);
                assert_eq!(
                    objects
                        .iter()
                        .filter(|&&id| id < FIRST + hot as u64)
                        .count(),
                    count
                );
                let cold: Vec<_> = objects
                    .iter()
                    .filter(|&&id| id >= FIRST + hot as u64)
                    .copied()
                    .collect();
                assert_eq!(cold.len(), cold.iter().collect::<BTreeSet<_>>().len());
                assert_eq!(select_objects(&config).0, objects);
            }
        }
        let a = WorkloadConfig {
            conflict_rate: 0.5,
            ..Default::default()
        };
        assert_ne!(
            select_objects(&a),
            select_objects(&WorkloadConfig { seed: 43, ..a })
        );
    }
    #[test]
    fn actual_pair_rate_is_not_hotspot_transaction_fraction() {
        let plans = vec![
            json!({"business":[["A","Read"]],"gas":[],"binding":[],"allocator":[]}),
            json!({"business":[["A","Read"]],"gas":[],"binding":[],"allocator":[]}),
            json!({"business":[["A","Write"]],"gas":[],"binding":[],"allocator":[]}),
        ];
        let stats = conflict_stats(&plans);
        assert_eq!(stats["pairs"], 3);
        assert_eq!(stats["counts"]["business"], 2);
    }

    #[test]
    fn frozen_evidence_rejects_tampering_and_recounts_conflicts_before_running() {
        let plan = json!({"business":[["A","Write"]],"gas":[],"binding":[],"allocator":[]});
        let mut plans = vec![plan; 6];
        plans.extend((0..6).map(|i| {
            json!({"business":[[format!("cold-{i}"),"Write"]],"gas":[],"binding":[],"allocator":[]})
        }));
        let mut input = WorkloadInput {
            initial_state: InitialState {
                kernel_hex: String::new(),
                bpa_hex: String::new(),
                objects: vec![],
                gas: vec![],
            },
            ordered_transactions: (0..12).map(|i| format!("{i:02x}")).collect(),
            expected_outcomes: vec![String::new(); 12],
            expected_effects: vec![Value::Null; 12],
            expected_state: Value::Null,
            manifest: Manifest {
                schema: "ENG-002/defined-writers-v3".into(),
                config: WorkloadConfig {
                    count: 12,
                    ..Default::default()
                },
                input_sha256: String::new(),
                initial_sha256: String::new(),
                kernel_sha256: String::new(),
                bpa_sha256: String::new(),
                hotspot_transactions: 6,
                conflicts: conflict_stats(&plans),
                plans,
            },
        };
        input.manifest.input_sha256 = input_digest(&input).unwrap();
        assert_eq!(
            validate_input(&input).unwrap()["rates"]["business"],
            15.0 / 66.0
        );
        let decoded: WorkloadInput =
            serde_json::from_slice(&serde_json::to_vec_pretty(&input).unwrap()).unwrap();
        assert_eq!(decoded.manifest.conflicts, input.manifest.conflicts);
        assert_eq!(validate_input(&decoded).unwrap(), input.manifest.conflicts);

        // The digest covers derived evidence, not only transaction bytes.
        for target in ["conflicts", "plans", "outcomes", "effects", "state"] {
            let mut altered = input.clone();
            match target {
                "conflicts" => altered.manifest.conflicts["rates"]["business"] = json!(0.0),
                "plans" => altered.manifest.plans[0]["business"] = json!([]),
                "outcomes" => altered.expected_outcomes[0] = "changed".into(),
                "effects" => altered.expected_effects[0] = json!("changed"),
                _ => altered.expected_state = json!("changed"),
            }
            assert!(
                validate_input(&altered)
                    .unwrap_err()
                    .to_string()
                    .contains("hash mismatch")
            );
        }
        let mut altered = input.clone();
        altered.manifest.conflicts["rates"]["business"] = json!(0.0);
        altered.manifest.input_sha256 = input_digest(&altered).unwrap();
        assert!(
            validate_input(&altered)
                .unwrap_err()
                .to_string()
                .contains("conflict statistics")
        );
        altered = input.clone();
        altered.manifest.plans[0]["business"] = json!([["A", "unknown-mode"]]);
        altered.manifest.input_sha256 = input_digest(&altered).unwrap();
        assert!(
            validate_input(&altered)
                .unwrap_err()
                .to_string()
                .contains("resource plan")
        );
        altered = input.clone();
        altered.manifest.plans.pop();
        altered.manifest.input_sha256 = input_digest(&altered).unwrap();
        assert!(
            validate_input(&altered)
                .unwrap_err()
                .to_string()
                .contains("incomplete")
        );
        altered = input;
        altered.manifest.schema = "ENG-002/v1".into();
        assert!(
            validate_input(&altered)
                .unwrap_err()
                .to_string()
                .contains("regenerate")
        );
    }
}
