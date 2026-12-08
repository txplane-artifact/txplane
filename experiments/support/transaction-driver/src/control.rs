//! E04 real execution producer. Expected predicates are never used by this
//! process: independent consumers interpret the detached JSONL evidence.
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};
use txplane_abi::suite::stable_v1::{
    artifact::ModuleRefV1,
    domain_table::{SYSTEM_OBJECT_TYPE_PREFIX, SYSTEM_OBJECT_TYPE_PREFIX_MASK},
    execution_profile::{OBJECT_DELETE_OWNER, ObjectTypeRuntimeEntryV1},
    kernel_config::{ActivatedErrorCodeV1, KCallSecurityBindingV1, SystemHookBindingV1},
};
#[cfg(feature = "observations")]
use txplane_chain::vm::{TxPlaneFaultPoint, TxPlaneRv32Observer, TxPlaneTestController};
use txplane_chain::{
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        AccessMode, ArgumentLayout, Artifact, ArtifactFormat, ArtifactKind, EntryAbi, FeeTerms,
        LedgerObject, ObjectTransferPolicy, ObjectType, OwnerIdentity, OwnerKind, ReceiptStatus,
    },
    chain::ledger::{
        GasObject, GovernanceCapability, LedgerSnapshot, BuiltinSecurityRegistration,
        SecurityModuleRegistration,
    },
    sdk::{TransactionBuilder, encode_dynamic_entry_arguments},
};
use txplane_experiment_driver::{
    Result, TYPE, contract_closure, install_profile_with_trace_and_types, receipt, sha,
};
#[cfg(feature = "observations")]
use txplane_experiment_driver::{observed, watch};

#[cfg(any(
    all(
        any(feature = "e07-sec-off", feature = "e08-sec-off"),
        any(feature = "e07-sec-count", feature = "e08-sec-count")
    ),
    all(
        any(feature = "e07-sec-off", feature = "e08-sec-off"),
        any(feature = "e07-sec-trace", feature = "e08-sec-trace")
    ),
    all(
        any(feature = "e07-sec-count", feature = "e08-sec-count"),
        any(feature = "e07-sec-trace", feature = "e08-sec-trace")
    )
))]
compile_error!("G3 probe features are mutually exclusive");
#[cfg(all(
    any(feature = "e07-sec-off", feature = "e08-sec-off"),
    feature = "capacity-trace"
))]
compile_error!("G3 off and capacity trace are mutually exclusive");
const G3_PROBE: Option<&str> = if cfg!(any(
    feature = "e06-control",
    feature = "e07-sec-off",
    feature = "e08-sec-off"
)) {
    Some("off")
} else if cfg!(any(feature = "e07-sec-count", feature = "e08-sec-count")) {
    Some("count")
} else if cfg!(any(
    any(feature = "e07-sec-trace", feature = "e08-sec-trace"),
    feature = "capacity-trace"
)) {
    Some("trace")
} else {
    None
};
// Request admission and the ledger type declaration must use the same bound.
// Four read-only scan objects make up the G3 1 MiB endpoint; legacy types stay
// at their existing 8 KiB limit. This is a fixture type, not a protocol change.
fn object_type_max_length(type_id: u32) -> u32 {
    if cfg!(feature = "e07-function") && type_id == 61451 {
        return 16;
    }
    if G3_PROBE.is_some() && type_id == 61450 {
        262144
    } else {
        8192
    }
}
fn allowed_object_type(type_id: u32) -> bool {
    (G3_PROBE.is_none() && (TYPE..=TYPE + 4).contains(&type_id))
        || type_id == TYPE
        || (G3_PROBE.is_some() && matches!(type_id, 61448 | 61449 | 61450))
        || (cfg!(feature = "e07-function") && type_id == 61451)
}
fn frozen_object_type_rules(request: &Request) -> Result<Vec<ObjectTypeRuntimeEntryV1>> {
    let mut ids = BTreeSet::from([TYPE]);
    ids.extend(request.genesis.objects.iter().map(|object| object.type_id));
    ids.into_iter()
        .map(|type_id| {
            if !allowed_object_type(type_id) {
                return Err("unregistered experiment object type".into());
            }
            let length = object_type_max_length(type_id);
            let page =
                txplane_abi::suite::stable_v1::execution_profile::PROFILE_OBJECT_MIN_CAPACITY;
            Ok(ObjectTypeRuntimeEntryV1 {
                object_type_id: type_id,
                object_layout_ref: 1,
                owner_access_rights: 3,
                transfer_flags: 0,
                delete_policy: OBJECT_DELETE_OWNER,
                effect_projection: 0,
                max_logical_length: length,
                capacity_length: length.next_multiple_of(page),
            })
        })
        .collect()
}
#[cfg(all(
    any(feature = "e07-measure", feature = "e08-host-measure"),
    target_os = "linux"
))]
fn thread_cpu_ns() -> u64 {
    #[repr(C)]
    struct Timespec {
        sec: std::ffi::c_long,
        nsec: std::ffi::c_long,
    }
    unsafe extern "C" {
        fn clock_gettime(clock: i32, time: *mut Timespec) -> i32;
    }
    let mut time = Timespec { sec: 0, nsec: 0 };
    assert_eq!(
        unsafe { clock_gettime(3, &mut time) },
        0,
        "thread CPU clock unavailable"
    );
    time.sec as u64 * 1_000_000_000 + time.nsec as u64
}
#[cfg(not(all(
    any(feature = "e07-measure", feature = "e08-host-measure"),
    target_os = "linux"
)))]
fn thread_cpu_ns() -> u64 {
    0
}
const SCHEMA: &str = "txplane.control-sequence.request.v1";
// Replaced only in an isolated, source-sealed E04 compiler overlay. A normal
// build cannot enable an unsafe control through request data or environment.
const CONTROL_MUTATION: Option<&str> = None;
fn source_mode() -> &'static str {
    if CONTROL_MUTATION.is_some() {
        "controlled-unsafe-production"
    } else {
        "production-real"
    }
}
type Runner = TransactionRunner<TxPlaneRv32Factory>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    path: PathBuf,
    sha256: String,
}
impl Input {
    fn read(&self) -> Result<Vec<u8>> {
        let data = fs::read(&self.path)?;
        if sha(&data) != self.sha256 {
            return Err(format!("artifact hash mismatch: {}", self.path.display()).into());
        }
        Ok(data)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecurityModule {
    artifact_id: u64,
    input: Input,
    #[serde(default)]
    error_codes: Vec<u32>,
    #[serde(default)]
    kcall_ids: Vec<u32>,
    #[serde(default)]
    system_hooks: Vec<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecurityBuiltin {
    module_id: u32,
    contract_selectable: bool,
    configs: Vec<Vec<u8>>,
    #[serde(default)]
    error_codes: Vec<u32>,
    #[serde(default)]
    kcall_ids: Vec<u32>,
    #[serde(default)]
    system_hooks: Vec<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifacts {
    kernel: Input,
    symbols: Input,
    guest_bpa: Input,
    #[serde(default)]
    security_modules: Vec<SecurityModule>,
    #[serde(default)]
    security_builtins: Vec<SecurityBuiltin>,
    #[serde(default)]
    function_module: Option<Input>,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    max_resource_limit: u64,
    block_height: u64,
    epoch: u64,
    timestamp: u64,
}
impl From<Configuration> for RunnerConfig {
    fn from(c: Configuration) -> Self {
        Self {
            max_resource_limit: c.max_resource_limit,
            block_height: c.block_height,
            epoch: c.epoch,
            timestamp: c.timestamp,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisObject {
    id: u64,
    version: u64,
    owner: u64,
    type_id: u32,
    data_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Gas {
    id: u64,
    version: u64,
    owner: u64,
    balance: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Genesis {
    objects: Vec<GenesisObject>,
    gas: Gas,
    caller: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectArgument {
    id: u64,
    access: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    role: String,
    module: String,
    function: String,
    payload_hex: String,
    objects: Vec<ObjectArgument>,
    limit: u64,
    transaction_id: u64,
    #[serde(default)]
    fault: Option<String>,
    #[serde(default)]
    fault_owner: Option<u32>,
    #[serde(default)]
    cache: Option<String>,
    #[serde(default)]
    resubmit: bool,
    #[serde(default)]
    terminal_stage_retry: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipe {
    steps: Vec<Step>,
    #[serde(default, rename = "scenario")]
    _scenario: Option<String>,
    #[serde(default, rename = "parameters")]
    _parameters: Option<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    id: String,
    family: String,
    case_ids: Vec<String>,
    path_targets: Vec<String>,
    probe: String,
    trace_scope: String,
    setup: String,
    recipe: Recipe,
    #[serde(default)]
    mutation: Option<Value>,
    // Retained only as request provenance. Never read to select a receipt or verdict.
    #[serde(default, rename = "expected")]
    _expected: Option<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    run_id: String,
    seed: u64,
    artifacts: Artifacts,
    profile: String,
    genesis: Genesis,
    runner_config: Configuration,
    vectors: Vec<Vector>,
    #[serde(default)]
    compact_state: bool,
    #[serde(rename = "contract_id")]
    _contract_id: String,
    #[serde(rename = "contract_sha256")]
    _contract_sha256: String,
    #[serde(rename = "plan_sha256")]
    _plan_sha256: String,
}

fn hex(text: &str) -> Result<Vec<u8>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return Err("invalid hex bytes".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(Into::into))
        .collect()
}
#[cfg(feature = "observations")]
fn fault(name: &str) -> Result<TxPlaneFaultPoint> {
    Ok(match name {
        "memory-before-publish" => TxPlaneFaultPoint::MemoryBeforePublish,
        "context-before-install" => TxPlaneFaultPoint::ContextBeforeInstall,
        "ledger-before-atomic-commit" => TxPlaneFaultPoint::LedgerBeforeAtomicCommit,
        "memory-service-exhausted" => TxPlaneFaultPoint::MemoryServiceExhausted,
        "host-response-allocation" => TxPlaneFaultPoint::HostResponseAllocation,
        "kernel-context-malformed" => TxPlaneFaultPoint::KernelContextMalformed,
        "user-instruction-corrupted" => TxPlaneFaultPoint::UserInstructionCorrupted,
        _ => return Err(format!("unsupported fault point: {name}").into()),
    })
}
impl Request {
    fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA
            || self.run_id.is_empty()
            || self.run_id.len() > 256
            || self.profile.is_empty()
            || self._contract_id.is_empty()
            || self._contract_sha256.len() != 64
            || hex(&self._contract_sha256)?.len() != 32
            || self._plan_sha256.len() != 64
            || hex(&self._plan_sha256)?.len() != 32
            || self.vectors.is_empty()
            || self.vectors.len() > 4096
            || self.genesis.caller != 42
            || self.genesis.gas.id != 90
            || self.genesis.gas.owner != 42
            || self.genesis.objects.len()
                > txplane_abi::suite::stable_v1::ledger::MAX_IMPORTED_OBJECTS
            || self.runner_config.max_resource_limit == 0
            || self.runner_config.max_resource_limit > 100_000_000
            || self.runner_config.block_height
                <= (self.artifacts.security_modules.len() + self.artifacts.security_builtins.len())
                    as u64
        {
            return Err("invalid frozen E04 request bounds/configuration".into());
        }
        let mut objects = BTreeSet::new();
        for o in &self.genesis.objects {
            if !objects.insert(o.id)
                || o.id == 90
                || o.owner != 42
                || !allowed_object_type(o.type_id)
                || hex(&o.data_hex)?.len() > object_type_max_length(o.type_id) as usize
            {
                return Err("invalid E04 genesis object".into());
            }
        }
        let mut ids = BTreeSet::new();
        for v in &self.vectors {
            if let Some(probe) = G3_PROBE {
                if v.probe != probe {
                    return Err("G3 compiled probe mismatch".into());
                }
            }
            if !ids.insert(&v.id)
                || v.id.is_empty()
                || v.family.is_empty()
                || !matches!(v.probe.as_str(), "off" | "count" | "trace")
                || !matches!(v.trace_scope.as_str(), "security-only" | "full")
                || !matches!(
                    v.setup.as_str(),
                    "ledger-snapshot" | "fresh-deploy" | "history" | "cache-replay"
                )
                || v.recipe.steps.is_empty()
                || v.recipe.steps.len() > if G3_PROBE.is_some() { 103 } else { 64 }
                || (!matches!(
                    v.setup.as_str(),
                    "history" | "cache-replay" | "fresh-deploy"
                ) && v.recipe.steps.len() != 1)
                || match (&v.mutation, CONTROL_MUTATION) {
                    (None, None) => false,
                    (Some(value), Some(kind)) => value != &json!({"kind":kind}),
                    _ => true,
                }
            {
                return Err(format!("unsupported E04 vector configuration: {}", v.id).into());
            }
            for (step_index, s) in v.recipe.steps.iter().enumerate() {
                if s.transaction_id <= 1
                    || s.module.is_empty()
                    || s.function.is_empty()
                    || s.role.is_empty()
                    || s.limit == 0
                    || s.limit > self.runner_config.max_resource_limit
                    || s.objects.len() > txplane_abi::suite::stable_v1::entry_abi::ENTRY_ABI_MAX_OBJECTS_PER_DIRECTION
                    || s.objects.iter().any(|o| {
                        !objects.contains(&o.id) || !matches!(o.access.as_str(), "read" | "write")
                    })
                    || s.objects
                        .iter()
                        .map(|o| o.id)
                        .collect::<BTreeSet<_>>()
                        .len()
                        != s.objects.len()
                    || hex(&s.payload_hex)?.len() > 65536
                    || (s.fault.is_some() && v.probe != "trace")
                    || (s.fault_owner.is_some() && s.fault.is_none())
                {
                    return Err(format!("invalid transaction recipe in {}", v.id).into());
                }
                if let Some(f) = &s.fault {
                    #[cfg(feature = "observations")]
                    fault(f)?;
                    #[cfg(not(feature = "observations"))]
                    return Err(format!("fault injection requires diagnostic driver: {f}").into());
                }
                if s.resubmit
                    && (step_index == 0
                        || s.fault.is_some()
                        || s.cache.is_some()
                        || v.probe != "trace"
                        || !matches!(v.setup.as_str(), "history" | "fresh-deploy"))
                {
                    return Err(
                        "resubmission requires a previous transaction in an uninterrupted history"
                            .into(),
                    );
                }
                if s.terminal_stage_retry
                    && (v.family != "effect-terminal"
                        || !matches!(s.module.as_str(), "e04_router" | "e04_keeper")
                        || s.resubmit
                        || s.fault.is_some()
                        || v.probe != "trace"
                        || s.payload_hex != "00000000")
                {
                    return Err(
                        "terminal Stage retry requires a traced real application success".into(),
                    );
                }
                if let Some(cache) = &s.cache {
                    if v.setup != "cache-replay"
                        || !matches!(cache.as_str(), "cold" | "warm" | "partial" | "evicted")
                    {
                        return Err("cache intervention outside the paired cache experiment".into());
                    }
                }
            }
            if v.setup == "cache-replay"
                && (v.recipe.steps.len() != 2
                    || v.recipe.steps[0].cache.is_some()
                    || v.recipe.steps[1].cache.is_none())
            {
                return Err("cache replay requires one conditioning transaction and one measured transaction".into());
            }
        }
        Ok(())
    }
}

struct Inputs {
    kernel: Vec<u8>,
    symbols: String,
    bpa: Vec<u8>,
    security: Vec<Vec<u8>>,
    function: Option<Vec<u8>>,
}
#[cfg(feature = "observations")]
struct Context {
    runner: Runner,
    observer: TxPlaneRv32Observer,
    controller: TxPlaneTestController,
    watches: Value,
    factory_initial: Value,
}
#[cfg(feature = "observations")]
fn context(
    request: &Request,
    inputs: &Inputs,
    probe: &str,
    scope: &str,
    starting_height: u64,
) -> Result<Context> {
    let probe = G3_PROBE.unwrap_or(probe);
    let observer = TxPlaneRv32Observer::new();
    let controller = TxPlaneTestController::new();
    let mut factory = TxPlaneRv32Factory::default().with_control_reference_loop()?;
    #[cfg(any(feature = "e07-sec-off", feature = "e08-sec-off"))]
    let watches = Value::Null;
    #[cfg(not(any(feature = "e07-sec-off", feature = "e08-sec-off")))]
    let watches = if probe == "trace" {
        controller.enable_functional_evidence();
        factory = factory
            .with_observer(observer.clone())
            .with_test_controller(controller.clone());
        factory = if scope == "security-only" {
            factory.with_security_observations()
        } else {
            factory.with_full_workload_observations()
        };
        let mut watches = if G3_PROBE.is_some() {
            json!([])
        } else {
            watch(&inputs.kernel, &inputs.symbols, &controller)?
        };
        #[cfg(any(feature = "e07-sec-trace", feature = "e08-sec-trace"))]
        watches
            .as_array_mut()
            .ok_or("invalid watch description")?
            .push(txplane_experiment_driver::watch_grant_count(
                &inputs.symbols,
                &controller,
            )?);
        #[cfg(any(
            feature = "capacity-trace",
            feature = "e07-sec-trace",
            feature = "e08-sec-trace"
        ))]
        watches
            .as_array_mut()
            .ok_or("invalid watch description")?
            .push(txplane_experiment_driver::watch_resource_ledger(
                &inputs.symbols,
                &controller,
            )?);
        let evidence_address =
            txplane_abi::suite::stable_v1::hook::SecurityExecutionEvidenceV1::metadata_page_address(
            );
        controller.watch_kernel_memory(evidence_address, 80, 12);
        watches
            .as_array_mut()
            .ok_or("invalid watch description")?
            .push(json!({"tag":12,
            "symbol":"SecurityExecutionEvidenceV1.metadata_page","address":evidence_address,
            "length":80,"initial":vec![0u8;80]}));
        watches
    } else {
        if probe == "count" {
            factory = factory.with_control_counts();
        }
        Value::Null
    };
    let engines = factory.engine_counts();
    let pages = factory.image_page_counts();
    let links = factory.module_link_count();
    if engines != (0, 0) || pages != (0, 0, 0) || links != 0 {
        return Err("new E04 factory has nonempty caches".into());
    }
    let mut config = RunnerConfig::from(request.runner_config);
    config.block_height = starting_height;
    let mut runner = Runner::new(factory, config)?;
    #[cfg(not(any(feature = "e07-sec-off", feature = "e08-sec-off")))]
    if probe == "trace" {
        runner.install_foundation_test_support(observer.clone(), controller.clone());
    }
    Ok(Context {
        runner,
        observer,
        controller,
        watches,
        factory_initial: json!({"engine_counts":engines,"image_page_counts":pages,"module_links":links}),
    })
}

fn seed_ledger(
    r: &mut Runner,
    request: &Request,
    inputs: &Inputs,
) -> Result<(
    Vec<u8>,
    txplane_chain::abi::TransactionReceipt,
    Value,
    Vec<Value>,
)> {
    let type_rules = frozen_object_type_rules(request)?;
    for rule in &type_rules {
        r.register_object_type(ObjectType {
            id: rule.object_type_id,
            layout_ref: rule.object_layout_ref,
            max_logical_length: rule.max_logical_length,
            transfer_policy: ObjectTransferPolicy {
                transferable: true,
                allowed_recipient_kinds: vec![
                    OwnerKind::Account,
                    OwnerKind::Contract,
                    OwnerKind::Address,
                ],
                ..Default::default()
            },
        })?;
    }
    r.register_fee_terms(FeeTerms {
        id: 1,
        gas_price: 1,
        fee_asset: 1,
    })?;
    let g = &request.genesis.gas;
    r.put_gas_object(GasObject {
        id: g.id,
        version: g.version,
        owner: g.owner,
        balance: g.balance,
        object_type_id: TYPE,
    })?;
    // Activation is replayed through the same production governance path as T9.
    install_profile_with_trace_and_types(
        r,
        &inputs.kernel,
        &[],
        txplane_chain::abi::TraceLevel::Lineage,
        &type_rules,
    )?;
    if let Some(bytes) = &inputs.function {
        if !cfg!(feature = "e07-function")
            || cfg!(any(
                feature = "e07-function-builtin",
                feature = "e07-function-host"
            ))
            || !inputs.security.is_empty()
            || !request.artifacts.security_builtins.is_empty()
        {
            return Err("R05 module requires its separately compiled module provider".into());
        }
        use txplane_abi::suite::stable_v1::kernel_config::{
            ActivatedErrorCodeV1, FunctionKCallBindingV1,
        };
        use txplane_chain::chain::ledger::FunctionModuleRegistration;
        let (manifest, _) = txplane_kernel_module::artifact::decode_function_artifact(bytes)?;
        if manifest.module_id != 0x53464e31 {
            return Err("unexpected R05 FUNCTION identity".into());
        }
        r.register_artifact(Artifact::new(
            81,
            ArtifactKind::Service,
            ArtifactFormat::TxPlaneArtifactV1,
            bytes.clone(),
        ))?;
        r.schedule_function_module(
            None,
            GovernanceCapability { id: 0x535549544534 },
            1,
            FunctionModuleRegistration {
                module_ref: ModuleRefV1::new(81, 1),
                kcall_bindings: vec![FunctionKCallBindingV1 {
                    kcall_id: 0x705,
                    handler_export_id: 0,
                }],
                kcall_security_bindings: vec![],
                error_codes: manifest
                    .error_codes
                    .iter()
                    .map(|&error_code| ActivatedErrorCodeV1 {
                        error_code,
                        error_class: 1,
                        message_ref: 0,
                    })
                    .collect(),
            },
        )?;
    } else if cfg!(feature = "e07-function")
        && !cfg!(any(
            feature = "e07-function-builtin",
            feature = "e07-function-host"
        ))
    {
        return Err("R05 module artifact is required".into());
    }
    for (index, (module, bytes)) in request
        .artifacts
        .security_modules
        .iter()
        .zip(&inputs.security)
        .enumerate()
    {
        r.register_artifact(Artifact::new(
            module.artifact_id,
            ArtifactKind::SecurityModule,
            ArtifactFormat::TxPlaneArtifactV1,
            bytes.clone(),
        ))?;
        r.schedule_security_module(
            None,
            GovernanceCapability { id: 0x535549544534 },
            index as u64 + 1,
            SecurityModuleRegistration {
                module_ref: ModuleRefV1::new(module.artifact_id, 1),
                contract_selectable: true,
                kcall_security_bindings: module
                    .kcall_ids
                    .iter()
                    .map(|id| KCallSecurityBindingV1 {
                        kcall_id: *id,
                        security_module_index: 0,
                        module_config_index: 0,
                    })
                    .collect(),
                system_hook_bindings: module
                    .system_hooks
                    .iter()
                    .map(|event| SystemHookBindingV1 {
                        event_kind: *event,
                        security_module_index: 0,
                        module_config_index: 0,
                    })
                    .collect(),
                error_codes: module
                    .error_codes
                    .iter()
                    .map(|code| ActivatedErrorCodeV1 {
                        error_code: *code,
                        error_class: 1,
                        message_ref: 0,
                    })
                    .collect(),
            },
        )?;
        // Every scheduled activation is validated and crossed in order. A
        // jump over several pending heights is intentionally rejected by the chain.
        r.set_block_height(index as u64 + 1)?;
    }
    for (index, builtin) in request.artifacts.security_builtins.iter().enumerate() {
        let height = (request.artifacts.security_modules.len() + index + 1) as u64;
        r.schedule_security_builtin(
            None,
            GovernanceCapability { id: 0x535549544534 },
            height,
            BuiltinSecurityRegistration {
                module_id: builtin.module_id,
                contract_selectable: builtin.contract_selectable,
                configs: builtin.configs.clone(),
                kcall_security_bindings: builtin
                    .kcall_ids
                    .iter()
                    .map(|id| KCallSecurityBindingV1 {
                        kcall_id: *id,
                        security_module_index: 0,
                        module_config_index: 0,
                    })
                    .collect(),
                system_hook_bindings: builtin
                    .system_hooks
                    .iter()
                    .map(|event| SystemHookBindingV1 {
                        event_kind: *event,
                        security_module_index: 0,
                        module_config_index: 0,
                    })
                    .collect(),
                error_codes: builtin
                    .error_codes
                    .iter()
                    .map(|code| ActivatedErrorCodeV1 {
                        error_code: *code,
                        error_class: 1,
                        message_ref: 0,
                    })
                    .collect(),
            },
        )?;
        r.set_block_height(height)?;
    }
    r.set_block_height(request.runner_config.block_height)?;
    let package = txplane_chain::bpa::read_verified_package(&inputs.bpa)?;
    let artifacts = txplane_chain::bpa_artifact_ids(&package, 100)?;
    let types = r.register_genesis_package_types(&package, &artifacts)?;
    for o in &request.genesis.objects {
        let type_id = if o.type_id & SYSTEM_OBJECT_TYPE_PREFIX_MASK == SYSTEM_OBJECT_TYPE_PREFIX {
            o.type_id
        } else {
            *types
                .get(&o.type_id)
                .ok_or("genesis object must have one defining code identity")?
        };
        r.put_genesis_object(LedgerObject {
            id: o.id,
            version: o.version,
            owner: OwnerIdentity::Account(o.owner),
            object_type_id: type_id,
            data: hex(&o.data_hex)?,
        })?;
    }
    let before = native_without_contract(r, request);
    let transaction = TransactionBuilder::deploy(
        1,
        100,
        ArtifactFormat::RiscvElf32Le,
        inputs.bpa.clone(),
        EntryAbi {
            abi_version: 1,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: u32::MAX,
            },
            entry_id: u32::MAX,
            ..Default::default()
        },
    )
    .caller(request.genesis.caller)
    .resource_limit(request.runner_config.max_resource_limit)
    .encode()?;
    r.submit_transaction(&transaction)?;
    let result = r.run_next().ok_or("deployment produced no receipt")?;
    if result.status != ReceiptStatus::Committed {
        return Err(format!("E04 seed deployment rejected: {result:?}").into());
    }
    let mut modules = Vec::new();
    for m in &package.modules {
        let id = artifacts[&m.name];
        let deployed = r.contract_manifest(id).ok_or("deployed member missing")?;
        let mut type_bindings = Vec::new();
        for &local in &m.contract_manifest.creatable_object_types {
            type_bindings.push((
                local,
                r.declared_object_type(id, local)
                    .ok_or("missing deployed type")?,
            ));
        }
        modules.push(json!({"name":m.name,"artifact_id":id,"declared_domain_id":m.contract_manifest.domain_id,
            "entry_ids":m.entry_offsets.keys().copied().collect::<Vec<_>>(),
            "type_bindings":type_bindings,"create_set":deployed.creatable_object_types}));
    }
    Ok((transaction, result, before, modules))
}
#[cfg(feature = "observations")]
fn deploy(
    request: &Request,
    inputs: &Inputs,
    probe: &str,
    scope: &str,
) -> Result<(Context, Value)> {
    let mut c = context(request, inputs, probe, scope, 0)?;
    let r = &mut c.runner;
    let (transaction, result, before, modules) = seed_ledger(r, request, inputs)?;
    let evidence = json!({"transaction":transaction,"receipt":receipt(&result),"before":before,
        "kernel_sha256":sha(&inputs.kernel),"bpa_sha256":sha(&inputs.bpa),"suite_id":7,"modules":modules,
        "after":native_without_contract(r,request),"observations":observed(&c.observer),"watches":c.watches,
        "manifest":format!("{:?}",r.contract_manifest(100).ok_or("deployed root missing")?)});
    if r.pending_len() != 0 {
        return Err("seed retained pending transactions".into());
    }
    Ok((c, evidence))
}
fn native_without_contract(r: &Runner, request: &Request) -> Value {
    json!({"objects":request.genesis.objects.iter().map(|o|json!({"id":o.id,"value":r.object(o.id).map(|v|json!({"owner":v.owner.to_string(),"version":v.version,"type":v.object_type_id,"bytes":v.data}))})).collect::<Vec<_>>(),
        "gas":r.gas_object(90).map(|g|json!({"id":g.id,"balance":g.balance,"version":g.version,"owner":g.owner}))})
}
#[cfg(feature = "observations")]
fn restored(
    request: &Request,
    inputs: &Inputs,
    vector: &Vector,
    snapshot: &LedgerSnapshot,
) -> Result<Context> {
    let mut c = context(
        request,
        inputs,
        &vector.probe,
        &vector.trace_scope,
        request.runner_config.block_height,
    )?;
    c.runner.restore(snapshot)?;
    if c.runner.snapshot() != *snapshot
        || c.runner.pending_len() != 0
        || c.runner.preparation_build_counts() != (0, 0)
    {
        return Err("E04 full snapshot restoration changed the seed or warmed caches".into());
    }
    Ok(c)
}

fn step_builder(
    runner: &Runner,
    request: &Request,
    step: &Step,
) -> Result<(TransactionBuilder, u64, Option<u32>)> {
    let payload = hex(&step.payload_hex)?;
    let op = payload
        .get(..4)
        .map(|p| u32::from_le_bytes(p.try_into().unwrap()));
    let root_contract = if G3_PROBE.is_some() {
        let matches: Vec<_> = contract_closure(runner, 100)?
            .into_iter()
            .filter(|id| {
                runner.contract_manifest(*id).is_some_and(|m| {
                    m.prelink_param_layouts(&step.module, &step.function)
                        .is_some()
                })
            })
            .collect();
        if matches.len() != 1 {
            return Err("G3 root entry must resolve uniquely".into());
        }
        matches[0]
    } else {
        100
    };
    let mut builder = TransactionBuilder::new(step.transaction_id, root_contract)
        .caller(request.genesis.caller)
        .arguments(encode_dynamic_entry_arguments(
            &step.module,
            &step.function,
            &payload,
        ))
        .resource_limit(step.limit)
        .gas_payment(90, 1)
        .expected_gas_version(runner.gas_object(90).ok_or("gas missing")?.version);
    for o in &step.objects {
        builder = builder.object(
            o.id,
            runner.object(o.id).ok_or("input object missing")?.version,
            if o.access == "write" {
                AccessMode::Write
            } else {
                AccessMode::Read
            },
        );
    }
    for dependency in contract_closure(runner, root_contract)?
        .into_iter()
        .filter(|id| *id != root_contract)
    {
        builder = builder.contract_dependency(dependency);
    }
    Ok((builder, root_contract, op))
}
#[cfg(feature = "observations")]
fn execute(
    c: &mut Context,
    request: &Request,
    step: &Step,
    previous: Option<&Value>,
) -> Result<Value> {
    c.observer.clear();
    let preparation_before = c.runner.preparation_build_counts();
    let mut ids = request
        .genesis
        .objects
        .iter()
        .map(|o| o.id)
        .collect::<BTreeSet<_>>();
    let before = txplane_experiment_driver::native_state_evidence(
        &c.runner,
        &ids,
        90,
        request.compact_state,
    );
    let (builder, root_contract, op) = step_builder(&c.runner, request, step)?;
    let input: Vec<u8> = if step.resubmit {
        let previous = previous.ok_or("missing previous transaction")?;
        let prior = previous
            .get("execution")
            .or_else(|| previous.get("submission"))
            .ok_or("previous step has no transaction input")?;
        serde_json::from_value(prior["input"].clone())?
    } else {
        builder.encode()?
    };
    let injection = step.fault.as_deref().map(fault).transpose()?;
    let hits_before = injection.map(|p| c.controller.fault_hits(p)).unwrap_or(0);
    if let Some(point) = injection {
        if let Some(owner) = step.fault_owner {
            c.controller.arm_fault_for_owner(point, owner);
        } else {
            c.controller.arm_fault(point);
        }
    }
    let pending_before = c.runner.pending_len();
    let history_before = c.runner.workload_history_counts();
    let cpu_before = thread_cpu_ns();
    #[cfg(any(feature = "e07-measure", feature = "e08-host-measure"))]
    let e07_clock = std::time::Instant::now();
    if let Err(error) = c.runner.submit_transaction(&input) {
        return Ok(json!({"role":step.role,"fault":step.fault,"fault_hits":0,
            "submission":{"input":input,"input_sha256":sha(&input),"code":error.code as u16,
                "message":error.message,"before":before,"after":txplane_experiment_driver::native_state_evidence(&c.runner,&ids,90,request.compact_state),
                "pending_before":pending_before,"pending_after":c.runner.pending_len(),
                "history_before":history_before,"history_after":c.runner.workload_history_counts(),
                "preparation_before":preparation_before,"preparation_after":c.runner.preparation_build_counts(),
                "observations":observed(&c.observer)}}));
    }
    if step.terminal_stage_retry {
        c.controller.arm_terminal_stage_retry();
    }
    let result = c
        .runner
        .run_next()
        .ok_or("submitted transaction produced no receipt")?;
    #[cfg(any(feature = "e07-measure", feature = "e08-host-measure"))]
    let e07_service_ns = e07_clock.elapsed().as_nanos() as u64;
    let g3_thread_cpu_ns = thread_cpu_ns().saturating_sub(cpu_before);
    c.controller.disarm_terminal_stage_retry();
    ids.extend(result.created_objects.iter());
    let hits = injection
        .map(|p| c.controller.fault_hits(p) - hits_before)
        .unwrap_or(0);
    if let Some(point) = injection {
        c.controller.disarm_fault(point);
    }
    #[cfg(not(any(feature = "e07-measure", feature = "e08-host-measure")))]
    let e07_service_ns: Option<u64> = None;
    // A missed injection is raw evidence, never a synthetic success or retry.
    Ok(
        json!({"role":step.role,"fault":step.fault,"fault_hits":hits,"e07_service_ns":e07_service_ns,"g3_thread_cpu_ns":g3_thread_cpu_ns,
        "preparation_before":preparation_before,"preparation_after":c.runner.preparation_build_counts(),"execution":{
        "input":input,"input_sha256":sha(&input),"root_contract":root_contract,"entry":step.function,"module":step.module,"op":op,"limit":step.limit,
        "before":before,"after":txplane_experiment_driver::native_state_evidence(&c.runner,&ids,90,request.compact_state),"receipt":receipt(&result),"observations":observed(&c.observer)}}),
    )
}

struct Journal {
    output: BufWriter<fs::File>,
    digest: Sha256,
    rows: u64,
}
impl Journal {
    fn new(path: &Path) -> Result<Self> {
        Ok(Self {
            output: BufWriter::new(
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)?,
            ),
            digest: Sha256::new(),
            rows: 0,
        })
    }
    fn row(&mut self, value: &Value) -> Result<()> {
        let mut bytes = serde_json::to_vec(value)?;
        bytes.push(b'\n');
        self.digest.update(&bytes);
        self.output.write_all(&bytes)?;
        self.output.flush()?;
        self.rows += 1;
        Ok(())
    }
    fn finish(mut self, vectors: usize) -> Result<()> {
        let digest = format!("{:x}", self.digest.clone().finalize());
        let footer = json!({"record_type":"footer","vector_count":vectors,"record_count":self.rows,
            "completed":true,"transcript_sha256":digest});
        serde_json::to_writer(&mut self.output, &footer)?;
        self.output.write_all(b"\n")?;
        self.output.flush()?;
        self.output.get_ref().sync_all()?;
        Ok(())
    }
}
fn read_inputs(request: &Request) -> Result<Inputs> {
    let inputs = Inputs {
        kernel: request.artifacts.kernel.read()?,
        symbols: String::from_utf8(request.artifacts.symbols.read()?)?,
        bpa: request.artifacts.guest_bpa.read()?,
        function: request
            .artifacts
            .function_module
            .as_ref()
            .map(Input::read)
            .transpose()?,
        security: request
            .artifacts
            .security_modules
            .iter()
            .map(|m| m.input.read())
            .collect::<Result<_>>()?,
    };
    Ok(inputs)
}
#[cfg(feature = "observations")]
fn run(request_path: &Path, output_path: &Path) -> Result<()> {
    if std::env::vars_os().any(|(key, _)| {
        key.to_str()
            .is_some_and(|s| s.starts_with("TXPLANE_") || s == "RISCV_ITEXT")
    }) {
        return Err("unrecorded TxPlane execution environment override".into());
    }
    let preparation_clock = std::time::Instant::now();
    let bytes = fs::read(request_path)?;
    let request: Request = serde_json::from_slice(&bytes)?;
    request.validate()?;
    let raw_request: Value = serde_json::from_slice(&bytes)?;
    let inputs = read_inputs(&request)?;
    let clock_calibration_ns: Vec<u64> = (0..128)
        .map(|_| {
            let t = std::time::Instant::now();
            t.elapsed().as_nanos() as u64
        })
        .collect();
    let cpu_calibration_ns: Vec<u64> = (0..128)
        .map(|_| {
            let t = thread_cpu_ns();
            thread_cpu_ns().saturating_sub(t)
        })
        .collect();
    let mut journal = Journal::new(output_path)?;
    let (seed, deployment) = deploy(&request, &inputs, "trace", "security-only")?;
    let snapshot = seed.runner.snapshot();
    let seed_hash = sha(&serde_json::to_vec(&deployment)?);
    let preparation_ns = preparation_clock.elapsed().as_nanos() as u64;
    journal.row(&json!({"preparation_ns":preparation_ns,"clock_calibration_ns":clock_calibration_ns,"cpu_calibration_ns":cpu_calibration_ns,"record_type":"header","schema":"txplane.control-sequence.v1","run_id":request.run_id,
        "seed":request.seed,"request_sha256":sha(&bytes),"artifacts":raw_request["artifacts"],"config":raw_request["runner_config"],
        "request":raw_request,"process_id":std::process::id(),"abi_suite_id":7,"backend":"production-txplane-rv32",
        "memory_backend":TxPlaneRv32Factory::default().memory_backend_kind().as_str(),
        "source_mode":source_mode(),"test_injection_feature":"foundation-e2e","capabilities":capabilities(),
        "interpreter_loop":"reference-with-step-quiet","static_validation":"full","trace_level":"LINEAGE",
        "seed_sha256":seed_hash,"seed_deployment":deployment,"snapshot_verification":"owned-LedgerSnapshot-Eq",
        "digest_scope":"deployment evidence; not serialized ledger"}))?;
    drop(seed);
    for (index, vector) in request.vectors.iter().enumerate() {
        let preparation_clock = std::time::Instant::now();
        let (mut c, vector_deployment) = if vector.setup == "fresh-deploy" {
            let (c, d) = deploy(&request, &inputs, &vector.probe, &vector.trace_scope)?;
            (c, Some(d))
        } else {
            (restored(&request, &inputs, vector, &snapshot)?, None)
        };
        let initialization = json!({"setup":vector.setup,"fresh_factory":true,"seed_sha256":seed_hash,
            "snapshot_equal":c.runner.snapshot()==snapshot,"factory_initial":c.factory_initial,
            "preparation_build_counts":c.runner.preparation_build_counts()});
        let preparation_ns = preparation_clock.elapsed().as_nanos() as u64;
        let mut executions = Vec::new();
        for step in &vector.recipe.steps {
            let boundary = if let Some(cache) = &step.cache {
                let prior = c.runner.snapshot();
                let counts = c.runner.preparation_build_counts();
                if cache == "cold" {
                    // Only cache-replay may replace a factory. Fault/recovery
                    // histories never restore or replace the live engine.
                    c = restored(&request, &inputs, vector, &prior)?;
                } else if cache == "partial" || cache == "evicted" {
                    c.runner
                        .evict_prepared_materials(true, cache == "evicted")?;
                }
                if c.runner.snapshot() != prior || c.runner.pending_len() != 0 {
                    return Err("cache intervention changed ledger state".into());
                }
                json!({"condition":cache,"ledger_equal":true,"pending":0,
                    "fresh_factory":cache=="cold","counts_before":counts,
                    "counts_after":c.runner.preparation_build_counts()})
            } else {
                Value::Null
            };
            let mut execution = execute(&mut c, &request, step, executions.last())?;
            execution["cache_boundary"] = boundary;
            executions.push(execution);
        }
        journal.row(
            &json!({"record_type":"vector","preparation_ns":preparation_ns,"record_id":index,"vector_id":vector.id,
            "family":vector.family,"case_ids":vector.case_ids,"path_targets":vector.path_targets,
            "source_mode":source_mode(),"probe":vector.probe,"trace_scope":vector.trace_scope,
            "deployment":vector_deployment.as_ref().unwrap_or(&deployment),"watches":c.watches,
            "initialization":initialization,"executions":executions,"completed":true}),
        )?;
    }
    journal.finish(request.vectors.len())
}
fn compiled_host_rules() -> Vec<&'static str> {
    let mut rules = Vec::new();
    if cfg!(any(feature = "e07-host", feature = "e07-nr-host")) {
        rules.push("NoReentry");
    }
    if cfg!(any(feature = "e07-host", feature = "e07-gs-host")) {
        rules.push("GrantShapeGuard");
    }
    if cfg!(feature = "e07-synth-host") {
        rules.push("SyntheticGuard");
    }
    if cfg!(feature = "e07-mixed-host") {
        rules.push("MixedStateScanV2");
    }
    if cfg!(feature = "e07-function-host") {
        rules.push("SyntheticFunctionV1");
    }
    rules
}

fn capabilities() -> Value {
    json!({"schema":"txplane.control-sequence.capabilities.v1","request_schema":SCHEMA,
        "raw_schema":"txplane.control-sequence.v1","abi_suite_id":7,"backend":"production-txplane-rv32",
        "memory_backend":TxPlaneRv32Factory::default().memory_backend_kind().as_str(),
        "setups":["fresh-deploy","ledger-snapshot","history","cache-replay"],"compiled_g3_probe":G3_PROBE,"compiled_host_rules":compiled_host_rules(),"probes":G3_PROBE.map(|p|vec![p]).unwrap_or_else(||vec!["off","count","trace"]),
        "cache_conditions":["cold","warm","partial","evicted"],
        "trace_scopes":["security-only","full"],"mutations":CONTROL_MUTATION.into_iter().collect::<Vec<_>>(),
        "faults":["memory-before-publish","context-before-install","ledger-before-atomic-commit",
            "memory-service-exhausted","host-response-allocation","kernel-context-malformed","user-instruction-corrupted"],
        "interpreter_loop":"reference-with-step-quiet","static_validation":"full","trace_level":"LINEAGE",
        "artifact_fields":["kernel","symbols","guest_bpa","security_modules","security_builtins","function_module"],
        "fresh_factory_per_vector":true,"history_restore_between_steps":false,"exact_input_resubmission":true,"expected_predicates_executed":false})
}
fn inspect_bpa(path: &Path) -> Result<Value> {
    // Re-read the sealed package bytes through the same production BPA
    // verifier used during deployment.  This read-only command lets the
    // detached oracle compare observed first-entry PCs with real exports.
    let bytes = fs::read(path)?;
    let package = txplane_chain::bpa::read_verified_package(&bytes)?;
    Ok(
        json!({"schema":"txplane.control-bpa-entries.v1","sha256":sha(&bytes),
        "modules":package.modules.iter().map(|m|json!({"name":m.name,
            "entry_offsets":m.entry_offsets})).collect::<Vec<_>>()}),
    )
}
#[cfg(feature = "observations")]
fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let result = if args == ["--capabilities"] {
        println!("{}", capabilities());
        Ok(())
    } else if args.len() == 3 && args[0] == "--control-sequence" {
        run(Path::new(&args[1]), Path::new(&args[2]))
    } else if args.len() == 2 && args[0] == "--inspect-bpa" {
        inspect_bpa(Path::new(&args[1])).map(|value| println!("{value}"))
    } else {
        Err("usage: txplane-control-driver --control-sequence REQUEST OUTPUT.jsonl | --inspect-bpa BPA | --capabilities".into())
    };
    if let Err(error) = result {
        eprintln!("txplane-control-driver: {error}");
        std::process::exit(1);
    }
}

#[cfg(all(test, feature = "observations"))]
mod tests {
    use super::*;

    #[test]
    fn malformed_bpa_cannot_claim_entry_offsets() {
        let temporary =
            std::env::temp_dir().join(format!("e04-invalid-bpa-{}", std::process::id()));
        fs::write(&temporary, b"not a BPA").unwrap();
        assert!(inspect_bpa(&temporary).is_err());
        fs::remove_file(&temporary).unwrap();
    }

    fn request_value() -> Value {
        let input = json!({"path":"unused","sha256":"00".repeat(32)});
        json!({"schema":SCHEMA,"run_id":"unit","seed":1,"profile":"test",
            "contract_id":"E04-CONTROL","contract_sha256":"00".repeat(32),"plan_sha256":"11".repeat(32),
            "artifacts":{"kernel":input,"symbols":input,"guest_bpa":input,"security_modules":[]},
            "runner_config":{"max_resource_limit":8000000,"block_height":11,"epoch":22,"timestamp":33},
            "genesis":{"caller":42,"gas":{"id":90,"version":0,"owner":42,"balance":1000000000},
                "objects":[{"id":101,"version":0,"owner":42,"type_id":TYPE,"data_hex":"00000000"}]},
            "vectors":[{"id":"control","family":"control","case_ids":["E04-COVER"],"path_targets":[],
                "probe":G3_PROBE.unwrap_or("trace"),"trace_scope":"security-only","setup":"ledger-snapshot","mutation":null,
                "recipe":{"scenario":"control","parameters":{},"steps":[{"role":"measure","module":"root","function":"run",
                    "payload_hex":"00000000","objects":[{"id":101,"access":"write"}],"limit":8000000,"transaction_id":2}]}}]})
    }
    #[test]
    fn call_only_workloads_need_no_business_genesis_objects() {
        let mut request: Request = serde_json::from_value(request_value()).unwrap();
        request.genesis.objects.clear();
        assert!(request.validate().is_err());
        request.vectors[0].recipe.steps[0].objects.clear();
        assert!(request.validate().is_ok());
    }

    #[test]
    fn g3_experiment_types_are_explicit_and_closed() {
        let mut request: Request = serde_json::from_value(request_value()).unwrap();
        if let Some(probe) = G3_PROBE {
            request.vectors[0].probe = probe.into();
        }
        for kind in [61448, 61449, 61450] {
            request.genesis.objects[0].type_id = kind;
            assert_eq!(request.validate().is_ok(), G3_PROBE.is_some());
        }
        request.genesis.objects[0].type_id = 61451;
        assert_eq!(request.validate().is_ok(), cfg!(feature = "e07-function"));
    }

    #[cfg(feature = "e07-function")]
    #[test]
    fn r05_fixed_result_keeps_logical_length_and_page_capacity_distinct() {
        let mut request: Request = serde_json::from_value(request_value()).unwrap();
        request.genesis.objects[0].type_id = 61451;
        request.genesis.objects[0].data_hex = "00".repeat(16);
        request.validate().unwrap();
        let rules = frozen_object_type_rules(&request).unwrap();
        let result = rules
            .iter()
            .find(|row| row.object_type_id == 61451)
            .unwrap();
        assert_eq!(result.max_logical_length, 16);
        assert_eq!(
            result.capacity_length,
            txplane_abi::suite::stable_v1::execution_profile::PROFILE_OBJECT_MIN_CAPACITY
        );
        assert_eq!(
            result.execution_capacity_for(16),
            Some(result.capacity_length)
        );
        assert_eq!(result.execution_capacity_for(17), None);
        request.genesis.objects[0].data_hex.push_str("00");
        assert!(request.validate().is_err());
    }

    #[test]
    fn mixed_scan_type_limit_matches_genesis_admission() {
        assert_eq!(object_type_max_length(TYPE), 8192);
        assert_eq!(object_type_max_length(61449), 8192);
        assert_eq!(
            object_type_max_length(61450),
            if G3_PROBE.is_some() { 262144 } else { 8192 }
        );
        let mut request: Request = serde_json::from_value(request_value()).unwrap();
        request.genesis.objects[0].type_id = 61450;
        request.genesis.objects[0].data_hex = "00".repeat(262144);
        assert_eq!(request.validate().is_ok(), G3_PROBE.is_some());
        request.genesis.objects[0].data_hex.push_str("00");
        assert!(request.validate().is_err());
    }

    #[test]
    fn g3_frozen_type_catalog_is_closed_and_preserves_the_scan_capacity() {
        let mut value = request_value();
        value["genesis"]["objects"] = json!([
            {"id":101,"version":1,"owner":42,"type_id":61450,"data_hex":"00000000"},
            {"id":102,"version":1,"owner":42,"type_id":61449,"data_hex":"00000000"},
            {"id":103,"version":1,"owner":42,"type_id":61448,"data_hex":"00000000"},
            {"id":104,"version":1,"owner":42,"type_id":61450,"data_hex":"00000000"}
        ]);
        let mut request: Request = serde_json::from_value(value).unwrap();
        if G3_PROBE.is_some() {
            request.validate().unwrap();
            let rules = frozen_object_type_rules(&request).unwrap();
            assert_eq!(
                rules
                    .iter()
                    .map(|row| row.object_type_id)
                    .collect::<Vec<_>>(),
                [61447, 61448, 61449, 61450]
            );
            assert_eq!(
                rules
                    .iter()
                    .map(|row| row.capacity_length)
                    .collect::<Vec<_>>(),
                [8192, 8192, 8192, 262144]
            );
            let scan = rules[3];
            assert_eq!(scan.execution_capacity_for(262144), Some(262144));
            assert_eq!(scan.execution_capacity_for(262145), None);
            assert_eq!(scan.object_layout_ref, 1);
        } else {
            assert!(frozen_object_type_rules(&request).is_err());
        }
        request.genesis.objects[0].type_id = 61452;
        assert!(frozen_object_type_rules(&request).is_err());
    }

    #[cfg(any(feature = "e07-measure", feature = "e08-host-measure"))]
    #[test]
    fn g3_profile_activation_freezes_the_registered_type_directory() {
        // A configuration-bearing ELF fixture exercises real governance/profile
        // activation; it contains no guest program and is not execution evidence.
        let note = &txplane_abi::configuration::EXECUTION_CONFIG_NOTE;
        let mut elf = vec![0; 128 + note.len()];
        elf[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        for (offset, value) in [(16, 2u16), (18, 243), (40, 52), (42, 32), (44, 1)] {
            elf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [
            (20, 1u32),
            (28, 52),
            (52, 1),
            (56, 128),
            (60, 0xfc001000),
            (68, note.len() as u32),
            (72, note.len() as u32),
            (76, 4),
        ] {
            elf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        elf[128..].copy_from_slice(note);
        let mut request: Request = serde_json::from_value(request_value()).unwrap();
        request.genesis.objects[0].type_id = 61450;
        let rules = frozen_object_type_rules(&request).unwrap();
        let mut runner =
            Runner::new(TxPlaneRv32Factory::default(), RunnerConfig::default()).unwrap();
        for rule in &rules {
            runner
                .register_object_type(ObjectType {
                    id: rule.object_type_id,
                    layout_ref: rule.object_layout_ref,
                    max_logical_length: rule.max_logical_length,
                    transfer_policy: ObjectTransferPolicy::default(),
                })
                .unwrap();
        }
        install_profile_with_trace_and_types(
            &mut runner,
            &elf,
            &[],
            txplane_chain::abi::TraceLevel::Lineage,
            &rules,
        )
        .unwrap();
        let directory = runner
            .object(
                txplane_chain::runtime_bootstrap::BootstrapIds::STANDALONE
                    .object_type_directory,
            )
            .unwrap();
        let frozen: Vec<_> = directory
            .data
            .chunks_exact(ObjectTypeRuntimeEntryV1::BYTE_LEN)
            .map(|bytes| ObjectTypeRuntimeEntryV1::from_le_bytes(bytes).unwrap())
            .collect();
        assert_eq!(frozen, rules);
        assert_eq!(
            frozen.binary_search_by_key(&61450, |row| row.object_type_id),
            Ok(1)
        );
        assert_eq!(frozen[1].execution_capacity_for(262144), Some(262144));
    }

    #[test]
    fn unsupported_input_is_rejected_instead_of_synthesized() {
        assert!(hex("a").is_err());
        assert!(hex("zz").is_err());
        assert!(fault("invented-failure").is_err());
        assert_eq!(hex("0001ff").unwrap(), [0, 1, 255]);
        assert_eq!(capabilities()["expected_predicates_executed"], false);
        let mut request: Request = serde_json::from_value(request_value()).unwrap();
        request.validate().unwrap();
        request.vectors[0].mutation = Some(json!({"kind":"unimplemented-control-change"}));
        assert!(request.validate().is_err());
        request.vectors[0].mutation = None;
        request.vectors[0].recipe.steps[0].fault = Some("memory-before-publish".into());
        request.vectors[0].probe = "off".into();
        assert!(request.validate().is_err());
    }

    #[test]
    fn history_is_explicit_and_configuration_preserves_all_four_fields() {
        let mut value = request_value();
        let step = value["vectors"][0]["recipe"]["steps"][0].clone();
        value["vectors"][0]["recipe"]["steps"]
            .as_array_mut()
            .unwrap()
            .push(step);
        let mut request: Request = serde_json::from_value(value).unwrap();
        assert!(request.validate().is_err());
        request.vectors[0].setup = "history".into();
        request.validate().unwrap();
        request.vectors[0].recipe.steps[1].cache = Some("cold".into());
        assert!(
            request.validate().is_err(),
            "a fault history must never replace its factory"
        );
        request.vectors[0].setup = "cache-replay".into();
        request.validate().unwrap();
        request.vectors[0].recipe.steps[0].cache = Some("cold".into());
        assert!(
            request.validate().is_err(),
            "cache conditioning must remain a real transaction"
        );
        request.vectors[0].recipe.steps[0].cache = None;
        request.vectors[0].recipe.steps[1].cache = Some("invented".into());
        assert!(request.validate().is_err());
        assert_eq!(
            RunnerConfig::from(request.runner_config),
            RunnerConfig {
                max_resource_limit: 8000000,
                block_height: 11,
                epoch: 22,
                timestamp: 33,
            }
        );
    }

    #[test]
    fn journal_footer_hashes_exact_preceding_bytes_and_refuses_overwrite() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "txplane-control-journal-{}-{unique}.jsonl",
            std::process::id()
        ));
        let mut journal = Journal::new(&path).unwrap();
        assert!(Journal::new(&path).is_err());
        journal
            .row(&json!({"record_type":"header","label":"initial state — ready"}))
            .unwrap();
        journal
            .row(&json!({"record_type":"vector","record_id":0}))
            .unwrap();
        journal.finish(1).unwrap();
        let bytes = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let lines = bytes
            .split_inclusive(|byte| *byte == b'\n')
            .collect::<Vec<_>>();
        assert_eq!(lines.len(), 3);
        let footer: Value = serde_json::from_slice(lines[2]).unwrap();
        assert_eq!(
            footer["transcript_sha256"],
            sha(&[lines[0], lines[1]].concat())
        );
        assert_eq!(footer["record_count"], 2);
        assert_eq!(footer["vector_count"], 1);
        assert_eq!(footer["completed"], true);
    }
}

#[cfg(not(feature = "observations"))]
#[path = "control_e06.rs"]
mod e06;
#[cfg(not(feature = "observations"))]
fn main() {
    if let Err(error) = txplane_chain::e06_clocks::with_capture(e06::run) {
        eprintln!("E06 control replay: {error}");
        std::process::exit(1);
    }
}
