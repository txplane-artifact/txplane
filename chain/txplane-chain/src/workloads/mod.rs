//! Shared real-ledger execution for contract regression and workload sequences.
//! No subprocess or alternate fixture engine is used by the sequence frontends.
#[cfg(feature = "workload-measurement")]
mod authorization;
#[cfg(feature = "workload-measurement")]
mod cost_measurement;

mod coin_sequence;
#[cfg(feature = "workload-measurement")]
mod domain_sequence;
#[cfg(feature = "workload-measurement")]
mod e06_diagnostics;
mod evidence;
#[cfg(any(feature = "e07-execution", feature = "coin-lifecycle-acceptance"))]
mod execution_lifecycle;
mod execution_organization;
#[cfg(all(feature = "workload-measurement", target_os = "linux"))]
mod host_execution_diagnostics;
mod ipc_object;
mod ipc_object_scale;
#[cfg(feature = "workload-measurement")]
mod long_run;
#[cfg(all(feature = "workload-measurement", feature = "mmu-flow-profile"))]
mod mmu_sequence_profile;
mod open_arrival;
mod private_reset;
mod protocol;
mod runtime_configuration;
mod sequence;
mod sequence_backend;
mod workload_sequence;

/// Shared in-process driver used by both CLI frontends. Unsupported modes and
/// configurations fail closed; they never fall back to the scripted fixture.
pub fn run_sequence(mode: &str, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let _runtime = protocol::check_environment(mode)?;
    let _selection = sequence_backend::Selection::enter(
        riscv32_vm::core::memory_backend::MemoryBackendKind::from_environment()?,
    )?;
    match mode {
        "--t6-sequence" => sequence::main(args),
        "--coin-sequence" => coin_sequence::main(args),
        #[cfg(feature = "workload-measurement")]
        "--domain-sequence" => domain_sequence::main(args),
        "--workload-sequence" => workload_sequence::main(args),
        "--private-reset-sequence" => private_reset::main(args),
        "--ipc-object-sequence" => ipc_object::main(args),
        "--execution-organization-sequence" => execution_organization::main(args),
        #[cfg(any(feature = "e07-execution", feature = "coin-lifecycle-acceptance"))]
        "--execution-lifecycle-sequence" => execution_lifecycle::main(args),
        #[cfg(feature = "workload-measurement")]
        "--authorization-sequence" => authorization::main(args),
        #[cfg(feature = "workload-measurement")]
        "--long-run" => long_run::main(args),
        _ => Err(format!("unsupported sequence mode: {mode}").into()),
    }
}
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    path::PathBuf,
    time::Instant,
};

use crate::{
    RunnerConfig, TransactionRunner,
    abi::{
        AccessMode, ArgumentLayout, Artifact, ArtifactFormat, ArtifactId, ArtifactKind,
        DEFAULT_MAX_EFFECT_MATERIAL_BYTES, DEFAULT_MAX_TX_INPUT_BYTES, EffectAuthority, EntryAbi,
        ExecutionProfile, ExecutionTarget, FailureKind, FeeTerms, LedgerObject,
        ObjectTransferPolicy, ObjectType, OwnerIdentity, OwnerKind, PolicySetEntry, ReceiptStatus,
        TraceLevel, VmKind,
    },
    bpa, bpa_artifact_ids,
    chain::ledger::{
        GasObject, GovernanceCapability, FunctionModuleRegistration, SecurityModuleRegistration,
    },
    encode_prelink_call_arguments,
    error::ErrorCode as ChainErrorCode,
    sdk::TransactionBuilder,
    runtime_bootstrap::{
        BootstrapIds, install_kernel_domain_with_governance_type_rules,
        kernel_release_artifact, kernel_release_artifact_with_compatibility,
        kernel_compatibility,
    },
    vm::{TxPlaneRv32Factory, VmRouter},
};
use txplane_abi::suite::stable_v1::entry_abi::{OBJECT_POLICY_READ_ONLY, OBJECT_POLICY_READ_WRITE};
use txplane_abi::suite::stable_v1::kcall::{
    KCALL_ALLOC, KCALL_CALL, KCALL_EVENT, KCALL_GET, KCALL_OBJECT_CREATE, KCALL_OBJECT_DELETE,
    KCALL_PANIC, KCALL_PUT, KCALL_RETURN, KCALL_SERVICE,
};
use txplane_abi::suite::stable_v1::kcall::{KCALL_OBJECT_LOOKUP, KCALL_OBJECT_TRANSFER};
use txplane_abi::suite::stable_v1::{
    artifact::{self, ModuleRefV1},
    hook::SECURITY_EVENT_KCALL_REQUEST,
    kernel_config::{
        ActivatedErrorCodeV1, FunctionKCallBindingV1, KCallSecurityBindingV1,
        SYSTEM_HOOK_CALL_ENTER_V1, SYSTEM_HOOK_TX_EFFECT_CHECK_V1, SystemHookBindingV1,
    },
};

const PROFILE_ID: u64 = 1;
const GAS_OBJECT_ID: u64 = 90;
const OBJECT_TYPE_ID: u32 = 7;
const OBJECT_LAYOUT_REF: u32 = 9;
const SMALL_OBJECT_CAPACITY: u32 = 4096;
const PERFORMANCE_OBJECT_TYPE_ID: u32 = 1;

const PERFORMANCE_OBJECT_ID: u64 = 97;
const FEE_TERMS_ID: u32 = 1;
const CALLER: u64 = 42;
const DEFAULT_CONTRACT_ID: ArtifactId = 100;
const DEFAULT_RESOURCE_LIMIT: u64 = 5_000_000;
const CACHE_ACCEPTANCE_SAMPLES: u32 = 20;
const CONFIGURED_BACKEND_COUNT: usize = 1;
const FALLBACK_COUNT: usize = 0;
const SUITE4_GOVERNANCE_CAPABILITY: GovernanceCapability = GovernanceCapability {
    id: 0x5355_4954_4534,
};
const FUNCTION_MODULE_ARTIFACT_ID: ArtifactId = 80;
const SECURITY_MODULE_ARTIFACT_ID: ArtifactId = 81;
const UPGRADE_KERNEL_ARTIFACT_ID: ArtifactId = 82;
const INCOMPATIBLE_KERNEL_ARTIFACT_ID: ArtifactId = 83;
const GOVERNANCE_CAPABILITY_OBJECT_ID: u64 = 95;
const GOVERNANCE_FAKE_CAPABILITY_OBJECT_ID: u64 = 96;
const GOVERNANCE_FUNCTION_PROPOSAL_OBJECT_ID: u64 = 110;
const GOVERNANCE_SECURITY_PROPOSAL_OBJECT_ID: u64 = 111;
const GOVERNANCE_KERNEL_PROPOSAL_OBJECT_ID: u64 = 112;
const GOVERNANCE_INCOMPATIBLE_PROPOSAL_OBJECT_ID: u64 = 113;
const GOVERNANCE_ARTIFACT_OBJECT_TYPE_ID: u32 = 0xffff_ff09;
// Fixed genesis budget for imported module/kernel artifacts and proposals.
// This is not inferred from individual transaction bodies.
const GOVERNANCE_ARTIFACT_CAPACITY: u32 = 1024 * 1024;

type DynError = Box<dyn Error>;

/// Resolve the entry's local type using the same registered definitions and imports as deployment.
fn seed_input_type(
    runner: &mut TransactionRunner<VmRouter>,
    package: &bpa::VerifiedBpaPackage,
    artifacts: &BTreeMap<String, ArtifactId>,
    name: &str,
    local: u32,
) -> Result<u32, DynError> {
    let unique = runner.register_genesis_package_types(package, artifacts)?;
    let member = package.modules.iter().find(|m| m.name == name).ok_or("missing genesis input member")?;
    let manifest = &member.contract_manifest;
    if let Some(import) = manifest.object_type_imports.iter().find(|i| i.local_type_id == local) {
        let code = if let Some(name) = import.defining_contract.strip_prefix("self::") {
            *artifacts.get(name).ok_or("missing type import member")?
        } else {
            import.defining_contract.parse::<ArtifactId>()?
        };
        return runner.declared_object_type(code, import.defining_type_id)
            .ok_or_else(|| "unregistered imported input type".into());
    }
    runner.declared_object_type(artifacts[name], local).or_else(|| unique.get(&local).copied())
        .ok_or_else(|| "missing or ambiguous genesis input type".into())
}


struct Options {
    bpa: PathBuf,
    kernel: PathBuf,
    module: String,
    function: String,
    params: Vec<String>,
    payload_hex: Option<String>,
    object_bytes: Option<u32>,
    contract_id: ArtifactId,
    resource_limit: u64,
    caller: u64,
    repeat: u32,
    epoch_step: u64,
    native_coin_genesis: Option<PathBuf>,
    basic_coin: bool,
    coin_function_module: Option<PathBuf>,
    public_inputs: bool,
    epoch_system_invocations: bool,
    function_module: Option<PathBuf>,
    function_kcall_id: Option<u32>,
    function_export_id: u32,
    function_activate_height: u64,
    probe_before_function_activation: bool,
    security_module: Option<PathBuf>,
    security_event_kind: u32,
    security_kcall_id: Option<u32>,
    security_activate_height: u64,
    probe_before_security_activation: bool,
    security_kernel_upgrade_probe: bool,
    kernel_upgrade: Option<PathBuf>,
    kernel_activate_height: u64,
    candidate_background: bool,
    candidate_barrier_probe: bool,
    governance_probe: bool,
    governance_entry_selectable: bool,
    expect_rejected: bool,
    expect_failure_code: Option<u32>,
    evict_retired_backing: bool,
    cache_acceptance_probe: bool,
    cache_acceptance_samples: u32,
}

impl Options {
    fn parse(arguments: &[String]) -> Result<Self, DynError> {
        let mut bpa = None;
        let mut kernel = PathBuf::from("kernel/kernel.elf");
        let mut kernel_is_explicit = false;
        let mut module = None;
        let mut function = None;
        let mut params = Vec::new();
        let mut payload_hex = None;
        let mut object_bytes = None;
        let mut contract_id = DEFAULT_CONTRACT_ID;
        let mut resource_limit = DEFAULT_RESOURCE_LIMIT;
        let mut caller = CALLER;
        let mut repeat = 1;
        let mut epoch_step = 0;
        let mut native_coin_genesis = None;
        let mut basic_coin = false;
        let mut coin_function_module = None;
        let mut public_inputs = false;
        let mut epoch_system_invocations = false;
        let mut function_module = None;
        let mut function_kcall_id = None;
        let mut function_export_id = 0;
        let mut function_activate_height = 2;
        let mut probe_before_function_activation = false;
        let mut security_module = None;
        let mut security_event_kind = SYSTEM_HOOK_CALL_ENTER_V1;
        let mut security_kcall_id = None;
        let mut security_activate_height = 2;
        let mut probe_before_security_activation = false;
        let mut security_kernel_upgrade_probe = false;
        let mut kernel_upgrade = None;
        let mut kernel_activate_height = 3;
        let mut candidate_background = true;
        let mut candidate_barrier_probe = false;
        let mut governance_probe = false;
        let mut governance_entry_selectable = false;
        let mut expect_rejected = false;
        let mut expect_failure_code = None;
        let mut evict_retired_backing = false;
        let mut cache_acceptance_probe = false;
        let mut cache_acceptance_samples = CACHE_ACCEPTANCE_SAMPLES;
        let mut args = arguments.iter().cloned();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--bpa" | "--contract" => {
                    bpa = Some(PathBuf::from(required_value(&arg, &mut args)?));
                }
                "--kernel" => {
                    kernel = PathBuf::from(required_value("--kernel", &mut args)?);
                    kernel_is_explicit = true;
                }
                "--module" => module = Some(required_value("--module", &mut args)?),
                "--function" | "--entry" => {
                    function = Some(required_value(&arg, &mut args)?);
                }
                "--param" | "--args" => {
                    let raw = required_value(&arg, &mut args)?;
                    if arg == "--args" && raw.contains(',') {
                        params.extend(raw.split(',').map(str::to_owned));
                    } else {
                        params.push(raw);
                    }
                }
                "--payload-hex" => {
                    payload_hex = Some(required_value("--payload-hex", &mut args)?);
                }
                "--object-bytes" => {
                    object_bytes = Some(parse_u32(&required_value(&arg, &mut args)?)?);
                }
                "--contract-id" => {
                    contract_id =
                        parse_u64(&required_value("--contract-id", &mut args)?, "contract id")?;
                }
                "--limit" | "--resource-limit" => {
                    resource_limit =
                        parse_u64(&required_value(&arg, &mut args)?, "resource limit")?;
                }
                "--caller" => {
                    caller = parse_u64(&required_value("--caller", &mut args)?, "caller")?;
                }
                "--coin-function-module" => {
                    coin_function_module =
                        Some(PathBuf::from(args.next().ok_or_else(|| {
                            "--coin-function-module requires path".to_owned()
                        })?));
                }
                "--basic-coin" => {
                    basic_coin = true;
                }
                "--epoch-system-invocations" => {
                    epoch_system_invocations = true;
                }
                "--public-object-inputs" => {
                    public_inputs = true;
                }
                "--native-coin-genesis" => {
                    native_coin_genesis = Some(PathBuf::from(required_value(
                        "--native-coin-genesis",
                        &mut args,
                    )?));
                }
                "--epoch-step" => {
                    epoch_step =
                        parse_u64(&required_value("--epoch-step", &mut args)?, "epoch step")?;
                }
                "--repeat" => {
                    repeat = parse_u32(&required_value("--repeat", &mut args)?)?;
                }
                "--function-module" => {
                    function_module = Some(PathBuf::from(required_value(&arg, &mut args)?));
                }
                "--function-kcall-id" => {
                    function_kcall_id = Some(parse_u32(&required_value(&arg, &mut args)?)?);
                }
                "--function-export-id" => {
                    function_export_id = parse_u32(&required_value(&arg, &mut args)?)?;
                }
                "--function-activate-height" => {
                    function_activate_height = parse_u64(
                        &required_value(&arg, &mut args)?,
                        "function activation height",
                    )?;
                }
                "--probe-before-function-activation" => {
                    probe_before_function_activation = true;
                }
                "--security-module" => {
                    security_module = Some(PathBuf::from(required_value(&arg, &mut args)?));
                }
                "--security-hook" => {
                    security_event_kind = match required_value(&arg, &mut args)?.as_str() {
                        "call-enter" => SYSTEM_HOOK_CALL_ENTER_V1,
                        "kcall-request" => SECURITY_EVENT_KCALL_REQUEST,
                        "tx-effect-check" => SYSTEM_HOOK_TX_EFFECT_CHECK_V1,
                        value => {
                            return Err(format!(
                                "invalid --security-hook `{value}`; expected call-enter, kcall-request, or tx-effect-check"
                            )
                            .into());
                        }
                    };
                }
                "--security-kcall-id" => {
                    security_kcall_id = Some(parse_u32(&required_value(&arg, &mut args)?)?);
                }
                "--security-activate-height" => {
                    security_activate_height = parse_u64(
                        &required_value(&arg, &mut args)?,
                        "security activation height",
                    )?;
                }
                "--probe-before-security-activation" => {
                    probe_before_security_activation = true;
                }
                "--security-kernel-upgrade-probe" => {
                    security_kernel_upgrade_probe = true;
                }
                "--kernel-upgrade" => {
                    kernel_upgrade = Some(PathBuf::from(required_value(&arg, &mut args)?));
                }
                "--kernel-activate-height" => {
                    kernel_activate_height = parse_u64(
                        &required_value(&arg, &mut args)?,
                        "kernel activation height",
                    )?;
                }
                "--disable-candidate-background" => candidate_background = false,
                "--candidate-barrier-probe" => candidate_barrier_probe = true,
                "--governance-probe" => governance_probe = true,
                "--governance-entry-selectable" => governance_entry_selectable = true,
                "--expect-rejected" => expect_rejected = true,
                "--evict-retired-backing" => evict_retired_backing = true,
                "--cache-acceptance-probe" => cache_acceptance_probe = true,
                "--cache-functional-probe" => {
                    cache_acceptance_probe = true;
                    cache_acceptance_samples = 2;
                }
                "--expect-failure-code" => {
                    expect_failure_code = Some(parse_u32(&required_value(&arg, &mut args)?)?);
                }
                "-h" | "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                other => return Err(format!("unknown argument `{other}` (use --help)").into()),
            }
        }

        let bpa = bpa.ok_or("--bpa/--contract is required")?;
        let module = module.ok_or("--module is required")?;
        let function = function.ok_or("--function/--entry is required")?;
        if std::env::var_os("TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL").as_deref()
            == Some(std::ffi::OsStr::new("1"))
            && !kernel_is_explicit
        {
            return Err("--kernel is required when TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1".into());
        }
        if module.is_empty()
            || function.is_empty()
            || module.contains('\0')
            || function.contains('\0')
        {
            return Err("module and function must be non-empty and may not contain NUL".into());
        }
        if contract_id == 0 {
            return Err("contract id must be non-zero".into());
        }
        if resource_limit == 0 {
            return Err("resource limit must be non-zero".into());
        }
        if !(1..=1_000).contains(&repeat) {
            return Err("repeat must be in 1..=1000".into());
        }
        if payload_hex.is_some() && !params.is_empty() {
            return Err("--payload-hex cannot be combined with --param/--args".into());
        }
        if object_bytes.is_some_and(|length| !matches!(length, 4 | 4096)) {
            return Err("--object-bytes must be 4 or 4096".into());
        }
        if function_module.is_some() != function_kcall_id.is_some() {
            return Err(
                "--function-module and --function-kcall-id must be supplied together".into(),
            );
        }
        if function_module.is_some() && function_activate_height <= 1 {
            return Err("function activation height must be greater than block 1".into());
        }
        if probe_before_function_activation && function_module.is_none() {
            return Err("--probe-before-function-activation requires --function-module".into());
        }
        if security_module.is_some() && security_activate_height <= 1 {
            return Err("security activation height must be greater than block 1".into());
        }
        if probe_before_security_activation && security_module.is_none() {
            return Err("--probe-before-security-activation requires --security-module".into());
        }
        if security_event_kind != SYSTEM_HOOK_CALL_ENTER_V1 && security_module.is_none() {
            return Err("--security-hook requires --security-module".into());
        }
        if security_event_kind == SECURITY_EVENT_KCALL_REQUEST {
            let kcall_id = security_kcall_id
                .ok_or("--security-hook kcall-request requires --security-kcall-id")?;
            if kcall_id == 0 || kcall_id & 0x8000_0000 != 0 {
                return Err("security KCALL id must be non-zero and bit-31-clear".into());
            }
        } else if security_kcall_id.is_some() {
            return Err(
                "--security-kcall-id is only valid with --security-hook kcall-request".into(),
            );
        }
        if function_module.is_some()
            && security_module.is_some()
            && !governance_probe
            && !security_kernel_upgrade_probe
        {
            return Err(
                "function and security activation probes must use separate runner processes".into(),
            );
        }
        if security_kernel_upgrade_probe && (security_module.is_none() || kernel_upgrade.is_none())
        {
            return Err(
                "--security-kernel-upgrade-probe requires --security-module and --kernel-upgrade"
                    .into(),
            );
        }
        if kernel_upgrade.is_some() && function_module.is_none() && !security_kernel_upgrade_probe {
            return Err(
                "--kernel-upgrade requires --function-module or --security-kernel-upgrade-probe"
                    .into(),
            );
        }
        if kernel_upgrade.is_some()
            && !governance_probe
            && !security_kernel_upgrade_probe
            && (!(probe_before_function_activation || candidate_barrier_probe)
                || kernel_activate_height <= function_activate_height)
        {
            return Err(
                "kernel upgrade requires --probe-before-function-activation and a later activation height"
                    .into(),
            );
        }
        if security_kernel_upgrade_probe
            && (probe_before_security_activation
                || kernel_activate_height <= security_activate_height)
        {
            return Err(
                "SECURITY kernel upgrade requires an active security module and a later kernel activation height"
                    .into(),
            );
        }
        if kernel_upgrade.is_some() && (expect_rejected || repeat != 1) {
            return Err("kernel upgrade probe requires one successful invocation".into());
        }
        if candidate_barrier_probe && kernel_upgrade.is_none() {
            return Err("--candidate-barrier-probe requires --kernel-upgrade".into());
        }
        if governance_probe
            && (function_module.is_none()
                || function_kcall_id.is_none()
                || security_module.is_none()
                || kernel_upgrade.is_none())
        {
            return Err(
                "--governance-probe requires function, security, and kernel upgrade artifacts"
                    .into(),
            );
        }
        if governance_entry_selectable
            && (!governance_probe || security_event_kind != SYSTEM_HOOK_CALL_ENTER_V1)
        {
            return Err("--governance-entry-selectable requires --governance-probe without --security-hook overrides".into());
        }
        if expect_failure_code.is_some() && !expect_rejected {
            return Err("--expect-failure-code requires --expect-rejected".into());
        }
        if cache_acceptance_probe
            && (repeat != 1
                || expect_rejected
                || function_module.is_some()
                || security_module.is_some()
                || kernel_upgrade.is_some()
                || governance_probe)
        {
            return Err("--cache-acceptance-probe cannot be combined with other probes, repeats, or rejection expectations".into());
        }
        if object_bytes.is_some()
            && (governance_probe
                || cache_acceptance_probe
                || function_module.is_some()
                || security_module.is_some()
                || kernel_upgrade.is_some()
                || expect_rejected)
        {
            return Err("--object-bytes cannot be combined with governance, cache, activation, upgrade, or rejection probes".into());
        }
        Ok(Self {
            bpa,
            kernel,
            module,
            function,
            params,
            payload_hex,
            object_bytes,
            contract_id,
            resource_limit,
            caller,
            repeat,
            epoch_step,
            native_coin_genesis,
            basic_coin,
            coin_function_module,
            public_inputs,
            epoch_system_invocations,
            function_module,
            function_kcall_id,
            function_export_id,
            function_activate_height,
            probe_before_function_activation,
            security_module,
            security_event_kind,
            security_kcall_id,
            security_activate_height,
            probe_before_security_activation,
            security_kernel_upgrade_probe,
            kernel_upgrade,
            kernel_activate_height,
            candidate_background,
            candidate_barrier_probe,
            governance_probe,
            governance_entry_selectable,
            expect_rejected,
            expect_failure_code,
            evict_retired_backing,
            cache_acceptance_probe,
            cache_acceptance_samples,
        })
    }
}

fn required_value<I: Iterator<Item = String>>(
    name: &str,
    args: &mut I,
) -> Result<String, DynError> {
    args.next()
        .ok_or_else(|| format!("{name} requires a value").into())
}

/// Keep workload startup independent of policy-specific CLI inspection.
#[inline(never)]
pub fn run_contract_entry() -> Result<(), DynError> {
    run_contract_args(&std::env::args().skip(1).collect::<Vec<_>>())
}

/// Run the ordinary BPA or sequence entry points with an explicit argument vector.
pub fn run_contract_args(arguments: &[String]) -> Result<(), DynError> {
    if arguments
        .first()
        .is_some_and(|arg| arg == "--workload-sequence")
    {
        return run_workload_entry(&arguments[1..]);
    }
    run_contract_cli_args(arguments)
}

#[inline(never)]
fn run_workload_entry(args: &[String]) -> Result<(), DynError> {
    let _runtime = protocol::check_environment("--workload-sequence")?;
    let _selection = sequence_backend::Selection::enter(
        riscv32_vm::core::memory_backend::MemoryBackendKind::from_environment()?,
    )?;
    workload_sequence::main(args)
}

pub fn run_contract_cli() -> Result<(), DynError> {
    run_contract_cli_args(&std::env::args().skip(1).collect::<Vec<_>>())
}

fn run_contract_cli_args(arguments: &[String]) -> Result<(), DynError> {
    #[cfg(any(feature = "e07-execution", feature = "coin-lifecycle-acceptance"))]
    if arguments.first().map(String::as_str) == Some("--execution-lifecycle-sequence") {
        return run_sequence("--execution-lifecycle-sequence", &arguments[1..]);
    }
    if arguments.first().map(String::as_str) == Some("--execution-organization-sequence") {
        return run_sequence("--execution-organization-sequence", &arguments[1..]);
    }
    #[cfg(any(feature = "e07-lifetime-retain", feature = "e07-lifetime-reclaim"))]
    if arguments.first().map(String::as_str) == Some("--g5-build-info") {
        println!(
            "{}",
            serde_json::json!({"schema": "txplane.e07.g5.build.v1",
            "policy": if cfg!(feature = "e07-lifetime-retain") { "retain" } else { "reclaim" },
            "probe": if cfg!(feature = "e07-probe-count") { "count" } else if cfg!(feature = "e07-probe-trace") { "trace" } else { "off" },
            "software_only": cfg!(feature = "software-mmu-only")})
        );
        return Ok(());
    }
    #[cfg(feature = "e07-reference-paths")]
    if arguments.first().map(String::as_str) == Some("--e07-build-info") {
        println!("{}", private_reset::build_info());
        return Ok(());
    }
    if arguments.first().map(String::as_str) == Some("--ipc-object-sequence") {
        return run_sequence("--ipc-object-sequence", &arguments[1..]);
    }
    if arguments.first().map(String::as_str) == Some("--private-reset-sequence") {
        return run_sequence("--private-reset-sequence", &arguments[1..]);
    }
    if arguments.first().map(String::as_str) == Some("--domain-sequence") {
        return run_sequence("--domain-sequence", &arguments[1..]);
    }
    if arguments.first().map(String::as_str) == Some("--authorization-sequence") {
        return run_sequence("--authorization-sequence", &arguments[1..]);
    }
    if arguments.first().map(String::as_str) == Some("--long-run") {
        return run_sequence("--long-run", &arguments[1..]);
    }
    if arguments.first().map(String::as_str) == Some("--coin-sequence") {
        return run_sequence("--coin-sequence", &arguments[1..]);
    }
    if arguments.first().map(String::as_str) == Some("--t6-sequence") {
        return run_sequence("--t6-sequence", &arguments[1..]);
    }
    if arguments.first().map(String::as_str) == Some("--workload-sequence") {
        return run_sequence("--workload-sequence", &arguments[1..]);
    }
    // Both contract and sequence entry points honor explicit backend selection and use the same admission rules.
    let _selection = sequence_backend::Selection::enter(
        riscv32_vm::core::memory_backend::MemoryBackendKind::from_environment()?,
    )?;
    let options = Options::parse(arguments)?;
    let code = std::fs::read(&options.bpa)
        .map_err(|error| format!("read BPA {}: {error}", options.bpa.display()))?;
    if !bpa::is_bpa(&code) {
        return Err(format!("{} is not a BPA package", options.bpa.display()).into());
    }
    let package = bpa::read_verified_package(&code)?;
    let artifact_ids = bpa_artifact_ids(&package, options.contract_id)?;
    let selected = package
        .modules
        .iter()
        .find(|module| module.name == options.module)
        .ok_or_else(|| format!("BPA has no Logical Module `{}`", options.module))?;
    let entry = selected
        .contract_manifest
        .entries
        .iter()
        .find(|entry| entry.name == options.function)
        .ok_or_else(|| {
            format!(
                "Logical Module `{}` has no entry `{}`",
                options.module, options.function
            )
        })?;
    let declares_objects =
        !selected.contract_manifest.bound_objects.is_empty() || !entry.object_slots.is_empty();
    if declares_objects && !options.governance_probe && options.object_bytes.is_none() {
        return Err(format!(
            "entry {}::{} declares object bindings; supply --object-bytes for the single sender-provided read-only slot",
            options.module, options.function
        )
        .into());
    }
    if options.object_bytes.is_some()
        && (!selected.contract_manifest.bound_objects.is_empty() || entry.object_slots.len() != 1)
    {
        return Err(format!(
            "entry {}::{} must declare exactly one sender-provided object slot",
            options.module, options.function
        )
        .into());
    }

    let dependencies = contract_closure(&package, &artifact_ids, &options.module)?;
    let package_member_count = package.modules.len();
    let dependency_count = dependencies.len();
    let selected_id = artifact_ids[&options.module];
    let kernel = std::fs::read(&options.kernel)
        .map_err(|error| format!("read kernel {}: {error}", options.kernel.display()))?;
    let upgrade_kernel = options
        .kernel_upgrade
        .as_ref()
        .map(|path| {
            std::fs::read(path)
                .map_err(|error| format!("read upgrade kernel {}: {error}", path.display()))
        })
        .transpose()?;

    println!(
        "package_hash={} selected_artifact={} package_member_count={} dependency_count={} dependencies={:?}",
        hex_bytes(&package.hash),
        selected_id,
        package_member_count,
        dependency_count,
        dependencies
    );

    let coin_profile = options.basic_coin;
    if options.coin_function_module.is_some() && !coin_profile {
        return Err("--coin-function-module requires --basic-coin".into());
    }
    if options.native_coin_genesis.is_some() && !coin_profile {
        return Err("native genesis requires --basic-coin".into());
    }
    let native_config: Option<crate::chain::ledger::NativeCoinGenesis> = options
        .native_coin_genesis
        .as_ref()
        .map(|path| {
            std::fs::read(path)
                .map_err(|error| -> DynError { error.into() })
                .and_then(|bytes| {
                    serde_json::from_slice(&bytes).map_err(|error| -> DynError { error.into() })
                })
        })
        .transpose()?;
    let mut runner = if coin_profile {
        use txplane_abi::suite::stable_v1::coin::{
            CURRENCY_REGISTRY_TYPE, DYNAMIC_FIELD_TYPE, METADATA_TYPE, TREASURY_TYPE, TX_COIN_TYPE,
        };
        let types = vec![
            TX_COIN_TYPE,
            TREASURY_TYPE,
            METADATA_TYPE,
            CURRENCY_REGISTRY_TYPE,
        ];
        build_runner_with_genesis_and_coin_module(
            &kernel,
            options.resource_limit,
            options.caller,
            options.candidate_background,
            None,
            options.evict_retired_backing,
            &types,
            false,
            "reference-with-step",
            "full",
            options.coin_function_module.as_deref(),
            |runner| {
                for kind in types.iter().copied() {
                    runner.register_object_type(ObjectType {
                        id: kind,
                        layout_ref: 1,
                        max_logical_length: 4096,
                        transfer_policy: ObjectTransferPolicy {
                            transferable: true,
                            allowed_recipient_kinds: if matches!(
                                kind,
                                DYNAMIC_FIELD_TYPE
                                    | txplane_abi::suite::stable_v1::coin::TX_COIN_TYPE
                                    | txplane_abi::suite::stable_v1::coin::TREASURY_TYPE
                            ) {
                                vec![
                                    OwnerKind::Contract,
                                    OwnerKind::Object,
                                    OwnerKind::Address,
                                    OwnerKind::Shared,
                                    OwnerKind::Immutable,
                                ]
                            } else {
                                vec![
                                    OwnerKind::Contract,
                                    OwnerKind::Address,
                                    OwnerKind::Shared,
                                    OwnerKind::Immutable,
                                ]
                            },
                            allowed_recipient_object_types: if matches!(
                                kind,
                                DYNAMIC_FIELD_TYPE
                                    | txplane_abi::suite::stable_v1::coin::TX_COIN_TYPE
                                    | txplane_abi::suite::stable_v1::coin::TREASURY_TYPE
                            ) {
                                types.clone()
                            } else {
                                Vec::new()
                            },
                            policy_id: None,
                        },
                    })?;
                }
                Ok(())
            },
        )?
    } else {
        build_runner_with_genesis(
            &kernel,
            options.resource_limit,
            options.caller,
            options.candidate_background,
            options.governance_probe.then_some(selected_id),
            options.evict_retired_backing,
            &package.modules.iter().flat_map(|m| m.contract_manifest.creatable_object_types.iter().copied())
                .filter(|id| *id != OBJECT_TYPE_ID).collect::<Vec<_>>(),
            false,
            "reference-with-step",
            "full",
            |_| Ok(()),
        )?
    };
    if let Some(config) = native_config {
        let ids = runner.initialize_native_coin(0, config)?;
        let native_gas = ids
            .iter()
            .copied()
            .max()
            .unwrap_or(100)
            .checked_add(1)
            .ok_or("native gas id overflow")?;
        let coin = ids
            .into_iter()
            .find(|id| {
                runner
                    .object(*id)
                    .is_some_and(|object| object.owner.matches_account(options.caller))
            })
            .ok_or_else(|| {
                crate::error::ChainError::new(
                    ChainErrorCode::InvalidTransaction,
                    "genesis has no caller allocation",
                )
            })?;
        runner.deposit_coin_to_gas(options.caller, u64::MAX, coin, 0, native_gas)?;
        runner.register_fee_terms(FeeTerms {
            id: 2,
            gas_price: 1,
            fee_asset: txplane_abi::suite::stable_v1::coin::TX_COIN_TYPE,
        })?;
    }

    if let Some(length) = options.object_bytes {
        let object_type_id = seed_input_type(&mut runner,
            &package, &artifact_ids, &options.module, entry.object_slots[0].object_type_id,
        )?;
        let mut data = vec![0_u8; length as usize];
        *data
            .last_mut()
            .expect("validated non-zero performance length") = 7;
        runner.put_genesis_object(LedgerObject {
            id: PERFORMANCE_OBJECT_ID,
            version: 0,
            owner: OwnerIdentity::Account(options.caller),
            object_type_id,
            data,
        })?;
        println!(
            "performance_object={} object_type_id={} object_bytes={} marker=7",
            PERFORMANCE_OBJECT_ID, object_type_id, length,
        );
    }
    // Prepare the later Kernel revision first, then insert the earlier
    // Function activation. This genuinely replaces the next candidate;
    // merely appending a later plan must preserve it under T10.
    if !options.governance_probe
        && let Some(upgrade) = upgrade_kernel.as_deref()
    {
        schedule_kernel_upgrade(
            &mut runner,
            &kernel,
            upgrade,
            options.kernel_activate_height,
        )?;
    }
    if !options.governance_probe
        && let (Some(path), Some(kcall_id)) = (&options.function_module, options.function_kcall_id)
    {
        activate_function_module(
            &mut runner,
            path,
            kcall_id,
            options.function_export_id,
            options.function_activate_height,
            !(options.probe_before_function_activation || options.candidate_barrier_probe),
        )?;
    }
    if !options.governance_probe
        && let Some(path) = &options.security_module
    {
        activate_security_module(
            &mut runner,
            path,
            options.security_event_kind,
            options.security_kcall_id,
            options.security_activate_height,
            !options.probe_before_security_activation,
        )?;
    }
    let deploy = TransactionBuilder::deploy(
        1,
        options.contract_id,
        ArtifactFormat::RiscvElf32Le,
        code.clone(),
        metadata_placeholder_abi(),
    )
    .caller(options.caller)
    .resource_limit(options.resource_limit)
    .encode()?;
    runner.submit_transaction(&deploy)?;
    let deploy_receipt = runner
        .run_next()
        .ok_or("deployment transaction did not produce a receipt")?;
    print_receipt("deploy", &deploy_receipt, Some(options.contract_id));
    ensure_committed("deploy", &deploy_receipt)?;
    ensure_deployed_selected_entry(&runner, selected_id, &options.module, &options.function)?;

    if options.governance_probe {
        return run_governance_probe(
            &mut runner,
            &options,
            selected_id,
            &dependencies,
            &kernel,
            upgrade_kernel
                .as_deref()
                .expect("governance probe requires upgrade kernel"),
        );
    }

    // Parameter encoding belongs to invocation, not publication. Keep it
    // after the deploy receipt so a contract with invalid guest code still
    // reports its publish-time legality failure even when the caller also
    // supplied an invalid or incomplete argument list.
    let payload = if let Some(hex) = options.payload_hex.as_deref() {
        parse_hex(hex, "payload")?
    } else {
        encode_params(&entry.parameters, &options.params)?
    };
    println!(
        "contract={} module={} function={} params={} payload_bytes={} kernel={}",
        options.bpa.display(),
        options.module,
        options.function,
        options.params.len(),
        payload.len(),
        options.kernel.display()
    );

    let mut next_transaction_id = 2;
    if options.cache_acceptance_probe {
        let failed = invoke_contract(
            &mut runner,
            next_transaction_id,
            selected_id,
            options.caller,
            options.resource_limit,
            &options.module,
            &options.function,
            &u32::MAX.to_le_bytes(),
            &dependencies,
        )?;
        print_receipt("invoke_cache_failure", &failed, None);
        ensure_rejected("invoke_cache_failure", &failed)?;

        next_transaction_id += 1;
        let cold = invoke_contract(
            &mut runner,
            next_transaction_id,
            selected_id,
            options.caller,
            options.resource_limit,
            &options.module,
            &options.function,
            &1_u32.to_le_bytes(),
            &dependencies,
        )?;
        print_receipt("invoke_cache_cold", &cold, None);
        ensure_committed("invoke_cache_cold", &cold)?;

        let cold_digest = receipt_semantic_digest(&cold);
        let cold_event_digest = receipt_event_digest(&cold);
        let mut warm_native_instructions = 0_u64;
        for sample in 1..options.cache_acceptance_samples {
            next_transaction_id += 1;
            let warm = invoke_contract(
                &mut runner,
                next_transaction_id,
                selected_id,
                options.caller,
                options.resource_limit,
                &options.module,
                &options.function,
                &1_u32.to_le_bytes(),
                &dependencies,
            )?;
            let kind = format!("invoke_cache_warm_{sample:02}");
            print_receipt(&kind, &warm, None);
            ensure_committed(&kind, &warm)?;
            if receipt_semantic_digest(&warm) != cold_digest
                || receipt_event_digest(&warm) != cold_event_digest
            {
                return Err(
                    format!("cache sample {sample} changed the execution semantics").into(),
                );
            }
            warm_native_instructions =
                warm_native_instructions.saturating_add(warm.resource_usage.native_instructions);
        }
        println!(
            "TXPLANE_CACHE_PROBE_RESULT status=PASS failed=Rejected cold=Committed warm=Committed samples={} cold_result_digest={} warm_result_digest={} cold_event_digest={} warm_event_digest={} cold_native_instructions={} warm_native_instructions={}",
            options.cache_acceptance_samples,
            hex_bytes(&cold_digest),
            hex_bytes(&cold_digest),
            hex_bytes(&cold_event_digest),
            hex_bytes(&cold_event_digest),
            cold.resource_usage.native_instructions,
            warm_native_instructions,
        );
        return Ok(());
    }
    let mut function_candidate_activation = None;
    let mut activation_before_barrier = false;
    if options.probe_before_security_activation {
        let before = invoke_contract(
            &mut runner,
            next_transaction_id,
            selected_id,
            options.caller,
            options.resource_limit,
            &options.module,
            &options.function,
            &payload,
            &dependencies,
        )?;
        print_receipt("invoke_before_security_activation", &before, None);
        ensure_committed("invoke_before_security_activation", &before)?;
        runner.set_block_height(options.security_activate_height)?;
        next_transaction_id += 1;
    }
    if options.candidate_barrier_probe {
        activation_before_barrier = runner.last_candidate_activation().is_some();
        runner.set_block_height(options.function_activate_height)?;
        function_candidate_activation = runner.last_candidate_activation();
    } else if options.probe_before_function_activation {
        activation_before_barrier = runner.last_candidate_activation().is_some();
        let before = invoke_contract(
            &mut runner,
            next_transaction_id,
            selected_id,
            options.caller,
            options.resource_limit,
            &options.module,
            &options.function,
            &payload,
            &dependencies,
        )?;
        print_receipt("invoke_before_function_activation", &before, None);
        if !matches!(before.status, ReceiptStatus::Rejected(_)) {
            return Err("function KCALL unexpectedly succeeded before activation".into());
        }
        runner.set_block_height(options.function_activate_height)?;
        function_candidate_activation = runner.last_candidate_activation();
        next_transaction_id += 1;
    }

    if options.function_module.is_some() || options.security_module.is_some() {
        print_suite4_config_summary(&runner)?;
    }

    if let Some(upgrade) = upgrade_kernel.as_deref() {
        let before = invoke_contract(
            &mut runner,
            next_transaction_id,
            selected_id,
            options.caller,
            options.resource_limit,
            &options.module,
            &options.function,
            &payload,
            &dependencies,
        )?;
        print_receipt("invoke_before_kernel_upgrade", &before, None);
        ensure_committed("invoke_before_kernel_upgrade", &before)?;
        runner.set_block_height(options.kernel_activate_height)?;
        let kernel_activation = runner
            .last_candidate_activation()
            .ok_or("kernel activation did not cross the barrier")?;
        let warm_activation = runner.verify_active_candidate_cache()?;
        print_suite4_config_summary(&runner)?;
        let first_transaction_started = Instant::now();
        let after = invoke_contract(
            &mut runner,
            next_transaction_id + 1,
            selected_id,
            options.caller,
            options.resource_limit,
            &options.module,
            &options.function,
            &payload,
            &dependencies,
        )?;
        let first_transaction_latency_ns =
            u64::try_from(first_transaction_started.elapsed().as_nanos())
                .unwrap_or(u64::MAX)
                .max(1);
        print_receipt("invoke", &after, None);
        ensure_committed("invoke", &after)?;
        if !options.security_kernel_upgrade_probe {
            let function_activation = function_candidate_activation
                .ok_or("function activation did not cross the barrier")?;
            println!(
                "TXPLANE_CANDIDATE_SAMPLE mode={} barrier=block-start prepare_ns={} overlap_ns={} exposed_ns={} activation_wait_ns={} warm_prepare_ns={} warm_cache_hit={} activation_before_barrier={} activation_at_barrier={} first_transaction_latency_ns={} pre_activation_committed=1 timeline_change_invalidated_candidate={} active_revision_digest={}",
                if options.candidate_background {
                    "background"
                } else {
                    "sync"
                },
                kernel_activation.prepare_ns,
                kernel_activation.overlap_ns,
                kernel_activation.exposed_ns,
                kernel_activation.activation_wait_ns,
                warm_activation.prepare_ns,
                u8::from(warm_activation.cache_hit),
                u8::from(activation_before_barrier),
                u8::from(kernel_activation.supported),
                first_transaction_latency_ns,
                u8::from(function_activation.invalidated_previous),
                hex_bytes(&kernel_activation.active_revision_digest),
            );
        }
        if options.candidate_barrier_probe {
            println!(
                "TXPLANE_CONTRACT_RUN_RESULT status=PASS backend=TxPlaneRv32 configured_backend_count={} fallback_count={} source=single_backend_router package_member_count={} dependency_count={} invocation_count=2 kcalls={} cross_domain_calls={} function_activation_probe=0 security_activation_probe=0 kernel_upgrade_probe=1 candidate_barrier_probe=1 expected_rejected=0 expected_failure_code=-",
                CONFIGURED_BACKEND_COUNT,
                FALLBACK_COUNT,
                package_member_count,
                dependency_count,
                before
                    .resource_usage
                    .kcalls
                    .saturating_add(after.resource_usage.kcalls),
                before
                    .resource_usage
                    .cross_domain_calls
                    .saturating_add(after.resource_usage.cross_domain_calls),
            );
            return Ok(());
        }

        let replay = replay_before_kernel_upgrade(
            &options,
            &kernel,
            upgrade,
            &code,
            selected_id,
            &payload,
            &dependencies,
        )?;
        print_receipt("invoke_historical_replay", &replay, None);
        ensure_committed("invoke_historical_replay", &replay)?;
        let before_digest = receipt_semantic_digest(&before);
        let after_digest = receipt_semantic_digest(&after);
        let replay_digest = receipt_semantic_digest(&replay);
        if before_digest != after_digest || before_digest != replay_digest {
            return Err("kernel upgrade changed the workload result".into());
        }
        let total_kcalls = before
            .resource_usage
            .kcalls
            .saturating_add(after.resource_usage.kcalls)
            .saturating_add(replay.resource_usage.kcalls);
        if options.security_kernel_upgrade_probe {
            let security_path = options
                .security_module
                .as_ref()
                .expect("validated security module");
            let security_bytes = std::fs::read(security_path)?;
            let metadata = artifact::validate_module_artifact(&security_bytes)
                .map_err(|error| format!("decode SECURITY upgrade artifact: {error:?}"))?;
            let config_start = usize::try_from(metadata.config_bytes.offset)?;
            let config_end = usize::try_from(
                metadata
                    .config_bytes
                    .offset
                    .checked_add(metadata.config_bytes.length)
                    .ok_or("SECURITY config range overflow")?,
            )?;
            let config_bytes = security_bytes
                .get(config_start..config_end)
                .ok_or("SECURITY config range is outside the TXAR")?;
            let mut binding_digest = Sha256::new();
            binding_digest.update(options.security_event_kind.to_le_bytes());
            binding_digest.update(options.security_kcall_id.unwrap_or(0).to_le_bytes());
            binding_digest.update(0_u32.to_le_bytes());
            println!(
                "TXPLANE_SECURITY_KERNEL_UPGRADE_RESULT status=PASS compatibility_checked=1 incompatible_rejected=1 historical_replay=1 security_module_ref_stable=1 security_config_digest_stable=1 security_bindings_stable=1 before_workload=Committed after_workload=Committed before_result_digest={} after_result_digest={} replay_result_digest={} kernel_before_sha256={} kernel_after_sha256={} security_txar_sha256={} security_config_sha256={} security_binding_sha256={} security_artifact_id={} security_artifact_version=1 security_event={} helper_checked={}",
                hex_bytes(&before_digest),
                hex_bytes(&after_digest),
                hex_bytes(&replay_digest),
                hex_bytes(&Sha256::digest(&kernel)),
                hex_bytes(&Sha256::digest(upgrade)),
                hex_bytes(&Sha256::digest(&security_bytes)),
                hex_bytes(&Sha256::digest(config_bytes)),
                hex_bytes(&binding_digest.finalize()),
                SECURITY_MODULE_ARTIFACT_ID,
                options.security_event_kind,
                u8::from(options.security_event_kind == SYSTEM_HOOK_TX_EFFECT_CHECK_V1),
            );
        } else {
            println!(
                "TXPLANE_KERNEL_UPGRADE_RESULT status=PASS compatibility_checked=1 incompatible_rejected=1 historical_replay=1 before_workload=Committed after_workload=Committed before_result_digest={} after_result_digest={} replay_result_digest={} kernel_before_sha256={} kernel_after_sha256={} module_sha256={}",
                hex_bytes(&before_digest),
                hex_bytes(&after_digest),
                hex_bytes(&replay_digest),
                hex_bytes(&Sha256::digest(&kernel)),
                hex_bytes(&Sha256::digest(upgrade)),
                hex_bytes(&Sha256::digest(std::fs::read(
                    options
                        .function_module
                        .as_ref()
                        .expect("validated function module")
                )?)),
            );
        }
        println!(
            "TXPLANE_CONTRACT_RUN_RESULT status=PASS backend=TxPlaneRv32 configured_backend_count={} fallback_count={} source=single_backend_router package_member_count={} dependency_count={} invocation_count=3 kcalls={} cross_domain_calls=0 function_activation_probe={} security_activation_probe={} kernel_upgrade_probe=1 security_kernel_upgrade_probe={} expected_rejected=0 expected_failure_code=-",
            CONFIGURED_BACKEND_COUNT,
            FALLBACK_COUNT,
            package_member_count,
            dependency_count,
            total_kcalls,
            u8::from(!options.security_kernel_upgrade_probe),
            u8::from(options.security_kernel_upgrade_probe),
            u8::from(options.security_kernel_upgrade_probe),
        );
        return Ok(());
    }

    let mut total_kcalls = 0_u64;
    let mut total_cross_domain_calls = 0_u64;
    let performance_objects = options
        .object_bytes
        .map(|_| vec![(PERFORMANCE_OBJECT_ID, 0, AccessMode::Read)])
        .unwrap_or_default();
    for invocation_index in 0..options.repeat {
        if options.epoch_step != 0 {
            let epoch = 1u64
                .checked_add(
                    options
                        .epoch_step
                        .checked_mul(invocation_index as u64)
                        .ok_or("epoch step overflow")?,
                )
                .ok_or("epoch overflow")?;
            while runner.epoch_environment().0 < epoch {
                let next = runner
                    .epoch_environment()
                    .0
                    .checked_add(1)
                    .ok_or("epoch overflow")?;
                runner.apply_epoch_system_transaction(
                    0,
                    1_000_000u64
                        .checked_add(next)
                        .ok_or("epoch transaction overflow")?,
                    next,
                    next.checked_mul(1000).ok_or("timestamp overflow")?,
                )?;
            }
        }
        let mut invocation_objects = performance_objects.clone();
        if options.public_inputs {
            invocation_objects.extend(runner.public_object_inputs());
        }
        if options.epoch_system_invocations {
            runner.authorize_epoch_system_invocation(
                0,
                next_transaction_id + u64::from(invocation_index),
            )?;
        }
        let before_rejection = if coin_profile && options.expect_rejected {
            Some(runner.snapshot())
        } else {
            None
        };
        let invoke_receipt = invoke_contract_with_objects(
            &mut runner,
            next_transaction_id + u64::from(invocation_index),
            selected_id,
            options.caller,
            options.resource_limit,
            &options.module,
            &options.function,
            &payload,
            &dependencies,
            &invocation_objects,
        )?;
        let receipt_label = if invocation_index == 0 {
            "invoke".to_owned()
        } else {
            format!("invoke_repeat_{}", invocation_index + 1)
        };
        print_receipt(&receipt_label, &invoke_receipt, None);
        print_created_object_owners(&receipt_label, &runner, &invoke_receipt)?;
        if options.expect_rejected {
            ensure_rejected(&receipt_label, &invoke_receipt)?;
            if let Some(before) = &before_rejection {
                if !before.rollback_state_eq(&runner.snapshot()) {
                    return Err("rejected coin transaction changed durable business state".into());
                }
                let charged = invoke_receipt
                    .fee_settlement
                    .as_ref()
                    .map_or(0, |fee| fee.fee_amount);
                println!("{receipt_label}: rollback=PASS fees_charged={charged}");
            }
            if let Some(error_code) = options.expect_failure_code {
                ensure_semantic_failure(&receipt_label, &invoke_receipt, error_code)?;
            }
        } else {
            ensure_committed(&receipt_label, &invoke_receipt)?;
            if options.basic_coin {
                let touched: std::collections::BTreeSet<_> = invoke_receipt
                    .created_objects
                    .iter()
                    .chain(&invoke_receipt.changed_objects)
                    .collect();
                for id in touched {
                    let object = runner.object(*id).ok_or("committed Coin object absent")?;
                    if matches!(
                        object.object_type_id,
                        txplane_abi::suite::stable_v1::coin::TX_COIN_TYPE
                            | txplane_abi::suite::stable_v1::coin::TREASURY_TYPE
                    ) {
                        let record: &[u8; 40] = object
                            .data
                            .as_slice()
                            .try_into()
                            .map_err(|_| "committed basic Coin record has invalid length")?;
                        println!(
                            "{receipt_label}: coin_record={} object_type_id={} amount={} owner={}",
                            id,
                            object.object_type_id,
                            u64::from_le_bytes(record[32..].try_into().unwrap()),
                            object.owner
                        );
                    }
                }
            }
        }
        total_kcalls = total_kcalls.saturating_add(invoke_receipt.resource_usage.kcalls);
        total_cross_domain_calls = total_cross_domain_calls
            .saturating_add(invoke_receipt.resource_usage.cross_domain_calls);
    }
    // This binary installs exactly one backend in `VmRouter`. Router
    // selection is exact by `VmKind` and has no fallback route, so a
    // committed invoke is machine-checkable evidence of zero fallbacks.
    println!(
        "TXPLANE_CONTRACT_RUN_RESULT status=PASS backend=TxPlaneRv32 configured_backend_count={} fallback_count={} source=single_backend_router package_member_count={} dependency_count={} invocation_count={} kcalls={} cross_domain_calls={} function_activation_probe={} security_activation_probe={} expected_rejected={} expected_failure_code={}",
        CONFIGURED_BACKEND_COUNT,
        FALLBACK_COUNT,
        package_member_count,
        dependency_count,
        options.repeat,
        total_kcalls,
        total_cross_domain_calls,
        u8::from(options.probe_before_function_activation),
        u8::from(options.probe_before_security_activation),
        u8::from(options.expect_rejected),
        options
            .expect_failure_code
            .map(|code| code.to_string())
            .unwrap_or_else(|| "-".to_owned()),
    );
    Ok(())
}

fn build_runner(
    kernel: &[u8],
    resource_limit: u64,
    caller: u64,
    candidate_background: bool,
    governance_contract_id: Option<ArtifactId>,
    evict_retired_backing: bool,
) -> Result<TransactionRunner<VmRouter>, DynError> {
    build_runner_with_genesis(
        kernel,
        resource_limit,
        caller,
        candidate_background,
        governance_contract_id,
        evict_retired_backing,
        &[],
        false,
        "reference-with-step",
        "full",
        |_| Ok(()),
    )
}

enum WorkloadProbe {
    Off,
    #[cfg(feature = "workload-measurement")]
    Count,
    Trace,
    #[cfg(all(feature = "foundation-e2e", feature = "workload-measurement"))]
    Capture(crate::vm::TxPlaneRv32Observer),
}

impl From<bool> for WorkloadProbe {
    fn from(enabled: bool) -> Self {
        if enabled { Self::Trace } else { Self::Off }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_runner_with_genesis(
    kernel: &[u8],
    resource_limit: u64,
    caller: u64,
    candidate_background: bool,
    governance_contract_id: Option<ArtifactId>,
    evict_retired_backing: bool,
    extra_types: &[u32],
    workload_diagnostics: impl Into<WorkloadProbe>,
    formal_loop: &str,
    static_validation: &str,
    initialize: impl FnOnce(&mut TransactionRunner<VmRouter>) -> Result<(), DynError>,
) -> Result<TransactionRunner<VmRouter>, DynError> {
    build_runner_with_genesis_and_coin_module(
        kernel,
        resource_limit,
        caller,
        candidate_background,
        governance_contract_id,
        evict_retired_backing,
        extra_types,
        workload_diagnostics,
        formal_loop,
        static_validation,
        None,
        initialize,
    )
}

fn build_runner_with_genesis_and_coin_module(
    kernel: &[u8],
    resource_limit: u64,
    caller: u64,
    candidate_background: bool,
    governance_contract_id: Option<ArtifactId>,
    evict_retired_backing: bool,
    extra_types: &[u32],
    workload_diagnostics: impl Into<WorkloadProbe>,
    formal_loop: &str,
    static_validation: &str,
    coin_module: Option<&std::path::Path>,
    initialize: impl FnOnce(&mut TransactionRunner<VmRouter>) -> Result<(), DynError>,
) -> Result<TransactionRunner<VmRouter>, DynError> {
    build_runner_with_type_capacity(
        kernel,
        resource_limit,
        caller,
        candidate_background,
        governance_contract_id,
        evict_retired_backing,
        extra_types,
        workload_diagnostics,
        formal_loop,
        static_validation,
        coin_module,
        SMALL_OBJECT_CAPACITY,
        DEFAULT_MAX_EFFECT_MATERIAL_BYTES,
        initialize,
    )
}

fn build_runner_with_type_capacity(
    kernel: &[u8],
    resource_limit: u64,
    caller: u64,
    candidate_background: bool,
    governance_contract_id: Option<ArtifactId>,
    evict_retired_backing: bool,
    extra_types: &[u32],
    workload_diagnostics: impl Into<WorkloadProbe>,
    formal_loop: &str,
    static_validation: &str,
    coin_module: Option<&std::path::Path>,
    object_capacity: u32,
    max_effect_material_bytes: u32,
    initialize: impl FnOnce(&mut TransactionRunner<VmRouter>) -> Result<(), DynError>,
) -> Result<TransactionRunner<VmRouter>, DynError> {
    let selected_backend = sequence_backend::selected();
    let mut factory = if selected_backend
        == riscv32_vm::core::memory_backend::MemoryBackendKind::compiled_default()
    {
        TxPlaneRv32Factory::default()
    } else {
        TxPlaneRv32Factory::new_with_memory_backend(selected_backend)?
    };
    if !candidate_background {
        factory = factory.without_candidate_background();
    }
    if evict_retired_backing {
        factory = factory.with_retired_backing_eviction();
    }
    #[cfg(feature = "workload-measurement")]
    {
        factory = match workload_diagnostics.into() {
            WorkloadProbe::Off => factory,
            WorkloadProbe::Count => factory.with_workload_counts(),
            WorkloadProbe::Trace => factory.with_workload_diagnostics(),
            #[cfg(feature = "foundation-e2e")]
            WorkloadProbe::Capture(observer) => {
                let evidence = crate::vm::TxPlaneTestController::new();
                evidence.enable_functional_evidence();
                factory
                    .with_workload_diagnostics()
                    .with_observer(observer)
                    .with_test_controller(evidence)
            }
        };
    }
    #[cfg(feature = "workload-measurement")]
    {
        factory = factory.with_static_validation(static_validation)?;
    }
    #[cfg(not(feature = "workload-measurement"))]
    if !matches!(
        formal_loop,
        "reference-with-step" | "reference-with-step-quiet" | "host-bounded-segment"
    ) || static_validation != "full"
    {
        return Err("production sequence requires the reference loop and full validation".into());
    }
    factory = factory.with_formal_loop(formal_loop)?;
    #[cfg(not(feature = "workload-measurement"))]
    if !matches!(workload_diagnostics.into(), WorkloadProbe::Off) {
        return Err("build with workload-measurement for diagnostics".into());
    }
    build_ledger_with_factory_and_coin_module(
        factory,
        kernel,
        resource_limit,
        caller,
        governance_contract_id,
        extra_types,
        coin_module,
        object_capacity,
        max_effect_material_bytes,
        initialize,
    )
}

fn build_ledger_with_factory(
    factory: TxPlaneRv32Factory,
    kernel: &[u8],
    resource_limit: u64,
    caller: u64,
    governance_contract_id: Option<ArtifactId>,
    extra_types: &[u32],
    object_capacity: u32,
    initialize: impl FnOnce(&mut TransactionRunner<VmRouter>) -> Result<(), DynError>,
) -> Result<TransactionRunner<VmRouter>, DynError> {
    build_ledger_with_factory_and_coin_module(
        factory,
        kernel,
        resource_limit,
        caller,
        governance_contract_id,
        extra_types,
        None,
        object_capacity,
        DEFAULT_MAX_EFFECT_MATERIAL_BYTES,
        initialize,
    )
}

fn build_ledger_with_factory_and_coin_module(
    factory: TxPlaneRv32Factory,
    kernel: &[u8],
    resource_limit: u64,
    caller: u64,
    governance_contract_id: Option<ArtifactId>,
    extra_types: &[u32],
    coin_module: Option<&std::path::Path>,
    object_capacity: u32,
    max_effect_material_bytes: u32,
    initialize: impl FnOnce(&mut TransactionRunner<VmRouter>) -> Result<(), DynError>,
) -> Result<TransactionRunner<VmRouter>, DynError> {
    let router = VmRouter::new().with_backend(VmKind::TxPlaneRv32, factory);
    let mut runner = TransactionRunner::new_with_runtime(
        router,
        RunnerConfig {
            max_resource_limit: resource_limit,
            block_height: 1,
            epoch: 1,
            timestamp: 1,
        },
        runtime_configuration::selected()?,
    )?;
    runner.register_object_type(ObjectType {
        id: OBJECT_TYPE_ID,
        layout_ref: OBJECT_LAYOUT_REF,
        max_logical_length: u32::MAX,
        // The standalone regression runner models the demo chain's
        // transferable object type. Production deployments must register
        // the same policy in the chain object-type directory; this is not
        // inferred from guest bytes or from the Rust object type.
        transfer_policy: ObjectTransferPolicy {
            transferable: true,
            allowed_recipient_kinds: vec![OwnerKind::Contract, OwnerKind::Address],
            allowed_recipient_object_types: Vec::new(),
            policy_id: None,
        },
    })?;
    runner.register_object_type(ObjectType {
        id: PERFORMANCE_OBJECT_TYPE_ID,
        layout_ref: PERFORMANCE_OBJECT_TYPE_ID,
        max_logical_length: 4096,
        transfer_policy: ObjectTransferPolicy::default(),
    })?;
    if governance_contract_id.is_some() {
        runner.register_object_type(ObjectType {
            id: GOVERNANCE_ARTIFACT_OBJECT_TYPE_ID,
            layout_ref: GOVERNANCE_ARTIFACT_OBJECT_TYPE_ID,
            max_logical_length: GOVERNANCE_ARTIFACT_CAPACITY,
            transfer_policy: ObjectTransferPolicy::default(),
        })?;
        runner.put_genesis_object(LedgerObject {
            id: GOVERNANCE_CAPABILITY_OBJECT_ID,
            version: 0,
            owner: OwnerIdentity::Account(caller),
            object_type_id: GOVERNANCE_ARTIFACT_OBJECT_TYPE_ID,
            data: txplane_runtime_governance_capability().to_vec(),
        })?;
        runner.put_genesis_object(LedgerObject {
            id: GOVERNANCE_FAKE_CAPABILITY_OBJECT_ID,
            version: 0,
            owner: OwnerIdentity::Account(caller),
            object_type_id: GOVERNANCE_ARTIFACT_OBJECT_TYPE_ID,
            data: b"NOTACAP!".to_vec(),
        })?;
    }
    runner.register_fee_terms(FeeTerms {
        id: FEE_TERMS_ID,
        gas_price: 1,
        fee_asset: 1,
    })?;
    runner.put_gas_object(GasObject {
        id: GAS_OBJECT_ID,
        version: 0,
        owner: caller,
        balance: u64::MAX,
        object_type_id: OBJECT_TYPE_ID,
    })?;
    runner.register_artifact(kernel_release_artifact(
        BootstrapIds::STANDALONE.kernel_artifact,
        kernel,
    )?)?;
    runner.register_profile(ExecutionProfile {
        id: PROFILE_ID,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        // The transport profile points at the same immutable object for
        // admission; configuration remains authoritative for the
        // release selected at execution height.
        kernel_artifact_id: Some(BootstrapIds::STANDALONE.kernel_artifact),
        service_artifact_ids: Vec::new(),
        security_module_ids: Vec::new(),
        policy_set: [
            OBJECT_POLICY_READ_ONLY,
            OBJECT_POLICY_READ_WRITE,
            3, // LINEAR_TRANSFER_POLICY_ID
        ]
        .into_iter()
        .map(|policy_id| PolicySetEntry {
            policy_id,
            artifact_id: None,
            abi_version: 1,
            entry_offset: 0,
            stack_budget: 0,
            trace_requirement: TraceLevel::Lineage,
        })
        .collect(),
        trace_level: TraceLevel::Lineage,
        kcall_catalog: formal_kcalls()
            .into_iter()
            .map(|id| (id, format!("KCALL_0x{id:08X}")))
            .collect(),
        kcall_bindings: Vec::new(),
        system_hook_bindings: Vec::new(),
        error_catalog: BTreeMap::new(),
        cost_schedule: BTreeMap::from([
            ("instruction".to_owned(), 1),
            ("kcall".to_owned(), 1),
            ("hcall".to_owned(), 1),
        ]),
        max_tx_input_bytes: DEFAULT_MAX_TX_INPUT_BYTES,
        max_effect_material_bytes,
    })?;
    runner.activate_profile(PROFILE_ID)?;
    // E06's receiver-defined IPC body has a distinct local template from
    // state::7. Admit it before genesis binds package types; this is fixture
    // setup, not an inference from untrusted guest bytes at execution time.
    if extra_types.contains(&8) {
        runner.register_object_type(ObjectType {
            id: 8, layout_ref: 1, max_logical_length: SMALL_OBJECT_CAPACITY,
            transfer_policy: ObjectTransferPolicy::default(),
        })?;
    }
    initialize(&mut runner)?;
    if let Some(governance_contract_id) = governance_contract_id {
        let mut rules = governance_type_rules(object_capacity)?;
        for rule in workload_type_rules(extra_types, object_capacity)? {
            if !rules.iter().any(|row| row.object_type_id == rule.object_type_id) {
                rules.push(rule);
            }
        }
        rules.sort_by_key(|row| row.object_type_id);
        install_kernel_domain_with_governance_type_rules(
            &mut runner,
            kernel,
            caller,
            OBJECT_TYPE_ID,
            &rules,
            BootstrapIds::STANDALONE,
            GovernanceCapability {
                id: GOVERNANCE_CAPABILITY_OBJECT_ID,
            },
            governance_contract_id,
        )?;
    } else {
        // The basic Coin profile contains only the four enabled roles. Gas is
        // chain-owned and does not need a guest object-directory entry.
        let coin_only = extra_types
            == &[
                txplane_abi::suite::stable_v1::coin::TX_COIN_TYPE,
                txplane_abi::suite::stable_v1::coin::TREASURY_TYPE,
                txplane_abi::suite::stable_v1::coin::METADATA_TYPE,
                txplane_abi::suite::stable_v1::coin::CURRENCY_REGISTRY_TYPE,
            ];
        let mut directory = if coin_only {
            Vec::new()
        } else {
            vec![PERFORMANCE_OBJECT_TYPE_ID, OBJECT_TYPE_ID]
        };
        directory.extend_from_slice(extra_types);
        directory.sort_unstable();
        directory.dedup();
        let rules = workload_type_rules(&directory, object_capacity)?;
        let coin_bytes = coin_module.map(std::fs::read).transpose()?;
        crate::runtime_bootstrap::install_kernel_domain_with_type_rules(
            &mut runner,
            kernel,
            caller,
            OBJECT_TYPE_ID,
            &rules,
            BootstrapIds::STANDALONE,
            coin_bytes.as_deref(),
        )?;
    }
    Ok(runner)
}

fn workload_type_rules(
    directory: &[u32],
    object_capacity: u32,
) -> Result<Vec<txplane_abi::suite::stable_v1::execution_profile::ObjectTypeRuntimeEntryV1>, DynError>
{
    use txplane_abi::suite::stable_v1::execution_profile::{
        OBJECT_DELETE_OWNER, ObjectTypeRuntimeEntryV1,
    };
    use txplane_abi::suite::stable_v1::{
        core::PAGE_SIZE,
        layout::{ADDRESS_SPACE_PROFILE_V1, object_arena_reserve},
    };
    // Capacity is selected once by the validated workload, never inferred from
    // a transaction's imported body or adjusted after Profile publication.
    if object_capacity < PAGE_SIZE
        || object_capacity % PAGE_SIZE != 0
        || object_capacity > object_arena_reserve(&ADDRESS_SPACE_PROFILE_V1)
    {
        return Err("workload object capacity must be page-aligned and fit the configured object arena".into());
    }
    Ok(directory
        .iter()
        .map(|&id| {
            let capacity = if id == OBJECT_TYPE_ID {
                object_capacity
            } else {
                SMALL_OBJECT_CAPACITY
            };
            ObjectTypeRuntimeEntryV1 {
                object_type_id: id,
                object_layout_ref: if id == OBJECT_TYPE_ID {
                    OBJECT_LAYOUT_REF
                } else {
                    1
                },
                owner_access_rights: 3,
                transfer_flags: 0,
                delete_policy: OBJECT_DELETE_OWNER,
                effect_projection: 0,
                max_logical_length: capacity,
                capacity_length: capacity,
            }
        })
        .collect())
}

fn governance_type_rules(
    object_capacity: u32,
) -> Result<Vec<txplane_abi::suite::stable_v1::execution_profile::ObjectTypeRuntimeEntryV1>, DynError>
{
    use crate::chain::ledger::{
        KERNEL_CONFIG_OBJECT_BYTES, KERNEL_CONFIG_OBJECT_TYPE_ID,
    };
    let mut rules = workload_type_rules(&[OBJECT_TYPE_ID], object_capacity)?;
    for (id, capacity) in [
        (
            KERNEL_CONFIG_OBJECT_TYPE_ID,
            KERNEL_CONFIG_OBJECT_BYTES as u32,
        ),
        (
            GOVERNANCE_ARTIFACT_OBJECT_TYPE_ID,
            GOVERNANCE_ARTIFACT_CAPACITY,
        ),
    ] {
        rules.push(
            txplane_abi::suite::stable_v1::execution_profile::ObjectTypeRuntimeEntryV1 {
                object_type_id: id,
                object_layout_ref: id,
                max_logical_length: capacity,
                capacity_length: capacity,
                ..rules[0]
            },
        );
    }
    Ok(rules)
}

const fn txplane_runtime_governance_capability() -> [u8; 8] {
    *b"TXGOVCAP"
}

/// Direct observation of the production activation barrier. Registration and
/// background candidate preparation have already been scheduled by the caller.
#[cfg(feature = "workload-measurement")]
fn observe_module_activation(
    runner: &mut TransactionRunner<VmRouter>,
    clock: Instant,
    height: u64,
) -> Result<serde_json::Value, DynError> {
    // Governance has already changed the mutable config root. Compare the
    // block-frozen configuration, which changes only at this real barrier.
    let before = runner
        .workload_active_config_bytes()
        .ok_or("lifecycle frozen config missing")?
        .to_vec();
    let start = evidence::ns(clock);
    runner.set_block_height(height)?;
    let end = evidence::ns(clock);
    let activation = runner
        .last_candidate_activation()
        .ok_or("lifecycle activation observation missing")?;
    if !activation.supported || Some(before.as_slice()) == runner.workload_active_config_bytes() {
        return Err("scheduled module did not activate at the real lifecycle barrier".into());
    }
    Ok(serde_json::json!({"schema": "txplane.e06-activation.v1",
        "clock": "process-relative std::time::Instant nanoseconds",
        "operation": "set_block_height", "height": height, "start_ns": start, "end_ns": end,
        // Candidate telemetry may overlap registration and the barrier. It is
        // disclosed independently and never added to the wall-clock numerator.
        "candidate": {"prepare_ns": activation.prepare_ns, "overlap_ns": activation.overlap_ns,
            "exposed_ns": activation.exposed_ns, "wait_ns": activation.activation_wait_ns,
            "background": activation.background, "cache_hit": activation.cache_hit,
            "invalidated_previous": activation.invalidated_previous,
            "active_revision_digest": hex_bytes(&activation.active_revision_digest)}}))
}

fn activate_function_module(
    runner: &mut TransactionRunner<VmRouter>,
    path: &std::path::Path,
    kcall_id: u32,
    export_id: u32,
    activate_at_height: u64,
    activate_now: bool,
) -> Result<(), DynError> {
    activate_function_module_with_reporting(runner, path, kcall_id, export_id, activate_at_height, activate_now, true)
}

fn activate_function_module_with_reporting(
    runner: &mut TransactionRunner<VmRouter>,
    path: &std::path::Path,
    kcall_id: u32,
    export_id: u32,
    activate_at_height: u64,
    activate_now: bool,
    report: bool,
) -> Result<(), DynError> {
    let bytes = std::fs::read(path)
        .map_err(|error| format!("read function module {}: {error}", path.display()))?;
    let metadata = artifact::validate_module_artifact(&bytes)
        .map_err(|error| format!("invalid function module {}: {error:?}", path.display()))?;
    let errors = (0..metadata.error_code_table.count)
        .map(|index| {
            artifact::module_error_code_at(&bytes, metadata, index)
                .map(|error_code| ActivatedErrorCodeV1 {
                    error_code,
                    error_class: 1,
                    message_ref: 0,
                })
                .ok_or_else(|| format!("function module error row {index} is invalid"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    runner.register_artifact(Artifact::new(
        FUNCTION_MODULE_ARTIFACT_ID,
        ArtifactKind::Service,
        ArtifactFormat::TxPlaneArtifactV1,
        bytes,
    ))?;
    runner.schedule_function_module(
        None,
        SUITE4_GOVERNANCE_CAPABILITY,
        activate_at_height,
        FunctionModuleRegistration {
            module_ref: ModuleRefV1::new(FUNCTION_MODULE_ARTIFACT_ID, 1),
            kcall_bindings: vec![FunctionKCallBindingV1 {
                kcall_id,
                handler_export_id: export_id,
            }],
            kcall_security_bindings: Vec::new(),
            error_codes: errors,
        },
    )?;
    if activate_now {
        runner.set_block_height(activate_at_height)?;
    }
    if report { println!(
        "function_module={} function_module_id={} function_kcall_id={} function_export_id={} activation_height={}",
        path.display(),
        metadata.module_id,
        kcall_id,
        export_id,
        activate_at_height,
    ); }
    Ok(())
}

fn activate_security_module(
    runner: &mut TransactionRunner<VmRouter>,
    path: &std::path::Path,
    event_kind: u32,
    kcall_id: Option<u32>,
    activate_at_height: u64,
    activate_now: bool,
) -> Result<(), DynError> {
    activate_security_module_at(
        runner,
        path,
        event_kind,
        kcall_id,
        activate_at_height,
        activate_now,
        SECURITY_MODULE_ARTIFACT_ID,
        true,
    )
}

// Host measurement setup only. An unbound module is activated without inventing
// a hook invocation. Separate artifacts preserve the chain's module identities.
fn activate_security_module_at(
    runner: &mut TransactionRunner<VmRouter>,
    path: &std::path::Path,
    event_kind: u32,
    kcall_id: Option<u32>,
    activate_at_height: u64,
    activate_now: bool,
    artifact_id: ArtifactId,
    register_errors: bool,
) -> Result<(), DynError> {
    activate_security_module_at_with_reporting(runner, path, event_kind, kcall_id,
        activate_at_height, activate_now, artifact_id, register_errors, true)
}

fn activate_security_module_at_with_reporting(
    runner: &mut TransactionRunner<VmRouter>,
    path: &std::path::Path,
    event_kind: u32,
    kcall_id: Option<u32>,
    activate_at_height: u64,
    activate_now: bool,
    artifact_id: ArtifactId,
    register_errors: bool,
    report: bool,
) -> Result<(), DynError> {
    let bytes = std::fs::read(path)
        .map_err(|error| format!("read security module {}: {error}", path.display()))?;
    let metadata = artifact::validate_module_artifact(&bytes)
        .map_err(|error| format!("invalid security module {}: {error:?}", path.display()))?;
    let errors = (0..metadata.error_code_table.count)
        .map(|index| {
            artifact::module_error_code_at(&bytes, metadata, index)
                .map(|error_code| ActivatedErrorCodeV1 {
                    error_code,
                    error_class: 1,
                    message_ref: 0,
                })
                .ok_or_else(|| format!("security module error row {index} is invalid"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    runner.register_artifact(Artifact::new(
        artifact_id,
        ArtifactKind::SecurityModule,
        ArtifactFormat::TxPlaneArtifactV1,
        bytes,
    ))?;
    let module_config_index = match metadata.config_table.count {
        0 => 0,
        1 => 1,
        _ => {
            return Err(
                "security acceptance runner requires zero or one module configuration".into(),
            );
        }
    };
    let (kcall_security_bindings, system_hook_bindings) = if event_kind == 0 && kcall_id.is_none() {
        (Vec::new(), Vec::new())
    } else {
        security_bindings(event_kind, kcall_id, module_config_index)?
    };
    let scheduled = runner.schedule_security_module(
        None,
        SUITE4_GOVERNANCE_CAPABILITY,
        activate_at_height,
        SecurityModuleRegistration {
            module_ref: ModuleRefV1::new(artifact_id, 1),
            contract_selectable: false,
            kcall_security_bindings,
            system_hook_bindings,
            error_codes: if register_errors { errors } else { Vec::new() },
        },
    )?;
    if activate_now {
        runner.set_block_height(activate_at_height)?;
    }
    if report { println!(
        "security_module={} security_module_id={} security_event={} activation_height={} config_object_version={}",
        path.display(),
        metadata.module_id,
        match event_kind {
            SYSTEM_HOOK_CALL_ENTER_V1 => "CALL_ENTER",
            SECURITY_EVENT_KCALL_REQUEST => "KCALL_REQUEST",
            SYSTEM_HOOK_TX_EFFECT_CHECK_V1 => "TX_EFFECT_CHECK",
            _ => "UNKNOWN",
        },
        activate_at_height,
        scheduled.config_object_version,
    ); }
    Ok(())
}

fn security_bindings(
    event_kind: u32,
    kcall_id: Option<u32>,
    module_config_index: u32,
) -> Result<(Vec<KCallSecurityBindingV1>, Vec<SystemHookBindingV1>), DynError> {
    if event_kind == SECURITY_EVENT_KCALL_REQUEST {
        let kcall_id = kcall_id.ok_or("KCALL_REQUEST requires a target KCALL id")?;
        return Ok((
            vec![KCallSecurityBindingV1 {
                kcall_id,
                security_module_index: 0,
                module_config_index,
            }],
            Vec::new(),
        ));
    }
    if kcall_id.is_some() || !SystemHookBindingV1::is_supported_event(event_kind) {
        return Err("invalid security binding".into());
    }
    Ok((
        Vec::new(),
        vec![SystemHookBindingV1 {
            event_kind,
            security_module_index: 0,
            module_config_index,
        }],
    ))
}

fn schedule_kernel_upgrade(
    runner: &mut TransactionRunner<VmRouter>,
    current_kernel: &[u8],
    upgrade_kernel: &[u8],
    activate_at_height: u64,
) -> Result<(), DynError> {
    if current_kernel == upgrade_kernel {
        return Err("kernel upgrade requires byte-distinct release images".into());
    }

    let mut incompatible = kernel_compatibility();
    incompatible.kernel_module_abi = 2_u32 << 16;
    let incompatible_artifact = kernel_release_artifact_with_compatibility(
        INCOMPATIBLE_KERNEL_ARTIFACT_ID,
        upgrade_kernel,
        incompatible,
    )?;
    let incompatible_ref = incompatible_artifact.as_artifact_ref();
    runner.register_artifact(incompatible_artifact)?;
    let before = runner.encode_kernel_artifact_config()?;
    let error = runner
        .schedule_kernel_release(
            None,
            SUITE4_GOVERNANCE_CAPABILITY,
            activate_at_height,
            txplane_abi::suite::stable_v1::artifact::KernelReleaseRefV1::new(
                incompatible_ref.artifact_id,
                incompatible_ref.artifact_version,
            ),
        )
        .expect_err("incompatible kernel release must be rejected");
    if error.code != ChainErrorCode::InvalidAbi
        || runner.encode_kernel_artifact_config()? != before
    {
        return Err("incompatible kernel admission was not atomic".into());
    }

    let artifact = kernel_release_artifact(UPGRADE_KERNEL_ARTIFACT_ID, upgrade_kernel)?;
    let artifact_ref = artifact.as_artifact_ref();
    runner.register_artifact(artifact)?;
    let scheduled = runner.schedule_kernel_release(
        None,
        SUITE4_GOVERNANCE_CAPABILITY,
        activate_at_height,
        txplane_abi::suite::stable_v1::artifact::KernelReleaseRefV1::new(
            artifact_ref.artifact_id,
            artifact_ref.artifact_version,
        ),
    )?;
    println!(
        "kernel_upgrade_artifact={} activation_height={} config_object_version={} compatibility_checked=1 incompatible_rejected=1",
        UPGRADE_KERNEL_ARTIFACT_ID, activate_at_height, scheduled.config_object_version,
    );
    Ok(())
}

fn run_governance_probe(
    runner: &mut TransactionRunner<VmRouter>,
    options: &Options,
    governance_contract_id: ArtifactId,
    dependencies: &[ArtifactId],
    current_kernel: &[u8],
    upgrade_kernel: &[u8],
) -> Result<(), DynError> {
    if current_kernel == upgrade_kernel {
        return Err("governance probe requires byte-distinct kernel releases".into());
    }

    let function_path = options
        .function_module
        .as_deref()
        .expect("governance probe requires function module");
    let function_bytes = std::fs::read(function_path)
        .map_err(|error| format!("read function module {}: {error}", function_path.display()))?;
    let function_metadata =
        artifact::validate_module_artifact(&function_bytes).map_err(|error| {
            format!(
                "invalid function module {}: {error:?}",
                function_path.display()
            )
        })?;
    let function_errors = module_error_rows(&function_bytes, function_metadata)?;
    register_governance_artifact(
        runner,
        Artifact::new(
            FUNCTION_MODULE_ARTIFACT_ID,
            ArtifactKind::Service,
            ArtifactFormat::TxPlaneArtifactV1,
            function_bytes,
        ),
        options.caller,
    )?;

    let security_path = options
        .security_module
        .as_deref()
        .expect("governance probe requires security module");
    let security_bytes = std::fs::read(security_path)
        .map_err(|error| format!("read security module {}: {error}", security_path.display()))?;
    let security_metadata =
        artifact::validate_module_artifact(&security_bytes).map_err(|error| {
            format!(
                "invalid security module {}: {error:?}",
                security_path.display()
            )
        })?;
    let security_errors = module_error_rows(&security_bytes, security_metadata)?;
    register_governance_artifact(
        runner,
        Artifact::new(
            SECURITY_MODULE_ARTIFACT_ID,
            ArtifactKind::SecurityModule,
            ArtifactFormat::TxPlaneArtifactV1,
            security_bytes,
        ),
        options.caller,
    )?;

    register_governance_artifact(
        runner,
        kernel_release_artifact(UPGRADE_KERNEL_ARTIFACT_ID, upgrade_kernel)?,
        options.caller,
    )?;
    let mut incompatible = kernel_compatibility();
    incompatible.kernel_module_abi = 2_u32 << 16;
    register_governance_artifact(
        runner,
        kernel_release_artifact_with_compatibility(
            INCOMPATIBLE_KERNEL_ARTIFACT_ID,
            upgrade_kernel,
            incompatible,
        )?,
        options.caller,
    )?;

    let function_binding = FunctionKCallBindingV1 {
        kcall_id: options
            .function_kcall_id
            .expect("governance probe requires function KCALL id"),
        handler_export_id: options.function_export_id,
    };
    let function_request = governance_request(
        FUNCTION_MODULE_ARTIFACT_ID,
        options.function_activate_height,
        &[function_binding],
        &[],
        &[],
        &function_errors,
        0,
    )?;
    let (security_mode, security_kcalls, security_hooks) = if options.governance_entry_selectable {
        ("entry", Vec::new(), Vec::new())
    } else if options.security_event_kind == SECURITY_EVENT_KCALL_REQUEST {
        (
            "kcall",
            vec![KCallSecurityBindingV1 {
                kcall_id: options.security_kcall_id.expect("validated KCALL id"),
                security_module_index: 0,
                module_config_index: 0,
            }],
            Vec::new(),
        )
    } else {
        (
            "system",
            Vec::new(),
            vec![SystemHookBindingV1 {
                event_kind: options.security_event_kind,
                security_module_index: 0,
                module_config_index: 0,
            }],
        )
    };
    let security_request = governance_request(
        SECURITY_MODULE_ARTIFACT_ID,
        options.security_activate_height,
        &[],
        &security_kcalls,
        &security_hooks,
        &security_errors,
        u32::from(options.governance_entry_selectable),
    )?;
    let kernel_request = governance_request(
        UPGRADE_KERNEL_ARTIFACT_ID,
        options.kernel_activate_height,
        &[],
        &[],
        &[],
        &[],
        0,
    )?;
    let incompatible_request = governance_request(
        INCOMPATIBLE_KERNEL_ARTIFACT_ID,
        options.kernel_activate_height,
        &[],
        &[],
        &[],
        &[],
        0,
    )?;
    for (object_id, request) in [
        (GOVERNANCE_FUNCTION_PROPOSAL_OBJECT_ID, &function_request),
        (GOVERNANCE_SECURITY_PROPOSAL_OBJECT_ID, &security_request),
        (GOVERNANCE_KERNEL_PROPOSAL_OBJECT_ID, &kernel_request),
        (
            GOVERNANCE_INCOMPATIBLE_PROPOSAL_OBJECT_ID,
            &incompatible_request,
        ),
    ] {
        put_governance_proposal(runner, object_id, request, options.caller)?;
    }

    let initial_config = runner
        .kernel_artifact_config()
        .ok_or("config disappeared before governance")?
        .clone();
    let initial_object = runner
        .object(BootstrapIds::STANDALONE.config_root)
        .ok_or("config object disappeared before governance")?
        .clone();

    let unauthorized = invoke_contract_with_objects(
        runner,
        2,
        governance_contract_id,
        options.caller,
        options.resource_limit,
        &options.module,
        "extend_function_module",
        &[],
        dependencies,
        &[
            (FUNCTION_MODULE_ARTIFACT_ID, 1, AccessMode::Read),
            (GOVERNANCE_FAKE_CAPABILITY_OBJECT_ID, 0, AccessMode::Read),
            (GOVERNANCE_FUNCTION_PROPOSAL_OBJECT_ID, 0, AccessMode::Read),
        ],
    )?;
    print_receipt("governance_unauthorized", &unauthorized, None);
    ensure_rejected("governance_unauthorized", &unauthorized)?;
    if runner.kernel_artifact_config() != Some(&initial_config)
        || runner.object(BootstrapIds::STANDALONE.config_root) != Some(&initial_object)
    {
        return Err("unauthorized governance changed persistent configuration".into());
    }

    let incompatible_receipt = invoke_contract_with_objects(
        runner,
        3,
        governance_contract_id,
        options.caller,
        options.resource_limit,
        &options.module,
        "update_kernel",
        &[],
        dependencies,
        &[
            (INCOMPATIBLE_KERNEL_ARTIFACT_ID, 1, AccessMode::Read),
            (GOVERNANCE_CAPABILITY_OBJECT_ID, 0, AccessMode::Read),
            (
                GOVERNANCE_INCOMPATIBLE_PROPOSAL_OBJECT_ID,
                0,
                AccessMode::Read,
            ),
        ],
    )?;
    print_receipt("governance_incompatible", &incompatible_receipt, None);
    ensure_rejected("governance_incompatible", &incompatible_receipt)?;
    if runner.kernel_artifact_config() != Some(&initial_config)
        || runner.object(BootstrapIds::STANDALONE.config_root) != Some(&initial_object)
    {
        return Err("incompatible governance changed persistent configuration".into());
    }

    let function_receipt = invoke_contract_with_objects(
        runner,
        4,
        governance_contract_id,
        options.caller,
        options.resource_limit,
        &options.module,
        "extend_function_module",
        &[],
        dependencies,
        &[
            (FUNCTION_MODULE_ARTIFACT_ID, 1, AccessMode::Read),
            (GOVERNANCE_CAPABILITY_OBJECT_ID, 0, AccessMode::Read),
            (GOVERNANCE_FUNCTION_PROPOSAL_OBJECT_ID, 0, AccessMode::Read),
        ],
    )?;
    print_receipt("governance_function", &function_receipt, None);
    ensure_committed("governance_function", &function_receipt)?;

    let security_receipt = invoke_contract_with_objects(
        runner,
        5,
        governance_contract_id,
        options.caller,
        options.resource_limit,
        &options.module,
        "extend_security_module",
        &[],
        dependencies,
        &[
            (SECURITY_MODULE_ARTIFACT_ID, 1, AccessMode::Read),
            (GOVERNANCE_CAPABILITY_OBJECT_ID, 0, AccessMode::Read),
            (GOVERNANCE_SECURITY_PROPOSAL_OBJECT_ID, 0, AccessMode::Read),
        ],
    )?;
    print_receipt("governance_security", &security_receipt, None);
    ensure_committed("governance_security", &security_receipt)?;

    let kernel_receipt = invoke_contract_with_objects(
        runner,
        6,
        governance_contract_id,
        options.caller,
        options.resource_limit,
        &options.module,
        "update_kernel",
        &[],
        dependencies,
        &[
            (UPGRADE_KERNEL_ARTIFACT_ID, 1, AccessMode::Read),
            (GOVERNANCE_CAPABILITY_OBJECT_ID, 0, AccessMode::Read),
            (GOVERNANCE_KERNEL_PROPOSAL_OBJECT_ID, 0, AccessMode::Read),
        ],
    )?;
    print_receipt("governance_kernel", &kernel_receipt, None);
    ensure_committed("governance_kernel", &kernel_receipt)?;

    for (name, receipt) in [
        ("function", &function_receipt),
        ("security", &security_receipt),
        ("kernel", &kernel_receipt),
    ] {
        if receipt.changed_objects != [BootstrapIds::STANDALONE.config_root]
            || receipt.events.len() != 1
        {
            return Err(format!(
                "governance {name} did not produce exactly one config write and event"
            )
            .into());
        }
    }

    let config = runner
        .kernel_artifact_config()
        .ok_or("config disappeared after governance")?;
    let encoded = runner.encode_kernel_artifact_config()?;
    let config_object = runner
        .object(BootstrapIds::STANDALONE.config_root)
        .ok_or("config object disappeared after governance")?;
    if config.version != initial_config.version + 3
        || config.function_modules.len() != 1
        || config.function_kcalls != [function_binding]
        || config.security_modules.len() != 1
        || config.security_modules[0].contract_selectable
            != u8::from(options.governance_entry_selectable)
        || config.kcall_security != security_kcalls
        || config.system_hooks != security_hooks
        || config.scheduled_updates.len() != 3
        || config_object.version != config.version
        || config_object.data != encoded
    {
        return Err("governance transactions did not produce the canonical config".into());
    }
    let version_after = config.version;
    let schedule_count = config.scheduled_updates.len();
    let digest = hex_bytes(&Sha256::digest(&encoded));

    runner.set_block_height(options.function_activate_height)?;
    runner.verify_active_candidate_cache()?;
    runner.set_block_height(options.kernel_activate_height)?;
    runner.verify_active_candidate_cache()?;

    println!(
        "TXPLANE_GOVERNANCE_RESULT status=PASS unauthorized=Rejected incompatible=Rejected function=Committed security=Committed kernel=Committed version_before={} version_after={} schedule_count={} config_object_id={} capability_object_id={} readonly_artifacts=1 ordinary_transaction_path=1 activation_barrier=PASS config_digest={} security_binding={}",
        initial_config.version,
        version_after,
        schedule_count,
        BootstrapIds::STANDALONE.config_root,
        GOVERNANCE_CAPABILITY_OBJECT_ID,
        digest,
        security_mode,
    );
    println!(
        "TXPLANE_CONTRACT_RUN_RESULT status=PASS backend=TxPlaneRv32 configured_backend_count={} fallback_count={} source=single_backend_router package_member_count=1 dependency_count={} invocation_count=5 kcalls={} cross_domain_calls=0 governance_probe=1",
        CONFIGURED_BACKEND_COUNT,
        FALLBACK_COUNT,
        dependencies.len(),
        function_receipt.resource_usage.kcalls
            + security_receipt.resource_usage.kcalls
            + kernel_receipt.resource_usage.kcalls,
    );
    Ok(())
}

fn replay_before_kernel_upgrade(
    options: &Options,
    current_kernel: &[u8],
    upgrade_kernel: &[u8],
    code: &[u8],
    selected_id: ArtifactId,
    payload: &[u8],
    dependencies: &[ArtifactId],
) -> Result<crate::abi::TransactionReceipt, DynError> {
    let mut runner = build_runner(
        current_kernel,
        options.resource_limit,
        options.caller,
        options.candidate_background,
        None,
        options.evict_retired_backing,
    )?;
    if let Some(function_module) = options.function_module.as_deref() {
        activate_function_module(
            &mut runner,
            function_module,
            options
                .function_kcall_id
                .expect("validated function KCALL id"),
            options.function_export_id,
            options.function_activate_height,
            false,
        )?;
    }
    if let Some(security_module) = options.security_module.as_deref() {
        activate_security_module(
            &mut runner,
            security_module,
            options.security_event_kind,
            options.security_kcall_id,
            options.security_activate_height,
            false,
        )?;
    }
    schedule_kernel_upgrade(
        &mut runner,
        current_kernel,
        upgrade_kernel,
        options.kernel_activate_height,
    )?;
    let deploy = TransactionBuilder::deploy(
        1,
        options.contract_id,
        ArtifactFormat::RiscvElf32Le,
        code.to_vec(),
        metadata_placeholder_abi(),
    )
    .caller(options.caller)
    .resource_limit(options.resource_limit)
    .encode()?;
    runner.submit_transaction(&deploy)?;
    ensure_committed(
        "historical replay deploy",
        &runner
            .run_next()
            .ok_or("historical replay deployment produced no receipt")?,
    )?;
    runner.set_block_height(if options.security_kernel_upgrade_probe {
        options.security_activate_height
    } else {
        options.function_activate_height
    })?;
    invoke_contract(
        &mut runner,
        2,
        selected_id,
        options.caller,
        options.resource_limit,
        &options.module,
        &options.function,
        payload,
        dependencies,
    )
}

fn receipt_semantic_digest(receipt: &crate::abi::TransactionReceipt) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(format!("{:?}", receipt.status));
    for objects in [
        &receipt.changed_objects,
        &receipt.created_objects,
        &receipt.deleted_objects,
    ] {
        digest.update((objects.len() as u64).to_le_bytes());
        for object_id in objects {
            digest.update(object_id.to_le_bytes());
        }
    }
    // Return bytes and ordered typed events are semantic. Host timing and
    // transaction-local View generations are deliberately not part of it.
    for returned in receipt
        .trace
        .iter()
        .filter(|entry| entry.starts_with("txplane-suite4-result-v1;"))
    {
        digest.update((returned.len() as u64).to_le_bytes());
        digest.update(returned.as_bytes());
    }
    digest.update(format!("{:?}", receipt.event_materials));
    for event in &receipt.events {
        digest.update((event.len() as u64).to_le_bytes());
        digest.update(event);
    }
    if let Some(failure) = &receipt.failure {
        digest.update([failure.kind as u8]);
        digest.update(failure.error_code.to_le_bytes());
        digest.update(failure.source_frame_id.to_le_bytes());
        digest.update(failure.source_contract_handle.to_le_bytes());
        digest.update(&failure.message);
    }
    digest.finalize().into()
}

fn receipt_event_digest(receipt: &crate::abi::TransactionReceipt) -> [u8; 32] {
    let mut digest = Sha256::new();
    for event in &receipt.events {
        digest.update((event.len() as u64).to_le_bytes());
        digest.update(event);
    }
    digest.finalize().into()
}

fn invoke_contract(
    runner: &mut TransactionRunner<VmRouter>,
    transaction_id: u64,
    contract_id: ArtifactId,
    caller: u64,
    resource_limit: u64,
    module: &str,
    function: &str,
    payload: &[u8],
    dependencies: &[ArtifactId],
) -> Result<crate::abi::TransactionReceipt, DynError> {
    invoke_contract_with_objects(
        runner,
        transaction_id,
        contract_id,
        caller,
        resource_limit,
        module,
        function,
        payload,
        dependencies,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn invoke_contract_with_objects(
    runner: &mut TransactionRunner<VmRouter>,
    transaction_id: u64,
    contract_id: ArtifactId,
    caller: u64,
    resource_limit: u64,
    module: &str,
    function: &str,
    payload: &[u8],
    dependencies: &[ArtifactId],
    objects: &[(u64, u64, AccessMode)],
) -> Result<crate::abi::TransactionReceipt, DynError> {
    submit_contract_with_objects(
        runner,
        transaction_id,
        contract_id,
        caller,
        resource_limit,
        module,
        function,
        payload,
        dependencies,
        objects,
    )?;
    runner
        .run_next()
        .ok_or_else(|| "invoke transaction did not produce a receipt".into())
}

#[allow(clippy::too_many_arguments)]
fn submit_contract_with_objects(
    runner: &mut TransactionRunner<VmRouter>,
    transaction_id: u64,
    contract_id: ArtifactId,
    caller: u64,
    resource_limit: u64,
    module: &str,
    function: &str,
    payload: &[u8],
    dependencies: &[ArtifactId],
    objects: &[(u64, u64, AccessMode)],
) -> Result<(), DynError> {
    let (gas_id, terms_id) = if let Some(state) = runner.native_coin_economy() {
        (*state.gas_objects.first().ok_or("native gas absent")?, 2)
    } else {
        (GAS_OBJECT_ID, FEE_TERMS_ID)
    };
    let gas_version = runner
        .gas_object(gas_id)
        .ok_or("gas object disappeared before invoke")?
        .version;
    let mut transaction = TransactionBuilder::new(transaction_id, contract_id)
        .caller(caller)
        .resource_limit(resource_limit)
        .gas_payment(gas_id, terms_id)
        .expected_gas_version(gas_version)
        .arguments(encode_prelink_call_arguments(module, function, payload));
    for dependency in dependencies {
        transaction = transaction.contract_dependency(*dependency);
    }
    for (object_id, version, access_mode) in objects {
        transaction = transaction.object(*object_id, *version, *access_mode);
    }
    runner.submit_transaction(&transaction.encode()?)?;
    Ok(())
}

fn register_governance_artifact(
    runner: &mut TransactionRunner<VmRouter>,
    artifact: Artifact,
    owner: u64,
) -> Result<(), DynError> {
    let object = LedgerObject {
        id: artifact.id,
        version: artifact.as_artifact_ref().artifact_version,
        owner: OwnerIdentity::Account(owner),
        object_type_id: GOVERNANCE_ARTIFACT_OBJECT_TYPE_ID,
        data: artifact.content.to_vec(),
    };
    runner.register_artifact(artifact)?;
    runner.put_genesis_object(object)?;
    Ok(())
}

fn put_governance_proposal(
    runner: &mut TransactionRunner<VmRouter>,
    object_id: u64,
    bytes: &[u8],
    owner: u64,
) -> Result<(), DynError> {
    runner.put_genesis_object(LedgerObject {
        id: object_id,
        version: 0,
        owner: OwnerIdentity::Account(owner),
        object_type_id: GOVERNANCE_ARTIFACT_OBJECT_TYPE_ID,
        data: bytes.to_vec(),
    })?;
    Ok(())
}

fn module_error_rows(
    bytes: &[u8],
    metadata: txplane_abi::suite::stable_v1::artifact::ModuleArtifactMetadataV2,
) -> Result<Vec<ActivatedErrorCodeV1>, DynError> {
    (0..metadata.error_code_table.count)
        .map(|index| {
            artifact::module_error_code_at(bytes, metadata, index)
                .map(|error_code| ActivatedErrorCodeV1 {
                    error_code,
                    error_class: 1,
                    message_ref: 0,
                })
                .ok_or_else(|| format!("module error row {index} is invalid").into())
        })
        .collect()
}

fn governance_request(
    artifact_id: ArtifactId,
    activate_at_height: u64,
    function_kcalls: &[FunctionKCallBindingV1],
    kcall_security: &[KCallSecurityBindingV1],
    system_hooks: &[SystemHookBindingV1],
    errors: &[ActivatedErrorCodeV1],
    flags: u32,
) -> Result<Vec<u8>, DynError> {
    const HEADER_BYTES: usize = 64;
    let counts = [
        u32::try_from(function_kcalls.len())?,
        u32::try_from(kcall_security.len())?,
        u32::try_from(system_hooks.len())?,
        u32::try_from(errors.len())?,
    ];
    let mut request = vec![0; HEADER_BYTES];
    request[..4].copy_from_slice(b"GOV4");
    request[4..8].copy_from_slice(&1u32.to_le_bytes());
    // Object imports are sorted by persistent ObjectID: artifact (80-83),
    // config (91), capability (95).
    request[8..12].copy_from_slice(&2u32.to_le_bytes());
    request[12..16].copy_from_slice(&0u32.to_le_bytes());
    request[16..24].copy_from_slice(&artifact_id.to_le_bytes());
    request[24..32].copy_from_slice(&1u64.to_le_bytes());
    request[32..40].copy_from_slice(&activate_at_height.to_le_bytes());
    for (index, count) in counts.into_iter().enumerate() {
        let offset = 40 + index * 4;
        request[offset..offset + 4].copy_from_slice(&count.to_le_bytes());
    }
    request[56..60].copy_from_slice(&flags.to_le_bytes());
    for row in function_kcalls {
        request.extend_from_slice(&row.to_le_bytes());
    }
    for row in kcall_security {
        request.extend_from_slice(&row.to_le_bytes());
    }
    for row in system_hooks {
        request.extend_from_slice(&row.to_le_bytes());
    }
    for row in errors {
        request.extend_from_slice(&row.to_le_bytes());
    }
    Ok(request)
}

fn formal_kcalls() -> Vec<u32> {
    vec![
        KCALL_CALL,
        KCALL_RETURN,
        KCALL_PANIC,
        KCALL_EVENT,
        KCALL_OBJECT_CREATE,
        KCALL_OBJECT_DELETE,
        KCALL_OBJECT_TRANSFER,
        KCALL_OBJECT_LOOKUP,
        KCALL_GET,
        KCALL_PUT,
        KCALL_ALLOC,
        KCALL_SERVICE,
    ]
}

fn print_suite4_config_summary(runner: &TransactionRunner<VmRouter>) -> Result<(), DynError> {
    let config = runner
        .kernel_artifact_config()
        .ok_or("kernel-domain config is missing")?;
    let encoded = runner.encode_kernel_artifact_config()?;
    println!(
        "TXPLANE_KERNEL_CONFIG config_digest={} function_kcall_count={} system_hook_count={} function_module_count={} security_module_count={}",
        hex_bytes(&Sha256::digest(encoded)),
        config.function_kcalls.len(),
        config.system_hooks.len(),
        config.function_modules.len(),
        config.security_modules.len(),
    );
    Ok(())
}

fn metadata_placeholder_abi() -> EntryAbi {
    EntryAbi {
        abi_version: 1,
        argument_layout: ArgumentLayout::RawBytes {
            min_len: 0,
            max_len: u32::MAX,
        },
        entry_id: u32::MAX,
        ..EntryAbi::default()
    }
}

fn ensure_deployed_selected_entry(
    runner: &TransactionRunner<VmRouter>,
    selected_id: ArtifactId,
    module: &str,
    function: &str,
) -> Result<(), DynError> {
    let stored_manifest = runner
        .contract_manifest(selected_id)
        .ok_or("deployment did not publish the selected BPA member manifest")?;
    if stored_manifest
        .prelink_param_layouts(module, function)
        .is_none()
    {
        return Err(format!("deployed manifest has no {module}::{function} entry").into());
    }
    Ok(())
}

fn contract_closure(
    package: &bpa::VerifiedBpaPackage,
    ids: &BTreeMap<String, ArtifactId>,
    selected: &str,
) -> Result<Vec<ArtifactId>, DynError> {
    let modules: BTreeMap<_, _> = package
        .modules
        .iter()
        .map(|module| (module.name.as_str(), module))
        .collect();
    let mut names = BTreeSet::new();
    let mut pending = vec![selected];
    while let Some(name) = pending.pop() {
        if !names.insert(name) {
            continue;
        }
        let module = modules
            .get(name)
            .ok_or_else(|| format!("Logical Module dependency `{name}` is missing"))?;
        for dependency in &module.contract_manifest.dependencies {
            pending.push(dependency);
        }
        for import in &module.contract_manifest.group_imports {
            pending.push(import.target_member.as_str());
        }
        for import in &module.contract_manifest.call_imports {
            let target = import
                .target_contract
                .strip_prefix("self::")
                .ok_or_else(|| {
                    format!(
                        "Logical Module `{name}` has a non-package CallImport target `{}`",
                        import.target_contract
                    )
                })?;
            pending.push(target);
        }
        for entry in &module.contract_manifest.entries {
            for caller in &entry.caller_contracts {
                let target = caller.strip_prefix("self::").ok_or_else(|| {
                    format!(
                        "Logical Module `{name}` has a non-package CALLER_SET target `{caller}`"
                    )
                })?;
                pending.push(target);
            }
        }
    }
    names.remove(selected);
    let mut closure = names
        .into_iter()
        .map(|name| {
            ids.get(name).copied().ok_or_else(|| {
                format!("Logical Module dependency `{name}` has no artifact identity").into()
            })
        })
        .collect::<Result<Vec<_>, DynError>>()?;
    closure.sort_unstable();
    Ok(closure)
}

fn encode_params(kinds: &[String], values: &[String]) -> Result<Vec<u8>, DynError> {
    use txplane_abi::suite::stable_v1::entry_abi::*;
    if kinds.len() != values.len() {
        return Err(format!(
            "entry expects {} parameter(s), received {}",
            kinds.len(),
            values.len()
        )
        .into());
    }
    let mut payload = Vec::new();
    for (kind, value) in kinds.iter().zip(values) {
        let next = match kind.as_str() {
            "u32" => parse_u32(value)?.to_le_bytes().to_vec(),
            "string" => txplane_artifact::parameters::encode_string(value)?,
            kind if StructValueSchema::parse(kind).is_some() => {
                txplane_artifact::parameters::encode_struct_json(kind, value)?
            }
            "vector<u32>" => {
                if value.len() > VECTOR_U32_MAX_ELEMENTS * 16 + 2 {
                    return Err("vector input text too large".into());
                }
                let txplane_artifact::parameters::BoundedVector(values) =
                    serde_json::from_str(value)?;
                let len = vector_u32_encoded_len(values.len())
                    .map_err(|_| "vector element limit exceeded")?;
                let mut bytes = vec![0; len];
                encode_vector_u32(&values, &mut bytes).map_err(|_| "invalid vector payload")?;
                bytes
            }
            "bytes256" => {
                let bytes = parse_hex(value, "bytes256")?;
                if bytes.len() != 256 {
                    return Err("bytes256 requires exactly 256 bytes".into());
                }
                bytes
            }
            other => return Err(format!("unsupported BPA entry parameter type `{other}`").into()),
        };
        let length = payload
            .len()
            .checked_add(next.len())
            .ok_or("call parameter length overflow")?;
        if length > MAX_CALL_DATA_BYTES as usize {
            return Err("call parameter byte limit exceeded".into());
        }
        payload.extend(next);
    }
    Ok(payload)
}

fn parse_u32(value: &str) -> Result<u32, DynError> {
    let value = value.trim();
    let parsed = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16)
    } else {
        value.parse::<u32>()
    };
    parsed.map_err(|_| format!("invalid u32 parameter `{value}`").into())
}

fn parse_u64(value: &str, name: &str) -> Result<u64, DynError> {
    let value = value.trim();
    let parsed = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse::<u64>()
    };
    parsed.map_err(|_| format!("invalid {name} `{value}`").into())
}

fn parse_hex(value: &str, name: &str) -> Result<Vec<u8>, DynError> {
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if value.len() % 2 != 0 {
        return Err(format!("{name} hex must contain an even number of digits").into());
    }
    (0..value.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&value[index..index + 2], 16)
                .map_err(|_| format!("invalid {name} hex").into())
        })
        .collect()
}

fn print_receipt(
    kind: &str,
    receipt: &crate::abi::TransactionReceipt,
    package_id: Option<ArtifactId>,
) {
    let package_id = package_id
        .map(|id| id.to_string())
        .unwrap_or_else(|| "-".to_owned());
    let instruction_verification = if kind == "deploy" {
        if matches!(receipt.status, ReceiptStatus::Committed)
            && receipt.trace.iter().any(|entry| entry.contains("policy="))
        {
            "passed"
        } else {
            "failed"
        }
    } else {
        "-"
    };
    let (
        failure_kind,
        failure_code,
        failure_source_frame_id,
        failure_source_contract_handle,
        failure_message,
    ) = receipt
        .failure
        .as_ref()
        .map(|failure| {
            (
                format!("{:?}", failure.kind),
                failure.error_code.to_string(),
                failure.source_frame_id.to_string(),
                failure.source_contract_handle.to_string(),
                format_failure_message(&failure.message),
            )
        })
        .unwrap_or_else(|| {
            (
                "-".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
            )
        });
    println!(
        "{kind}: status={:?} tx={} package_id={} instruction_verification={} authority={:?} native_instructions={} gas={} hcalls={} kcalls={} copied_bytes={} cross_domain_calls={} peak_memory_bytes={} trace={:?} failure_kind={} failure_code={} failure_source_frame_id={} failure_source_contract_handle={} failure_message={:?} semantic_digest={}",
        receipt.status,
        receipt.transaction_id,
        package_id,
        instruction_verification,
        receipt.effect_authority,
        receipt.resource_usage.native_instructions,
        receipt.resource_usage.gas_consumed,
        receipt.resource_usage.hcalls,
        receipt.resource_usage.kcalls,
        receipt.resource_usage.copied_bytes,
        receipt.resource_usage.cross_domain_calls,
        receipt.resource_usage.peak_memory_bytes,
        receipt.trace,
        failure_kind,
        failure_code,
        failure_source_frame_id,
        failure_source_contract_handle,
        failure_message,
        hex_bytes(&receipt_semantic_digest(receipt))
    );
    for event in &receipt.events {
        if event
            .iter()
            .all(|byte| byte.is_ascii_graphic() || matches!(*byte, b' ' | b'\t' | b'\r' | b'\n'))
        {
            println!("{kind}: event_text={:?}", String::from_utf8_lossy(event));
        } else {
            println!("{kind}: event_hex=0x{}", hex_bytes(event));
        }
    }
    for (index, event) in receipt.event_materials.iter().enumerate() {
        println!(
            "{kind}: event_material={} source_frame_id={} emitter_contract_handle={} event_type={} topics_len={} payload_len={}",
            index,
            event.source_frame_id,
            event.emitter_contract_handle,
            event.event_type,
            event.topics.len(),
            event.payload.len(),
        );
    }
}

fn print_created_object_owners(
    kind: &str,
    runner: &TransactionRunner<VmRouter>,
    receipt: &crate::abi::TransactionReceipt,
) -> Result<(), DynError> {
    for object_id in &receipt.created_objects {
        let object = runner
            .object(*object_id)
            .ok_or_else(|| format!("created object {object_id} is absent after commit"))?;
        println!(
            "{kind}: created_object={} owner={} object_type_id={} version={}",
            object.id, object.owner, object.object_type_id, object.version,
        );
    }
    Ok(())
}

fn ensure_committed(kind: &str, receipt: &crate::abi::TransactionReceipt) -> Result<(), DynError> {
    if matches!(receipt.status, ReceiptStatus::Committed) {
        Ok(())
    } else {
        Err(format!("{kind} transaction was rejected: {:?}", receipt.status).into())
    }
}

fn ensure_rejected(kind: &str, receipt: &crate::abi::TransactionReceipt) -> Result<(), DynError> {
    if matches!(receipt.status, ReceiptStatus::Rejected(_)) {
        Ok(())
    } else {
        Err(format!("{kind} transaction unexpectedly committed").into())
    }
}

fn ensure_semantic_failure(
    kind: &str,
    receipt: &crate::abi::TransactionReceipt,
    expected_error_code: u32,
) -> Result<(), DynError> {
    match receipt.failure.as_ref() {
        Some(failure)
            if failure.kind == FailureKind::SemanticError
                && failure.error_code == expected_error_code =>
        {
            Ok(())
        }
        Some(failure) => Err(format!(
            "{kind} failure was {:?}/{}; expected SemanticError/{expected_error_code}",
            failure.kind, failure.error_code
        )
        .into()),
        None => Err(format!(
            "{kind} has no failure material; expected SemanticError/{expected_error_code}"
        )
        .into()),
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn format_failure_message(message: &[u8]) -> String {
    if message.is_empty() {
        return "-".to_owned();
    }
    match std::str::from_utf8(message) {
        Ok(text) if !text.is_empty() => text.to_owned(),
        _ => format!("0x{}", hex_bytes(message)),
    }
}

fn print_help() {
    println!(
        "usage: txplane-contract-runner --bpa PATH --module NAME --function NAME [options]\n\n\
         --kernel PATH          mini-kernel ELF (default: kernel/kernel.elf)\n\
         --param VALUE          u32 business argument; may be repeated\n\
         --payload-hex HEX      raw business payload (cannot combine with --param)\n\
         --object-bytes N       seed one read-only sender object (4 or 4096 bytes)\n\
         --contract-id ID       root artifact id (default: 100)\n\
         --resource-limit N     invoke/deploy limit (default: 5000000)\n\
         --caller ID            transaction caller (default: 42)\n\
         --repeat N             invoke N times in one host process (default: 1)\n\
         --coin-function-module PATH bind all ten Coin KCALLs to an independent FUNCTION\n\
         --basic-coin               register the basic Coin type directory (Core providers)\n\
         --native-coin-genesis FILE  initialize funded native TXCoin from JSON\n\
         --epoch-step N         apply epoch system transactions between invocations\n\
         --t6-sequence REQUEST OUTPUT  recorded trust-group sequence (separate mode; workload-measurement feature)\n\
         --evict-retired-backing evict retired backing before the next restore\n\
         --cache-acceptance-probe run failure, cold success, and warm success in one process\n\
         --cache-functional-probe check failure, one cold and one warm call without sampling\n\
         --function-module PATH activate one Function TXAR before invocation\n\
         --function-kcall-id ID stable KCALL ID bound to --function-module\n\
         --function-export-id ID module export ID (default: 0)\n\
         --function-activate-height N activation block (default: 2)\n\
         --probe-before-function-activation prove rejection before the same scheduled activation\n\
         --security-module PATH activate one Security TXAR before invocation\n\
         --security-hook EVENT    call-enter, kcall-request, or tx-effect-check\n\
         --security-kcall-id ID   target KCallID for kcall-request\n\
         --security-activate-height N activation block (default: 2)\n\
         --probe-before-security-activation prove allow-before/deny-after activation\n\
         --security-kernel-upgrade-probe keep one SECURITY TXAR active across Kernel V1 -> V2\n\
         --kernel-upgrade PATH schedule a compatible Kernel update\n\
         --kernel-activate-height N kernel activation block (default: 3)\n\
         --disable-candidate-background use the synchronous recovery barrier\n\
         --candidate-barrier-probe measure the barrier without historical replay\n\
         --governance-probe     execute the three real KernelGovernance entries\n\
         --governance-entry-selectable schedule SECURITY for entry selection only\n\
         --expect-rejected      require invocation rejection instead of commit\n\
         --expect-failure-code N require rejected SemanticError with this u32 code\n\
         --contract PATH        alias for --bpa\n\
         --entry NAME           alias for --function\n"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{
        ContractManifest, EntryAbiAccessPlan, PrelinkEntrySignature, PrelinkParamKind,
    };
    use txplane_artifact::{CallImportV1, ContractManifestV1, GroupImportV1};

    #[test]
    fn kcall_request_uses_the_per_kcall_security_table() {
        let (kcall, system) =
            security_bindings(SECURITY_EVENT_KCALL_REQUEST, Some(KCALL_RETURN), 0).unwrap();
        assert_eq!(
            kcall,
            [KCallSecurityBindingV1 {
                kcall_id: KCALL_RETURN,
                security_module_index: 0,
                module_config_index: 0,
            }]
        );
        assert!(system.is_empty());

        let (kcall, system) = security_bindings(SYSTEM_HOOK_CALL_ENTER_V1, None, 0).unwrap();
        assert!(kcall.is_empty());
        assert_eq!(system[0].event_kind, SYSTEM_HOOK_CALL_ENTER_V1);
        assert!(security_bindings(SECURITY_EVENT_KCALL_REQUEST, None, 0).is_err());
    }

    fn package(modules: Vec<bpa::VerifiedBpaModule>) -> bpa::VerifiedBpaPackage {
        bpa::VerifiedBpaPackage {
            format_version: 1,
            hash: [7; 32],
            dependencies: Vec::new(),
            modules,
        }
    }

    fn module(
        unit_index: u32,
        name: &str,
        domain_id: u32,
        dependencies: &[&str],
        group_targets: &[&str],
        call_targets: &[&str],
    ) -> bpa::VerifiedBpaModule {
        let manifest = ContractManifestV1 {
            schema: 1,
            member: name.to_owned(),
            member_index: unit_index,
            domain_id,
            dependencies: dependencies
                .iter()
                .map(|dependency| (*dependency).to_owned())
                .collect(),
            group_imports: group_targets
                .iter()
                .enumerate()
                .map(|(import_id, target)| GroupImportV1 {
                    abi_version: 1,
                    import_id: import_id as u32,
                    target_member: (*target).to_owned(),
                    group_export_id: 0,
                    parameters: Vec::new(),
                    returns: Vec::new(),
                })
                .collect(),
            call_imports: call_targets
                .iter()
                .enumerate()
                .map(|(import_id, target)| CallImportV1 {
                    import_id: import_id as u32,
                    target_contract: format!("self::{target}"),
                    target_entry_id: 0,
                    parameters: Vec::new(),
                    returns: Vec::new(),
                    object_slots: Vec::new(),
                })
                .collect(),
            ..ContractManifestV1::default()
        };
        bpa::VerifiedBpaModule {
            unit_index,
            name: name.to_owned(),
            content_hash: [unit_index as u8; 32],
            abi: Vec::new(),
            layout: vec![1],
            elf: Vec::new(),
            contract_manifest: manifest,
            runtime_data_offset: 0,
            entry_offsets: BTreeMap::new(),
            group_exports: Vec::new(),
        }
    }

    fn ids(entries: &[(&str, ArtifactId)]) -> BTreeMap<String, ArtifactId> {
        entries
            .iter()
            .map(|(name, id)| ((*name).to_owned(), *id))
            .collect()
    }

    #[test]
    fn workload_genesis_freezes_matching_layouts_and_bounded_capacities() {
        use txplane_abi::suite::stable_v1::execution_profile::ObjectTypeRuntimeEntryV1;
        // Include non-power-of-two capacities: the experiment grid is not a resource whitelist.
        for capacity in [4096, 12288, 16384, 65536, 69632, 262144, 1048576] {
            let runner = build_runner_with_type_capacity(
                &crate::runtime_bootstrap::configuration_identity_test_elf(),
                DEFAULT_RESOURCE_LIMIT,
                CALLER,
                true,
                None,
                false,
                &[],
                false,
                "reference-with-step",
                "full",
                None,
                capacity,
                DEFAULT_MAX_EFFECT_MATERIAL_BYTES,
                |_| Ok(()),
            )
            .unwrap();
            let directory = runner
                .object(BootstrapIds::STANDALONE.object_type_directory)
                .unwrap();
            let rows = directory
                .data
                .chunks_exact(ObjectTypeRuntimeEntryV1::BYTE_LEN)
                .map(|bytes| ObjectTypeRuntimeEntryV1::from_le_bytes(bytes).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(
                rows.iter()
                    .map(|row| row.object_type_id)
                    .collect::<Vec<_>>(),
                [1, 7]
            );
            assert_eq!(
                (rows[0].object_layout_ref, rows[0].capacity_length),
                (1, 4096)
            );
            assert_eq!(
                (rows[1].object_layout_ref, rows[1].max_logical_length),
                (9, capacity)
            );
            assert_eq!(rows[1].execution_capacity_for(capacity), Some(capacity));
            assert_eq!(rows[1].execution_capacity_for(capacity + 1), None);
            assert!(
                rows.iter()
                    .all(|row| row.transfer_flags == 0 && row.owner_access_rights == 3)
            );
        }
        for capacity in [0, 4097, u32::MAX] {
            assert!(workload_type_rules(&[1, 7], capacity).is_err());
        }
        let reserve = txplane_abi::suite::stable_v1::layout::object_arena_reserve(
            &txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1,
        );
        assert!(workload_type_rules(&[1, 7], reserve + 4096).is_err());
        let runner = build_runner(
            &crate::runtime_bootstrap::configuration_identity_test_elf(),
            DEFAULT_RESOURCE_LIMIT,
            CALLER,
            true,
            Some(DEFAULT_CONTRACT_ID),
            false,
        )
        .unwrap();
        let directory = runner
            .object(BootstrapIds::STANDALONE.object_type_directory)
            .unwrap();
        let rows = directory
            .data
            .chunks_exact(ObjectTypeRuntimeEntryV1::BYTE_LEN)
            .map(|bytes| ObjectTypeRuntimeEntryV1::from_le_bytes(bytes).unwrap())
            .collect::<Vec<_>>();
        for object_id in [
            BootstrapIds::STANDALONE.config_root,
            GOVERNANCE_CAPABILITY_OBJECT_ID,
        ] {
            let object = runner.object(object_id).unwrap();
            let row = rows
                .iter()
                .find(|row| row.object_type_id == object.object_type_id)
                .unwrap();
            assert_eq!(row.object_layout_ref, object.object_type_id);
            assert!(
                row.execution_capacity_for(object.data.len() as u32)
                    .is_some()
            );
        }
        assert_eq!(
            rows[2].execution_capacity_for(512 * 1024),
            Some(1024 * 1024)
        );
        assert_eq!(rows[2].execution_capacity_for(1024 * 1024 + 1), None);
    }

    #[test]
    fn governance_genesis_freezes_artifact_and_config_layouts() {
        use crate::chain::ledger::KERNEL_CONFIG_OBJECT_TYPE_ID;
        use txplane_abi::suite::stable_v1::execution_profile::ObjectTypeRuntimeEntryV1;
        let runner = build_runner(
            &crate::runtime_bootstrap::configuration_identity_test_elf(),
            DEFAULT_RESOURCE_LIMIT,
            CALLER,
            true,
            Some(100),
            false,
        )
        .unwrap();
        let directory = runner
            .object(BootstrapIds::STANDALONE.object_type_directory)
            .unwrap();
        let rows = directory
            .data
            .chunks_exact(ObjectTypeRuntimeEntryV1::BYTE_LEN)
            .map(|bytes| ObjectTypeRuntimeEntryV1::from_le_bytes(bytes).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            rows.iter().map(|r| r.object_type_id).collect::<Vec<_>>(),
            [
                OBJECT_TYPE_ID,
                KERNEL_CONFIG_OBJECT_TYPE_ID,
                GOVERNANCE_ARTIFACT_OBJECT_TYPE_ID
            ]
        );
        assert_eq!(rows[0].object_layout_ref, OBJECT_LAYOUT_REF);
        assert_eq!(
            rows[1].object_layout_ref,
            KERNEL_CONFIG_OBJECT_TYPE_ID
        );
        assert_eq!(
            rows[2].object_layout_ref,
            GOVERNANCE_ARTIFACT_OBJECT_TYPE_ID
        );
        assert_eq!(
            rows[2].execution_capacity_for(GOVERNANCE_ARTIFACT_CAPACITY),
            Some(GOVERNANCE_ARTIFACT_CAPACITY)
        );
        assert_eq!(
            rows[2].execution_capacity_for(GOVERNANCE_ARTIFACT_CAPACITY + 1),
            None
        );
        for id in [
            GOVERNANCE_CAPABILITY_OBJECT_ID,
            GOVERNANCE_FAKE_CAPABILITY_OBJECT_ID,
            BootstrapIds::STANDALONE.config_root,
        ] {
            let object = runner.object(id).unwrap();
            let row = rows
                .iter()
                .find(|row| row.object_type_id == object.object_type_id)
                .unwrap();
            assert!(
                row.execution_capacity_for(object.data.len() as u32)
                    .is_some()
            );
        }
    }

    #[test]
    fn closure_only_loads_reachable_same_domain_members() {
        let package = package(vec![
            module(0, "caller", 7, &[], &["callee"], &[]),
            module(1, "callee", 7, &[], &[], &[]),
            module(2, "isolated", 7, &[], &[], &[]),
        ]);
        let ids = ids(&[("caller", 100), ("callee", 101), ("isolated", 102)]);

        assert_eq!(
            contract_closure(&package, &ids, "caller").unwrap(),
            vec![101]
        );
    }

    #[test]
    fn semantic_digest_binds_results_and_effect_kinds_not_cache_timing() {
        let mut receipt = crate::abi::TransactionReceipt {
            transaction_id: 1,
            status: ReceiptStatus::Committed,
            effect_authority: crate::abi::EffectAuthority::TxPlaneGuestSealed,
            changed_objects: vec![],
            created_objects: vec![],
            deleted_objects: vec![],
            events: vec![],
            event_materials: vec![],
            failure: None,
            fee_settlement: None,
            resource_usage: Default::default(),
            trace: vec!["txplane-suite4-result-v1;returned=01000000".into()],
        };
        let first = receipt_semantic_digest(&receipt);
        receipt.transaction_id = 2;
        receipt
            .trace
            .push("txplane-suite4-cache-v1;cache_hits=1".into());
        assert_eq!(receipt_semantic_digest(&receipt), first);
        receipt.trace[0] = "txplane-suite4-result-v1;returned=02000000".into();
        assert_ne!(receipt_semantic_digest(&receipt), first);
        receipt.changed_objects.push(9);
        let update = receipt_semantic_digest(&receipt);
        receipt.changed_objects.clear();
        receipt.deleted_objects.push(9);
        assert_ne!(receipt_semantic_digest(&receipt), update);
    }

    #[test]
    fn closure_recursively_follows_group_and_external_calls() {
        let package = package(vec![
            module(0, "caller", 7, &[], &["worker"], &[]),
            module(1, "worker", 7, &[], &[], &["remote"]),
            module(2, "remote", 8, &["helper"], &[], &[]),
            module(3, "helper", 9, &[], &[], &[]),
        ]);
        let ids = ids(&[
            ("caller", 100),
            ("worker", 101),
            ("remote", 102),
            ("helper", 103),
        ]);

        assert_eq!(
            contract_closure(&package, &ids, "caller").unwrap(),
            vec![101, 102, 103]
        );
    }

    #[test]
    fn closure_rejects_missing_declared_target() {
        let package = package(vec![module(0, "caller", 7, &[], &["missing"], &[])]);
        let ids = ids(&[("caller", 100)]);

        let error = contract_closure(&package, &ids, "caller")
            .unwrap_err()
            .to_string();
        assert!(error.contains("dependency `missing` is missing"), "{error}");
    }

    #[test]
    fn deployed_entry_lookup_uses_the_selected_non_root_member() {
        let mut runner = build_runner(
            &crate::runtime_bootstrap::configuration_identity_test_elf(),
            DEFAULT_RESOURCE_LIMIT,
            CALLER,
            true,
            None,
            false,
        )
        .unwrap();
        for artifact_id in [100, 200] {
            runner
                .register_artifact(Artifact::new(
                    artifact_id,
                    ArtifactKind::UserContract,
                    ArtifactFormat::FakeBytesV1,
                    vec![artifact_id as u8],
                ))
                .unwrap();
        }
        runner
            .register_contract_manifest(ContractManifest {
                contract_artifact_id: 100,
                ..ContractManifest::default()
            })
            .unwrap();
        runner
            .register_contract_manifest(ContractManifest {
                contract_artifact_id: 200,
                prelink_entry_signatures: vec![PrelinkEntrySignature {
                    module: "worker".to_owned(),
                    function: "run".to_owned(),
                    entry_id: 0,
                    external_entry_offset: 0,
                    visibility: Default::default(),
                    caller_contract_artifact_ids: Vec::new(),
                    security_bindings: Vec::new(),
                    params: vec![PrelinkParamKind::U32],
                    returns: Vec::new(),
                    access_plan: EntryAbiAccessPlan::default(),
                }],
                ..ContractManifest::default()
            })
            .unwrap();

        ensure_deployed_selected_entry(&runner, 200, "worker", "run").unwrap();
        let error = ensure_deployed_selected_entry(&runner, 100, "worker", "run")
            .unwrap_err()
            .to_string();
        assert!(error.contains("has no worker::run entry"), "{error}");
    }
}

pub mod parallel;
