//! Continuous real Stable ABI V1 Fib/cross-domain traffic. Gas versions and deployments accumulate.
//! Scripted fake-kernel traffic is retired; no fallback is permitted.

use std::{
    error::Error,
    fmt::Write as _,
    io::Write as _,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use txplane_chain::{
    ChainError, ErrorCode, RunnerConfig, TransactionRunner,
    abi::{
        AccessMode, ArgumentLayout, ArtifactFormat, ArtifactId, EffectAuthority, EntryAbi,
        ExecutionProfile, ExecutionTarget, FeeTerms, ObjectType, ReceiptStatus, TransactionReceipt,
        VmKind,
    },
    chain::ledger::{GasObject, LedgerObject},
    sdk::TransactionBuilder,
    runtime_bootstrap::{BootstrapIds, install_kernel_domain, kernel_release_artifact},
    vm::{TxPlaneRv32Factory, VmRouter},
};

use riscv32_vm::core::MemoryBackendKind;
#[cfg(feature = "host-mmu-diagnostics")]
use riscv32_vm::core::host_mmu::diagnostics;
#[cfg(feature = "mmu-flow-profile")]
use riscv32_vm::core::mmu_flow_profile::{self, CostOperation, CostStage, Counter, Snapshot};
#[cfg(feature = "mmu-flow-profile")]
use serde_json::json;
use sha2::{Digest, Sha256};

use txplane_chain::encode_prelink_call_arguments;

const PROFILE_ID: u64 = 1;
const KERNEL_ID: u64 = 1;
const FIRST_CONTRACT_ID: ArtifactId = 200;
const GAS_OBJECT_ID: u64 = 90;
const FIRST_OBJECT_ID: u64 = 1000;
const OBJECT_TYPE_ID: u32 = 7;
const FEE_TERMS_ID: u32 = 1;
const CALLER: u64 = 42;

const DEFAULT_RESOURCE_LIMIT: u64 = 50_000_000;

/// Large enough that a long run cannot drain it and start failing on balance.
const GAS_OBJECT_BALANCE: u64 = u64::MAX;
const RISCV32_KERNEL_ENV: &str = "TXPLANE_RISCV32_KERNEL";
const FIB_BPA_ENV: &str = "TXPLANE_FIB_BPA";
const CALL_ROUTER_BPA_ENV: &str = "TXPLANE_CALL_ROUTER_BPA";
const REENTRY_BPA_ENV: &str = "TXPLANE_REENTRY_BPA";
const LOOP_MIX_BPA_ENV: &str = "TXPLANE_LOOP_MIX_BPA";
const OBJECT_EFFECTS_BPA_ENV: &str = "TXPLANE_OBJECT_EFFECTS_BPA";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GuestMode {
    Fib,
    CrossDomain,
    Reentry,
    LoopMix,
    ObjectEffects,
    ObjectBulk,
}

impl GuestMode {
    fn parse(value: &str) -> Result<Self, Box<dyn Error>> {
        match value {
            "fixture" => Err(
                "scripted fixture guest is retired; use --guest fib with rebuilt Stable artifacts"
                    .into(),
            ),
            "fib" => Ok(Self::Fib),
            "cross-domain" => Ok(Self::CrossDomain),
            "reentry" => Ok(Self::Reentry),
            "loop-mix" => Ok(Self::LoopMix),
            "object-effects" => Ok(Self::ObjectEffects),
            "object-bulk" => Ok(Self::ObjectBulk),
            _ => Err(format!(
                "unknown guest mode {value}; expected fib, cross-domain, reentry, loop-mix, object-effects or object-bulk"
            )
            .into()),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Fib => "fib(real RV32 mini-kernel)",
            Self::CrossDomain => "cross-domain(real RV32 call-router)",
            Self::Reentry => "reentry(real RV32 A-B-A)",
            Self::LoopMix => "loop-mix(real RV32 arithmetic/branch)",
            Self::ObjectEffects => "object-effects(real RV32 create/write)",
            Self::ObjectBulk => "object-bulk(real RV32 cross-page read/write)",
        }
    }

    const fn retires_guest_instructions(self) -> bool {
        matches!(
            self,
            Self::Fib
                | Self::CrossDomain
                | Self::Reentry
                | Self::LoopMix
                | Self::ObjectEffects
                | Self::ObjectBulk
        )
    }

    const fn package_member(self) -> Option<&'static str> {
        match self {
            Self::Fib => None,
            Self::CrossDomain => Some("call_router"),
            Self::Reentry => Some("reentry_a"),
            Self::LoopMix => Some("loop_mix"),
            Self::ObjectEffects | Self::ObjectBulk => Some("object_effect_probe"),
        }
    }

    fn call_arguments(self) -> Vec<u8> {
        match self {
            Self::Fib => {
                encode_prelink_call_arguments("fib", "fib_boot_with_params", &10u32.to_le_bytes())
            }
            Self::CrossDomain => {
                encode_prelink_call_arguments("call_router", "call_add_one", &7u32.to_le_bytes())
            }
            Self::Reentry => {
                encode_prelink_call_arguments("reentry_a", "start", &1u32.to_le_bytes())
            }
            Self::LoopMix => {
                encode_prelink_call_arguments("loop_mix", "run", &100_000u32.to_le_bytes())
            }
            Self::ObjectEffects => {
                let mut arguments = 7u32.to_le_bytes().to_vec();
                arguments.extend_from_slice(&19u32.to_le_bytes());
                encode_prelink_call_arguments("object_effect_probe", "update_object", &arguments)
            }
            Self::ObjectBulk => encode_prelink_call_arguments(
                "object_effect_probe",
                "bulk_update",
                &4u32.to_le_bytes(),
            ),
        }
    }
}

struct Options {
    memory_backend: MemoryBackendKind,
    guest: GuestMode,
    count: u64,
    rate: f64,
    redeploy_every: u64,
    resource_limit: u64,
    imports: u32,
    object_bytes: usize,
    samples: Option<PathBuf>,
    #[cfg(feature = "mmu-flow-profile")]
    flow_profile: Option<PathBuf>,
    semantic_samples: Option<PathBuf>,
    security_txar: Option<PathBuf>,
    security_hook: u32,
    quiet: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            memory_backend: MemoryBackendKind::default(),
            guest: GuestMode::Fib,
            count: 100,
            rate: 0.0,
            redeploy_every: 0,
            resource_limit: DEFAULT_RESOURCE_LIMIT,
            imports: 1,
            object_bytes: 256,
            samples: None,
            #[cfg(feature = "mmu-flow-profile")]
            flow_profile: None,
            semantic_samples: None,
            security_txar: None,
            security_hook: 4,
            quiet: false,
        }
    }
}

struct Record {
    sequence: u64,
    kind: &'static str,
    transaction_id: u64,
    contract_id: ArtifactId,
    status: String,
    latency: Duration,
    receipt: TransactionReceipt,
    #[cfg(feature = "mmu-flow-profile")]
    flow_profile: Snapshot,
    semantic_digest: Option<[u8; 32]>,
    #[cfg(feature = "vm-execution-timing")]
    execution_windows: Vec<txplane_chain::execution_timing::ExecutionWindow>,
}

impl Record {
    fn fee_amount(&self) -> u64 {
        self.receipt
            .fee_settlement
            .as_ref()
            .map_or(0, |fee| fee.fee_amount)
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("txplane-ledger-loadgen: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let Some(mode @ ("--t6-sequence" | "--workload-sequence")) = args.first().map(String::as_str)
    {
        #[cfg(feature = "riscv32-vm")]
        return txplane_chain::workloads::run_sequence(mode, &args[1..]);
        #[cfg(not(feature = "riscv32-vm"))]
        return Err(format!("{mode} requires --features riscv32-vm").into());
    }
    let options = parse_options()?;
    println!(
        "TXPLANE_MEMORY_BACKEND_BUILD policy={} configured={}",
        MemoryBackendKind::compiled_policy(),
        options.memory_backend,
    );
    let kernel = read_riscv32_kernel()?;
    let code = contract_code(options.guest)?;
    let package = if options.guest.package_member().is_some() {
        Some(txplane_chain::bpa::read_verified_package(&code)?)
    } else {
        None
    };
    let select_contract = |root| -> Result<ArtifactId, Box<dyn Error>> {
        match (&package, options.guest.package_member()) {
            (Some(package), Some(member)) => txplane_chain::bpa_artifact_ids(package, root)?
                .get(member)
                .copied()
                .ok_or_else(|| format!("BPA has no {member} member").into()),
            (None, None) => Ok(root),
            _ => Err("guest package selection mismatch".into()),
        }
    };

    let mut runner = build_runner(&options, &kernel)?;
    eprintln!("TXPLANE_LOADGEN_KERNEL sha256={:x}", Sha256::digest(&kernel));
    drop(kernel);
    let mut records = Vec::new();
    let mut next_transaction_id = 1_u64;
    let mut contract_id = FIRST_CONTRACT_ID;
    let mut invocation_contract_id = select_contract(contract_id)?;
    let mut sequence = 0_u64;

    if !options.quiet {
        println!(
            "backend=txplane-rv32 guest={} contract_bytes={} count={} rate={} redeploy_every={}",
            options.guest.label(),
            code.len(),
            options.count,
            if options.rate > 0.0 {
                format!("{}/s", options.rate)
            } else {
                "unbounded".to_owned()
            },
            options.redeploy_every,
        );
        println!(
            "ledger genesis_objects={} object_bytes={} limit={}",
            options.imports, options.object_bytes, options.resource_limit,
        );
    }

    let interval = (options.rate > 0.0).then(|| Duration::from_secs_f64(1.0 / options.rate));
    let started = Instant::now();
    let mut next_slot = started;

    sequence += 1;
    records.push(deploy(
        &mut runner,
        sequence,
        &mut next_transaction_id,
        contract_id,
        &code,
        &options,
    )?);

    for invocation in 1..=options.count {
        if let Some(interval) = interval {
            next_slot += interval;
            let now = Instant::now();
            if next_slot > now {
                thread::sleep(next_slot - now);
            }
        }

        if options.redeploy_every > 0 && invocation.is_multiple_of(options.redeploy_every) {
            contract_id += 1;
            invocation_contract_id = select_contract(contract_id)?;
            sequence += 1;
            records.push(deploy(
                &mut runner,
                sequence,
                &mut next_transaction_id,
                contract_id,
                &code,
                &options,
            )?);
        }

        sequence += 1;
        records.push(invoke(
            &mut runner,
            sequence,
            &mut next_transaction_id,
            invocation_contract_id,
            &options,
        )?);

        if !options.quiet && invocation.is_multiple_of(progress_step(options.count)) {
            println!(
                "  {invocation}/{} committed={}",
                options.count,
                records
                    .iter()
                    .filter(|record| record.status == "committed")
                    .count()
            );
        }
    }

    let elapsed = started.elapsed();
    if matches!(
        options.guest,
        GuestMode::ObjectEffects | GuestMode::ObjectBulk
    ) {
        // Check committed objects outside the timing window. Ledger effects must be verified independently of
        // stdout.
        let expected = if options.guest == GuestMode::ObjectBulk {
            (0..8192u32)
                .map(|index| ((index * 17) ^ 87) as u8)
                .collect::<Vec<_>>()
        } else {
            19u32.to_le_bytes().to_vec()
        };
        let mut checked = 0;
        for record in records
            .iter()
            .filter(|record| record.kind == "invoke" && record.status == "committed")
        {
            if options.guest == GuestMode::ObjectBulk {
                if record.receipt.created_objects.len() != 2
                    || record.receipt.created_objects[0] == record.receipt.created_objects[1]
                {
                    return Err("object-bulk: expected two distinct page objects".into());
                }
                for (index, id) in record.receipt.created_objects.iter().enumerate() {
                    validate_object_payload(
                        std::slice::from_ref(id),
                        &record.receipt.deleted_objects,
                        runner.object(*id),
                        &expected[index * 4096..(index + 1) * 4096],
                    )?;
                }
            } else {
                validate_object_payload(
                    &record.receipt.created_objects,
                    &record.receipt.deleted_objects,
                    record
                        .receipt
                        .created_objects
                        .first()
                        .and_then(|id| runner.object(*id)),
                    &expected,
                )?;
            }
            checked += 1;
        }
        if options.guest == GuestMode::ObjectBulk {
            println!("object_bulk_checked={checked} objects_per_call=2 bytes=8192 rounds=4");
        } else if checked > 0 {
            println!("object_effects_checked={checked} final_value=19");
        } else {
            println!("object_effects_checked={checked} expected_final_value=19");
        }
    }
    report(&records, elapsed, &runner, &options);
    if let Some(path) = &options.semantic_samples {
        let mut output = std::fs::File::create(path)?;
        writeln!(
            output,
            "sequence,kind,transaction_id,contract_id,semantic_sha256"
        )?;
        for record in &records {
            let digest = record
                .semantic_digest
                .ok_or("missing diagnostic semantic digest")?;
            let digest = digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            writeln!(
                output,
                "{},{},{},{},{}",
                record.sequence, record.kind, record.transaction_id, record.contract_id, digest
            )?;
        }
    }
    if let Some(path) = &options.samples {
        write_samples(path, &records)?;
        println!("samples written to {}", path.display());
    }
    #[cfg(feature = "mmu-flow-profile")]
    if let Some(path) = &options.flow_profile {
        write_flow_profile(path, &records, &options)?;
        println!("MMU_FLOW_PROFILE status=PASS path={}", path.display());
    }

    let rejected = records
        .iter()
        .filter(|record| record.status != "committed")
        .count();
    if rejected > 0 {
        return Err(format!("{rejected} transactions were not committed").into());
    }
    let native_instructions: u64 = records
        .iter()
        .map(|record| record.receipt.resource_usage.native_instructions)
        .sum();
    // VmRouter has exactly one registered TxPlaneRv32 backend in this process,
    // so a successful run cannot have taken a fallback route.
    println!(
        "TXPLANE_LOADGEN_RESULT status=PASS backend=TxPlaneRv32 \
         configured_backend_count=1 fallback_count=0 source=single_backend_router \
         transactions={} committed={} native_instructions={native_instructions} memory_backend={}",
        records.len(),
        records.len(),
        options.memory_backend,
    );
    #[cfg(feature = "host-mmu-diagnostics")]
    if options.memory_backend == MemoryBackendKind::HostMmu {
        // P0 diagnostics are emitted once, after correctness evidence.  The
        // diagnostic feature is a different build and is not a TPS result.
        println!(
            "TXPLANE_HOST_MMU_P0 status=PASS {}",
            diagnostics::snapshot().as_machine_fields()
        );
    }
    Ok(())
}

fn build_runner(options: &Options, kernel: &[u8]) -> Result<TransactionRunner<VmRouter>, ChainError> {
    let router = VmRouter::new().with_backend(
        VmKind::TxPlaneRv32,
        TxPlaneRv32Factory::new_with_memory_backend(options.memory_backend)?,
    );
    let mut runner = TransactionRunner::new(
        router,
        RunnerConfig {
            max_resource_limit: options.resource_limit,
            // A fixed, non-zero environment: the guest must observe recorded
            // chain context, and a constant keeps runs comparable.
            block_height: 1,
            epoch: 1,
            timestamp: 1,
        },
    )?;

    runner.register_object_type(ObjectType {
        id: OBJECT_TYPE_ID,
        layout_ref: 9,
        max_logical_length: u32::MAX,
        transfer_policy: Default::default(),
    })?;
    runner.register_fee_terms(FeeTerms {
        id: FEE_TERMS_ID,
        gas_price: 1,
        fee_asset: 1,
    })?;
    runner.put_gas_object(GasObject {
        id: GAS_OBJECT_ID,
        version: 0,
        owner: CALLER,
        balance: GAS_OBJECT_BALANCE,
        object_type_id: OBJECT_TYPE_ID,
    })?;
    let genesis_object_count = options.imports.max(required_fib_bound_objects(options)?);
    for index in 0..genesis_object_count {
        runner.put_genesis_object(LedgerObject {
            id: object_id(index),
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(CALLER),
            object_type_id: OBJECT_TYPE_ID,
            data: vec![0xA5; options.object_bytes],
        })?;
    }

    runner.register_artifact(kernel_release_artifact(KERNEL_ID, kernel)?)?;
    runner.register_profile(ExecutionProfile {
        id: PROFILE_ID,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(KERNEL_ID),
        ..ExecutionProfile::default()
    })?;
    runner.activate_profile(PROFILE_ID)?;
    {
        install_kernel_domain(
            &mut runner,
            kernel,
            CALLER,
            OBJECT_TYPE_ID,
            BootstrapIds::STANDALONE,
        )?;
    }
    if let Some(path) = &options.security_txar {
        install_measurement_security(&mut runner, path, options.security_hook)?;
    }
    Ok(runner)
}

// Install measurement modules through registration, governance and activation. The host neither executes nor
// simulates their decisions.
fn install_measurement_security(
    runner: &mut TransactionRunner<VmRouter>,
    path: &std::path::Path,
    hook: u32,
) -> Result<(), ChainError> {
    use std::io::Read;
    use txplane_abi::suite::stable_v1::{artifact::ModuleRefV1, kernel_config};
    use txplane_chain::{
        abi::{Artifact, ArtifactKind},
        chain::ledger::{GovernanceCapability, SecurityModuleRegistration},
        runtime_bootstrap::GOVERNANCE_CAPABILITY_ID,
    };
    let invalid = |message: String| ChainError::new(ErrorCode::InvalidAbi, message);
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| invalid(format!("failed to read SECURITY artifact: {e}")))?
        .take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| invalid(format!("failed to read SECURITY artifact: {e}")))?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(invalid("SECURITY artifact exceeds 16 MiB".into()));
    }
    let (manifest, errors, _) = txplane_kernel_module::decode_suite4_security_artifact(&bytes)
        .map_err(|e| invalid(format!("invalid SECURITY TXAR: {e:?}")))?;
    let (event_kind, hook_name) = match hook {
        1 => (kernel_config::SYSTEM_HOOK_CALL_ENTER_V1, "CALL_ENTER"),
        4 => (
            kernel_config::SYSTEM_HOOK_TX_EFFECT_CHECK_V1,
            "TX_EFFECT_CHECK",
        ),
        _ => return Err(invalid("unsupported measurement hook".into())),
    };
    if manifest.security_hook_mask & hook == 0 {
        return Err(invalid(format!("measurement module does not declare {hook_name}")));
    }
    let id = u64::from(manifest.module_id);
    let digest = Sha256::digest(&bytes)
        .iter()
        .map(|v| format!("{v:02x}"))
        .collect::<String>();
    let artifact = Artifact::new(
        id,
        ArtifactKind::SecurityModule,
        ArtifactFormat::TxPlaneArtifactV1,
        bytes,
    );
    let version = artifact.as_artifact_ref().artifact_version;
    runner.register_artifact(artifact)?;
    runner.schedule_security_module(
        None,
        GovernanceCapability {
            id: GOVERNANCE_CAPABILITY_ID,
        },
        2,
        SecurityModuleRegistration {
            module_ref: ModuleRefV1::new(id, version),
            contract_selectable: false,
            kcall_security_bindings: vec![],
            system_hook_bindings: vec![kernel_config::SystemHookBindingV1 {
                event_kind,
                security_module_index: 0,
                module_config_index: 0,
            }],
            error_codes: errors
                .into_iter()
                .map(|error_code| kernel_config::ActivatedErrorCodeV1 {
                    error_code,
                    error_class: 1,
                    message_ref: 0,
                })
                .collect(),
        },
    )?;
    runner.set_block_height(2)?;
    println!("security_measurement_module={id} sha256={digest} hook={hook_name}");
    Ok(())
}

const fn object_id(index: u32) -> u64 {
    FIRST_OBJECT_ID + index as u64
}

fn required_fib_bound_objects(options: &Options) -> Result<u32, ChainError> {
    let deployments = if options.redeploy_every > 0 {
        1 + options.count / options.redeploy_every
    } else {
        1
    };
    u32::try_from(deployments).map_err(|_| {
        ChainError::new(
            ErrorCode::InvalidTransaction,
            "fib redeploy count exceeds supported bound object range",
        )
    })
}

fn fib_bound_object_id(contract_id: ArtifactId) -> Result<u64, ChainError> {
    let index = contract_id
        .checked_sub(FIRST_CONTRACT_ID)
        .and_then(|index| u32::try_from(index).ok())
        .ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidTransaction,
                "fib contract id is outside the bound object range",
            )
        })?;
    Ok(object_id(index))
}

fn read_source_build(relative_path: &str) -> Result<Vec<u8>, ChainError> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(relative_path);
    std::fs::read(&path).map_err(|error| {
        ChainError::new(
            ErrorCode::ArtifactNotFound,
            format!("read {}: {error}", path.display()),
        )
    })
}

fn read_riscv32_kernel() -> Result<Vec<u8>, ChainError> {
    let path = std::env::var_os(RISCV32_KERNEL_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            ChainError::new(
                ErrorCode::ArtifactNotFound,
                format!("build the Kernel with `make -C kernel all check-layout` and set {RISCV32_KERNEL_ENV} to the resulting ELF"),
            )
        })?;
    std::fs::read(&path).map_err(|error| {
        ChainError::new(
            ErrorCode::ArtifactNotFound,
            format!("read {RISCV32_KERNEL_ENV} {}: {error}", path.display()),
        )
    })
}

fn contract_code(mode: GuestMode) -> Result<Vec<u8>, ChainError> {
    match mode {
        GuestMode::Fib => fib_contract_code(std::env::var(FIB_BPA_ENV)),
        GuestMode::CrossDomain => cross_domain_contract_code(std::env::var(CALL_ROUTER_BPA_ENV)),
        GuestMode::Reentry => {
            explicit_contract_code(REENTRY_BPA_ENV, std::env::var(REENTRY_BPA_ENV))
        }
        GuestMode::LoopMix => {
            explicit_contract_code(LOOP_MIX_BPA_ENV, std::env::var(LOOP_MIX_BPA_ENV))
        }
        GuestMode::ObjectEffects | GuestMode::ObjectBulk => explicit_contract_code(
            OBJECT_EFFECTS_BPA_ENV,
            std::env::var(OBJECT_EFFECTS_BPA_ENV),
        ),
    }
}

fn cross_domain_contract_code(
    configured_path: Result<String, std::env::VarError>,
) -> Result<Vec<u8>, ChainError> {
    explicit_contract_code(CALL_ROUTER_BPA_ENV, configured_path)
}

fn explicit_contract_code(
    variable: &str,
    configured_path: Result<String, std::env::VarError>,
) -> Result<Vec<u8>, ChainError> {
    let path = configured_path.map_err(|error| {
        ChainError::new(
            ErrorCode::ArtifactNotFound,
            format!("{variable} must explicitly name the real guest BPA: {error}"),
        )
    })?;
    std::fs::read(&path).map_err(|error| {
        ChainError::new(
            ErrorCode::ArtifactNotFound,
            format!("read {variable} {path}: {error}"),
        )
    })
}

fn fib_contract_code(
    configured_path: Result<String, std::env::VarError>,
) -> Result<Vec<u8>, ChainError> {
    match configured_path {
        Ok(path) => {
            let path = PathBuf::from(path);
            std::fs::read(&path).map_err(|error| {
                ChainError::new(
                    ErrorCode::ArtifactNotFound,
                    format!("read {FIB_BPA_ENV} {}: {error}", path.display()),
                )
            })
        }
        Err(std::env::VarError::NotPresent) => read_source_build("contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa"),
        Err(std::env::VarError::NotUnicode(_)) => Err(ChainError::new(
            ErrorCode::ArtifactNotFound,
            format!("{FIB_BPA_ENV} must contain a valid UTF-8 path"),
        )),
    }
}

fn deploy(
    runner: &mut TransactionRunner<VmRouter>,
    sequence: u64,
    next_transaction_id: &mut u64,
    contract_id: ArtifactId,
    code: &[u8],
    options: &Options,
) -> Result<Record, Box<dyn Error>> {
    let transaction_id = *next_transaction_id;
    *next_transaction_id += 1;

    // A deploy publishes code without reaching a VM, so it needs no gas payment
    // even though the active profile is TxPlaneRv32.
    let entry_abi = match options.guest {
        GuestMode::Fib
        | GuestMode::CrossDomain
        | GuestMode::Reentry
        | GuestMode::LoopMix
        | GuestMode::ObjectEffects
        | GuestMode::ObjectBulk => EntryAbi::prelink_dynamic(
            String::new(),
            String::new(),
            String::new(),
            ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 256,
            },
        ),
    };
    let mut builder = TransactionBuilder::deploy(
        transaction_id,
        contract_id,
        ArtifactFormat::RiscvElf32Le,
        code.to_vec(),
        entry_abi,
    )
    .caller(CALLER)
    .resource_limit(options.resource_limit);
    builder = builder.bound_object(
        fib_bound_object_id(contract_id)?,
        OBJECT_TYPE_ID,
        AccessMode::Write,
    );
    let bytes = builder.encode()?;

    execute(
        runner,
        sequence,
        "deploy",
        transaction_id,
        contract_id,
        &bytes,
        options.semantic_samples.is_some(),
    )
}

fn invoke(
    runner: &mut TransactionRunner<VmRouter>,
    sequence: u64,
    next_transaction_id: &mut u64,
    contract_id: ArtifactId,
    options: &Options,
) -> Result<Record, Box<dyn Error>> {
    let transaction_id = *next_transaction_id;
    *next_transaction_id += 1;

    // Settling a fee re-versions the gas object, so the expected version has to
    // be read back rather than assumed. Getting this wrong is the most likely
    // way a long run starts rejecting halfway through.
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .map_or(0, |object| object.version);

    let mut builder = TransactionBuilder::new(transaction_id, contract_id)
        .caller(CALLER)
        .resource_limit(options.resource_limit)
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version);
    builder = builder.arguments(options.guest.call_arguments());
    if options.guest.package_member().is_some() {
        for dependency in runner.contract_dependency_ids(contract_id)? {
            builder = builder.contract_dependency(dependency);
        }
    }

    let bytes = builder.encode()?;
    execute(
        runner,
        sequence,
        "invoke",
        transaction_id,
        contract_id,
        &bytes,
        options.semantic_samples.is_some(),
    )
}

fn execute(
    runner: &mut TransactionRunner<VmRouter>,
    sequence: u64,
    kind: &'static str,
    transaction_id: u64,
    contract_id: ArtifactId,
    bytes: &[u8],
    collect_semantics: bool,
) -> Result<Record, Box<dyn Error>> {
    // Take snapshots only during separate semantic diagnostics, outside uninstrumented VM and transaction timing
    // windows.
    let before = collect_semantics.then(|| runner.snapshot());
    runner.submit_transaction(bytes)?;
    #[cfg(feature = "mmu-flow-profile")]
    mmu_flow_profile::reset();
    let started = Instant::now();
    #[cfg(feature = "vm-execution-timing")]
    let (receipt, execution_windows) =
        txplane_chain::execution_timing::collect(|| runner.run_next());
    #[cfg(not(feature = "vm-execution-timing"))]
    let receipt = runner.run_next();
    let receipt =
        receipt.ok_or_else(|| ChainError::new(ErrorCode::InvalidTransaction, "no receipt"))?;
    let latency = started.elapsed();
    #[cfg(feature = "mmu-flow-profile")]
    let flow_profile = mmu_flow_profile::snapshot();
    if let Some(before) = &before {
        if matches!(receipt.status, ReceiptStatus::Rejected(_)) {
            if !before.rollback_state_eq(&runner.snapshot()) {
                return Err("rejected transaction left business state changes or a gas lock behind".into());
            }
            println!("rollback_state_checked transaction_id={transaction_id}");
        }
    }
    let semantic_digest =
        collect_semantics.then(|| diagnostic_semantic_digest(bytes, &receipt, &runner.snapshot()));

    let status = match &receipt.status {
        ReceiptStatus::Committed => "committed".to_owned(),
        ReceiptStatus::Rejected(code) => format!("rejected:{code:?}"),
    };
    Ok(Record {
        sequence,
        kind,
        transaction_id,
        contract_id,
        status,
        latency,
        receipt,
        #[cfg(feature = "mmu-flow-profile")]
        flow_profile,
        semantic_digest,
        #[cfg(feature = "vm-execution-timing")]
        execution_windows,
    })
}

// Verify the ledger material expected from the object probe independently of success messages on guest stdout.
fn validate_object_payload(
    created: &[u64],
    deleted: &[u64],
    object: Option<&LedgerObject>,
    expected: &[u8],
) -> Result<(), &'static str> {
    if created.len() != 1 || !deleted.is_empty() {
        return Err("object-effects: expected one retained created object");
    }
    let object = object.ok_or("object-effects: committed object missing")?;
    if object.id != created[0] || object.object_type_id != OBJECT_TYPE_ID || object.data != expected
    {
        return Err("object-effects: committed identity/bytes/type differ from expected write");
    }
    Ok(())
}

// Diagnostic comparison for the same source format and toolchain. The snapshot covers all ledger object contents,
// owners, versions, fee balances, deployments and configurations, including unexpected writes omitted from the
// receipt. It provides neither a stable protocol digest nor admission proof.
fn diagnostic_semantic_digest(
    input: &[u8],
    receipt: &TransactionReceipt,
    snapshot: &txplane_chain::chain::ledger::LedgerSnapshot,
) -> [u8; 32] {
    let mut normalized = receipt.clone();
    // Keep only the canonical return record. Host cache generations, mapping generations and timing traces have no
    // semantic significance.
    normalized
        .trace
        .retain(|entry| entry.starts_with("txplane-suite4-result-v1;"));
    let mut digest = Sha256::new();
    digest.update(b"OPT003-loadgen-diagnostic-v1\0");
    digest.update((input.len() as u64).to_le_bytes());
    digest.update(input);
    for value in [format!("{normalized:?}"), format!("{snapshot:?}")] {
        digest.update((value.len() as u64).to_le_bytes());
        digest.update(value.as_bytes());
    }
    digest.finalize().into()
}

fn report(
    records: &[Record],
    elapsed: Duration,
    runner: &TransactionRunner<VmRouter>,
    options: &Options,
) {
    let committed = records
        .iter()
        .filter(|record| record.status == "committed")
        .count();
    if let Some(rejected) = records.iter().find(|record| record.status != "committed") {
        eprintln!(
            "first rejected transaction: id={} kind={} status={} trace={:?} failure={:?}",
            rejected.transaction_id,
            rejected.kind,
            rejected.status,
            rejected.receipt.trace,
            rejected.receipt.failure,
        );
    }
    let gas: u64 = records
        .iter()
        .map(|record| record.receipt.resource_usage.gas_consumed)
        .sum();
    let fees: u64 = records.iter().map(Record::fee_amount).sum();
    let hcalls: u64 = records
        .iter()
        .map(|record| record.receipt.resource_usage.hcalls)
        .sum();
    let copied: u64 = records
        .iter()
        .map(|record| record.receipt.resource_usage.copied_bytes)
        .sum();
    let instructions: u64 = records
        .iter()
        .map(|record| record.receipt.resource_usage.native_instructions)
        .sum();

    let mut latencies: Vec<Duration> = records
        .iter()
        .filter(|record| record.kind == "invoke")
        .map(|record| record.latency)
        .collect();
    latencies.sort_unstable();

    println!("\ntransactions={} committed={committed}", records.len());
    let seconds = elapsed.as_secs_f64().max(f64::EPSILON);
    if options.semantic_samples.is_some() {
        println!("diagnostic_semantics=true timing_valid=false (snapshot/hash costs included)");
    } else {
        println!(
            "elapsed={:.3}s throughput={:.1} tx/s",
            elapsed.as_secs_f64(),
            f64::from(u32::try_from(records.len()).unwrap_or(u32::MAX)) / seconds
        );
    }
    println!("gas consumed={gas} fees settled={fees}");
    println!(
        "throughput_scope=legacy-all-records (includes deployment, rejects and pacing; not measured success TPS)"
    );
    println!(
        "for frozen deploy/warmup/measure/recovery accounting use --t6-sequence or --workload-sequence"
    );
    println!("hcalls={hcalls} copied_bytes={copied}");
    let kcalls: u64 = records
        .iter()
        .map(|r| r.receipt.resource_usage.kcalls)
        .sum();
    let cross_domain_calls: u64 = records
        .iter()
        .map(|r| r.receipt.resource_usage.cross_domain_calls)
        .sum();
    println!("kcalls={kcalls} cross_domain_calls={cross_domain_calls}");
    if options.guest.retires_guest_instructions() {
        println!("guest instructions retired={instructions} (real RV32 guest)");
        if let Some(stdout) = first_guest_stdout(records) {
            println!("guest stdout sample:");
            for line in stdout.lines() {
                println!("  {line}");
            }
        }
    }
    if let (Some(min), Some(median)) = (latencies.first(), latencies.get(latencies.len() / 2)) {
        println!(
            "invoke latency min={:?} p50={:?} max={:?}",
            min,
            median,
            latencies.last().unwrap_or(min)
        );
    }
    if let Some(object) = runner.gas_object(GAS_OBJECT_ID) {
        println!(
            "gas-object={GAS_OBJECT_ID} version={} balance={} drawdown={}",
            object.version,
            object.balance,
            GAS_OBJECT_BALANCE - object.balance
        );
    }
}

fn first_guest_stdout(records: &[Record]) -> Option<String> {
    records
        .iter()
        .filter(|record| record.kind == "invoke" && record.status == "committed")
        .map(|record| {
            record
                .receipt
                .events
                .iter()
                .map(|event| String::from_utf8_lossy(event))
                .collect::<String>()
        })
        .find(|stdout| !stdout.is_empty())
}

fn write_samples(path: &PathBuf, records: &[Record]) -> Result<(), Box<dyn Error>> {
    #[cfg(feature = "vm-execution-timing")]
    {
        let mut timing = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path.with_extension("vm.csv"))?;
        writeln!(
            timing,
            "sequence,transaction_id,window_count,vm_execution_ns"
        )?;
        for record in records {
            if record
                .execution_windows
                .iter()
                .any(|w| w.transaction_id != record.transaction_id)
            {
                return Err("VM timing transaction ID mismatch".into());
            }
            let elapsed = if record.execution_windows.is_empty() {
                String::new()
            } else {
                record
                    .execution_windows
                    .iter()
                    .map(|w| w.elapsed_ns)
                    .sum::<u128>()
                    .to_string()
            };
            writeln!(
                timing,
                "{},{},{},{}",
                record.sequence,
                record.transaction_id,
                record.execution_windows.len(),
                elapsed
            )?;
        }
    }
    let mut out = String::from(
        "sequence,kind,transaction_id,contract_id,status,latency_ns,\
         gas_consumed,fee_amount,hcalls,copied_bytes,native_instructions\n",
    );
    for record in records {
        writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{}",
            record.sequence,
            record.kind,
            record.transaction_id,
            record.contract_id,
            record.status,
            record.latency.as_nanos(),
            record.receipt.resource_usage.gas_consumed,
            record.fee_amount(),
            record.receipt.resource_usage.hcalls,
            record.receipt.resource_usage.copied_bytes,
            record.receipt.resource_usage.native_instructions,
        )?;
    }
    let mut file = std::fs::File::create(path)?;
    file.write_all(out.as_bytes())?;
    Ok(())
}

#[cfg(feature = "mmu-flow-profile")]
fn validate_flow_snapshot(snapshot: &Snapshot) -> Result<(), Box<dyn Error>> {
    if snapshot.overflowed {
        return Err("MMU flow profile snapshot overflowed".into());
    }
    for (index, event) in snapshot.events.iter().enumerate() {
        if snapshot.events[..index]
            .iter()
            .any(|other| other.id == event.id)
        {
            return Err(format!("MMU flow profile has duplicate event id {}", event.id).into());
        }
        let event_end = event
            .start_ns
            .checked_add(event.elapsed_ns)
            .ok_or_else(|| format!("MMU flow profile event {} overflows time", event.id))?;
        if let Some(parent_id) = event.parent_id {
            let parent = snapshot
                .events
                .iter()
                .find(|candidate| candidate.id == parent_id)
                .ok_or_else(|| {
                    format!(
                        "MMU flow profile event {} references missing parent {parent_id}",
                        event.id
                    )
                })?;
            let parent_end = parent
                .start_ns
                .checked_add(parent.elapsed_ns)
                .ok_or_else(|| format!("MMU flow profile parent {parent_id} overflows time"))?;
            if parent.start_ns > event.start_ns || parent_end < event_end {
                return Err(format!(
                    "MMU flow profile event {} lies outside parent {parent_id}",
                    event.id
                )
                .into());
            }
        }
    }
    Ok(())
}

#[cfg(feature = "mmu-flow-profile")]
fn write_flow_profile(
    path: &PathBuf,
    records: &[Record],
    options: &Options,
) -> Result<(), Box<dyn Error>> {
    let mut output = String::new();
    for record in records {
        validate_flow_snapshot(&record.flow_profile)?;
        let counters = Counter::ALL
            .into_iter()
            .map(|counter| (counter.name(), record.flow_profile.counter(counter)))
            .collect::<std::collections::BTreeMap<_, _>>();
        let operation_costs = CostOperation::ALL
            .into_iter()
            .flat_map(|operation| CostStage::ALL.into_iter().map(move |stage| {
                let cost = record.flow_profile.operation_costs[operation as usize][stage as usize];
                json!({
                    "operation": operation.name(), "stage": stage.name(),
                    "calls": cost.calls, "success_calls": cost.success_calls,
                    "failure_calls": cost.failure_calls,
                    "requested_pages": cost.requested_pages,
                    "applied_pages": cost.applied_pages, "elapsed_ns": cost.elapsed_ns,
                    "timing_scope": if (operation as usize) < (CostOperation::Reserve as usize) { "inclusive_batch" } else { "exclusive_syscall_wrapper" },
                    "result_coverage": if (operation as usize) < (CostOperation::Reserve as usize) { "complete_batch" } else { "complete_wrapper" },
                })
            }))
            .collect::<Vec<_>>();
        let events = record
            .flow_profile
            .events
            .iter()
            .map(|event| {
                json!({
                    "id": event.id,
                    "parent_id": event.parent_id,
                    "phase": event.phase.name(),
                    "start_ns": event.start_ns,
                    "elapsed_ns": event.elapsed_ns,
                    "success": event.success,
                })
            })
            .collect::<Vec<_>>();
        let line = json!({
            "schema": "txplane-mmu-flow-profile-v1",
            "sequence": record.sequence,
            "kind": record.kind,
            "transaction_id": record.transaction_id,
            "contract_id": record.contract_id,
            "status": record.status,
            "memory_backend_requested": options.memory_backend.to_string(),
            "latency_ns": record.latency.as_nanos(),
            "gas_consumed": record.receipt.resource_usage.gas_consumed,
            "fee_amount": record.fee_amount(),
            "hcalls": record.receipt.resource_usage.hcalls,
            "copied_bytes": record.receipt.resource_usage.copied_bytes,
            "native_instructions": record.receipt.resource_usage.native_instructions,
            "overflowed": record.flow_profile.overflowed,
            "events": events,
            "counters": counters,
            "operation_costs": operation_costs,
        });
        output.push_str(&serde_json::to_string(&line)?);
        output.push('\n');
    }
    std::fs::write(path, output)?;
    Ok(())
}

const fn progress_step(count: u64) -> u64 {
    if count >= 100 { count / 10 } else { 10 }
}

fn parse_options() -> Result<Options, Box<dyn Error>> {
    parse_options_from(
        std::env::args().skip(1),
        MemoryBackendKind::from_environment()?,
    )
}

fn parse_options_from(
    arguments: impl IntoIterator<Item = String>,
    selected_backend: MemoryBackendKind,
) -> Result<Options, Box<dyn Error>> {
    let mut options = Options {
        memory_backend: selected_backend,
        ..Options::default()
    };
    let mut arguments = arguments.into_iter();
    let mut security_hook_explicit = false;
    while let Some(flag) = arguments.next() {
        let mut value = || {
            arguments
                .next()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--memory-backend" => options.memory_backend = value()?.parse()?,
            "--guest" => options.guest = GuestMode::parse(&value()?)?,
            "--count" => options.count = value()?.parse()?,
            "--rate" => options.rate = value()?.parse()?,
            "--redeploy-every" => options.redeploy_every = value()?.parse()?,
            "--limit" => {
                options.resource_limit = value()?.parse()?;
            }
            "--imports" => options.imports = value()?.parse()?,
            "--object-bytes" => options.object_bytes = value()?.parse()?,
            "--events" | "--event-bytes" | "--result-bytes" => return Err("scripted fixture options are retired; real contract effects are not fabricated by the host".into()),
            "--samples" => options.samples = Some(PathBuf::from(value()?)),
            #[cfg(feature = "mmu-flow-profile")]
            "--mmu-flow-profile" => options.flow_profile = Some(PathBuf::from(value()?)),
            "--semantic-samples" => options.semantic_samples = Some(PathBuf::from(value()?)),
            "--security-txar" => options.security_txar = Some(PathBuf::from(value()?)),
            "--security-hook" => {
                security_hook_explicit = true;
                options.security_hook = match value()?.as_str() {
                "call-enter" => 1,
                "tx-effect-check" => 4,
                _ => return Err("--security-hook accepts only call-enter or tx-effect-check".into()),
                };
            },
            "--quiet" => options.quiet = true,
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    if security_hook_explicit && options.security_txar.is_none() {
        return Err("--security-hook requires --security-txar".into());
    }
    if options.resource_limit == 0 {
        return Err("--limit must be non-zero".into());
    }
    if options.imports == 0 {
        return Err("--imports must be non-zero".into());
    }
    options.memory_backend = MemoryBackendKind::resolve_requested(options.memory_backend)?;
    if options.semantic_samples.is_some() && options.semantic_samples == options.samples {
        return Err("--samples and --semantic-samples must use different paths".into());
    }

    Ok(options)
}

fn print_help() {
    println!(
        "txplane-ledger-loadgen: real Stable ABI V1 Fib/cross-domain traffic
\
        --guest fib (default), cross-domain, reentry, loop-mix, object-effects or object-bulk, --count N, --rate N, --redeploy-every N,
\
        --limit N (default: {DEFAULT_RESOURCE_LIMIT}), --imports N (genesis objects),
\
        --object-bytes N, --samples PATH, --quiet.
\
        --semantic-samples PATH: Write diagnostic state summaries. Throughput from this mode is invalid.
\
Or: --t6-sequence|--workload-sequence REQUEST.json NEW-OUTPUT.json\n\
        Sequence modes require riscv32-vm; workload-measurement adds diagnostics. Use --capabilities to inspect the compiled profile.\n\
        --memory-backend software-mmu|host-mmu (or TXPLANE_MEMORY_BACKEND).
        --security-txar PATH: Install a SECURITY module. A missing or unsupported artifact is rejected.
        --security-hook tx-effect-check (default) or call-enter: select the hook explicitly.
\
        Guest mode requires TXPLANE_RISCV32_KERNEL to name the Kernel ELF. Build it with `make -C kernel all check-layout`.
        TXPLANE_FIB_BPA selects the rebuilt Fib contract.
\
        cross-domain requires explicit TXPLANE_CALL_ROUTER_BPA (no Fib fallback).
        reentry requires explicit TXPLANE_REENTRY_BPA (real A.start -> B.bounce -> A.start).
        loop-mix requires explicit TXPLANE_LOOP_MIX_BPA (100000 real guest rounds).
        object-effects requires explicit TXPLANE_OBJECT_EFFECTS_BPA (create 7, write 19).
        object-bulk uses the same BPA variable, requires bulk_update (8192 bytes, 4 rounds)."

    );
    #[cfg(feature = "mmu-flow-profile")]
    println!("        --mmu-flow-profile PATH (diagnostic JSONL; profile build only).");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_measurement_arguments_require_explicit_artifact_and_supported_hook() {
        let parse = |args: &[&str]| {
            parse_options_from(
                args.iter().map(|v| (*v).to_owned()),
                MemoryBackendKind::compiled_default(),
            )
        };
        assert!(parse(&["--security-hook", "call-enter"]).is_err());
        assert!(parse(&["--security-txar"]).is_err());
        assert!(parse(&["--security-txar", "module.txar", "--security-hook"]).is_err());
        assert!(
            parse(&[
                "--security-txar",
                "module.txar",
                "--security-hook",
                "unknown"
            ])
            .is_err()
        );
        let default = parse(&[]).unwrap();
        assert!(default.security_txar.is_none());
        assert_eq!(
            parse(&["--security-txar", "module.txar"])
                .unwrap()
                .security_hook,
            4
        );
        for (name, mask) in [("call-enter", 1), ("tx-effect-check", 4)] {
            let options =
                parse(&["--security-hook", name, "--security-txar", "module.txar"]).unwrap();
            assert_eq!(options.security_hook, mask);
            assert_eq!(options.security_txar, Some(PathBuf::from("module.txar")));
        }
    }

    fn validate_object_effect(
        created: &[u64],
        deleted: &[u64],
        object: Option<&LedgerObject>,
    ) -> Result<(), &'static str> {
        validate_object_payload(created, deleted, object, &19u32.to_le_bytes())
    }

    #[test]
    fn object_bulk_uses_cross_page_payload_and_fixed_call() {
        let mode = GuestMode::parse("object-bulk").unwrap();
        assert_eq!(mode.package_member(), Some("object_effect_probe"));
        assert_eq!(
            mode.call_arguments(),
            encode_prelink_call_arguments(
                "object_effect_probe",
                "bulk_update",
                &4u32.to_le_bytes(),
            )
        );
        let expected: Vec<u8> = (0..8192u32)
            .map(|index| ((index * 17) ^ 87) as u8)
            .collect();
        assert_eq!(&expected[..8], &[87, 70, 117, 100, 19, 2, 49, 32]);
        let object = LedgerObject {
            id: 123,
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(CALLER),
            object_type_id: OBJECT_TYPE_ID,
            data: expected.clone(),
        };
        validate_object_payload(&[123], &[], Some(&object), &expected).unwrap();
        for index in [0, 4095, 4096, 8191] {
            let mut bad = object.clone();
            bad.data[index] ^= 1;
            assert!(validate_object_payload(&[123], &[], Some(&bad), &expected).is_err());
        }
    }

    #[test]
    fn object_effect_check_rejects_missing_wrong_or_deleted_ledger_material() {
        let object = LedgerObject {
            id: 123,
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(CALLER),
            object_type_id: OBJECT_TYPE_ID,
            data: 19u32.to_le_bytes().to_vec(),
        };
        validate_object_effect(&[123], &[], Some(&object)).unwrap();
        assert!(validate_object_effect(&[], &[], Some(&object)).is_err());
        assert!(validate_object_effect(&[123, 124], &[], Some(&object)).is_err());
        assert!(validate_object_effect(&[123], &[124], Some(&object)).is_err());
        assert!(validate_object_effect(&[123], &[], None).is_err());
        for changed in [
            LedgerObject {
                id: 124,
                ..object.clone()
            },
            LedgerObject {
                object_type_id: 8,
                ..object.clone()
            },
            LedgerObject {
                data: 7u32.to_le_bytes().to_vec(),
                ..object.clone()
            },
            LedgerObject {
                data: vec![19],
                ..object.clone()
            },
            LedgerObject {
                data: vec![19, 0, 0, 0, 0],
                ..object.clone()
            },
        ] {
            assert!(validate_object_effect(&[123], &[], Some(&changed)).is_err());
        }
    }

    #[test]
    fn semantic_diagnostic_binds_input_receipt_and_unreported_ledger_bytes() {
        use txplane_chain::chain::ledger::MemoryLedger;
        let mut receipt = TransactionReceipt {
            transaction_id: 1,
            status: ReceiptStatus::Committed,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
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
        let snapshot = |byte, version, balance| {
            let mut ledger = MemoryLedger::new();
            ledger
                .put_genesis_object(LedgerObject {
                    id: 10,
                    version,
                    owner: txplane_chain::abi::OwnerIdentity::Account(42),
                    object_type_id: 7,
                    data: vec![byte],
                })
                .unwrap();
            ledger
                .put_gas_object(GasObject {
                    id: 90,
                    version: 0,
                    owner: 42,
                    balance,
                    object_type_id: 7,
                })
                .unwrap();
            ledger.snapshot()
        };
        let state = snapshot(1, 0, 100);
        let original = diagnostic_semantic_digest(b"tx", &receipt, &state);
        receipt
            .trace
            .push("txplane-suite4-cache-v1;cache_hits=99".into());
        assert_eq!(
            diagnostic_semantic_digest(b"tx", &receipt, &state),
            original
        );
        assert_ne!(
            diagnostic_semantic_digest(b"ty", &receipt, &state),
            original
        );
        // Changes to contents or version must remain visible even for objects omitted from changed_objects.
        for state in [snapshot(2, 0, 100), snapshot(1, 1, 100), snapshot(1, 0, 99)] {
            assert_ne!(
                diagnostic_semantic_digest(b"tx", &receipt, &state),
                original
            );
        }
        receipt.trace[0] = "txplane-suite4-result-v1;returned=02000000".into();
        assert_ne!(
            diagnostic_semantic_digest(b"tx", &receipt, &state),
            original
        );
        receipt.trace[0] = "txplane-suite4-result-v1;returned=01000000".into();
        receipt.events.push(vec![1]);
        assert_ne!(
            diagnostic_semantic_digest(b"tx", &receipt, &state),
            original
        );
        receipt.events.clear();
        receipt.resource_usage.kcalls = 1;
        assert_ne!(
            diagnostic_semantic_digest(b"tx", &receipt, &state),
            original
        );
        receipt.resource_usage.kcalls = 0;
        receipt.status = ReceiptStatus::Rejected(ErrorCode::InvalidTransaction);
        assert_ne!(
            diagnostic_semantic_digest(b"tx", &receipt, &state),
            original
        );
    }

    #[test]
    fn backend_argument_overrides_selected_environment_without_changing_workload() {
        let default = MemoryBackendKind::compiled_default();
        let options = parse_options_from(Vec::<String>::new(), default).unwrap();
        assert_eq!(options.memory_backend, default);
        assert_eq!(options.guest, GuestMode::Fib);
        let selected_environment = match default {
            MemoryBackendKind::SoftwareMmu => MemoryBackendKind::HostMmu,
            MemoryBackendKind::HostMmu => MemoryBackendKind::SoftwareMmu,
        };
        let options = parse_options_from(
            [
                "--memory-backend".into(),
                default.as_str().into(),
                "--count".into(),
                "23".into(),
            ],
            selected_environment,
        )
        .unwrap();
        assert_eq!(options.memory_backend, default);
        assert_eq!(options.count, 23);
    }

    #[cfg(feature = "host-mmu-only")]
    #[test]
    fn host_only_rejects_software_before_loadgen_work_starts() {
        let result = parse_options_from(
            ["--memory-backend".into(), "software-mmu".into()],
            MemoryBackendKind::compiled_default(),
        );
        let error = match result {
            Ok(_) => panic!("host-only artifact accepted an explicit Software request"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("host-mmu-only"));
    }

    #[test]
    fn backend_argument_rejects_missing_and_unknown_values() {
        for args in [
            vec!["--memory-backend"],
            vec!["--memory-backend", "auto"],
            vec!["--memory-backend", ""],
        ] {
            assert!(
                parse_options_from(
                    args.into_iter().map(str::to_owned),
                    MemoryBackendKind::compiled_default()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn retired_fixture_cannot_be_selected() {
        assert!(GuestMode::parse("fixture").is_err());
        assert_eq!(Options::default().guest, GuestMode::Fib);
    }

    #[test]
    fn cross_domain_requires_explicit_package_and_uses_real_entry() {
        let mode = GuestMode::parse("cross-domain").unwrap();
        assert_eq!(
            mode.call_arguments(),
            encode_prelink_call_arguments("call_router", "call_add_one", &7u32.to_le_bytes())
        );
        assert!(cross_domain_contract_code(Err(std::env::VarError::NotPresent)).is_err());
        assert!(cross_domain_contract_code(Ok("missing-call-router.bpa".into())).is_err());
        assert_eq!(
            GuestMode::Fib.call_arguments(),
            encode_prelink_call_arguments("fib", "fib_boot_with_params", &10u32.to_le_bytes())
        );
    }

    #[test]
    fn loop_mix_uses_explicit_package_and_fixed_guest_input() {
        let mode = GuestMode::parse("loop-mix").unwrap();
        assert_eq!(mode.package_member(), Some("loop_mix"));
        assert_eq!(
            mode.call_arguments(),
            encode_prelink_call_arguments("loop_mix", "run", &100_000u32.to_le_bytes())
        );
        let error = explicit_contract_code(LOOP_MIX_BPA_ENV, Err(std::env::VarError::NotPresent))
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::ArtifactNotFound);
        assert!(error.message.contains(LOOP_MIX_BPA_ENV));
    }

    #[test]
    fn object_effects_uses_explicit_package_and_fixed_write() {
        let mode = GuestMode::parse("object-effects").unwrap();
        assert_eq!(mode.package_member(), Some("object_effect_probe"));
        assert_eq!(
            mode.call_arguments(),
            encode_prelink_call_arguments(
                "object_effect_probe",
                "update_object",
                &[7, 0, 0, 0, 19, 0, 0, 0],
            )
        );
        assert!(
            explicit_contract_code(OBJECT_EFFECTS_BPA_ENV, Err(std::env::VarError::NotPresent))
                .is_err()
        );
    }

    #[test]
    fn reentry_requires_explicit_package_and_selects_callback_cycle() {
        let mode = GuestMode::parse("reentry").unwrap();
        assert_eq!(mode.package_member(), Some("reentry_a"));
        assert_eq!(
            mode.call_arguments(),
            encode_prelink_call_arguments("reentry_a", "start", &1u32.to_le_bytes())
        );
        for path in [
            Err(std::env::VarError::NotPresent),
            Ok("missing-reentry.bpa".into()),
        ] {
            let error = explicit_contract_code(REENTRY_BPA_ENV, path).unwrap_err();
            assert_eq!(error.code, ErrorCode::ArtifactNotFound);
            assert!(error.message.contains(REENTRY_BPA_ENV));
        }
    }

    #[test]
    fn explicit_fib_bpa_path_is_authoritative_and_fails_closed() {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let expected = std::fs::read(&manifest).expect("test manifest");
        assert_eq!(
            fib_contract_code(Ok(manifest.to_string_lossy().into_owned())).unwrap(),
            expected
        );

        let missing = manifest.with_file_name("missing-explicit-fib.bpa");
        let error = fib_contract_code(Ok(missing.to_string_lossy().into_owned()))
            .expect_err("an explicit missing path must not fall back to the bundled asset");
        assert_eq!(error.code, ErrorCode::ArtifactNotFound);
        assert!(error.message.contains(FIB_BPA_ENV), "{}", error.message);
        assert!(
            error.message.contains("missing-explicit-fib.bpa"),
            "{}",
            error.message
        );
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn flow_profile_argument_is_available_only_in_the_profile_build() {
        let options = parse_options_from(
            [
                "--mmu-flow-profile".to_owned(),
                "target/flow.jsonl".to_owned(),
            ],
            MemoryBackendKind::SoftwareMmu,
        )
        .expect("profile build accepts its explicit output path");
        assert_eq!(
            options.flow_profile,
            Some(PathBuf::from("target/flow.jsonl"))
        );
    }

    #[cfg(not(feature = "mmu-flow-profile"))]
    #[test]
    fn flow_profile_argument_is_rejected_outside_the_profile_build() {
        let result = parse_options_from(
            [
                "--mmu-flow-profile".to_owned(),
                "target/flow.jsonl".to_owned(),
            ],
            MemoryBackendKind::SoftwareMmu,
        );
        let error = match result {
            Ok(_) => panic!("ordinary builds must not expose the diagnostic output option"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("unknown option --mmu-flow-profile")
        );
    }

    #[cfg(feature = "mmu-flow-profile")]
    #[test]
    fn flow_snapshot_validation_rejects_overflow_and_missing_parent() {
        let valid = Snapshot {
            events: vec![mmu_flow_profile::Event {
                id: 1,
                parent_id: None,
                phase: mmu_flow_profile::Phase::RunNext,
                start_ns: 0,
                elapsed_ns: 1,
                success: true,
            }],
            counters: [0; Counter::COUNT],
            operation_costs: [[mmu_flow_profile::OperationCost::default(); CostStage::COUNT];
                CostOperation::COUNT],
            overflowed: false,
        };
        assert!(validate_flow_snapshot(&valid).is_ok());

        let overflowed = Snapshot {
            events: Vec::new(),
            counters: [0; Counter::COUNT],
            operation_costs: [[mmu_flow_profile::OperationCost::default(); CostStage::COUNT];
                CostOperation::COUNT],
            overflowed: true,
        };
        assert!(validate_flow_snapshot(&overflowed).is_err());

        let missing_parent = Snapshot {
            events: vec![mmu_flow_profile::Event {
                id: 7,
                parent_id: Some(99),
                phase: mmu_flow_profile::Phase::RunNext,
                start_ns: 0,
                elapsed_ns: 1,
                success: true,
            }],
            counters: [0; Counter::COUNT],
            operation_costs: [[mmu_flow_profile::OperationCost::default(); CostStage::COUNT];
                CostOperation::COUNT],
            overflowed: false,
        };
        assert!(validate_flow_snapshot(&missing_parent).is_err());
    }
}
