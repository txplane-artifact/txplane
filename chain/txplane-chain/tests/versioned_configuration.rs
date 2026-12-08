//! T8 acceptance covers versioned ExecutionProfile and prelink closure/GOT layering.
//!
//! **T8 (versioning)** covers profile registration, activation and freezing, kernel artifact switches and KCALL
//! directory snapshots:
//! - `tech_point_8_profile_switch_changes_frozen_execution_package`
//! - `tech_point_8_minikernel_profile_switch_freezes_kernel`
//! - tech_point_8_legacy_profile_service_is_inert_under_suite4: historical service fields cannot activate Suite 4 modules.
//! - tech_point_8_legacy_service_cannot_restore_retired_fresh_id: old handlers cannot restore retired selectors.
//! - tech_point_8_security_hook_upgrade_preserves_kernel: upgrading the T7 CALL_ENTER hook preserves the kernel.
//! - tech_point_8_profile_freezes_complete_configuration: snapshot the entire directory, fee schedule and system limits.
//! - tech_point_8_historical_profile_replay_is_deterministic: historical replay uses the original profile.
//! - tech_point_8_retired_fresh_id_selector_fails_closed: 0xF26 fails closed without fallback.
//! - `tech_point_8_profile_id_rejects_conflicting_content`
//! - `tech_point_8_legacy_governance_cannot_activate_suite4_function_module`
//! - `tech_point_8_kernel_governance_exposes_three_update_entries`
//! - `tech_point_8_system_hook_replay_preserves_binding_append_order`
//! - `tech_point_8_production_tables_codec_and_candidate_cache`
//! - `tech_point_8_kernel_config_and_revision_have_golden_vectors`
//! - `tech_point_8_governance_rejects_invalid_bindings`
//! - `tech_point_8_multiple_security_hooks_fail_closed_in_order`
//! - `tech_point_8_governance_schedule_capacity_fails_atomically`
//! - `tech_point_8_earlier_schedule_replays_future_profiles_atomically`
//! - `tech_point_8_candidate_tracks_only_the_nearest_revision_identity`
//! - `tech_point_8_block_height_transition_requires_and_consumes_candidate`
//! - `tech_point_8_revision_digest_covers_object_transfer_policy`
//!
//! **T6/T10 (execution mechanism)** freezes the self-contained contract closure and populates the GOT through
//! dynamic linking at invocation:
//! - `tech_point_8_prelink_unified_got_links_closure`
//! - `tech_point_8_minikernel_unified_got_links_closure`
//!
//! The current contract is in docs/specification/chain.md at the repository root.

#![cfg(feature = "riscv32-vm")]

#[path = "support/canonical_receipt.rs"]
mod canonical_receipt;
#[path = "support/configuration_identity.rs"]
mod configuration_identity;
#[path = "support/stable_security.rs"]
mod stable_security;

use chain_vm_mock::{Recorder, Recording};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::PathBuf};

use txplane_chain::{
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        AccessMode, ArgumentLayout, Artifact, ArtifactFormat, ArtifactKind, ContractManifest,
        EffectAuthority, EntryAbi, ExecutionPackage, ExecutionProfile, ExecutionTarget, FeeTerms,
        KCallBinding, NativeUnit, ObjectTransferPolicy, ObjectType, OwnerKind, ReceiptStatus,
        SystemHookBinding, SystemHookKind, TraceLevel, TransactionReceipt, VmKind,
    },
    chain::ledger::{
        FunctionModuleUpdate, GasObject, GovernanceCapability, KernelReleaseUpdate, LedgerObject,
        ScheduledConfigUpdateKind, SecurityModuleUpdate,
    },
    encode_prelink_call_arguments,
    error::ErrorCode,
    prelink_entry_symbol,
    sdk::TransactionBuilder,
    runtime_bootstrap::{BootstrapIds, install_kernel_domain, kernel_release_artifact},
    vm::VmRouter,
};

use txplane_abi::suite::stable_v1::kcall::BUILTIN_KCALL_IDS;

const FIB_ID: u64 = 100;
const KERNEL_V1_ID: u64 = 1;
const KERNEL_V2_ID: u64 = 3;
const SERVICE_ID: u64 = 10;
const SERVICE_V2_ID: u64 = 11;
const SECURITY_HOOK_V1_ID: u64 = 20;
const SECURITY_HOOK_V2_ID: u64 = 21;
const COMPUTE_SERVICE_ID: u32 = 100;
const OBJECT_ID: u64 = 7;
const GAS_OBJECT_ID: u64 = 90;
const FEE_TERMS_ID: u32 = 1;
const CALLER: u64 = 42;
const LIMIT: u64 = 50_000_000;
const KERNEL_CONFIG_ID: u64 = 700;
const GOVERNANCE_CONTRACT_ID: u64 = 701;
const GOVERNANCE_CAPABILITY: GovernanceCapability = GovernanceCapability { id: 1 };
/// The current RV32 meter counts about 7k-16k instructions on the fib(10) dynamic-link/mini-kernel path. Assert
/// actual guest execution independently of a historical backend's inflated cycle count.
const MIN_LINKED_GUEST_CYCLES: u64 = 5_000;
const MIN_DIRECT_PRELINK_GUEST_CYCLES: u64 = MIN_LINKED_GUEST_CYCLES;
const MIN_MINIKERNEL_GUEST_CYCLES: u64 = MIN_LINKED_GUEST_CYCLES;

fn register_state_type(runner: &mut TransactionRunner<Recording<VmRouter>>) {
    runner
        .register_object_type(ObjectType {
            id: 1,
            layout_ref: 1,
            max_logical_length: 4096,
            transfer_policy: ObjectTransferPolicy::default(),
        })
        .expect("state object type");
    runner
        .register_fee_terms(FeeTerms {
            id: FEE_TERMS_ID,
            gas_price: 1,
            fee_asset: 1,
        })
        .expect("fee terms");
    runner
        .put_gas_object(GasObject {
            id: GAS_OBJECT_ID,
            version: 0,
            owner: CALLER,
            balance: u64::MAX,
            object_type_id: 1,
        })
        .expect("gas object");
}

#[path = "support/chain_fixtures.rs"]
mod chain_fixtures;
use chain_fixtures::read_asset;

fn kernel_path() -> PathBuf {
    match std::env::var("TXPLANE_RISCV32_KERNEL") {
        Ok(path) => PathBuf::from(path),
        Err(std::env::VarError::NotPresent)
            if std::env::var_os("TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL").as_deref()
                == Some(std::ffi::OsStr::new("1")) =>
        {
            panic!("TXPLANE_RISCV32_KERNEL is required when TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1")
        }
        Err(std::env::VarError::NotPresent) => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../kernel/kernel.elf"),
        Err(std::env::VarError::NotUnicode(_)) => {
            panic!("TXPLANE_RISCV32_KERNEL must contain a valid UTF-8 path")
        }
    }
}

fn read_entry() -> Vec<u8> {
    match std::env::var("TXPLANE_FIB_BPA") {
        Ok(path) => std::fs::read(&path)
            .unwrap_or_else(|error| panic!("read TXPLANE_FIB_BPA {path}: {error}")),
        Err(std::env::VarError::NotPresent) => {
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa");
            std::fs::read(&path).unwrap_or_else(|err| panic!("read source-built Fib BPA {}: {err}", path.display()))
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            panic!("TXPLANE_FIB_BPA must contain a valid UTF-8 path")
        }
    }
}

fn read_kernel() -> Vec<u8> {
    let path = kernel_path();
    std::fs::read(&path)
        .unwrap_or_else(|error| panic!("read required mini-kernel {}: {error}", path.display()))
}

fn prelink_profile(id: u64, kcall: BTreeMap<u32, String>) -> ExecutionProfile {
    ExecutionProfile {
        id,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(KERNEL_V1_ID),
        service_artifact_ids: Vec::new(),
        security_module_ids: Vec::new(),
        kcall_catalog: suite4_kcall_catalog(kcall),
        error_catalog: BTreeMap::from([(1_u16, "DEMO_ERROR".to_owned())]),
        cost_schedule: BTreeMap::from([("KCALL_DEMO".to_owned(), 42)]),
        ..ExecutionProfile::default()
    }
}

fn suite4_kcall_catalog(entries: impl IntoIterator<Item = (u32, String)>) -> BTreeMap<u32, String> {
    BUILTIN_KCALL_IDS
        .into_iter()
        .map(|id| (id, format!("KCALL_0x{id:08X}")))
        .chain(entries)
        .collect()
}

fn minikernel_profile(id: u64, kernel_id: u64, kcall: BTreeMap<u32, String>) -> ExecutionProfile {
    ExecutionProfile {
        id,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(kernel_id),
        service_artifact_ids: Vec::new(),
        security_module_ids: Vec::new(),
        kcall_catalog: suite4_kcall_catalog(kcall),
        error_catalog: BTreeMap::from([(1_u16, "DEMO_ERROR".to_owned())]),
        cost_schedule: BTreeMap::from([("KCALL_DEMO".to_owned(), 42)]),
        ..ExecutionProfile::default()
    }
}

fn prelink_runner(recorder: &Recorder) -> TransactionRunner<Recording<VmRouter>> {
    let router = recorder.wrap(VmRouter::new().with_backend(
        VmKind::TxPlaneRv32,
        TxPlaneRv32Factory::from_environment().expect("selected memory backend"),
    ));
    let mut runner = TransactionRunner::new(
        router,
        RunnerConfig {
            max_resource_limit: LIMIT,
            ..RunnerConfig::default()
        },
    )
    .expect("runner");

    register_state_type(&mut runner);
    install_kernel_domain(
        &mut runner,
        &read_kernel(),
        CALLER,
        1,
        BootstrapIds::STANDALONE,
    )
    .expect("install kernel domain");

    let kcall_v1 = suite4_kcall_catalog([(1, "core.echo".to_owned())]);
    runner
        .register_profile(prelink_profile(1, kcall_v1))
        .expect("profile v1");

    let kcall_v2 = suite4_kcall_catalog([(100, "compute.v1".to_owned())]);
    runner
        .register_profile(prelink_profile(2, kcall_v2))
        .expect("profile v2");

    runner.activate_profile(1).expect("activate v1");
    runner
        .put_genesis_object(LedgerObject {
            id: OBJECT_ID,
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(CALLER),
            object_type_id: 1,
            data: b"genesis".to_vec(),
        })
        .expect("genesis object");
    runner
}

fn default_kernel_v2_path() -> PathBuf {
    kernel_path()
        .parent()
        .map(|dir| dir.join("kernel.formal-min.elf"))
        .unwrap_or_else(|| PathBuf::from("kernel.formal-min.elf"))
}

fn read_kernel_v2(kernel_v1: &[u8]) -> Option<Vec<u8>> {
    match std::env::var("TXPLANE_RISCV32_KERNEL_V2") {
        Ok(path) => {
            let kernel_v2 = std::fs::read(&path)
                .unwrap_or_else(|error| panic!("read TXPLANE_RISCV32_KERNEL_V2 {path}: {error}"));
            assert!(
                kernel_v2.as_slice() != kernel_v1,
                "explicit TXPLANE_RISCV32_KERNEL_V2 must select bytes distinct from kernel v1"
            );
            Some(kernel_v2)
        }
        Err(std::env::VarError::NotPresent) => {
            if std::env::var_os("TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL").as_deref()
                == Some(std::ffi::OsStr::new("1"))
            {
                panic!(
                    "TXPLANE_RISCV32_KERNEL_V2 is required when TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1"
                );
            }
            let path = default_kernel_v2_path();
            match std::fs::read(&path) {
                Ok(kernel_v2) => Some(kernel_v2),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => panic!("read optional kernel v2 {}: {error}", path.display()),
            }
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            panic!("TXPLANE_RISCV32_KERNEL_V2 must contain a valid UTF-8 path")
        }
    }
}

fn stable_security_elf(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../sdk-and-tools/security-modules/out")
        .join(name);
    std::fs::read(&path)
        .unwrap_or_else(|error| panic!("build SECURITY fixture {}: {error}", path.display()))
}

fn minikernel_runner(recorder: &Recorder, kernel: &[u8]) -> TransactionRunner<Recording<VmRouter>> {
    let router = recorder.wrap(VmRouter::new().with_backend(
        VmKind::TxPlaneRv32,
        TxPlaneRv32Factory::from_environment().expect("selected memory backend"),
    ));
    let mut runner = TransactionRunner::new(
        router,
        RunnerConfig {
            max_resource_limit: LIMIT,
            ..RunnerConfig::default()
        },
    )
    .expect("runner");

    register_state_type(&mut runner);
    install_kernel_domain(
        &mut runner,
        kernel,
        CALLER,
        1,
        BootstrapIds::STANDALONE,
    )
    .expect("install kernel domain");
    runner
        .register_artifact(
            kernel_release_artifact(
                KERNEL_V2_ID,
                &read_kernel_v2(kernel).unwrap_or_else(|| kernel.to_vec()),
            )
            .expect("encode kernel v2 release"),
        )
        .expect("kernel v2");

    let kcall_v1 = suite4_kcall_catalog([(1, "core.echo".to_owned())]);
    runner
        .register_profile(minikernel_profile(1, KERNEL_V1_ID, kcall_v1))
        .expect("profile v1");

    let kcall_v2 = suite4_kcall_catalog([(100, "compute.v1".to_owned())]);
    runner
        .register_profile(minikernel_profile(2, KERNEL_V2_ID, kcall_v2))
        .expect("profile v2");

    runner.activate_profile(1).expect("activate v1");
    runner
        .put_genesis_object(LedgerObject {
            id: OBJECT_ID,
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(CALLER),
            object_type_id: 1,
            data: b"genesis".to_vec(),
        })
        .expect("genesis object");
    runner
}

fn register_t8_governance_artifacts(runner: &mut TransactionRunner<Recording<VmRouter>>) {
    for artifact_id in [SERVICE_ID, SERVICE_V2_ID] {
        runner
            .register_artifact(Artifact::new(
                artifact_id,
                ArtifactKind::Service,
                ArtifactFormat::RiscvElf32Le,
                read_asset("kcall_handler.elf"),
            ))
            .expect("governed function module");
    }
    for artifact_id in [SECURITY_HOOK_V1_ID, SECURITY_HOOK_V2_ID] {
        runner
            .register_artifact(Artifact::new(
                artifact_id,
                ArtifactKind::SecurityModule,
                ArtifactFormat::RiscvElf32Le,
                read_asset("security_hook_allow_all.elf"),
            ))
            .expect("governed security module");
    }
}

fn function_module_update(
    profile_id: u64,
    module_artifact_id: u64,
    kcall_id: u32,
) -> FunctionModuleUpdate {
    FunctionModuleUpdate {
        profile_id,
        module_artifact_id,
        kcall_bindings: vec![KCallBinding {
            kcall_id,
            handler_artifact_id: module_artifact_id,
            handler_export_id: 1,
            abi_version: 1,
            cost_key: String::new(),
            security_module_ids: Vec::new(),
        }],
        error_codes: BTreeMap::new(),
    }
}

fn security_module_update(profile_id: u64, module_artifact_id: u64) -> SecurityModuleUpdate {
    SecurityModuleUpdate {
        profile_id,
        module_artifact_id,
        contract_selectable: true,
        system_hook_bindings: vec![SystemHookBinding {
            hook_kind: SystemHookKind::CallEnter,
            security_artifact_id: module_artifact_id,
            handler_export_id: 1,
            abi_version: 1,
        }],
        error_codes: BTreeMap::new(),
    }
}

fn deploy_fib_prelink(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    transaction_id: u64,
) -> TransactionReceipt {
    let tx = TransactionBuilder::deploy(
        transaction_id,
        FIB_ID,
        ArtifactFormat::RiscvElf32Le,
        read_entry(),
        EntryAbi::prelink_dynamic(
            prelink_entry_symbol("fib", "fib_boot"),
            "fib",
            "fib_boot",
            ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 0,
            },
        ),
    )
    .caller(CALLER)
    .bound_object(OBJECT_ID, 1, AccessMode::Write)
    .resource_limit(LIMIT)
    .encode()
    .expect("encode fib deploy");
    runner.submit_transaction(&tx).expect("submit");
    runner.run_next().expect("receipt")
}

fn deploy_fib_minikernel(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    transaction_id: u64,
) -> TransactionReceipt {
    let tx = TransactionBuilder::deploy(
        transaction_id,
        FIB_ID,
        ArtifactFormat::RiscvElf32Le,
        read_entry(),
        EntryAbi::prelink_dynamic(
            String::new(),
            String::new(),
            String::new(),
            ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 256,
            },
        ),
    )
    .caller(CALLER)
    .bound_object(OBJECT_ID, 1, AccessMode::Write)
    .resource_limit(LIMIT)
    .encode()
    .expect("encode fib deploy");
    runner.submit_transaction(&tx).expect("submit");
    runner.run_next().expect("receipt")
}

fn bootstrap_prelink(runner: &mut TransactionRunner<Recording<VmRouter>>) {
    assert_eq!(
        deploy_fib_prelink(runner, 1).status,
        ReceiptStatus::Committed
    );
}

fn bootstrap_minikernel(runner: &mut TransactionRunner<Recording<VmRouter>>) {
    assert_eq!(
        deploy_fib_minikernel(runner, 1).status,
        ReceiptStatus::Committed
    );
}

fn invoke_fib_prelink(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    transaction_id: u64,
) -> TransactionReceipt {
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let tx = TransactionBuilder::new(transaction_id, FIB_ID)
        .caller(CALLER)
        // Suite 4 root adapters validate the selector even for zero-argument
        // entries; the deployment's loader metadata does not replace it.
        .arguments(encode_prelink_call_arguments("fib", "fib_boot", &[]))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT)
        .encode()
        .expect("encode invoke");
    runner.submit_transaction(&tx).expect("submit");
    runner.run_next().expect("receipt")
}

fn invoke_fib_minikernel(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    transaction_id: u64,
    n: u32,
) -> TransactionReceipt {
    invoke_fib_minikernel_entry(
        runner,
        transaction_id,
        "fib",
        "fib_boot_with_params",
        &n.to_le_bytes(),
    )
}

fn invoke_fib_minikernel_entry(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    transaction_id: u64,
    module: &str,
    function: &str,
    payload: &[u8],
) -> TransactionReceipt {
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let tx = TransactionBuilder::new(transaction_id, FIB_ID)
        .caller(CALLER)
        .arguments(encode_prelink_call_arguments(module, function, payload))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT)
        .encode()
        .expect("encode invoke");
    runner.submit_transaction(&tx).expect("submit");
    runner.run_next().expect("receipt")
}

fn guest_stdout(receipt: &TransactionReceipt) -> String {
    receipt
        .events
        .iter()
        .map(|event| String::from_utf8_lossy(event))
        .collect::<String>()
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn stable_hcall_surface() -> [u32; 8] {
    use txplane_abi::suite::stable_v1::hcall::{
        HCALL_COMPUTE_ED25519_VERIFY, HCALL_COMPUTE_SHA256, HCALL_CONTEXT, HCALL_EFFECT_ABORT,
        HCALL_EFFECT_STAGE, HCALL_MEMORY_BATCH, HCALL_MEMORY_CREATE_VIEW, HCALL_STATE_IMPORT_TX,
    };

    [
        HCALL_CONTEXT,
        HCALL_MEMORY_BATCH,
        HCALL_MEMORY_CREATE_VIEW,
        HCALL_STATE_IMPORT_TX,
        HCALL_COMPUTE_SHA256,
        HCALL_COMPUTE_ED25519_VERIFY,
        HCALL_EFFECT_STAGE,
        HCALL_EFFECT_ABORT,
    ]
}

/// Prelink closure: freeze the self-contained entry and profile/runtime metadata into ExecutionPackage.
fn assert_self_contained_prelink_closure(package: &ExecutionPackage) {
    assert_eq!(package.entry_artifact.id, FIB_ID);
    assert!(
        package
            .contract_manifests
            .iter()
            .any(|manifest| manifest.contract_artifact_id == FIB_ID),
        "package must carry the entry contract manifest"
    );
}

/// A sufficient guest retired instruction count demonstrates dynamic linking beyond a metadata snapshot alone.
fn assert_linked_guest_execution(receipt: &TransactionReceipt, trace: &str, min_cycles: u64) {
    assert_eq!(
        receipt.status,
        ReceiptStatus::Committed,
        "linked guest execution failed: {receipt:?}"
    );
    assert!(
        receipt.trace.iter().any(|entry| entry == trace),
        "receipt trace must record {trace}"
    );
    assert_eq!(
        receipt.resource_usage.native_unit,
        NativeUnit::RiscvInstruction
    );
    assert!(
        receipt.resource_usage.native_instructions >= min_cycles,
        "dynamic link + guest run should retire >= {min_cycles} instructions, got {}",
        receipt.resource_usage.native_instructions
    );
}

/// Direct prelink: freeze the self-contained entry closure and invoke it through unified GOT dynamic linkage
/// (T6/T10).
#[test]
fn tech_point_8_prelink_unified_got_links_closure() {
    let recorder = Recorder::new();
    let mut runner = prelink_runner(&recorder);
    bootstrap_prelink(&mut runner);

    let receipt = invoke_fib_prelink(&mut runner, 200);
    assert_linked_guest_execution(&receipt, "txplane-rv32", MIN_DIRECT_PRELINK_GUEST_CYCLES);

    let packages = recorder.packages();
    assert_eq!(packages.len(), 1);
    assert_self_contained_prelink_closure(&packages[0]);
    assert_eq!(packages[0].profile.id, 1);
}

/// Mini-kernel prelink: freeze the kernel and self-contained entry closure and execute through dynamic linkage
/// (T6/T10).
#[test]
fn tech_point_8_minikernel_unified_got_links_closure() {
    let kernel = read_kernel();

    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    bootstrap_minikernel(&mut runner);

    let receipt = invoke_fib_minikernel(&mut runner, 201, 10);
    assert_linked_guest_execution(&receipt, "txplane-rv32", MIN_MINIKERNEL_GUEST_CYCLES);

    let packages = recorder.packages();
    assert_eq!(packages.len(), 1);
    assert_self_contained_prelink_closure(&packages[0]);
    assert_eq!(
        packages[0].kernel_artifact.as_ref().expect("kernel").id,
        KERNEL_V1_ID,
        "mini-kernel package must freeze the profile-bound kernel artifact"
    );
}

/// Switch profiles between prelink invocations. The second freezes the new KCALL directory and uses the real RV32
/// backend.
#[test]
fn tech_point_8_profile_switch_changes_frozen_execution_package() {
    let hcalls_before = stable_hcall_surface();
    eprintln!(
        "\n=== T8 profile switch flow: stable VM + changing execution profile ===\n\
         [0] compiled HCALL surface: {hcalls_before:#010x?}"
    );

    let recorder = Recorder::new();
    let mut runner = prelink_runner(&recorder);
    eprintln!(
        "[1] runner initialized: active_profile=1, vm=txplane-rv32\n\
         [2] bootstrap: deploy self-contained contract#{FIB_ID}"
    );
    bootstrap_prelink(&mut runner);
    eprintln!(
        "    bootstrap complete; recorded invoke packages={} (deploy does not create a VM)",
        recorder.packages().len()
    );

    eprintln!("[3] invoke tx#100 under active Profile v1");
    let receipt_v1 = invoke_fib_prelink(&mut runner, 100);
    eprintln!(
        "    receipt: status={:?}, trace={:?}, native_unit={:?}, guest_instructions={}",
        receipt_v1.status,
        receipt_v1.trace,
        receipt_v1.resource_usage.native_unit,
        receipt_v1.resource_usage.native_instructions
    );
    assert_eq!(receipt_v1.status, ReceiptStatus::Committed);
    assert!(
        receipt_v1.trace.iter().any(|entry| entry == "txplane-rv32"),
        "invoke under profile v1 must run the real prelink backend"
    );
    assert_eq!(
        receipt_v1.resource_usage.native_unit,
        NativeUnit::RiscvInstruction
    );

    eprintln!("[4] transaction boundary: activate Profile v2");
    runner
        .activate_profile(2)
        .expect("activate v2 between invokes");

    eprintln!("[5] invoke tx#101 under active Profile v2");
    let receipt_v2 = invoke_fib_prelink(&mut runner, 101);
    eprintln!(
        "    receipt: status={:?}, trace={:?}, native_unit={:?}, guest_instructions={}",
        receipt_v2.status,
        receipt_v2.trace,
        receipt_v2.resource_usage.native_unit,
        receipt_v2.resource_usage.native_instructions
    );
    assert_eq!(receipt_v2.status, ReceiptStatus::Committed);
    assert!(
        receipt_v2.trace.iter().any(|entry| entry == "txplane-rv32"),
        "invoke under profile v2 must run the real prelink backend"
    );
    assert!(
        receipt_v2.resource_usage.native_instructions >= MIN_LINKED_GUEST_CYCLES,
        "fib_boot should retire substantial guest cycles"
    );

    assert_eq!(
        recorder.profile_ids(),
        vec![1, 2],
        "each invoke must freeze the active profile when the transaction starts"
    );

    let packages = recorder.packages();
    assert_eq!(packages.len(), 2);

    let pkg_v1 = &packages[0];
    assert_eq!(pkg_v1.profile.id, 1);
    assert_eq!(pkg_v1.profile.target.vm_kind, VmKind::TxPlaneRv32);
    assert_eq!(
        pkg_v1.profile.kcall_catalog.get(&1).map(String::as_str),
        Some("core.echo")
    );

    let pkg_v2 = &packages[1];
    let refs_v1 = pkg_v1
        .referenced_artifacts
        .iter()
        .map(|artifact| artifact.id)
        .collect::<Vec<_>>();
    let refs_v2 = pkg_v2
        .referenced_artifacts
        .iter()
        .map(|artifact| artifact.id)
        .collect::<Vec<_>>();
    eprintln!(
        "[6] frozen package comparison:\n\
         \x20   tx#{} -> profile={}, target={:?}, kcalls={:?}, artifacts={refs_v1:?}\n\
         \x20   tx#{} -> profile={}, target={:?}, kcalls={:?}, artifacts={refs_v2:?}\n\
         \x20   unchanged HCALL surface: {}\n\
         === end T8 profile switch flow ===\n",
        pkg_v1.transaction_id,
        pkg_v1.profile.id,
        pkg_v1.profile.target,
        pkg_v1.profile.kcall_catalog,
        pkg_v2.transaction_id,
        pkg_v2.profile.id,
        pkg_v2.profile.target,
        pkg_v2.profile.kcall_catalog,
        hcalls_before == stable_hcall_surface()
    );
    assert_eq!(pkg_v2.profile.id, 2);
    assert_eq!(pkg_v2.profile.target.vm_kind, VmKind::TxPlaneRv32);
    assert_self_contained_prelink_closure(pkg_v1);
    assert_self_contained_prelink_closure(pkg_v2);
    assert_eq!(
        pkg_v2.profile.kcall_catalog.get(&100).map(String::as_str),
        Some("compute.v1")
    );
    assert_eq!(
        pkg_v2.profile.error_catalog.get(&1).map(String::as_str),
        Some("DEMO_ERROR")
    );
    assert_eq!(pkg_v2.profile.cost_schedule.get("KCALL_DEMO"), Some(&42));
    assert_eq!(pkg_v1.profile.target, pkg_v2.profile.target);
    assert_eq!(pkg_v2.profile.target.vm_abi_version, 1);
    assert_eq!(
        hcalls_before,
        stable_hcall_surface(),
        "Profile/KCALL catalog upgrades must not alter the compiled HCALL surface"
    );
}

/// Suite 4 selects the kernel solely from KernelDomainConfig frozen at block start. Historical ProfileID switches
/// cannot override it. Change the kernel artifact only when the governance schedule takes effect.
#[test]
fn tech_point_8_minikernel_profile_switch_freezes_kernel() {
    let kernel = read_kernel();

    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    bootstrap_minikernel(&mut runner);

    let receipt_v1 = invoke_fib_minikernel(&mut runner, 100, 10);
    assert_eq!(receipt_v1.status, ReceiptStatus::Committed);
    assert!(
        receipt_v1.trace.iter().any(|entry| entry == "txplane-rv32"),
        "invoke under profile v1 must run the mini-kernel prelink backend"
    );

    runner
        .activate_profile(2)
        .expect("switch legacy transport profile");

    let receipt_v2 = invoke_fib_minikernel(&mut runner, 101, 10);
    assert_eq!(receipt_v2.status, ReceiptStatus::Committed);
    assert!(
        receipt_v2.trace.iter().any(|entry| entry == "txplane-rv32"),
        "invoke under profile v2 must run the mini-kernel prelink backend"
    );

    assert_eq!(
        recorder.profile_ids(),
        vec![1, 2],
        "each invoke must freeze the active profile when the transaction starts"
    );

    let packages = recorder.packages();
    assert_eq!(packages.len(), 2);

    let pkg_v1 = &packages[0];
    assert_eq!(pkg_v1.profile.id, 1);
    assert_eq!(pkg_v1.profile.target.vm_kind, VmKind::TxPlaneRv32);
    assert_eq!(
        pkg_v1.kernel_artifact.as_ref().expect("kernel").id,
        KERNEL_V1_ID
    );
    assert_eq!(
        pkg_v1.profile.kcall_catalog.get(&1).map(String::as_str),
        Some("core.echo")
    );

    let pkg_v2 = &packages[1];
    assert_eq!(pkg_v2.profile.id, 2);
    assert_eq!(pkg_v2.profile.target.vm_kind, VmKind::TxPlaneRv32);
    assert_self_contained_prelink_closure(pkg_v1);
    assert_self_contained_prelink_closure(pkg_v2);
    assert_eq!(
        pkg_v2.kernel_artifact.as_ref().expect("kernel").id,
        KERNEL_V1_ID,
        "legacy ProfileID must not select a kernel release"
    );
    assert_eq!(
        pkg_v2.profile.kcall_catalog.get(&100).map(String::as_str),
        Some("compute.v1")
    );

    runner
        .schedule_kernel_release(
            None,
            GovernanceCapability {
                id: 0x5355_4954_4534,
            },
            5,
            txplane_abi::suite::stable_v1::artifact::KernelReleaseRefV1::new(KERNEL_V2_ID, 1),
        )
        .expect("schedule kernel release");
    runner
        .set_block_height(5)
        .expect("activate release");
    let receipt_v3 = invoke_fib_minikernel(&mut runner, 102, 10);
    assert_eq!(receipt_v3.status, ReceiptStatus::Committed);
    let package = recorder.packages().last().cloned().expect("third package");
    assert_eq!(
        package.kernel_artifact.as_ref().expect("kernel").id,
        KERNEL_V2_ID,
        "the due KernelDomainConfig update must select the new release"
    );
}

/// During migration, historical profile service fields may be frozen for replay. Suite 4 ignores them for
/// function-module activation and still supports ordinary built-in KCALLs.
#[test]
fn tech_point_8_legacy_profile_service_is_inert_under_suite4() {
    let kernel = read_kernel();

    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);

    let mut kcall = BTreeMap::new();
    kcall.insert(COMPUTE_SERVICE_ID, "compute.v1".to_owned());
    let with_service = ExecutionProfile {
        service_artifact_ids: vec![SERVICE_ID],
        ..minikernel_profile(3, KERNEL_V1_ID, kcall)
    };

    runner
        .register_artifact(Artifact::new(
            SERVICE_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            read_asset("kcall_handler.elf"),
        ))
        .expect("service");

    runner
        .register_profile(with_service)
        .expect("mini-kernel profile accepts one service module");

    runner
        .activate_profile(3)
        .expect("activate profile with service");
    bootstrap_minikernel(&mut runner);

    let receipt = invoke_fib_minikernel(&mut runner, 200, 10);
    assert_linked_guest_execution(&receipt, "txplane-rv32", MIN_MINIKERNEL_GUEST_CYCLES);

    let packages = recorder.packages();
    assert_eq!(
        packages.len(),
        1,
        "invoke under service profile must freeze one package"
    );
    let package = &packages[0];
    assert_eq!(package.profile.id, 3);
    assert_eq!(package.profile.service_artifact_ids, vec![SERVICE_ID]);
    assert_eq!(
        package
            .profile
            .kcall_catalog
            .get(&COMPUTE_SERVICE_ID)
            .map(String::as_str),
        Some("compute.v1")
    );
    assert!(
        package
            .referenced_artifacts
            .iter()
            .any(|artifact| artifact.id == SERVICE_ID && artifact.kind == ArtifactKind::Service),
        "frozen package must resolve profile-bound service artifact"
    );
    assert_self_contained_prelink_closure(package);
    assert_eq!(
        package.kernel_artifact.as_ref().expect("kernel").id,
        KERNEL_V1_ID
    );
}

/// Suite 4 must not activate modules from historical profile service fields. Retired selector 0xF26 fails closed
/// even with an old handler artifact.
#[test]
fn tech_point_8_legacy_service_cannot_restore_retired_fresh_id() {
    let kernel = read_kernel();

    const DEFAULT_BANNER: &[u8] = b"kcall_handler: FreshId (a7=0xF26)\n";
    const BOUND_BANNER: &[u8] = b"kcall_handler: FreshId svc-bound!\n";
    assert_eq!(
        DEFAULT_BANNER.len(),
        BOUND_BANNER.len(),
        "in-place ELF string patch requires equal length"
    );

    let mut service_elf = read_asset("kcall_handler.elf");
    let Some(offset) = service_elf
        .windows(DEFAULT_BANNER.len())
        .position(|window| window == DEFAULT_BANNER)
    else {
        panic!("kcall_handler.elf is missing the FreshId banner string");
    };
    service_elf[offset..offset + BOUND_BANNER.len()].copy_from_slice(BOUND_BANNER);

    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);

    let mut kcall = BTreeMap::new();
    kcall.insert(COMPUTE_SERVICE_ID, "compute.v1".to_owned());
    let with_service = ExecutionProfile {
        service_artifact_ids: vec![SERVICE_ID],
        ..minikernel_profile(3, KERNEL_V1_ID, kcall)
    };

    runner
        .register_artifact(Artifact::new(
            SERVICE_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            service_elf,
        ))
        .expect("profile-bound service ELF");
    runner
        .register_profile(with_service)
        .expect("register service profile");
    runner
        .activate_profile(3)
        .expect("activate service profile");
    bootstrap_minikernel(&mut runner);

    let receipt =
        invoke_fib_minikernel_entry(&mut runner, 200, "fib", "fib_boot_fresh_id_demo", b"");
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
    );
    assert_eq!(
        receipt.failure.as_ref().map(|failure| failure.error_code),
        Some(txplane_abi::suite::stable_v1::status::STATUS_UNKNOWN_KCALL as u32)
    );

    let stdout = guest_stdout(&receipt);
    assert!(
        !stdout.contains("kcall_handler: FreshId"),
        "the runtime must not execute a legacy nested handler, got: {stdout:?}"
    );

    let packages = recorder.packages();
    assert_eq!(packages.len(), 1);
    let package = &packages[0];
    assert_eq!(package.profile.id, 3);
    assert_eq!(package.profile.service_artifact_ids, vec![SERVICE_ID]);
    let service = package
        .referenced_artifacts
        .iter()
        .find(|artifact| artifact.id == SERVICE_ID)
        .expect("frozen package must include Profile-bound service");
    assert!(
        service
            .content
            .windows(BOUND_BANNER.len())
            .any(|window| window == BOUND_BANNER)
    );
}

/// Even a historical governance table with a service entry cannot supply authoritative Suite 4 configuration.
#[test]
fn tech_point_8_legacy_governance_cannot_activate_suite4_function_module() {
    let kernel = read_kernel();

    const DEFAULT_BANNER: &[u8] = b"kcall_handler: FreshId (a7=0xF26)\n";
    const BOUND_BANNER: &[u8] = b"kcall_handler: FreshId svc-bound!\n";
    let mut service_elf = read_asset("kcall_handler.elf");
    let offset = service_elf
        .windows(DEFAULT_BANNER.len())
        .position(|window| window == DEFAULT_BANNER)
        .expect("kcall_handler.elf banner");
    service_elf[offset..offset + BOUND_BANNER.len()].copy_from_slice(BOUND_BANNER);

    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    runner
        .register_artifact(Artifact::new(
            SERVICE_V2_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            service_elf,
        ))
        .expect("function module v2");
    runner
        .initialize_kernel_domain_config(KERNEL_CONFIG_ID, GOVERNANCE_CAPABILITY, 1)
        .expect("kernel domain config");

    let before = runner.active_revision_digest().expect("active digest");
    let bad_cap = GovernanceCapability {
        id: GOVERNANCE_CAPABILITY.id + 1,
    };
    let denied = runner
        .governance_update_kernel(
            bad_cap,
            5,
            KernelReleaseUpdate {
                profile_id: 90,
                kernel_artifact_id: KERNEL_V1_ID,
            },
        )
        .expect_err("bad governance capability");
    assert_eq!(denied.code, ErrorCode::InvalidTransaction);

    let scheduled = runner
        .governance_extend_function_module(
            GOVERNANCE_CAPABILITY,
            5,
            FunctionModuleUpdate {
                profile_id: 30,
                module_artifact_id: SERVICE_V2_ID,
                kcall_bindings: vec![KCallBinding {
                    kcall_id: COMPUTE_SERVICE_ID,
                    handler_artifact_id: SERVICE_V2_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                    cost_key: String::new(),
                    security_module_ids: Vec::new(),
                }],
                error_codes: BTreeMap::from([(44, "FRESH_ID_SERVICE_DENIED".to_owned())]),
            },
        )
        .expect("schedule function module");
    assert_eq!(scheduled.kind, ScheduledConfigUpdateKind::FunctionModule);
    assert_eq!(scheduled.activate_at_height, 5);
    assert_eq!(
        runner
            .kernel_domain_config()
            .expect("config")
            .scheduled_updates
            .len(),
        1
    );

    runner
        .set_block_height(4)
        .expect("height before activation");
    assert_eq!(
        runner.active_revision_digest().expect("active digest"),
        before,
        "future governance updates must not alter the active execution revision"
    );

    let candidate_digest = runner
        .prepare_candidate_kernel_image(5)
        .expect("prepare next activation candidate");
    runner.set_block_height(5).expect("activation height");
    let after = runner.active_revision_digest().expect("active digest");
    assert_eq!(after, candidate_digest);
    assert_ne!(
        after, before,
        "activating the scheduled function module must change ActiveRevisionDigest"
    );
    assert_eq!(
        runner
            .kernel_domain_config()
            .expect("config")
            .applied_updates,
        1
    );

    bootstrap_minikernel(&mut runner);
    let receipt =
        invoke_fib_minikernel_entry(&mut runner, 200, "fib", "fib_boot_fresh_id_demo", b"");
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
    );
    assert_eq!(
        receipt.failure.as_ref().map(|failure| failure.error_code),
        Some(txplane_abi::suite::stable_v1::status::STATUS_UNKNOWN_KCALL as u32)
    );
    let stdout = guest_stdout(&receipt);
    assert!(
        !stdout.contains("kcall_handler: FreshId"),
        "legacy governance state must not select a governance handler, got: {stdout:?}"
    );

    let packages = recorder.packages();
    assert_eq!(packages.len(), 1);
    let package = &packages[0];
    assert_eq!(package.profile.id, 30);
    assert_eq!(package.profile.service_artifact_ids, vec![SERVICE_V2_ID]);
    assert_eq!(package.profile.kcall_bindings.len(), 1);
    assert_eq!(
        package.profile.kcall_bindings[0].handler_artifact_id,
        SERVICE_V2_ID
    );
    assert_eq!(
        package.profile.error_catalog.get(&44).map(String::as_str),
        Some("FRESH_ID_SERVICE_DENIED")
    );
}

/// All three governance entry points share one KernelDomainConfig timeline and take effect at scheduled block
/// heights.
#[test]
fn tech_point_8_kernel_governance_exposes_three_update_entries() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    runner
        .register_artifact(Artifact::new(
            SERVICE_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            read_asset("kcall_handler.elf"),
        ))
        .expect("function module");
    runner
        .register_artifact(Artifact::new(
            SECURITY_HOOK_V1_ID,
            ArtifactKind::SecurityModule,
            ArtifactFormat::RiscvElf32Le,
            read_asset("security_hook_allow_all.elf"),
        ))
        .expect("security module");
    runner
        .register_artifact(Artifact::new(
            GOVERNANCE_CONTRACT_ID,
            ArtifactKind::UserContract,
            ArtifactFormat::FakeBytesV1,
            b"kernel-governance-contract".to_vec(),
        ))
        .expect("governance contract artifact");
    runner
        .register_contract_manifest(ContractManifest {
            contract_artifact_id: GOVERNANCE_CONTRACT_ID,
            entry_abi: EntryAbi {
                argument_layout: ArgumentLayout::RawBytes {
                    min_len: 0,
                    max_len: 256,
                },
                entry_id: 1,
                ..EntryAbi::default()
            },
            ..ContractManifest::default()
        })
        .expect("governance contract manifest");
    runner
        .initialize_kernel_domain_config_with_governance_contract(
            KERNEL_CONFIG_ID,
            GOVERNANCE_CAPABILITY,
            Some(GOVERNANCE_CONTRACT_ID),
            1,
        )
        .expect("kernel domain config");

    let digest_v1 = runner.active_revision_digest().expect("digest v1");
    let host_direct = runner
        .governance_update_kernel(
            GOVERNANCE_CAPABILITY,
            5,
            KernelReleaseUpdate {
                profile_id: 29,
                kernel_artifact_id: KERNEL_V2_ID,
            },
        )
        .expect_err("configured governance contract cannot be bypassed by host-direct update");
    assert_eq!(host_direct.code, ErrorCode::InvalidTransaction);

    let wrong_actor = runner
        .governance_extend_function_module_from_contract(
            GOVERNANCE_CONTRACT_ID + 1,
            GOVERNANCE_CAPABILITY,
            5,
            FunctionModuleUpdate {
                profile_id: 29,
                module_artifact_id: SERVICE_ID,
                kcall_bindings: vec![KCallBinding {
                    kcall_id: COMPUTE_SERVICE_ID,
                    handler_artifact_id: SERVICE_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                    cost_key: String::new(),
                    security_module_ids: Vec::new(),
                }],
                error_codes: BTreeMap::new(),
            },
        )
        .expect_err("only the configured governance contract may write KernelDomainConfig");
    assert_eq!(wrong_actor.code, ErrorCode::InvalidTransaction);

    let function = runner
        .governance_extend_function_module_from_contract(
            GOVERNANCE_CONTRACT_ID,
            GOVERNANCE_CAPABILITY,
            5,
            FunctionModuleUpdate {
                profile_id: 30,
                module_artifact_id: SERVICE_ID,
                kcall_bindings: vec![KCallBinding {
                    kcall_id: COMPUTE_SERVICE_ID,
                    handler_artifact_id: SERVICE_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                    cost_key: String::new(),
                    security_module_ids: Vec::new(),
                }],
                error_codes: BTreeMap::new(),
            },
        )
        .expect("schedule function module");
    assert_eq!(function.kind, ScheduledConfigUpdateKind::FunctionModule);

    let security = runner
        .governance_extend_security_module_from_contract(
            GOVERNANCE_CONTRACT_ID,
            GOVERNANCE_CAPABILITY,
            6,
            SecurityModuleUpdate {
                profile_id: 31,
                module_artifact_id: SECURITY_HOOK_V1_ID,
                contract_selectable: true,
                system_hook_bindings: vec![SystemHookBinding {
                    hook_kind: SystemHookKind::CallEnter,
                    security_artifact_id: SECURITY_HOOK_V1_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                }],
                error_codes: BTreeMap::from([(11, "SECURITY_DENY".to_owned())]),
            },
        )
        .expect("schedule security module");
    assert_eq!(security.kind, ScheduledConfigUpdateKind::SecurityModule);

    let kernel_update = runner
        .governance_update_kernel_from_contract(
            GOVERNANCE_CONTRACT_ID,
            GOVERNANCE_CAPABILITY,
            7,
            KernelReleaseUpdate {
                profile_id: 32,
                kernel_artifact_id: KERNEL_V2_ID,
            },
        )
        .expect("schedule kernel release");
    assert_eq!(kernel_update.kind, ScheduledConfigUpdateKind::KernelRelease);

    let height_5_candidate = runner
        .prepare_candidate_kernel_image(5)
        .expect("prepare function-module activation");
    runner.set_block_height(5).expect("apply function module");
    let digest_v2 = runner.active_revision_digest().expect("digest v2");
    assert_ne!(digest_v2, digest_v1);
    assert_eq!(digest_v2, height_5_candidate);

    let height_6_candidate = runner
        .prepare_candidate_kernel_image(6)
        .expect("prepare security-module activation");
    let candidate = runner
        .candidate_kernel_image(height_6_candidate)
        .expect("prepared candidate image");
    assert_eq!(
        candidate
            .prepared_tables
            .contract_selectable_security_modules,
        vec![SECURITY_HOOK_V1_ID],
        "contract-selectable security modules must be present in prepared runtime tables"
    );
    runner.set_block_height(6).expect("apply security module");
    let digest_v3 = runner.active_revision_digest().expect("digest v3");
    assert_ne!(digest_v3, digest_v2);
    assert_eq!(digest_v3, height_6_candidate);

    let height_7_candidate = runner
        .prepare_candidate_kernel_image(7)
        .expect("prepare kernel-release activation");
    runner.set_block_height(7).expect("apply kernel release");
    let digest_v4 = runner.active_revision_digest().expect("digest v4");
    assert_ne!(digest_v4, digest_v3);
    assert_eq!(
        digest_v4, height_7_candidate,
        "candidate preparation must select the final cumulative revision at the requested height"
    );
    let tables = runner
        .derive_kernel_runtime_tables()
        .expect("runtime tables after governance activation");
    assert_eq!(
        tables.contract_selectable_security_modules,
        vec![SECURITY_HOOK_V1_ID],
        "activated runtime tables must retain the contract-selectable security directory"
    );
    assert_eq!(
        runner
            .kernel_domain_config()
            .expect("config")
            .applied_updates,
        3
    );
}

#[test]
fn tech_point_8_same_height_updates_apply_in_schedule_order() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    runner
        .register_artifact(Artifact::new(
            SERVICE_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            read_asset("kcall_handler.elf"),
        ))
        .expect("function module");
    runner
        .register_artifact(Artifact::new(
            SECURITY_HOOK_V1_ID,
            ArtifactKind::SecurityModule,
            ArtifactFormat::RiscvElf32Le,
            read_asset("security_hook_allow_all.elf"),
        ))
        .expect("security module");
    runner
        .initialize_kernel_domain_config(KERNEL_CONFIG_ID, GOVERNANCE_CAPABILITY, 1)
        .expect("kernel domain config");

    let function = runner
        .governance_extend_function_module(
            GOVERNANCE_CAPABILITY,
            5,
            FunctionModuleUpdate {
                profile_id: 91,
                module_artifact_id: SERVICE_ID,
                kcall_bindings: vec![KCallBinding {
                    kcall_id: COMPUTE_SERVICE_ID,
                    handler_artifact_id: SERVICE_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                    cost_key: String::new(),
                    security_module_ids: Vec::new(),
                }],
                error_codes: BTreeMap::new(),
            },
        )
        .expect("same-height function update");
    let security = runner
        .governance_extend_security_module(
            GOVERNANCE_CAPABILITY,
            5,
            SecurityModuleUpdate {
                profile_id: 92,
                module_artifact_id: SECURITY_HOOK_V1_ID,
                contract_selectable: true,
                system_hook_bindings: vec![SystemHookBinding {
                    hook_kind: SystemHookKind::CallEnter,
                    security_artifact_id: SECURITY_HOOK_V1_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                }],
                error_codes: BTreeMap::new(),
            },
        )
        .expect("same-height security update");
    assert_eq!((function.activate_at_height, function.schedule_seq), (5, 0));
    assert_eq!((security.activate_at_height, security.schedule_seq), (5, 1));

    let candidate_digest = runner
        .prepare_candidate_kernel_image(5)
        .expect("same-height final candidate");
    let candidate = runner
        .candidate_kernel_image(candidate_digest)
        .expect("candidate view");
    assert_eq!(candidate.profile_id, 92);
    assert_eq!(candidate.prepared_tables.active_profile_id, 92);
    assert_eq!(candidate.prepared_tables.kcall_table.len(), 1);
    assert_eq!(candidate.prepared_tables.system_hook_table.len(), 1);
    assert_eq!(
        candidate
            .prepared_tables
            .contract_selectable_security_modules,
        vec![SECURITY_HOOK_V1_ID]
    );

    runner.set_block_height(5).expect("same-height activation");
    let tables = runner
        .derive_kernel_runtime_tables()
        .expect("runtime tables");
    assert_eq!(tables.active_profile_id, 92);
    assert_eq!(tables.active_revision_digest, candidate_digest);
    assert_eq!(
        tables.contract_selectable_security_modules,
        vec![SECURITY_HOOK_V1_ID]
    );
    assert_eq!(
        runner
            .kernel_domain_config()
            .expect("kernel domain config")
            .applied_updates,
        2
    );
}

/// ScheduleSeq is append-only identity. Inserting an earlier activation must replay every
/// affected derived profile without renumbering the records that were already accepted.
#[test]
fn tech_point_8_earlier_schedule_replays_future_profiles_atomically() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    register_t8_governance_artifacts(&mut runner);
    runner
        .initialize_kernel_domain_config(KERNEL_CONFIG_ID, GOVERNANCE_CAPABILITY, 1)
        .expect("kernel domain config");

    let at_20 = runner
        .governance_extend_function_module(
            GOVERNANCE_CAPABILITY,
            20,
            function_module_update(120, SERVICE_ID, COMPUTE_SERVICE_ID),
        )
        .expect("schedule h20 function module");
    let at_22 = runner
        .governance_extend_security_module(
            GOVERNANCE_CAPABILITY,
            22,
            security_module_update(122, SECURITY_HOOK_V1_ID),
        )
        .expect("schedule h22 security module");
    assert_eq!((at_20.activate_at_height, at_20.schedule_seq), (20, 0));
    assert_eq!((at_22.activate_at_height, at_22.schedule_seq), (22, 1));

    let h20_candidate = runner
        .prepare_candidate_kernel_image(20)
        .expect("prepare h20 candidate before attempted insertion");
    let before_failed_insert = runner
        .kernel_domain_config()
        .expect("config before failed insertion")
        .clone();
    let conflict = runner
        .governance_extend_function_module(
            GOVERNANCE_CAPABILITY,
            15,
            function_module_update(115, SERVICE_V2_ID, COMPUTE_SERVICE_ID),
        )
        .expect_err("h15 insertion must fail when replay makes h20 kcall duplicate");
    assert_eq!(conflict.code, ErrorCode::ArtifactConflict);
    assert_eq!(
        runner.kernel_domain_config(),
        Some(&before_failed_insert),
        "failed timeline replay must not consume a sequence, bump the config version, or rewrite derived profiles"
    );
    runner
        .require_candidate_kernel_image(h20_candidate)
        .expect("failed insertion must not evict the still-valid candidate");

    let at_15 = runner
        .governance_extend_function_module(
            GOVERNANCE_CAPABILITY,
            15,
            function_module_update(115, SERVICE_V2_ID, COMPUTE_SERVICE_ID + 1),
        )
        .expect("insert valid h15 function module");
    assert_eq!((at_15.activate_at_height, at_15.schedule_seq), (15, 2));

    let config = runner.kernel_domain_config().expect("replayed config");
    assert_eq!(
        config
            .scheduled_updates
            .iter()
            .map(|update| (update.activate_at_height, update.schedule_seq))
            .collect::<Vec<_>>(),
        vec![(20, 0), (22, 1), (15, 2)],
        "physical schedule order and pre-existing ScheduleSeq values must remain stable"
    );
    let replayed_h20 = config
        .scheduled_updates
        .iter()
        .find(|update| update.schedule_seq == at_20.schedule_seq)
        .expect("h20 record");
    assert_eq!(
        replayed_h20.derived_profile.service_artifact_ids,
        vec![SERVICE_ID, SERVICE_V2_ID]
    );
    assert!(
        replayed_h20
            .derived_profile
            .kcall_bindings
            .iter()
            .any(|binding| binding.kcall_id == COMPUTE_SERVICE_ID + 1),
        "h20 derived profile must include the later-inserted h15 delta"
    );
    let replayed_h22 = config
        .scheduled_updates
        .iter()
        .find(|update| update.schedule_seq == at_22.schedule_seq)
        .expect("h22 record");
    assert_eq!(
        replayed_h22.derived_profile.service_artifact_ids,
        vec![SERVICE_ID, SERVICE_V2_ID]
    );
    assert_eq!(
        replayed_h22.derived_profile.security_module_ids,
        vec![SECURITY_HOOK_V1_ID]
    );
    assert!(
        replayed_h22
            .derived_profile
            .kcall_bindings
            .iter()
            .any(|binding| binding.kcall_id == COMPUTE_SERVICE_ID + 1),
        "h22 derived profile must include the later-inserted h15 delta"
    );
}

/// Candidate identity is `(activation height, revision digest)`: unrelated later plans do not
/// evict it, while an earlier or same-height change to its derived revision does.
#[test]
fn tech_point_8_candidate_tracks_only_the_nearest_revision_identity() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    register_t8_governance_artifacts(&mut runner);
    runner
        .initialize_kernel_domain_config(KERNEL_CONFIG_ID, GOVERNANCE_CAPABILITY, 1)
        .expect("kernel domain config");

    runner
        .governance_extend_function_module(
            GOVERNANCE_CAPABILITY,
            20,
            function_module_update(220, SERVICE_ID, COMPUTE_SERVICE_ID),
        )
        .expect("schedule h20 function module");
    let original_h20 = runner
        .prepare_candidate_kernel_image(20)
        .expect("prepare nearest h20 candidate");

    runner
        .governance_extend_security_module(
            GOVERNANCE_CAPABILITY,
            22,
            security_module_update(222, SECURITY_HOOK_V1_ID),
        )
        .expect("schedule unrelated h22 update");
    runner
        .require_candidate_kernel_image(original_h20)
        .expect("h22 does not change the h20 identity, so its candidate must remain");
    runner
        .prepare_candidate_kernel_image(22)
        .expect_err("only the nearest not-yet-applied activation may be prepared");

    runner
        .governance_extend_function_module(
            GOVERNANCE_CAPABILITY,
            15,
            function_module_update(215, SERVICE_V2_ID, COMPUTE_SERVICE_ID + 1),
        )
        .expect("insert earlier h15 update");
    runner
        .require_candidate_kernel_image(original_h20)
        .expect_err("h15 changes the h20 digest and must invalidate its old candidate");

    let h15_candidate = runner
        .prepare_candidate_kernel_image(15)
        .expect("prepare new nearest h15 candidate");
    runner
        .set_block_height(15)
        .expect("activate prepared h15 candidate");
    runner
        .require_candidate_kernel_image(h15_candidate)
        .expect_err("an activated candidate must be consumed");

    let replayed_h20 = runner
        .prepare_candidate_kernel_image(20)
        .expect("prepare h20 after h15 activation");
    assert_ne!(replayed_h20, original_h20);
    runner
        .governance_extend_security_module(
            GOVERNANCE_CAPABILITY,
            20,
            security_module_update(221, SECURITY_HOOK_V2_ID),
        )
        .expect("append same-height update that changes h20 revision");
    runner
        .require_candidate_kernel_image(replayed_h20)
        .expect_err("same-height digest change must invalidate the prepared h20 candidate");
    let final_h20 = runner
        .prepare_candidate_kernel_image(20)
        .expect("prepare changed h20 revision");
    assert_ne!(final_h20, replayed_h20);
}

/// Crossing an activation point is a block-start barrier. A missing candidate must leave both
/// runner height and ledger state untouched; a matching candidate is consumed on success.
#[test]
fn tech_point_8_block_height_transition_requires_and_consumes_candidate() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    register_t8_governance_artifacts(&mut runner);
    runner
        .initialize_kernel_domain_config(KERNEL_CONFIG_ID, GOVERNANCE_CAPABILITY, 1)
        .expect("kernel domain config");
    runner
        .governance_extend_function_module(
            GOVERNANCE_CAPABILITY,
            5,
            function_module_update(305, SERVICE_ID, COMPUTE_SERVICE_ID),
        )
        .expect("schedule h5 function module");

    let height_before = runner.block_height();
    let digest_before = runner.active_revision_digest().expect("active digest");
    let config_before = runner
        .kernel_domain_config()
        .expect("config before failed transition")
        .clone();
    let missing = runner
        .set_block_height(5)
        .expect_err("activation without a prepared candidate must fail closed");
    assert_eq!(missing.code, ErrorCode::VmExecutionFailed);
    assert_eq!(runner.block_height(), height_before);
    assert_eq!(
        runner.active_revision_digest().expect("unchanged digest"),
        digest_before
    );
    assert_eq!(runner.kernel_domain_config(), Some(&config_before));

    let before_activation = runner.snapshot();
    let candidate = runner
        .prepare_candidate_kernel_image(5)
        .expect("prepare h5 candidate");
    runner
        .set_block_height(5)
        .expect("prepared activation must succeed");
    assert_eq!(runner.block_height(), 5);
    assert_eq!(
        runner.active_revision_digest().expect("h5 digest"),
        candidate
    );
    assert_eq!(
        runner
            .kernel_domain_config()
            .expect("activated config")
            .applied_updates,
        1
    );
    runner
        .require_candidate_kernel_image(candidate)
        .expect_err("successful activation must consume its candidate");

    runner
        .restore(&before_activation)
        .expect("restore the complete pre-activation runner state");
    assert_eq!(runner.block_height(), height_before);
    assert_eq!(
        runner.active_revision_digest().expect("restored digest"),
        digest_before
    );
    assert_eq!(
        runner
            .kernel_domain_config()
            .expect("restored config")
            .applied_updates,
        0,
        "restoring the ledger timeline and runner height must be atomic"
    );
    assert_eq!(
        runner
            .next_kernel_activation()
            .expect("restored next activation")
            .map(|(height, _)| height),
        Some(5)
    );
}

/// System hook order is the append order in the frozen configuration arrays, not artifact-ID
/// order. Replaying a lower artifact ID after a higher one must not reverse the hook chain.
#[test]
fn tech_point_8_system_hook_replay_preserves_binding_append_order() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    register_t8_governance_artifacts(&mut runner);
    runner
        .initialize_kernel_domain_config(KERNEL_CONFIG_ID, GOVERNANCE_CAPABILITY, 1)
        .expect("kernel domain config");

    runner
        .governance_extend_security_module(
            GOVERNANCE_CAPABILITY,
            5,
            security_module_update(405, SECURITY_HOOK_V2_ID),
        )
        .expect("append higher artifact id first");
    runner
        .governance_extend_security_module(
            GOVERNANCE_CAPABILITY,
            5,
            security_module_update(406, SECURITY_HOOK_V1_ID),
        )
        .expect("append lower artifact id second");

    let replayed = &runner
        .kernel_domain_config()
        .expect("replayed config")
        .scheduled_updates[1]
        .derived_profile;
    assert_eq!(
        replayed
            .system_hook_bindings
            .iter()
            .map(|binding| binding.security_artifact_id)
            .collect::<Vec<_>>(),
        vec![SECURITY_HOOK_V2_ID, SECURITY_HOOK_V1_ID]
    );

    runner
        .prepare_candidate_kernel_image(5)
        .expect("prepare same-height final revision");
    runner.set_block_height(5).expect("activate hook chain");
    assert_eq!(
        runner
            .derive_kernel_runtime_tables()
            .expect("runtime tables")
            .system_hook_table
            .iter()
            .map(|binding| binding.security_artifact_id)
            .collect::<Vec<_>>(),
        vec![SECURITY_HOOK_V2_ID, SECURITY_HOOK_V1_ID]
    );
}

#[test]
fn tech_point_8_governance_schedule_capacity_fails_atomically() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    runner
        .initialize_kernel_domain_config(KERNEL_CONFIG_ID, GOVERNANCE_CAPABILITY, 1)
        .expect("kernel domain config");

    for index in 0..8_u64 {
        runner
            .governance_update_kernel(
                GOVERNANCE_CAPABILITY,
                5 + index,
                KernelReleaseUpdate {
                    profile_id: 60 + index,
                    kernel_artifact_id: KERNEL_V2_ID,
                },
            )
            .expect("fixed-capacity schedule entry");
    }
    let before = runner.kernel_domain_config().expect("config").clone();
    let error = runner
        .governance_update_kernel(
            GOVERNANCE_CAPABILITY,
            13,
            KernelReleaseUpdate {
                profile_id: 68,
                kernel_artifact_id: KERNEL_V2_ID,
            },
        )
        .expect_err("ninth schedule entry must be rejected before mutation");
    assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(runner.kernel_domain_config(), Some(&before));
    runner
        .encode_kernel_domain_config_fixed()
        .expect("a full schedule remains canonically encodable");
}

#[test]
fn tech_point_8_revision_digest_covers_object_transfer_policy() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut account_only = minikernel_runner(&recorder, &kernel);
    account_only
        .register_object_type(ObjectType {
            id: 2,
            layout_ref: 9,
            max_logical_length: 128,
            transfer_policy: ObjectTransferPolicy {
                transferable: true,
                allowed_recipient_kinds: vec![OwnerKind::Account],
                ..ObjectTransferPolicy::default()
            },
        })
        .expect("account-only object type");

    let recorder = Recorder::new();
    let mut contract_only = minikernel_runner(&recorder, &kernel);
    contract_only
        .register_object_type(ObjectType {
            id: 2,
            layout_ref: 9,
            max_logical_length: 128,
            transfer_policy: ObjectTransferPolicy {
                transferable: true,
                allowed_recipient_kinds: vec![OwnerKind::Contract],
                ..ObjectTransferPolicy::default()
            },
        })
        .expect("contract-only object type");

    assert_ne!(
        account_only
            .active_revision_digest()
            .expect("account digest"),
        contract_only
            .active_revision_digest()
            .expect("contract digest"),
        "a consensus-visible transfer rule must change ActiveRevisionDigest"
    );
}

#[test]
fn tech_point_8_production_tables_codec_and_candidate_cache() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    runner
        .register_artifact(Artifact::new(
            SERVICE_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            read_asset("kcall_handler.elf"),
        ))
        .expect("function module");
    runner
        .register_artifact(Artifact::new(
            SECURITY_HOOK_V1_ID,
            ArtifactKind::SecurityModule,
            ArtifactFormat::RiscvElf32Le,
            read_asset("security_hook_allow_all.elf"),
        ))
        .expect("security module");
    runner
        .initialize_kernel_domain_config(KERNEL_CONFIG_ID, GOVERNANCE_CAPABILITY, 1)
        .expect("kernel domain config");

    let scheduled = runner
        .governance_extend_function_module(
            GOVERNANCE_CAPABILITY,
            5,
            FunctionModuleUpdate {
                profile_id: 40,
                module_artifact_id: SERVICE_ID,
                kcall_bindings: vec![KCallBinding {
                    kcall_id: COMPUTE_SERVICE_ID,
                    handler_artifact_id: SERVICE_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                    cost_key: "KCALL_DEMO".to_owned(),
                    security_module_ids: Vec::new(),
                }],
                error_codes: BTreeMap::from([(77, "FRESH_ID_ERROR".to_owned())]),
            },
        )
        .expect("schedule function module");
    assert_eq!(scheduled.schedule_seq, 0);
    let scheduled_config_version = runner
        .kernel_domain_config()
        .expect("kernel domain config")
        .version;
    assert_eq!(
        scheduled_config_version, 1,
        "successful governance writes must bump the config object version"
    );

    let encoded = runner
        .encode_kernel_domain_config_fixed()
        .expect("fixed config encoding");
    assert_eq!(&encoded[0..4], b"KDCF");
    assert_eq!(u16::from_le_bytes([encoded[4], encoded[5]]), 1);
    assert_eq!(encoded.len(), 4 + 2 + 2 + 8 * 7 + 8 * 60);
    assert!(
        encoded[4 + 2 + 2 + 8 * 7 + 60..]
            .iter()
            .all(|byte| *byte == 0),
        "unused fixed-capacity config schedule slots must be zeroed"
    );

    let digest = runner
        .prepare_candidate_kernel_image(5)
        .expect("prepare candidate image");
    runner
        .require_candidate_kernel_image(digest)
        .expect("candidate image cache barrier");
    let candidate = runner
        .candidate_kernel_image(digest)
        .expect("candidate image cache view");
    assert_eq!(
        candidate.config_object_version,
        Some(scheduled_config_version),
        "candidate images must freeze the config object version they were derived from"
    );
    assert_eq!(
        candidate.prepared_tables.config_object_version,
        Some(scheduled_config_version)
    );
    runner
        .set_block_height(5)
        .expect("activate prepared revision");
    let tables = runner
        .derive_kernel_runtime_tables()
        .expect("runtime tables");
    assert_eq!(tables.active_profile_id, 40);
    assert_eq!(tables.config_object_version, Some(scheduled_config_version));
    assert_eq!(tables.active_revision_digest, digest);
    assert_eq!(tables.kcall_table.len(), 1);
    assert_eq!(tables.kcall_table[0].kcall_id, COMPUTE_SERVICE_ID);
    assert_eq!(tables.kcall_table[0].handler_artifact_id, SERVICE_ID);
    assert!(tables.contract_selectable_security_modules.is_empty());
}

#[test]
fn tech_point_8_kernel_config_and_revision_have_golden_vectors() {
    let recorder = Recorder::new();
    // The codec fixture also passes real artifact admission: bind the current
    // execution rules explicitly instead of using an unidentified old Kernel.
    let kernel = configuration_identity::kernel_elf();
    let runner = minikernel_runner(&recorder, &kernel);
    let encoded = runner
        .encode_kernel_artifact_config()
        .expect("config encoding");
    let config =
        txplane_abi::suite::stable_v1::kernel_config::KernelDomainConfigV2::decode_and_validate(
            &encoded,
        )
        .expect("canonical config");
    assert_eq!(config.magic.to_le_bytes(), *b"KDC2");
    assert_eq!(config.total_size as usize, encoded.len());
    assert_eq!(
        hex(&Sha256::digest(&encoded)),
        "ad955987283e837a2d085a7c1d526daec3e7e7f31ad8d6a0750e7838392afe7b"
    );
}

#[test]
fn tech_point_8_governance_rejects_invalid_bindings() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    runner
        .register_artifact(Artifact::new(
            SERVICE_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            read_asset("kcall_handler.elf"),
        ))
        .expect("function module");
    runner
        .initialize_kernel_domain_config(KERNEL_CONFIG_ID, GOVERNANCE_CAPABILITY, 1)
        .expect("kernel domain config");

    let reserved = runner
        .governance_extend_function_module(
            GOVERNANCE_CAPABILITY,
            5,
            FunctionModuleUpdate {
                profile_id: 41,
                module_artifact_id: SERVICE_ID,
                kcall_bindings: vec![KCallBinding {
                    kcall_id: 1,
                    handler_artifact_id: SERVICE_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                    cost_key: String::new(),
                    security_module_ids: Vec::new(),
                }],
                error_codes: BTreeMap::new(),
            },
        )
        .expect_err("function module cannot override base KCALL");
    assert_eq!(reserved.code, ErrorCode::ArtifactConflict);

    let wrong_artifact = runner
        .governance_extend_function_module(
            GOVERNANCE_CAPABILITY,
            5,
            FunctionModuleUpdate {
                profile_id: 42,
                module_artifact_id: SERVICE_ID,
                kcall_bindings: vec![KCallBinding {
                    kcall_id: COMPUTE_SERVICE_ID,
                    handler_artifact_id: SERVICE_V2_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                    cost_key: String::new(),
                    security_module_ids: Vec::new(),
                }],
                error_codes: BTreeMap::new(),
            },
        )
        .expect_err("binding must point at scheduled module");
    assert_eq!(wrong_artifact.code, ErrorCode::InvalidTransaction);
}

#[test]
fn tech_point_8_multiple_security_hooks_fail_closed_in_order() {
    let kernel = read_kernel();
    let recorder = Recorder::default();
    let mut runner = minikernel_runner(&recorder, &kernel);
    runner
        .register_artifact(stable_security::artifact(
            SECURITY_HOOK_V1_ID,
            &stable_security_elf("decision_guard_allow.elf"),
        ))
        .expect("allow hook");
    runner
        .register_artifact(stable_security::artifact(
            SECURITY_HOOK_V2_ID,
            &stable_security_elf("argument_constraint_fib.elf"),
        ))
        .expect("deny hook");

    let mut kcall = BTreeMap::new();
    kcall.insert(COMPUTE_SERVICE_ID, "compute.v1".to_owned());
    runner
        .register_profile(ExecutionProfile {
            id: 50,
            security_module_ids: vec![SECURITY_HOOK_V1_ID, SECURITY_HOOK_V2_ID],
            system_hook_bindings: vec![
                SystemHookBinding {
                    hook_kind: SystemHookKind::CallEnter,
                    security_artifact_id: SECURITY_HOOK_V1_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                },
                SystemHookBinding {
                    hook_kind: SystemHookKind::CallEnter,
                    security_artifact_id: SECURITY_HOOK_V2_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                },
            ],
            ..minikernel_profile(50, KERNEL_V1_ID, kcall)
        })
        .expect("multi-hook profile");
    runner
        .activate_profile(50)
        .expect("activate multi-hook profile");
    stable_security::activate_call_hooks(
        &mut runner,
        &[SECURITY_HOOK_V1_ID, SECURITY_HOOK_V2_ID],
        1,
    );
    bootstrap_minikernel(&mut runner);

    let allow = invoke_fib_minikernel(&mut runner, 301, 20);
    assert_eq!(allow.status, ReceiptStatus::Committed);
    assert!(guest_stdout(&allow).contains("Fibonacci 20 is 6765"));

    let deny = invoke_fib_minikernel(&mut runner, 302, 21);
    assert_eq!(
        deny.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidEffect)
    );
    let failure = deny.failure.as_ref().expect("Kernel semantic denial");
    assert_eq!(failure.kind, txplane_chain::abi::FailureKind::SemanticError);
    assert_eq!(failure.error_code, 1);
    assert!(
        !guest_stdout(&deny).contains("Fibonacci 21"),
        "second security hook must deny before target guest runs"
    );
}

/// Suite 4 provides no compile-time handler fallback. Historical selector 0xF26 must fail closed.
#[test]
fn tech_point_8_retired_fresh_id_selector_fails_closed() {
    let kernel = read_kernel();

    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    bootstrap_minikernel(&mut runner);

    let receipt =
        invoke_fib_minikernel_entry(&mut runner, 200, "fib", "fib_boot_fresh_id_demo", b"");
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
    );
    assert_eq!(
        receipt.failure.as_ref().map(|failure| failure.error_code),
        Some(txplane_abi::suite::stable_v1::status::STATUS_UNKNOWN_KCALL as u32)
    );

    let stdout = guest_stdout(&receipt);
    assert!(
        !stdout.contains("kcall_handler: FreshId"),
        "retired selectors must not reach the historical nested handler, got: {stdout:?}"
    );
    assert!(
        recorder
            .packages()
            .iter()
            .all(|package| package.profile.service_artifact_ids.is_empty()),
        "default FreshId path must not bind a Profile service artifact"
    );
}

/// T8 + T7: the actual CALL_ENTER security ELF lets hook v1 accept fib(n) unconditionally and hook v2 deny n>20.
///
/// Keep the same kernel and activate actual SECURITY TXARs through governance at heights 1/2. The kernel runs
/// CALL_ENTER before the target contract entry. Old host profile fields cannot substitute for governance
/// configuration.
#[test]
fn tech_point_8_security_hook_upgrade_preserves_kernel() {
    let kernel = read_kernel();

    let hook_v1 = stable_security_elf("decision_guard_allow.elf");
    assert!(hook_v1.starts_with(b"\x7fELF"));

    let recorder = Recorder::default();
    let mut runner = minikernel_runner(&recorder, &kernel);

    runner
        .register_artifact(stable_security::artifact(SECURITY_HOOK_V1_ID, &hook_v1))
        .expect("security hook v1 (allow all fib n)");
    let mut kcall = BTreeMap::new();
    kcall.insert(COMPUTE_SERVICE_ID, "compute.v1".to_owned());

    runner
        .register_profile(ExecutionProfile {
            id: 5,
            security_module_ids: vec![SECURITY_HOOK_V1_ID],
            ..minikernel_profile(5, KERNEL_V1_ID, kcall.clone())
        })
        .expect("profile hook v1");
    runner.activate_profile(5).expect("activate hook v1");
    stable_security::activate_call_hooks(&mut runner, &[SECURITY_HOOK_V1_ID], 1);
    bootstrap_minikernel(&mut runner);

    // Hook v1: no fib(n) cap — n=21 runs.
    let allow_large_v1 = invoke_fib_minikernel(&mut runner, 200, 21);
    assert_linked_guest_execution(&allow_large_v1, "txplane-rv32", MIN_MINIKERNEL_GUEST_CYCLES);
    assert!(
        guest_stdout(&allow_large_v1).contains("Fibonacci 21 is 10946"),
        "hook v1 must allow fib(21), got: {:?}",
        guest_stdout(&allow_large_v1)
    );
    eprintln!(
        "OK: hook v1 profile — fib(21) ALLOW → Committed, stdout={:?}",
        guest_stdout(&allow_large_v1).trim()
    );

    // Upgrade rollout: publish and register v2 only after v1 has executed successfully.
    let hook_v2 = stable_security_elf("argument_constraint_fib.elf");
    assert!(hook_v2.starts_with(b"\x7fELF"));
    assert_ne!(hook_v1, hook_v2);
    runner
        .register_artifact(stable_security::artifact(SECURITY_HOOK_V2_ID, &hook_v2))
        .expect("security hook v2 (deny n>20)");
    runner
        .register_profile(ExecutionProfile {
            id: 6,
            security_module_ids: vec![SECURITY_HOOK_V2_ID],
            ..minikernel_profile(6, KERNEL_V1_ID, kcall)
        })
        .expect("profile hook v2");
    runner.activate_profile(6).expect("activate hook v2");
    stable_security::activate_call_hooks(&mut runner, &[SECURITY_HOOK_V2_ID], 2);

    // Hook v2: same kernel, n=10 still runs.
    let allow_small_v2 = invoke_fib_minikernel(&mut runner, 201, 10);
    assert_linked_guest_execution(&allow_small_v2, "txplane-rv32", MIN_MINIKERNEL_GUEST_CYCLES);
    eprintln!(
        "OK: hook v2 profile — fib(10) ALLOW → Committed, stdout={:?}",
        guest_stdout(&allow_small_v2).trim()
    );

    // Hook v2: Kernel boots, but CALL_ENTER DENY prevents the target contract.
    let deny_large_v2 = invoke_fib_minikernel(&mut runner, 202, 21);
    eprintln!(
        "\n=== CALL_ENTER security hook proof: hook v2 + fib(21) ===\n\
         receipt.status: {:?}\n\
         receipt.trace: {:?}\n\
         guest stdout: {:?}\n\
         expected: Rejected(InvalidEffect) + SemanticError(1), no guest fib output\n\
         === end ===\n",
        deny_large_v2.status,
        deny_large_v2.trace,
        guest_stdout(&deny_large_v2),
    );
    assert_eq!(
        deny_large_v2.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidEffect),
        "hook v2 must deny fib(21) at CALL_ENTER, got {:?}",
        deny_large_v2.status
    );
    let failure = deny_large_v2
        .failure
        .as_ref()
        .expect("Kernel semantic denial");
    assert_eq!(failure.kind, txplane_chain::abi::FailureKind::SemanticError);
    assert_eq!(failure.error_code, 1);
    assert!(
        deny_large_v2
            .trace
            .iter()
            .any(|entry| entry == "txplane-rv32"),
        "CALL_ENTER deny must still record mini-kernel backend trace"
    );
    assert!(
        !guest_stdout(&deny_large_v2).contains("Fibonacci 21"),
        "denied invoke must not run guest fib(21)"
    );

    let packages = recorder.packages();
    assert_eq!(packages.len(), 3);

    let pkg_v1 = &packages[0];
    let pkg_v2_allow = &packages[1];
    let pkg_v2_deny = &packages[2];

    let kernel_v1 = pkg_v1.kernel_artifact.as_ref().expect("kernel");
    let kernel_v2 = pkg_v2_allow.kernel_artifact.as_ref().expect("kernel");
    assert_eq!(kernel_v1.id, KERNEL_V1_ID);
    assert_eq!(kernel_v2.id, KERNEL_V1_ID);
    assert_eq!(
        kernel_v1.content, kernel_v2.content,
        "security hook upgrade must not change frozen kernel bytes"
    );

    let sec_v1 = pkg_v1
        .referenced_artifacts
        .iter()
        .find(|a| a.id == SECURITY_HOOK_V1_ID)
        .expect("freeze hook v1");
    let sec_v2 = pkg_v2_deny
        .referenced_artifacts
        .iter()
        .find(|a| a.id == SECURITY_HOOK_V2_ID)
        .expect("freeze hook v2");
    assert_ne!(sec_v1.content, sec_v2.content);
    assert_eq!(
        sec_v1.content,
        stable_security::artifact(SECURITY_HOOK_V1_ID, &hook_v1).content
    );
    assert_eq!(
        sec_v2.content,
        stable_security::artifact(SECURITY_HOOK_V2_ID, &hook_v2).content
    );
}

/// Suite 4 ignores historical service fields. Invalid old artifacts can neither inject capabilities nor disrupt
/// ordinary execution through built-in KCALLs.
#[test]
fn tech_point_8_suite4_ignores_legacy_invalid_service_artifact() {
    let kernel = read_kernel();

    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);

    let mut kcall = BTreeMap::new();
    kcall.insert(COMPUTE_SERVICE_ID, "compute.v1".to_owned());
    let with_bad_service = ExecutionProfile {
        service_artifact_ids: vec![SERVICE_ID],
        ..minikernel_profile(3, KERNEL_V1_ID, kcall)
    };

    runner
        .register_artifact(Artifact::new(
            SERVICE_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            b"not-a-valid-service-elf".to_vec(),
            // read_asset("kcall_handler.elf"),
        ))
        .expect("ledger registers service artifact without validating ELF payload");

    runner
        .register_profile(with_bad_service)
        .expect("profile schema accepts service id reference");
    runner
        .activate_profile(3)
        .expect("activate profile with bad service");
    bootstrap_minikernel(&mut runner);

    let receipt = invoke_fib_minikernel(&mut runner, 200, 10);
    assert_linked_guest_execution(&receipt, "txplane-rv32", MIN_MINIKERNEL_GUEST_CYCLES);
    assert!(
        receipt.trace.iter().any(|entry| entry == "txplane-rv32"),
        "execution must still record the mini-kernel backend trace"
    );
    assert_eq!(
        recorder.packages().len(),
        1,
        "invoke must freeze one ExecutionPackage"
    );
}

/// One Profile ID cannot refer to different contents (content-addressed versioning).
#[test]
fn tech_point_8_profile_id_rejects_conflicting_content() {
    let recorder = Recorder::new();
    let mut runner = prelink_runner(&recorder);

    let mut kcall = BTreeMap::new();
    kcall.insert(9, "other".to_owned());
    let conflicting = prelink_profile(1, kcall);

    let error = runner
        .register_profile(conflicting)
        .expect_err("conflicting profile content");
    assert_eq!(
        error.code,
        txplane_chain::error::ErrorCode::ArtifactConflict
    );
}

/// ExecutionPackage freezes the complete protocol configuration of the profile, including its identity.
#[test]
fn tech_point_8_profile_freezes_complete_configuration() {
    let recorder = Recorder::new();
    let mut runner = prelink_runner(&recorder);

    let expected = ExecutionProfile {
        id: 7,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        trace_level: TraceLevel::Full,
        kernel_artifact_id: Some(KERNEL_V1_ID),
        kcall_catalog: suite4_kcall_catalog([
            (
                100,
                "compute.v1:handler=10:abi=1:fee=KCALL_COMPUTE".to_owned(),
            ),
            (
                101,
                "crypto.v1:handler=11:abi=2:fee=KCALL_CRYPTO".to_owned(),
            ),
        ]),
        error_catalog: BTreeMap::from([
            (1, "DEMO_ERROR".to_owned()),
            (2, "SERVICE_UNAVAILABLE".to_owned()),
        ]),
        cost_schedule: BTreeMap::from([
            ("KCALL_COMPUTE".to_owned(), 42),
            ("KCALL_CRYPTO".to_owned(), 99),
        ]),
        max_tx_input_bytes: 64 * 1024,
        max_effect_material_bytes: 32 * 1024,
        ..ExecutionProfile::default()
    };
    runner
        .register_profile(expected.clone())
        .expect("register complete profile");
    runner
        .activate_profile(7)
        .expect("activate complete profile");
    bootstrap_prelink(&mut runner);

    let receipt = invoke_fib_prelink(&mut runner, 300);
    assert_linked_guest_execution(&receipt, "txplane-rv32", MIN_DIRECT_PRELINK_GUEST_CYCLES);

    let packages = recorder.packages();
    assert_eq!(packages.len(), 1);
    assert_eq!(
        packages[0].profile, expected,
        "the transaction must see one immutable copy of every execution setting"
    );
}

/// Replay of the same canonical transaction from a ledger snapshot binds the profile active then, even if the node
/// since activated and ran a newer version.
#[test]
fn tech_point_8_historical_profile_replay_is_deterministic() {
    let recorder = Recorder::new();
    let mut runner = prelink_runner(&recorder);
    bootstrap_prelink(&mut runner);
    let historical = runner.snapshot();

    let receipt_v1 = invoke_fib_prelink(&mut runner, 400);
    assert_linked_guest_execution(&receipt_v1, "txplane-rv32", MIN_DIRECT_PRELINK_GUEST_CYCLES);

    runner.activate_profile(2).expect("activate future profile");
    let receipt_v2 = invoke_fib_prelink(&mut runner, 401);
    assert_eq!(receipt_v2.status, ReceiptStatus::Committed);

    runner
        .restore(&historical)
        .expect("restore historical ledger configuration");
    let replay = invoke_fib_prelink(&mut runner, 400);

    canonical_receipt::assert_canonical_receipt_eq(&replay, &receipt_v1);
    let packages = recorder.packages();
    assert_eq!(packages.len(), 3);
    assert_eq!(
        packages
            .iter()
            .map(|package| package.profile.id)
            .collect::<Vec<_>>(),
        vec![1, 2, 1],
        "replay must use the historical Profile rather than the latest active version"
    );
    assert_eq!(
        packages[0], packages[2],
        "historical replay must reconstruct the identical frozen ExecutionPackage"
    );
    assert_eq!(packages[0].profile.target, packages[1].profile.target);
}

/// Historical explicit KCallBinding entries cannot override the frozen Suite 4 dispatch table.
#[test]
fn tech_point_8_legacy_kcall_binding_cannot_override_suite4_dispatch() {
    let kernel = read_kernel();

    const DEFAULT_BANNER: &[u8] = b"kcall_handler: FreshId (a7=0xF26)\n";
    const SERVICE_FIRST_BANNER: &[u8] = b"kcall_handler: FreshId svc-first!\n";
    const BOUND_BANNER: &[u8] = b"kcall_handler: FreshId bind-first\n";
    assert_eq!(
        DEFAULT_BANNER.len(),
        SERVICE_FIRST_BANNER.len(),
        "in-place ELF string patch requires equal length"
    );
    assert_eq!(
        DEFAULT_BANNER.len(),
        BOUND_BANNER.len(),
        "in-place ELF string patch requires equal length"
    );

    let patch_handler = |banner: &[u8]| {
        let mut service_elf = read_asset("kcall_handler.elf");
        let offset = service_elf
            .windows(DEFAULT_BANNER.len())
            .position(|window| window == DEFAULT_BANNER)
            .expect("kcall_handler.elf banner");
        service_elf[offset..offset + banner.len()].copy_from_slice(banner);
        service_elf
    };
    let service_first_elf = patch_handler(SERVICE_FIRST_BANNER);
    let bound_service_elf = patch_handler(BOUND_BANNER);

    assert!(
        service_first_elf
            .windows(SERVICE_FIRST_BANNER.len())
            .any(|window| window == SERVICE_FIRST_BANNER)
    );
    assert!(
        bound_service_elf
            .windows(BOUND_BANNER.len())
            .any(|window| window == BOUND_BANNER)
    );
    assert!(
        !bound_service_elf
            .windows(DEFAULT_BANNER.len())
            .any(|window| window == DEFAULT_BANNER)
    );

    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);

    let mut kcall = BTreeMap::new();
    kcall.insert(COMPUTE_SERVICE_ID, "compute.v1".to_owned());
    runner
        .register_artifact(Artifact::new(
            SERVICE_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            service_first_elf,
        ))
        .expect("first listed service");
    runner
        .register_artifact(Artifact::new(
            SERVICE_V2_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            bound_service_elf,
        ))
        .expect("bound kcall handler service");
    runner
        .register_profile(ExecutionProfile {
            id: 60,
            service_artifact_ids: vec![SERVICE_ID, SERVICE_V2_ID],
            kcall_bindings: vec![KCallBinding {
                kcall_id: COMPUTE_SERVICE_ID,
                handler_artifact_id: SERVICE_V2_ID,
                handler_export_id: 1,
                abi_version: 1,
                cost_key: String::new(),
                security_module_ids: Vec::new(),
            }],
            ..minikernel_profile(60, KERNEL_V1_ID, kcall)
        })
        .expect("profile with explicit kcall handler binding");
    runner
        .activate_profile(60)
        .expect("activate explicit kcall handler profile");
    bootstrap_minikernel(&mut runner);

    let receipt =
        invoke_fib_minikernel_entry(&mut runner, 200, "fib", "fib_boot_fresh_id_demo", b"");
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
    );
    assert_eq!(
        receipt.failure.as_ref().map(|failure| failure.error_code),
        Some(txplane_abi::suite::stable_v1::status::STATUS_UNKNOWN_KCALL as u32)
    );

    let stdout = guest_stdout(&receipt);
    assert!(
        !stdout.contains("kcall_handler: FreshId (a7=0xF26)"),
        "default legacy handler must not run, got: {stdout:?}"
    );
    assert!(
        !stdout.contains("kcall_handler: FreshId svc-first!"),
        "legacy service ordering must not influence dispatch, got: {stdout:?}"
    );
    assert!(
        !stdout.contains("kcall_handler: FreshId bind-first"),
        "legacy explicit bindings must not influence dispatch, got: {stdout:?}"
    );

    let packages = recorder.packages();
    assert_eq!(packages.len(), 1);
    let package = &packages[0];
    assert_eq!(package.profile.kcall_bindings.len(), 1);
    assert_eq!(
        package.profile.kcall_bindings[0].handler_artifact_id,
        SERVICE_V2_ID
    );
    assert_eq!(
        package.profile.service_artifact_ids,
        vec![SERVICE_ID, SERVICE_V2_ID]
    );
}

/// Production governance: KernelGovernance writes the KernelDomainConfig timeline for a future height;

#[test]
fn tech_point_8_system_hook_table_preserves_all_t7_hook_kinds() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = minikernel_runner(&recorder, &kernel);
    runner
        .register_artifact(Artifact::new(
            SECURITY_HOOK_V1_ID,
            ArtifactKind::SecurityModule,
            ArtifactFormat::RiscvElf32Le,
            read_asset("security_hook_allow_all.elf"),
        ))
        .expect("security module");

    runner
        .register_profile(ExecutionProfile {
            id: 51,
            security_module_ids: vec![SECURITY_HOOK_V1_ID],
            system_hook_bindings: vec![
                SystemHookBinding {
                    hook_kind: SystemHookKind::CallEnter,
                    security_artifact_id: SECURITY_HOOK_V1_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                },
                SystemHookBinding {
                    hook_kind: SystemHookKind::KCallRequest,
                    security_artifact_id: SECURITY_HOOK_V1_ID,
                    handler_export_id: 2,
                    abi_version: 1,
                },
                SystemHookBinding {
                    hook_kind: SystemHookKind::TxEffectCheck,
                    security_artifact_id: SECURITY_HOOK_V1_ID,
                    handler_export_id: 3,
                    abi_version: 1,
                },
            ],
            ..minikernel_profile(51, KERNEL_V1_ID, BTreeMap::new())
        })
        .expect("profile with every T7 hook kind");
    runner
        .activate_profile(51)
        .expect("activate profile with every T7 hook kind");

    let tables = runner
        .derive_kernel_runtime_tables()
        .expect("runtime tables");
    let hook_kinds: Vec<_> = tables
        .system_hook_table
        .iter()
        .map(|entry| entry.hook_kind)
        .collect();
    assert_eq!(
        hook_kinds,
        vec![
            SystemHookKind::CallEnter,
            SystemHookKind::KCallRequest,
            SystemHookKind::TxEffectCheck
        ]
    );
    assert!(
        tables
            .system_hook_table
            .iter()
            .all(|entry| entry.security_artifact_id == SECURITY_HOOK_V1_ID),
        "runtime table entries must preserve the bound security module"
    );
}
