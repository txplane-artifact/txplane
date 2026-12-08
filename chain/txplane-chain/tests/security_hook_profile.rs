//! T7 acceptance executes the profile-bound RV32 SECURITY ELF at the MiniKernel root CALL_ENTER before the target
//! guest runs.
//!
//! See docs/specification/kernel.md at the repository root for the T7 contract. Exercise only implemented execution
//! paths here, without mocking the still-unimplemented KCALL_REQUEST and
//! `TX_EFFECT_CHECK`.

#![cfg(feature = "riscv32-vm")]

#[path = "support/canonical_receipt.rs"]
mod canonical_receipt;
#[path = "support/stable_security.rs"]
mod stable_security;
mod test_tools;

use crate::test_tools::RUNTIME_PRINT_EVENT_TOPICS;
use crate::test_tools::RUNTIME_PRINT_EVENT_TYPE;
use chain_vm_mock::{Recorder, Recording};
use riscv32_vm::core::t7_reservation::execute_tx_effect_check_hook;
use riscv32_vm::core::t7_reservation::{
    CallEnterHookDecision, SecurityHookStamp, execute_call_enter_hook, execute_kcall_request_hook,
};
use std::{collections::BTreeMap, path::PathBuf};

use test_tools::write_runtime_events;

use txplane_abi::suite::stable_v1::{
    DESCRIPTOR as ABI_SUITE4_DESCRIPTOR, HOOK_VERSION as ABI_SUITE4_HOOK_VERSION,
    hcall::{
        HCALL_COMPUTE_ED25519_VERIFY, HCALL_COMPUTE_SHA256, HCALL_CONTEXT, HCALL_EFFECT_ABORT,
        HCALL_EFFECT_STAGE, HCALL_MEMORY_BATCH, HCALL_MEMORY_CREATE_VIEW, HCALL_STATE_IMPORT_TX,
    },
    hook::{
        CallAncestorViewV1, CallEnterPayloadV1, ENTRY_VISIBILITY_CALLER_SET,
        ENTRY_VISIBILITY_ROOT_ONLY, KCallRequestPayloadV1, SECURITY_DECISION_DENY,
        SECURITY_HOOK_ABI_V3, SecurityHookOutputV1, TxEffectCheckPayloadV1,
    },
    kcall::{KCALL_RETURN, KCALL_SERVICE, BUILTIN_KCALL_IDS},
};
use txplane_chain::{
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        AccessMode, ArgumentLayout, Artifact, ArtifactFormat, ArtifactKind, EffectAuthority,
        EffectBinding, EntryAbi, EntryHookBinding, ExecutionProfile, ExecutionTarget, FeeTerms,
        KCallBinding, NativeUnit, ObjectTransferPolicy, ObjectType, OwnerKind, PolicySetEntry,
        PrelinkParamKind, ReceiptStatus, SystemHookBinding, SystemHookKind, TraceLevel,
        TransactionReceipt, VmKind,
    },
    bpa::read_verified_package,
    bpa_artifact_ids,
    chain::ledger::{GasObject, LedgerObject},
    encode_prelink_call_arguments,
    error::ErrorCode,
    sdk::TransactionBuilder,
    runtime_bootstrap::{
        BootstrapIds, install_kernel_domain, install_kernel_domain_with_object_types,
    },
    vm::VmRouter,
};

const FIB_ID: u64 = 100;
const KERNEL_ID: u64 = 1;
const HOOK_ALLOW_ID: u64 = 20;
const HOOK_LIMIT_ID: u64 = 21;
const HOOK_INVALID_ID: u64 = 22;
const SERVICE_ARTIFACT_ID: u64 = 23;
const HOOK_INVALID_DECISION_ID: u64 = 24;
const HOOK_INVALID_ERROR_CODE_ID: u64 = 25;
const HOOK_STACK_OVERFLOW_ID: u64 = 26;
const ENTRYPROBE_ID: u64 = 110;
const CALL_ROUTER_PACKAGE_ROOT_ID: u64 = 120;
const REENTRY_PAIR_PACKAGE_ROOT_ID: u64 = 130;
const OBJECT_EFFECT_PACKAGE_ROOT_ID: u64 = 140;
const KCALL_PROBE_PACKAGE_ROOT_ID: u64 = 150;
const TRUST_GROUP_PACKAGE_ROOT_ID: u64 = 160;
const ENTRYPROBE_ALLOW_ID: u64 = 27;
const ENTRYPROBE_DENY_ID: u64 = 28;
const ENTRYPROBE_ARGUMENT_ID: u64 = 29;
const ENTRYPROBE_EVENT_SCHEMA_ID: u64 = 30;
const ENTRYPROBE_EVENT_OBLIGATION_ID: u64 = 31;
const ENTRYPROBE_NO_REENTRY_ID: u64 = 32;
const ENTRYPROBE_ENTRY_FORM_ID: u64 = 33;
const ENTRYPROBE_CALLER_RELATION_ID: u64 = 34;
const ENTRYPROBE_REQUIRED_CAPABILITY_ID: u64 = 35;
const ENTRYPROBE_GRANT_SHAPE_ID: u64 = 36;
const ENTRYPROBE_CALLBACK_TOPOLOGY_ID: u64 = 37;
const ENTRYPROBE_EFFECT_QUOTA_ID: u64 = 38;
const ENTRYPROBE_ASSET_RECIPIENT_ID: u64 = 39;
const ENTRYPROBE_RECIPIENT_ID: u64 = 40;
const ENTRYPROBE_GLOBAL_TRANSFER_ID: u64 = 41;
const ENTRYPROBE_GRANT_INVARIANT_ID: u64 = 42;
const ENTRYPROBE_KCALL_CALLER_ID: u64 = 43;
const ENTRYPROBE_KCALL_EVENT_ID: u64 = 4;
const PROFILE_ALLOW: u64 = 7;
const PROFILE_LIMIT: u64 = 8;
const PROFILE_INVALID: u64 = 9;
const OBJECT_ID: u64 = 7;
const SECOND_OBJECT_ID: u64 = 8;
const THIRD_OBJECT_ID: u64 = 9;
const CAPABILITY_OBJECT_ID: u64 = 10;
const EXTRA_CAPABILITY_OBJECT_ID: u64 = 11;
const GAS_OBJECT_ID: u64 = 90;
const FEE_TERMS_ID: u32 = 1;
const CALLER: u64 = 42;
const LIMIT: u64 = 50_000_000;
const MIN_GUEST_CYCLES: u64 = 10_000;
const ENTRYPROBE_PUBLIC_EXIT_TRACE: &str = "txplane-suite4-result-v1;returned=01700000";
const ENTRYPROBE_GUARDED_50_EXIT_TRACE: &str = "txplane-suite4-result-v1;returned=32000000";
const ENTRYPROBE_EVENT_TOPICS: &[u8] = b"t7.entryprobe";

fn suite4_builtin_kcall_catalog() -> BTreeMap<u32, String> {
    BUILTIN_KCALL_IDS
        .into_iter()
        .map(|id| (id, format!("KCALL_0x{id:08X}")))
        .collect()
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

fn read_entryprobe_asset(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../sdk-and-tools/security-modules/out")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn read_call_router_bpa() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contract-examples/txplane_t7_call_router/out/txplane_t7_call_router.bpa");
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn read_reentry_pair_bpa() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contract-examples/txplane_t7_reentry_pair/out/txplane_t7_reentry_pair.bpa");
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn read_object_effect_probe_bpa() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../contract-examples/txplane_t7_object_effect_probe/out/txplane_t7_object_effect_probe.bpa",
    );
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn read_kcall_probe_bpa() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contract-examples/txplane_t7_kcall_probe/out/txplane_t7_kcall_probe.bpa");
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn read_trust_group_pair_bpa() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../contract-examples/txplane_t7_trust_group_pair/out/txplane_t7_trust_group_pair.bpa",
    );
    std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

/// Repackage verified source members with explicit entry declarations using the
/// production packer. The chain still verifies every hash and metadata record.
fn with_entry_bindings(bpa: &[u8], entry_name: &str, bindings: &[(u64, u32)]) -> Vec<u8> {
    with_entry_bindings_from_modules(
        bpa,
        entry_name,
        bindings,
        &[("fib", "contract-examples/txplane_fib_entry/modules/fib")],
    )
}

fn with_entry_bindings_from_modules(
    bpa: &[u8],
    entry_name: &str,
    bindings: &[(u64, u32)],
    source_modules: &[(&str, &str)],
) -> Vec<u8> {
    use std::{
        fs,
        process::Command,
        sync::atomic::{AtomicU64, Ordering},
    };
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = root.join(format!(
        "target/stable-security-bpa/{}-{}",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    let package = txplane_chain::bpa::read_verified_package(bpa).unwrap();
    let mut pack = Command::new("bash");
    pack.arg(root.join("sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh"))
        .arg("pack");
    let mut matched = 0;
    for member in package.modules {
        let source_module = root.join(
            source_modules
                .iter()
                .find(|(name, _)| *name == member.name)
                .unwrap_or_else(|| panic!("missing source-built fixture member {}", member.name))
                .1,
        );
        let module = dir.join(&member.name);
        fs::create_dir_all(module.join("out")).unwrap();
        fs::write(
            module.join("Cargo.toml"),
            format!("[package]\nname = {:?}\nversion = \"0.1.0\"\n", member.name),
        )
        .unwrap();
        fs::write(module.join(format!("out/{}.so", member.name)), member.elf).unwrap();
        // Repackaging changes entry metadata, not the source-built ELF. Keep
        // its producer's sidecar; the packer verifies it against these bytes.
        fs::copy(
            source_module.join(format!("out/{}.so.provenance.json", member.name)),
            module.join(format!("out/{}.so.provenance.json", member.name)),
        )
        .unwrap();
        let layout_source = source_module.join(format!("out/{}_struct_layouts.yaml", member.name));
        fs::copy(
            layout_source,
            module.join(format!("out/{}_struct_layouts.yaml", member.name)),
        )
        .unwrap();
        let mut abi: serde_json::Value = serde_json::from_slice(&member.abi).unwrap();
        for row in abi.as_array_mut().unwrap() {
            for metadata in row["metadata"].as_array_mut().unwrap() {
                let key: Vec<u8> = serde_json::from_value(metadata["key"].clone()).unwrap();
                if key != txplane_artifact::CONTRACT_MANIFEST_METADATA_KEY {
                    continue;
                }
                let bytes: Vec<u8> = serde_json::from_value(metadata["value"].clone()).unwrap();
                let mut envelope: txplane_artifact::ContractManifestEnvelopeV1 =
                    serde_json::from_slice(&bytes).unwrap();
                for entry in &mut envelope.manifest.entries {
                    if entry.name == entry_name {
                        matched += 1;
                        entry.security_bindings = bindings
                            .iter()
                            .enumerate()
                            .map(
                                |(index, &(id, mask))| txplane_artifact::EntrySecurityBindingV1 {
                                    binding_id: index as u32,
                                    module_id: u32::try_from(id).unwrap(),
                                    hook_mask: mask,
                                    config: vec![],
                                    config_refs: None,
                                },
                            )
                            .collect();
                    }
                }
                metadata["value"] =
                    serde_json::to_value(serde_json::to_vec(&envelope).unwrap()).unwrap();
            }
        }
        fs::write(
            module.join("out/package.abi"),
            serde_json::to_vec(&abi).unwrap(),
        )
        .unwrap();
        pack.arg("--module").arg(module);
    }
    assert_eq!(matched, 1, "fixture must name one verified entry");
    let output = dir.join("security.bpa");
    let result = pack.arg("-o").arg(&output).output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let bytes = fs::read(output).unwrap();
    txplane_chain::bpa::read_verified_package(&bytes).unwrap();
    bytes
}

#[cfg(feature = "foundation-e2e")]
fn kernel_symbol(executed: &[u8], name: &str) -> u32 {
    use std::{fs, process::Command};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = root.join(format!(
        "target/stable-security-symbols-{}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    // Read symbols from the exact executed bytes, not a mutable Cargo companion.
    // Strict acceptance builds retain symbols (STRIP=); missing symbols fail.
    let actual = dir.join("executed.elf");
    fs::write(&actual, executed).unwrap();
    let symbols = Command::new("llvm-nm")
        .arg("-C")
        .arg(&actual)
        .output()
        .unwrap();
    fs::remove_file(&actual).unwrap();
    assert!(symbols.status.success());
    let text = String::from_utf8(symbols.stdout).unwrap();
    let matches: Vec<_> = text.lines().filter(|line| line.ends_with(name)).collect();
    assert_eq!(matches.len(), 1, "unique real Kernel symbol {name}");
    u32::from_str_radix(matches[0].split_whitespace().next().unwrap(), 16).unwrap()
}

fn profile(id: u64, security_module_id: u64) -> ExecutionProfile {
    ExecutionProfile {
        id,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(KERNEL_ID),
        security_module_ids: vec![security_module_id],
        kcall_catalog: suite4_builtin_kcall_catalog(),
        error_catalog: BTreeMap::from([(11, "SECURITY_DENY".to_owned())]),
        cost_schedule: BTreeMap::from([("CALL_ENTER".to_owned(), 1)]),
        ..ExecutionProfile::default()
    }
}

fn profile_with_system_hooks(id: u64, hooks: Vec<u64>) -> ExecutionProfile {
    ExecutionProfile {
        id,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(KERNEL_ID),
        security_module_ids: hooks.clone(),
        system_hook_bindings: hooks
            .into_iter()
            .map(
                |security_artifact_id| SystemHookBinding {
                    hook_kind: SystemHookKind::CallEnter,
                    security_artifact_id,
                    handler_export_id: 1,
                    abi_version: 1,
                },
            )
            .collect(),
        kcall_catalog: suite4_builtin_kcall_catalog(),
        error_catalog: BTreeMap::from([(11, "SECURITY_DENY".to_owned())]),
        cost_schedule: BTreeMap::from([("CALL_ENTER".to_owned(), 1)]),
        ..ExecutionProfile::default()
    }
}

fn register_state(runner: &mut TransactionRunner<Recording<VmRouter>>) {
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
        .put_genesis_object(LedgerObject {
            id: SECOND_OBJECT_ID,
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(CALLER),
            object_type_id: 1,
            data: b"second".to_vec(),
        })
        .expect("second genesis object");
    runner
        .put_genesis_object(LedgerObject {
            id: THIRD_OBJECT_ID,
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(CALLER),
            object_type_id: 1,
            data: b"third".to_vec(),
        })
        .expect("third genesis object");
}

fn runner_with_hooks(
    recorder: &Recorder,
    kernel: &[u8],
    include_invalid: bool,
) -> TransactionRunner<Recording<VmRouter>> {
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

    register_state(&mut runner);
    install_kernel_domain(
        &mut runner,
        kernel,
        CALLER,
        1,
        BootstrapIds::STANDALONE,
    )
    .expect("install kernel domain");
    for (id, bytes) in [
        (
            HOOK_ALLOW_ID,
            read_entryprobe_asset("decision_guard_allow.elf"),
        ),
        (
            HOOK_LIMIT_ID,
            read_entryprobe_asset("argument_constraint_fib.elf"),
        ),
    ] {
        runner
            .register_artifact(stable_security::artifact(id, &bytes))
            .expect("security hook");
    }
    if include_invalid {
        runner
            .register_artifact(Artifact::new(
                HOOK_INVALID_ID,
                ArtifactKind::SecurityModule,
                ArtifactFormat::RiscvElf32Le,
                b"not-an-rv32-security-elf".to_vec(),
            ))
            .expect("ledger accepts artifact envelope before VM ELF validation");
    }

    runner
        .register_profile(profile(PROFILE_ALLOW, HOOK_ALLOW_ID))
        .expect("allow profile");
    runner
        .register_profile(profile(PROFILE_LIMIT, HOOK_LIMIT_ID))
        .expect("limit profile");
    if include_invalid {
        runner
            .register_profile(profile(PROFILE_INVALID, HOOK_INVALID_ID))
            .expect("invalid-hook profile envelope");
    }
    runner
        .activate_profile(PROFILE_ALLOW)
        .expect("activate allow profile");
    runner
}

fn bootstrap(runner: &mut TransactionRunner<Recording<VmRouter>>) {
    bootstrap_with_entry_metadata(runner, Vec::new(), Vec::new());
}

fn bootstrap_with_entry_metadata(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    entry_hooks: Vec<EntryHookBinding>,
    effect_bindings: Vec<EffectBinding>,
) {
    let tx = TransactionBuilder::deploy(
        1,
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
    .entry_hooks(entry_hooks)
    .effect_bindings(effect_bindings)
    .caller(CALLER)
    .bound_object(OBJECT_ID, 1, AccessMode::Write)
    .resource_limit(LIMIT)
    .encode()
    .expect("encode fib deploy");
    runner.submit_transaction(&tx).expect("submit fib deploy");
    assert_eq!(
        runner.run_next().expect("fib deploy receipt").status,
        ReceiptStatus::Committed
    );
}

fn invoke(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    tx_id: u64,
    n: u32,
) -> TransactionReceipt {
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let tx = TransactionBuilder::new(tx_id, FIB_ID)
        .caller(CALLER)
        .arguments(encode_prelink_call_arguments(
            "fib",
            "fib_boot_with_params",
            &n.to_le_bytes(),
        ))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT)
        .encode()
        .expect("encode invoke");
    runner.submit_transaction(&tx).expect("submit invoke");
    runner.run_next().expect("invoke receipt")
}

fn bootstrap_stable_entry(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    bindings: &[(u64, u32)],
) {
    let bpa = with_entry_bindings(&read_entry(), "fib_boot_with_params", bindings);
    let tx = TransactionBuilder::deploy(
        1,
        FIB_ID,
        ArtifactFormat::RiscvElf32Le,
        bpa,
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
    .unwrap();
    runner.submit_transaction(&tx).unwrap();
    let receipt = runner.run_next().unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:?}");
}

fn invoke_with_payload(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    tx_id: u64,
    payload: &[u8],
) -> TransactionReceipt {
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let tx = TransactionBuilder::new(tx_id, FIB_ID)
        .caller(CALLER)
        .arguments(encode_prelink_call_arguments(
            "fib",
            "fib_boot_with_params",
            payload,
        ))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT)
        .encode()
        .expect("encode invoke");
    runner.submit_transaction(&tx).expect("submit invoke");
    runner.run_next().expect("invoke receipt")
}

fn stdout(receipt: &TransactionReceipt) -> String {
    receipt
        .events
        .iter()
        .map(|event| String::from_utf8_lossy(event))
        .collect()
}

fn runtime_stdout(receipt: &TransactionReceipt) -> String {
    receipt
        .event_materials
        .iter()
        .filter(|event| {
            event.event_type == RUNTIME_PRINT_EVENT_TYPE
                && event.topics.as_slice() == RUNTIME_PRINT_EVENT_TOPICS
        })
        .map(|event| String::from_utf8_lossy(&event.payload))
        .collect()
}

fn entryprobe_u32_return_trace(value: u32) -> String {
    let bytes = value.to_le_bytes();
    format!(
        "txplane-suite4-result-v1;returned={:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

fn assert_security_deny(receipt: &TransactionReceipt) {
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidEffect),
        "{receipt:?}"
    );
    let failure = receipt
        .failure
        .as_ref()
        .expect("Kernel-published semantic denial");
    assert_eq!(failure.kind, txplane_chain::abi::FailureKind::SemanticError);
    assert_eq!(failure.error_code, 1);
    assert!(
        receipt.changed_objects.is_empty()
            && receipt.created_objects.is_empty()
            && receipt.deleted_objects.is_empty()
            && receipt.events.is_empty()
            && receipt.event_materials.is_empty(),
        "denial must roll back: {receipt:?}"
    );
}

fn suite4_address_from_u32(value: u32) -> [u8; 32] {
    let mut address = [0; 32];
    address[..4].copy_from_slice(&value.to_le_bytes());
    address
}

fn execute_entryprobe_call_enter_hook(
    security_id: u64,
    security_asset: &str,
    grant_count: u32,
    grant_set_ref: u32,
    ancestor_subjects: &[u32],
) -> CallEnterHookDecision {
    let mut stamp = SecurityHookStamp::new(
        900,
        u32::try_from(security_id).expect("fixture security id"),
        read_entryprobe_asset(security_asset),
        grant_set_ref,
    )
    .with_abi_version(SECURITY_HOOK_ABI_V3)
    .with_call_enter_context(
        22,
        7,
        5,
        100,
        u32::from(!ancestor_subjects.is_empty()),
        grant_count,
    );
    stamp.ancestor_count = u32::try_from(ancestor_subjects.len()).expect("fixture ancestor count");
    for (index, subject_id) in ancestor_subjects.iter().copied().enumerate() {
        stamp.ancestors[index] = CallAncestorViewV1 {
            frame_id: u32::try_from(index + 1).expect("fixture frame id"),
            entry_contract_handle: subject_id,
            entry_id: u32::try_from(index).expect("fixture entry id"),
            domain_id: 0,
        };
    }
    execute_call_enter_hook(&stamp).expect("execute EntryProbe security ELF")
}

// Owned test input, deliberately not a second wire record.
#[derive(Clone, Copy)]
struct EffectFixture {
    object_id: u32,
    operation: u32,
    object_type_id: u32,
    source_grant_id: u32,
    recipient: Option<u64>,
}

fn execute_entryprobe_effect_hook(
    security_id: u64,
    security_asset: &str,
    records: Vec<EffectFixture>,
    _historical_epoch_count: u32,
    event_count: u32,
) -> CallEnterHookDecision {
    use txplane_abi::suite::stable_v1::{effect::*, hook::FrameHistoryViewV1};
    let mut objects = Vec::new();
    let mut epochs = Vec::new();
    let mut owners = Vec::new();
    let mut recipients = Vec::<Vec<u8>>::new();
    for row in records {
        let delete = row.operation == LEDGER_DELETE;
        let first = epochs.len() as u32;
        if !delete {
            epochs.push(WriteEpochMaterialV1 {
                grant_id: row.source_grant_id,
                source_frame_id: 1,
            });
        }
        let ownership_ref = if row.operation == LEDGER_CREATE || row.recipient.is_some() {
            let recipient = row.recipient.map_or_else(
                || 150u32.to_le_bytes().to_vec(),
                |address| {
                    let mut bytes = vec![0; 32];
                    bytes[..8].copy_from_slice(&address.to_le_bytes());
                    bytes
                },
            );
            owners.push(OwnershipMaterialV1 {
                source_grant_id: row.source_grant_id,
                source_frame_id: 1,
                bound_state_key: 0,
                recipient_form: if row.recipient.is_some() {
                    RECIPIENT_ADDRESS
                } else {
                    RECIPIENT_CONTRACT
                },
                recipient_offset: 0,
                recipient_length: recipient.len() as u32,
            });
            recipients.push(recipient);
            owners.len() as u32
        } else {
            0
        };
        objects.push(ObjectMaterialV1 {
            object_id: row.object_id,
            operation: row.operation,
            object_type_id: row.object_type_id,
            materialization_ref: if delete { 0 } else { 1 },
            logical_length: if delete { 0 } else { 4 },
            write_epoch_first: first,
            write_epoch_count: u32::from(!delete),
            ownership_ref,
            lifecycle_grant_id: if delete {
                row.source_grant_id
            } else {
                INVALID_GRANT_ID
            },
            lifecycle_frame_id: if delete { 1 } else { INVALID_FRAME_ID },
        });
    }
    let events = (0..event_count)
        .map(|_| EventMaterialV1 {
            source_frame_id: 1,
            emitter_contract_handle: 150,
            event_type: 3,
            ..Default::default()
        })
        .collect::<Vec<_>>();
    let mut material = vec![0; 4096];
    let len = encode_effect_stage_with_ownership_into(
        &mut material,
        &objects,
        &epochs,
        &owners,
        &recipients.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        &events,
        RootResultMaterialV1 {
            root_memory_view_id: 1,
            ..Default::default()
        },
        &[],
    )
    .expect("canonical typed effect fixture");
    material.truncate(len as usize);
    let mut stamp = SecurityHookStamp::new(
        901,
        u32::try_from(security_id).expect("fixture security id"),
        read_entryprobe_asset(security_asset),
        0,
    );
    stamp.tx_effect = Some(riscv32_vm::core::t7_reservation::TxEffectHookStamp {
        effect_material: material,
        frame_history: vec![
            FrameHistoryViewV1::default(),
            FrameHistoryViewV1 {
                parent_frame_id: u32::MAX,
                entry_contract_handle: 150,
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    execute_tx_effect_check_hook(&stamp).expect("execute EntryProbe effect security ELF")
}

fn execute_entryprobe_kcall_hook(
    kcall_id: u32,
    domain_id: u32,
    caller_contract_handle: u32,
) -> CallEnterHookDecision {
    let stamp = SecurityHookStamp::new(
        902,
        ENTRYPROBE_KCALL_CALLER_ID as u32,
        read_entryprobe_asset("kcall_caller_guard.elf"),
        0,
    )
    .with_abi_version(SECURITY_HOOK_ABI_V3)
    .with_kcall_request_context(kcall_id, domain_id, caller_contract_handle);
    execute_kcall_request_hook(&stamp).expect("execute EntryProbe KCall security ELF")
}

fn object_effect_record(
    operation: u32,
    object_type_id: u32,
    source_grant_id: u32,
    recipient: Option<u64>,
) -> EffectFixture {
    EffectFixture {
        object_id: 1,
        operation,
        object_type_id,
        source_grant_id,
        recipient,
    }
}

fn register_entryprobe_security_module(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    security_id: u64,
    security_asset: &str,
) {
    let module = read_entryprobe_asset(security_asset);
    runner
        .register_artifact(stable_security::artifact(security_id, &module))
        .unwrap_or_else(|error| {
            panic!("failed to register EntryProbe security module {security_id}/{security_asset}: {error:?}")
        });
}

fn entryprobe_security_asset(security_id: u64) -> Option<&'static str> {
    match security_id {
        ENTRYPROBE_ALLOW_ID => Some("decision_guard_allow.elf"),
        ENTRYPROBE_DENY_ID => Some("decision_guard_deny.elf"),
        ENTRYPROBE_ARGUMENT_ID => Some("argument_constraint_entryprobe.elf"),
        ENTRYPROBE_EVENT_SCHEMA_ID => Some("event_schema_guard.elf"),
        ENTRYPROBE_NO_REENTRY_ID => Some("no_reentry.elf"),
        ENTRYPROBE_ENTRY_FORM_ID => Some("entry_form_guard.elf"),
        ENTRYPROBE_CALLER_RELATION_ID => Some("caller_relation_guard.elf"),
        ENTRYPROBE_REQUIRED_CAPABILITY_ID => Some("required_capability_guard.elf"),
        ENTRYPROBE_GRANT_SHAPE_ID => Some("grant_shape_guard.elf"),
        ENTRYPROBE_CALLBACK_TOPOLOGY_ID => Some("callback_topology_guard.elf"),
        ENTRYPROBE_KCALL_CALLER_ID => Some("kcall_caller_guard.elf"),
        ENTRYPROBE_EVENT_OBLIGATION_ID => Some("event_obligation_guard.elf"),
        ENTRYPROBE_EFFECT_QUOTA_ID => Some("system_effect_quota_guard.elf"),
        ENTRYPROBE_ASSET_RECIPIENT_ID => Some("asset_recipient_guard.elf"),
        ENTRYPROBE_RECIPIENT_ID => Some("recipient_guard.elf"),
        ENTRYPROBE_GLOBAL_TRANSFER_ID => Some("global_transfer_policy_guard.elf"),
        ENTRYPROBE_GRANT_INVARIANT_ID => Some("grant_lineage_object_invariant_guard.elf"),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntryProbeFixtureFamily {
    StableV3,
}

impl EntryProbeFixtureFamily {
    fn security_abi(self) -> u32 {
        match self {
            Self::StableV3 => SECURITY_HOOK_ABI_V3,
        }
    }

    fn security_asset(self, security_id: u64) -> Option<&'static str> {
        match self {
            Self::StableV3 => entryprobe_security_asset(security_id),
        }
    }
}

fn validate_entryprobe_fixture_family(
    fixture_family: EntryProbeFixtureFamily,
    security_id: u64,
    security_asset: &str,
    system_hook_bindings: &[SystemHookBinding],
    kcall_bindings: &[KCallBinding],
) -> Result<(), String> {
    if fixture_family.security_asset(security_id) != Some(security_asset) {
        return Err(format!(
            "security fixture {security_id}/{security_asset} is outside {fixture_family:?}"
        ));
    }

    let expected_security_abi = fixture_family.security_abi();
    for binding in system_hook_bindings {
        if binding.abi_version != expected_security_abi {
            return Err(format!(
                "security fixture binding ABI {} does not match {fixture_family:?} ABI {expected_security_abi}",
                binding.abi_version
            ));
        }
        if fixture_family
            .security_asset(binding.security_artifact_id)
            .is_none()
        {
            return Err(format!(
                "security system-hook fixture {} is outside {fixture_family:?}",
                binding.security_artifact_id
            ));
        }
    }

    for binding in kcall_bindings {
        for security_artifact_id in &binding.security_module_ids {
            if fixture_family
                .security_asset(*security_artifact_id)
                .is_none()
            {
                return Err(format!(
                    "security KCALL fixture {security_artifact_id} is outside {fixture_family:?}"
                ));
            }
        }
    }
    Ok(())
}

fn entryprobe_profile_runner_with_fixture_family_and_object_types(
    recorder: &Recorder,
    kernel: &[u8],
    profile_id: u64,
    security_id: u64,
    security_asset: &str,
    system_hook_bindings: Vec<SystemHookBinding>,
    kcall_bindings: Vec<KCallBinding>,
    service_artifact_ids: Vec<u64>,
    fixture_family: EntryProbeFixtureFamily,
    additional_object_types: Vec<ObjectType>,
) -> TransactionRunner<Recording<VmRouter>> {
    entryprobe_profile_runner_with_factory(
        recorder,
        kernel,
        profile_id,
        security_id,
        security_asset,
        system_hook_bindings,
        kcall_bindings,
        service_artifact_ids,
        fixture_family,
        additional_object_types,
        TxPlaneRv32Factory::from_environment().expect("selected memory backend"),
    )
}

fn entryprobe_profile_runner_with_factory(
    recorder: &Recorder,
    kernel: &[u8],
    profile_id: u64,
    security_id: u64,
    security_asset: &str,
    system_hook_bindings: Vec<SystemHookBinding>,
    kcall_bindings: Vec<KCallBinding>,
    service_artifact_ids: Vec<u64>,
    fixture_family: EntryProbeFixtureFamily,
    additional_object_types: Vec<ObjectType>,
    factory: TxPlaneRv32Factory,
) -> TransactionRunner<Recording<VmRouter>> {
    let expected_security_abi = fixture_family.security_abi();
    let system_hook_bindings = if system_hook_bindings.is_empty() {
        vec![SystemHookBinding {
            hook_kind: SystemHookKind::CallEnter,
            security_artifact_id: security_id,
            handler_export_id: 1,
            abi_version: expected_security_abi,
        }]
    } else {
        system_hook_bindings
    };
    validate_entryprobe_fixture_family(
        fixture_family,
        security_id,
        security_asset,
        &system_hook_bindings,
        &kcall_bindings,
    )
    .unwrap_or_else(|message| panic!("EntryProbe fixture family validation failed: {message}"));

    let router = recorder.wrap(VmRouter::new().with_backend(VmKind::TxPlaneRv32, factory));
    let mut runner = TransactionRunner::new(
        router,
        RunnerConfig {
            max_resource_limit: LIMIT,
            ..RunnerConfig::default()
        },
    )
    .expect("EntryProbe runner");

    register_state(&mut runner);
    let mut object_type_ids = vec![1];
    for object_type in additional_object_types {
        object_type_ids.push(object_type.id);
        runner
            .register_object_type(object_type)
            .expect("register fixture object type");
    }
    object_type_ids.sort_unstable();
    object_type_ids.dedup();
    install_kernel_domain_with_object_types(
        &mut runner,
        kernel,
        CALLER,
        1,
        &object_type_ids,
        BootstrapIds::STANDALONE,
    )
    .expect("install EntryProbe kernel domain");
    register_entryprobe_security_module(&mut runner, security_id, security_asset);

    for service_artifact_id in &service_artifact_ids {
        runner
            .register_artifact(Artifact::new(
                *service_artifact_id,
                ArtifactKind::Service,
                ArtifactFormat::RiscvElf32Le,
                read_asset("kcall_handler.elf"),
            ))
            .expect("register default service handler");
    }

    for binding in &system_hook_bindings {
        if binding.security_artifact_id == security_id {
            continue;
        }
        let asset = fixture_family
            .security_asset(binding.security_artifact_id)
            .expect("validated EntryProbe system-hook fixture");
        register_entryprobe_security_module(&mut runner, binding.security_artifact_id, asset);
    }
    for binding in &kcall_bindings {
        for security_artifact_id in &binding.security_module_ids {
            if *security_artifact_id == security_id {
                continue;
            }
            let asset = fixture_family
                .security_asset(*security_artifact_id)
                .unwrap_or_else(|| {
                    panic!(
                        "security KCALL fixture {security_artifact_id} must belong to {fixture_family:?}"
                    )
                });
            register_entryprobe_security_module(&mut runner, *security_artifact_id, asset);
        }
    }

    let mut security_module_ids = Vec::new();
    for binding in &system_hook_bindings {
        let artifact_id = binding.security_artifact_id;
        if !security_module_ids.contains(&artifact_id) {
            security_module_ids.push(artifact_id);
        }
    }
    if !artifact_ids_contains(security_module_ids.as_slice(), security_id) {
        security_module_ids.push(security_id);
    }
    for binding in &kcall_bindings {
        for artifact_id in &binding.security_module_ids {
            if !security_module_ids.contains(artifact_id) {
                security_module_ids.push(*artifact_id);
            }
        }
    }

    let mut kcall_catalog = suite4_builtin_kcall_catalog();
    kcall_catalog.extend(kcall_bindings.iter().map(|binding| {
        (
            binding.kcall_id,
            format!("entrypoint-kcall-{}.v1", binding.kcall_id),
        )
    }));

    let profile = ExecutionProfile {
        id: profile_id,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(KERNEL_ID),
        security_module_ids: security_module_ids,
        policy_set: vec![
            PolicySetEntry {
                policy_id: 1,
                artifact_id: None,
                abi_version: 1,
                entry_offset: 0,
                stack_budget: 0,
                trace_requirement: TraceLevel::Full,
            },
            PolicySetEntry {
                policy_id: 2,
                artifact_id: None,
                abi_version: 1,
                entry_offset: 0,
                stack_budget: 0,
                trace_requirement: TraceLevel::Full,
            },
        ],
        trace_level: TraceLevel::Full,
        system_hook_bindings,
        kcall_catalog,
        kcall_bindings,
        service_artifact_ids,
        cost_schedule: BTreeMap::from([("CALL_ENTER".to_owned(), 1)]),
        ..ExecutionProfile::default()
    };
    runner
        .register_profile(profile.clone())
        .expect("register EntryProbe profile");
    runner
        .activate_profile(profile_id)
        .expect("activate EntryProbe profile");
    stable_security::activate(
        &mut runner,
        &profile.security_module_ids,
        &profile.system_hook_bindings,
        &profile.kcall_bindings,
        1,
    );

    runner
}

fn entryprobe_profile_runner_with_object_types(
    recorder: &Recorder,
    kernel: &[u8],
    profile_id: u64,
    security_id: u64,
    security_asset: &str,
    system_hook_bindings: Vec<SystemHookBinding>,
    kcall_bindings: Vec<KCallBinding>,
    service_artifact_ids: Vec<u64>,
    additional_object_types: Vec<ObjectType>,
) -> TransactionRunner<Recording<VmRouter>> {
    entryprobe_profile_runner_with_fixture_family_and_object_types(
        recorder,
        kernel,
        profile_id,
        security_id,
        security_asset,
        system_hook_bindings,
        kcall_bindings,
        service_artifact_ids,
        EntryProbeFixtureFamily::StableV3,
        additional_object_types,
    )
}

fn entryprobe_profile_runner(
    recorder: &Recorder,
    kernel: &[u8],
    profile_id: u64,
    security_id: u64,
    security_asset: &str,
    system_hook_bindings: Vec<SystemHookBinding>,
    kcall_bindings: Vec<KCallBinding>,
    service_artifact_ids: Vec<u64>,
) -> TransactionRunner<Recording<VmRouter>> {
    entryprobe_profile_runner_with_object_types(
        recorder,
        kernel,
        profile_id,
        security_id,
        security_asset,
        system_hook_bindings,
        kcall_bindings,
        service_artifact_ids,
        Vec::new(),
    )
}

fn artifact_ids_contains(artifact_ids: &[u64], artifact_id: u64) -> bool {
    artifact_ids
        .iter()
        .copied()
        .any(|candidate| candidate == artifact_id)
}

fn assert_real_guest(receipt: &TransactionReceipt) {
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:?}");
    assert!(receipt.trace.iter().any(|entry| entry == "txplane-rv32"));
    assert_eq!(
        receipt.resource_usage.native_unit,
        NativeUnit::RiscvInstruction
    );
    assert!(receipt.resource_usage.native_instructions >= MIN_GUEST_CYCLES);
}

fn stable_hcalls() -> [u32; 8] {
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

fn read_kernel() -> Vec<u8> {
    let path = kernel_path();
    std::fs::read(&path)
        .unwrap_or_else(|error| panic!("read required mini-kernel {}: {error}", path.display()))
}

fn entryprobe_runner(
    recorder: &Recorder,
    kernel: &[u8],
    profile_id: u64,
    security_id: u64,
    security_asset: &str,
) -> TransactionRunner<Recording<VmRouter>> {
    entryprobe_profile_runner(
        recorder,
        kernel,
        profile_id,
        security_id,
        security_asset,
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

fn register_entryprobe_contract(runner: &mut TransactionRunner<Recording<VmRouter>>) {
    if runner.contract_manifest(ENTRYPROBE_ID).is_some() {
        return;
    }
    // Exercise the real deployment producer: TXMI, per-entry adapters and the
    // frozen member directory must come from the same verified BPA.
    // EntryProbe's CALLER_SET refers to self::call_router. The paired BPA
    // supplies that real identity instead of replacing it with a test handle.
    let bytes = read_call_router_bpa();
    let tx = TransactionBuilder::deploy(
        99_000,
        ENTRYPROBE_ID,
        ArtifactFormat::RiscvElf32Le,
        bytes,
        EntryAbi {
            entry_id: u32::MAX,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: 256,
            },
            ..EntryAbi::default()
        },
    )
    .caller(CALLER)
    .resource_limit(LIMIT)
    .encode()
    .unwrap();
    runner.submit_transaction(&tx).unwrap();
    let receipt = runner.run_next().unwrap();
    assert_eq!(
        receipt.status,
        ReceiptStatus::Committed,
        "EntryProbe deploy: {receipt:#?}"
    );
}

fn seed_entryprobe_object(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    entryprobe_id: u64,
    id: u64,
    data: &[u8],
) {
    let object_type_id = runner
        .declared_object_type(entryprobe_id, 1)
        .expect("deployed EntryProbe capability type");
    runner
        .put_genesis_object(LedgerObject {
            id,
            version: 0,
            owner: txplane_chain::abi::OwnerIdentity::Account(CALLER),
            object_type_id,
            data: data.to_vec(),
        })
        .expect("seed EntryProbe capability");
}

fn entryprobe_router_id() -> u64 {
    let package = read_verified_package(&read_call_router_bpa()).unwrap();
    let ids = bpa_artifact_ids(&package, ENTRYPROBE_ID).unwrap();
    assert_eq!(ids["entryprobe"], ENTRYPROBE_ID);
    ids["call_router"]
}

fn invoke_call_router(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    contract_id: u64,
    entryprobe_id: u64,
    tx_id: u64,
    function: &str,
    payload: &[u8],
) -> TransactionReceipt {
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let tx = TransactionBuilder::new(tx_id, contract_id)
        .caller(CALLER)
        .contract_dependency(entryprobe_id)
        .arguments(encode_prelink_call_arguments(
            "call_router",
            function,
            payload,
        ))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT)
        .encode()
        .expect("encode call-router invoke");
    runner
        .submit_transaction(&tx)
        .expect("submit call-router invoke");
    runner.run_next().expect("call-router invoke receipt")
}

fn invoke_call_router_with_objects(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    contract_id: u64,
    entryprobe_id: u64,
    tx_id: u64,
    function: &str,
    payload: &[u8],
    objects: &[(u64, AccessMode)],
) -> TransactionReceipt {
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let builder = TransactionBuilder::new(tx_id, contract_id)
        .caller(CALLER)
        .contract_dependency(entryprobe_id)
        .arguments(encode_prelink_call_arguments(
            "call_router",
            function,
            payload,
        ))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT);
    let builder = objects.iter().fold(builder, |builder, (object_id, mode)| {
        builder.object(*object_id, 0, *mode)
    });
    let tx = builder.encode().expect("encode object call-router invoke");
    runner
        .submit_transaction(&tx)
        .expect("submit object call-router invoke");
    runner
        .run_next()
        .expect("object call-router invoke receipt")
}

fn invoke_reentry_a(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    contract_id: u64,
    reentry_b_id: u64,
    tx_id: u64,
    depth: u32,
) -> TransactionReceipt {
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let tx = TransactionBuilder::new(tx_id, contract_id)
        .caller(CALLER)
        .contract_dependency(reentry_b_id)
        .arguments(encode_prelink_call_arguments(
            "reentry_a",
            "start",
            &depth.to_le_bytes(),
        ))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT)
        .encode()
        .expect("encode reentry A invoke");
    runner
        .submit_transaction(&tx)
        .expect("submit reentry A invoke");
    runner.run_next().expect("reentry A invoke receipt")
}

fn invoke_object_effect_probe(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    contract_id: u64,
    tx_id: u64,
    function: &str,
    arguments: &[u32],
) -> TransactionReceipt {
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let payload = arguments
        .iter()
        .flat_map(|argument| argument.to_le_bytes())
        .collect::<Vec<_>>();
    let tx = TransactionBuilder::new(tx_id, contract_id)
        .caller(CALLER)
        .arguments(encode_prelink_call_arguments(
            "object_effect_probe",
            function,
            &payload,
        ))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT)
        .encode()
        .expect("encode object-effect invoke");
    runner
        .submit_transaction(&tx)
        .expect("submit object-effect invoke");
    runner.run_next().expect("object-effect invoke receipt")
}

fn invoke_kcall_probe(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    contract_id: u64,
    tx_id: u64,
    function: &str,
    arguments: &[u32],
) -> TransactionReceipt {
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let payload = arguments
        .iter()
        .flat_map(|argument| argument.to_le_bytes())
        .collect::<Vec<_>>();
    let tx = TransactionBuilder::new(tx_id, contract_id)
        .caller(CALLER)
        .arguments(encode_prelink_call_arguments(
            "kcall_probe",
            function,
            &payload,
        ))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT)
        .encode()
        .expect("encode kcall-probe invoke");
    runner
        .submit_transaction(&tx)
        .expect("submit kcall-probe invoke");
    runner.run_next().expect("kcall-probe invoke receipt")
}

fn invoke_trust_group_caller(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    caller_id: u64,
    direct_id: u64,
    ipc_id: u64,
    tx_id: u64,
    function: &str,
    value: u32,
) -> TransactionReceipt {
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let tx = TransactionBuilder::new(tx_id, caller_id)
        .caller(CALLER)
        .contract_dependency(direct_id)
        .contract_dependency(ipc_id)
        .arguments(encode_prelink_call_arguments(
            "trust_group_caller",
            function,
            &value.to_le_bytes(),
        ))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT)
        .encode()
        .expect("encode trust-group invoke");
    runner
        .submit_transaction(&tx)
        .expect("submit trust-group invoke");
    runner.run_next().expect("trust-group invoke receipt")
}

fn invoke_entryprobe(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    tx_id: u64,
    function: &str,
    payload: &[u8],
) -> TransactionReceipt {
    register_entryprobe_contract(runner);
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let tx = TransactionBuilder::new(tx_id, ENTRYPROBE_ID)
        .caller(CALLER)
        .contract_dependency(entryprobe_router_id())
        .arguments(encode_prelink_call_arguments(
            "entryprobe",
            function,
            payload,
        ))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT)
        .encode()
        .expect("encode EntryProbe invoke");
    runner
        .submit_transaction(&tx)
        .expect("submit EntryProbe invoke");
    runner.run_next().expect("EntryProbe invoke receipt")
}

fn invoke_entryprobe_grant_pair(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    tx_id: u64,
    payload: &[u8],
) -> TransactionReceipt {
    register_entryprobe_contract(runner);
    seed_entryprobe_object(runner, ENTRYPROBE_ID, CAPABILITY_OBJECT_ID, b"second");
    seed_entryprobe_object(runner, ENTRYPROBE_ID, EXTRA_CAPABILITY_OBJECT_ID, b"third");
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let tx = TransactionBuilder::new(tx_id, ENTRYPROBE_ID)
        .caller(CALLER)
        .contract_dependency(entryprobe_router_id())
        .arguments(encode_prelink_call_arguments(
            "entryprobe",
            "grant_pair_probe",
            payload,
        ))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT)
        .object(CAPABILITY_OBJECT_ID, 0, AccessMode::Read)
        .object(EXTRA_CAPABILITY_OBJECT_ID, 0, AccessMode::Write)
        .encode()
        .expect("encode object EntryProbe invoke");
    runner
        .submit_transaction(&tx)
        .expect("submit object EntryProbe invoke");
    runner.run_next().expect("object EntryProbe invoke receipt")
}

fn deploy_bpa_fixture(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    tx_id: u64,
    package_root_id: u64,
    bpa: Vec<u8>,
    module: &str,
    function: &str,
) -> BTreeMap<String, u64> {
    let package = read_verified_package(&bpa).expect("verify fixture BPA");
    let artifact_ids =
        bpa_artifact_ids(&package, package_root_id).expect("derive fixture member identities");
    let placeholder = EntryAbi {
        abi_version: 1,
        argument_layout: ArgumentLayout::RawBytes {
            min_len: 0,
            max_len: u32::MAX,
        },
        loader: txplane_chain::abi::EntryLoader::PrelinkDynamic {
            symbol: "__txplane_entry_placeholder".to_owned(),
            module: module.to_owned(),
            function: function.to_owned(),
        },
        entry_id: u32::MAX,
        ..EntryAbi::default()
    };
    let deploy = TransactionBuilder::deploy(
        tx_id,
        package_root_id,
        ArtifactFormat::RiscvElf32Le,
        bpa,
        placeholder,
    )
    .caller(CALLER)
    .resource_limit(LIMIT)
    .encode()
    .expect("encode fixture BPA deployment");
    runner
        .submit_transaction(&deploy)
        .expect("submit fixture BPA deployment");
    let receipt = runner.run_next().expect("fixture BPA deployment receipt");
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:?}");
    artifact_ids
}

fn invoke_bpa_member(
    runner: &mut TransactionRunner<Recording<VmRouter>>,
    tx_id: u64,
    contract_id: u64,
    dependency_id: u64,
    module: &str,
    function: &str,
    payload: &[u8],
) -> TransactionReceipt {
    let gas_version = runner
        .gas_object(GAS_OBJECT_ID)
        .expect("gas object")
        .version;
    let tx = TransactionBuilder::new(tx_id, contract_id)
        .caller(CALLER)
        .contract_dependency(dependency_id)
        .arguments(encode_prelink_call_arguments(module, function, payload))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(gas_version)
        .resource_limit(LIMIT)
        .encode()
        .expect("encode fixture member invoke");
    runner
        .submit_transaction(&tx)
        .expect("submit fixture member invoke");
    runner.run_next().expect("fixture member invoke receipt")
}

fn assert_real_entryprobe_guest(receipt: &TransactionReceipt) {
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:?}");
    assert!(receipt.trace.iter().any(|entry| entry == "txplane-rv32"));
    assert_eq!(
        receipt.resource_usage.native_unit,
        NativeUnit::RiscvInstruction
    );
    assert!(
        receipt.resource_usage.native_instructions > 0,
        "{receipt:?}"
    );
}

fn assert_entryprobe_effect(receipt: &TransactionReceipt, recipient_id: u32, amount: u32) {
    assert_real_entryprobe_guest(receipt);
    assert!(
        receipt
            .trace
            .iter()
            .any(|entry| entry == "txplane-rv32:stage"),
        "effect was not sealed by the guest kernel: {receipt:?}"
    );
    assert_eq!(receipt.event_materials.len(), 2, "{receipt:?}");
    let event = receipt
        .event_materials
        .iter()
        .find(|event| event.event_type == 3 && event.topics.as_slice() == ENTRYPROBE_EVENT_TOPICS)
        .unwrap_or_else(|| panic!("EntryProbe business event is missing: {receipt:?}"));
    assert_eq!(event.source_frame_id, 0);
    // EntryProbe is the only contract import in this self-contained fixture,
    // so its canonical root contract handle is zero.
    assert_eq!(event.emitter_contract_handle, 0);
    assert_eq!(event.event_type, 3);
    assert_eq!(event.topics, ENTRYPROBE_EVENT_TOPICS);
    let mut expected_payload = Vec::with_capacity(8);
    expected_payload.extend_from_slice(&recipient_id.to_le_bytes());
    expected_payload.extend_from_slice(&amount.to_le_bytes());
    assert_eq!(event.payload, expected_payload);
    let runtime_log = receipt
        .event_materials
        .iter()
        .find(|event| {
            event.event_type == RUNTIME_PRINT_EVENT_TYPE
                && event.topics.as_slice() == RUNTIME_PRINT_EVENT_TOPICS
        })
        .unwrap_or_else(|| panic!("effect_probe runtime log is missing: {receipt:?}"));
    assert_eq!(
        runtime_log.payload,
        format!("effect_probe entry called, recipient_id={recipient_id}, amount={amount}\n")
            .as_bytes()
    );
    assert_eq!(receipt.events.len(), 2, "{receipt:?}");
    assert!(receipt.events.contains(&event.payload));
    assert!(receipt.events.contains(&runtime_log.payload));
    assert_eq!(
        receipt.resource_usage.kcalls, 3,
        "business EVENT + println EVENT + RETURN: {receipt:?}"
    );
}

/// Exercise the actual EntryProbe entryprobe.so, its five-entry ABI and the example security module together.
#[test]
fn tech_point_7_entryprobe_contract_executes_public_guarded_and_effect_entries() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_runner(
        &recorder,
        &kernel,
        70,
        ENTRYPROBE_ALLOW_ID,
        "decision_guard_allow.elf",
    );

    let public = invoke_entryprobe(&mut runner, 63, "public_noop", &[]);
    assert_real_entryprobe_guest(&public);
    let public_log = runtime_stdout(&public);
    assert_eq!(public_log, "public_noop entry called\n");
    eprintln!("[EntryProbe/public_noop] guest_log={public_log:?}");

    let log_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-logs/tech-point-7-entryprobe.log");
    write_runtime_events(
        &public,
        &log_path,
        RUNTIME_PRINT_EVENT_TYPE,
        RUNTIME_PRINT_EVENT_TOPICS.to_vec(),
    )
    .expect("write public_noop runtime events");
    assert!(
        public
            .trace
            .iter()
            .any(|line| line.contains(ENTRYPROBE_PUBLIC_EXIT_TRACE)),
        "public_noop Kernel return status is missing: {public:?}"
    );
    let guarded = invoke_entryprobe(&mut runner, 64, "guarded_value", &50_u32.to_le_bytes());
    assert_real_entryprobe_guest(&guarded);
    assert!(
        guarded
            .trace
            .iter()
            .any(|line| line.contains(ENTRYPROBE_GUARDED_50_EXIT_TRACE)),
        "guarded_value Kernel return status is missing: {guarded:?}"
    );
    let guarded_log = runtime_stdout(&guarded);
    assert_eq!(guarded_log, "guarded_value entry called\n");
    eprintln!("[EntryProbe/guarded_value] guest_log={guarded_log:?}");

    let mut effect_args = Vec::new();
    effect_args.extend_from_slice(&7_u32.to_le_bytes());
    effect_args.extend_from_slice(&99_u32.to_le_bytes());
    let effect = invoke_entryprobe(&mut runner, 65, "effect_probe", &effect_args);
    assert_entryprobe_effect(&effect, 7, 99);
    let effect_log = runtime_stdout(&effect);
    assert_eq!(
        effect_log,
        "effect_probe entry called, recipient_id=7, amount=99\n"
    );
    eprintln!(
        "[EntryProbe/effect_probe] guest_log={:?} status={:?} instructions={} kcalls={} event={:?} trace={:?}",
        effect_log,
        effect.status,
        effect.resource_usage.native_instructions,
        effect.resource_usage.kcalls,
        effect.event_materials.first(),
        effect.trace
    );
}

/// CallRouter must enter EntryProbe across domains through the frozen KCALL_CALL import. The mini-kernel constructs
/// CALL_ENTER for the root and target entries and passes the target ABI result back unchanged. A direct host call
/// or same-domain jump would bypass this check.
#[test]
fn tech_point_7_call_router_executes_real_cross_domain_public_call() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_runner(
        &recorder,
        &kernel,
        83,
        ENTRYPROBE_ALLOW_ID,
        "decision_guard_allow.elf",
    );
    let bpa = read_call_router_bpa();
    let package = read_verified_package(&bpa).expect("verify call-router BPA");
    let artifact_ids =
        bpa_artifact_ids(&package, CALL_ROUTER_PACKAGE_ROOT_ID).expect("derive member identities");
    let entryprobe_id = artifact_ids["entryprobe"];
    let call_router_id = artifact_ids["call_router"];
    let placeholder = EntryAbi {
        abi_version: 1,
        argument_layout: ArgumentLayout::RawBytes {
            min_len: 0,
            max_len: u32::MAX,
        },
        loader: txplane_chain::abi::EntryLoader::PrelinkDynamic {
            symbol: "__txplane_entry_placeholder".to_owned(),
            module: "call_router".to_owned(),
            function: "call_public".to_owned(),
        },
        entry_id: u32::MAX,
        ..EntryAbi::default()
    };
    let deploy = TransactionBuilder::deploy(
        829,
        CALL_ROUTER_PACKAGE_ROOT_ID,
        ArtifactFormat::RiscvElf32Le,
        bpa,
        placeholder,
    )
    .caller(CALLER)
    .resource_limit(LIMIT)
    .encode()
    .expect("encode call-router BPA deployment");
    runner
        .submit_transaction(&deploy)
        .expect("submit call-router BPA deployment");
    let deployed = runner.run_next().expect("call-router deployment receipt");
    assert_eq!(deployed.status, ReceiptStatus::Committed, "{deployed:?}");
    assert_eq!(
        runner
            .contract_manifest(entryprobe_id)
            .unwrap()
            .prelink_entry_signatures[0]
            .returns,
        vec![PrelinkParamKind::U32],
    );

    let receipt = invoke_call_router(
        &mut runner,
        call_router_id,
        entryprobe_id,
        830,
        "call_public",
        &[],
    );
    assert_real_entryprobe_guest(&receipt);
    assert_eq!(receipt.resource_usage.cross_domain_calls, 1, "{receipt:?}");
    assert_eq!(runtime_stdout(&receipt), "public_noop entry called\n");

    seed_entryprobe_object(&mut runner, entryprobe_id, CAPABILITY_OBJECT_ID, b"second");
    let capability = invoke_call_router_with_objects(
        &mut runner,
        call_router_id,
        entryprobe_id,
        831,
        "call_capability",
        &77_u32.to_le_bytes(),
        &[(CAPABILITY_OBJECT_ID, AccessMode::Read)],
    );
    assert_real_entryprobe_guest(&capability);
    assert_eq!(
        capability.resource_usage.cross_domain_calls, 1,
        "{capability:?}"
    );
    assert_eq!(
        runtime_stdout(&capability),
        "capability_probe entry called, marker=77\n"
    );

    let nonempty_then_empty = invoke_call_router_with_objects(
        &mut runner,
        call_router_id,
        entryprobe_id,
        832,
        "call_capability",
        &0x212_u32.to_le_bytes(),
        &[(CAPABILITY_OBJECT_ID, AccessMode::Read)],
    );
    assert_real_entryprobe_guest(&nonempty_then_empty);
    assert_eq!(nonempty_then_empty.resource_usage.cross_domain_calls, 2);
    assert_eq!(
        runtime_stdout(&nonempty_then_empty),
        "capability_probe entry called, marker=530\npublic_noop entry called\n"
    );
}

/// Suite 4 executes A.start -> B.bounce -> A.start as two cross-domain KCALL_CALLs. The frozen manifest binds B's
/// callback to A EntryID 0. Its return value must travel back through B to the root A.
#[test]
fn tech_point_7_reentry_pair_executes_real_cross_domain_a_b_a_cycle() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_runner(
        &recorder,
        &kernel,
        84,
        ENTRYPROBE_ALLOW_ID,
        "decision_guard_allow.elf",
    );
    let bpa = read_reentry_pair_bpa();
    let package = read_verified_package(&bpa).expect("verify reentry-pair BPA");
    let artifact_ids = bpa_artifact_ids(&package, REENTRY_PAIR_PACKAGE_ROOT_ID)
        .expect("derive reentry identities");
    let reentry_a_id = artifact_ids["reentry_a"];
    let reentry_b_id = artifact_ids["reentry_b"];
    let placeholder = EntryAbi {
        abi_version: 1,
        argument_layout: ArgumentLayout::RawBytes {
            min_len: 0,
            max_len: u32::MAX,
        },
        loader: txplane_chain::abi::EntryLoader::PrelinkDynamic {
            symbol: "__txplane_entry_placeholder".to_owned(),
            module: "reentry_a".to_owned(),
            function: "start".to_owned(),
        },
        entry_id: u32::MAX,
        ..EntryAbi::default()
    };
    let deploy = TransactionBuilder::deploy(
        831,
        REENTRY_PAIR_PACKAGE_ROOT_ID,
        ArtifactFormat::RiscvElf32Le,
        bpa,
        placeholder,
    )
    .caller(CALLER)
    .resource_limit(LIMIT)
    .encode()
    .expect("encode reentry-pair BPA deployment");
    runner
        .submit_transaction(&deploy)
        .expect("submit reentry-pair BPA deployment");
    let deployed = runner.run_next().expect("reentry-pair deployment receipt");
    assert_eq!(deployed.status, ReceiptStatus::Committed, "{deployed:?}");

    let receipt = invoke_reentry_a(&mut runner, reentry_a_id, reentry_b_id, 832, 1);
    assert_real_entryprobe_guest(&receipt);
    assert_eq!(receipt.resource_usage.cross_domain_calls, 2, "{receipt:?}");
    assert_eq!(
        runtime_stdout(&receipt),
        concat!(
            "reentry A start depth=1\n",
            "reentry B bounce depth=1\n",
            "reentry A start depth=0\n",
        ),
    );
}

/// SystemEffectQuotaGuard V2 limits the total and the CREATE/UPDATE/DELETE/TRANSFER categories. Assert against
/// canonical rows the executor actually writes to the hook reservation.
#[test]
fn tech_point_7_system_effect_quota_guard_enforces_operation_classes() {
    let create = object_effect_record(1, 7, 2, None);
    assert_eq!(
        execute_entryprobe_effect_hook(
            ENTRYPROBE_EFFECT_QUOTA_ID,
            "system_effect_quota_guard.elf",
            vec![create],
            1,
            1,
        ),
        CallEnterHookDecision::Allow
    );
    assert_eq!(
        execute_entryprobe_effect_hook(
            ENTRYPROBE_EFFECT_QUOTA_ID,
            "system_effect_quota_guard.elf",
            vec![
                create,
                EffectFixture {
                    object_id: 2,
                    ..create
                },
                EffectFixture {
                    object_id: 3,
                    ..create
                },
            ],
            3,
            1,
        ),
        CallEnterHookDecision::Deny { module_status: 1 }
    );
    assert_eq!(
        execute_entryprobe_effect_hook(
            ENTRYPROBE_EFFECT_QUOTA_ID,
            "system_effect_quota_guard.elf",
            vec![create],
            1,
            2,
        ),
        CallEnterHookDecision::Deny { module_status: 1 }
    );
}

#[test]
fn tech_point_7_recipient_guard_enforces_canonical_ownership_recipient() {
    for (recipient, decision) in [
        (None, CallEnterHookDecision::Allow),
        (Some(77), CallEnterHookDecision::Allow),
        (Some(88), CallEnterHookDecision::Deny { module_status: 1 }),
    ] {
        assert_eq!(
            execute_entryprobe_effect_hook(
                ENTRYPROBE_RECIPIENT_ID,
                "recipient_guard.elf",
                vec![object_effect_record(1, 7, 2, recipient)],
                1,
                0,
            ),
            decision
        );
    }
}

/// In the Suite 4 terminal path EntryProbe stages a canonical asset record via KCALL_EVENT. The RV32
/// TX_EFFECT_CHECK module decides whether to commit. Rejection precedes ledger publication and must keep
/// provisional guest material out of the receipt.
#[test]
fn tech_point_7_asset_recipient_guard_checks_final_effect_atomically() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_profile_runner(
        &recorder,
        &kernel,
        133,
        ENTRYPROBE_ASSET_RECIPIENT_ID,
        "asset_recipient_guard.elf",
        vec![SystemHookBinding {
            hook_kind: SystemHookKind::TxEffectCheck,
            security_artifact_id: ENTRYPROBE_ASSET_RECIPIENT_ID,
            handler_export_id: 1,
            abi_version: SECURITY_HOOK_ABI_V3,
        }],
        Vec::new(),
        Vec::new(),
    );
    let arguments = |recipient_id: u32, amount: u32| {
        let mut bytes = Vec::with_capacity(8);
        bytes.extend_from_slice(&recipient_id.to_le_bytes());
        bytes.extend_from_slice(&amount.to_le_bytes());
        bytes
    };

    let allowed = invoke_entryprobe(&mut runner, 1270, "effect_probe", &arguments(7, 99));
    assert_entryprobe_effect(&allowed, 7, 99);
    assert!(allowed.resource_usage.native_instructions > 0);

    let denied = invoke_entryprobe(&mut runner, 1271, "effect_probe", &arguments(8, 99));
    assert_eq!(
        denied.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidEffect),
        "{denied:?}"
    );
    assert!(runtime_stdout(&denied).is_empty(), "{denied:?}");
    assert!(denied.changed_objects.is_empty(), "{denied:?}");
    assert!(denied.created_objects.is_empty(), "{denied:?}");
    assert!(denied.deleted_objects.is_empty(), "{denied:?}");
    assert!(denied.events.is_empty(), "{denied:?}");
    assert!(denied.event_materials.is_empty(), "{denied:?}");
    assert_eq!(
        denied.failure.as_ref().map(|failure| failure.error_code),
        Some(1),
        "{denied:?}"
    );
}

#[test]
fn tech_point_7_global_transfer_policy_guard_combines_transfer_facts() {
    let allowed = object_effect_record(1, 0x8000_0000, 2, Some(77));
    assert_eq!(
        execute_entryprobe_effect_hook(
            ENTRYPROBE_GLOBAL_TRANSFER_ID,
            "global_transfer_policy_guard.elf",
            vec![allowed],
            1,
            0,
        ),
        CallEnterHookDecision::Allow
    );
    for denied_rows in [
        vec![object_effect_record(1, 8, 2, Some(77))],
        vec![object_effect_record(1, 0x8000_0000, 2, Some(88))],
        vec![
            allowed,
            EffectFixture {
                object_id: 2,
                ..allowed
            },
        ],
    ] {
        assert_eq!(
            execute_entryprobe_effect_hook(
                ENTRYPROBE_GLOBAL_TRANSFER_ID,
                "global_transfer_policy_guard.elf",
                denied_rows,
                1,
                0,
            ),
            CallEnterHookDecision::Deny { module_status: 1 }
        );
    }
}

/// ObjectID is dense and transaction-local. This version protects the lineage of objects from Grant=1. It cannot
/// identify every system object persistently.
#[test]
fn tech_point_7_grant_lineage_object_invariant_guard_protects_source_grant() {
    for (row, decision) in [
        (
            object_effect_record(2, 0, 1, None),
            CallEnterHookDecision::Allow,
        ),
        (
            object_effect_record(3, 0, 1, None),
            CallEnterHookDecision::Deny { module_status: 1 },
        ),
        (
            object_effect_record(2, 0, 1, Some(77)),
            CallEnterHookDecision::Deny { module_status: 1 },
        ),
        (
            object_effect_record(3, 0, 2, None),
            CallEnterHookDecision::Allow,
        ),
    ] {
        assert_eq!(
            execute_entryprobe_effect_hook(
                ENTRYPROBE_GRANT_INVARIANT_ID,
                "grant_lineage_object_invariant_guard.elf",
                vec![row],
                1,
                0,
            ),
            decision
        );
    }
}

/// The profile compatibility path provides KCallID, DomainID and caller ContractHandle for GovernanceOnlyGuard.
/// Governance at each KCALL trap needs its own check.
#[test]
fn tech_point_7_kcall_caller_guard_checks_selected_kcall_and_caller_identity() {
    assert_eq!(
        execute_entryprobe_kcall_hook(KCALL_SERVICE, 0, 150),
        CallEnterHookDecision::Allow
    );
    assert_eq!(
        execute_entryprobe_kcall_hook(KCALL_SERVICE, 1, 150),
        CallEnterHookDecision::Deny { module_status: 1 }
    );
    assert_eq!(
        execute_entryprobe_kcall_hook(KCALL_SERVICE, 0, 0),
        CallEnterHookDecision::Deny { module_status: 1 }
    );
    assert_eq!(
        execute_entryprobe_kcall_hook(4, 0, 150),
        CallEnterHookDecision::Deny { module_status: 1 }
    );
}

#[test]
fn tech_point_7_entryprobe_fixture_family_validation_is_fail_closed() {
    let wrong_abi_binding = SystemHookBinding {
        hook_kind: SystemHookKind::CallEnter,
        security_artifact_id: ENTRYPROBE_ALLOW_ID,
        handler_export_id: 1,
        abi_version: 1, // retired Security V1 must fail closed
    };
    let error = validate_entryprobe_fixture_family(
        EntryProbeFixtureFamily::StableV3,
        ENTRYPROBE_ALLOW_ID,
        "decision_guard_allow.elf",
        &[wrong_abi_binding],
        &[],
    )
    .expect_err("V2 runner must reject a V1 binding without rewriting it");
    assert!(error.contains("does not match"), "{error}");
}

/// The Suite 4 manifest supplies the lifecycle and failure entries and creatable_object_types=[7] to RV32
/// execution. The chain must atomically commit the net ledger effects of the mini-kernel's
/// CREATE/UPDATE/DELETE/TRANSFER EffectMaterial.
#[test]
fn tech_point_7_object_effect_probe_executes_complete_lifecycle_matrix() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let effect_hooks = [
        (ENTRYPROBE_EFFECT_QUOTA_ID, "system_effect_quota_guard.elf"),
        (ENTRYPROBE_RECIPIENT_ID, "recipient_guard.elf"),
        (
            ENTRYPROBE_GLOBAL_TRANSFER_ID,
            "global_transfer_policy_guard.elf",
        ),
    ];
    let mut runner = entryprobe_profile_runner_with_object_types(
        &recorder,
        &kernel,
        85,
        effect_hooks[0].0,
        effect_hooks[0].1,
        effect_hooks
            .iter()
            .map(|(security_artifact_id, _)| SystemHookBinding {
                hook_kind: SystemHookKind::TxEffectCheck,
                security_artifact_id: *security_artifact_id,
                handler_export_id: 1,
                abi_version: SECURITY_HOOK_ABI_V3,
            })
            .collect(),
        Vec::new(),
        Vec::new(),
        vec![ObjectType {
            id: 7,
            layout_ref: 7,
            max_logical_length: 4,
            transfer_policy: ObjectTransferPolicy {
                transferable: true,
                allowed_recipient_kinds: vec![OwnerKind::Address],
                ..ObjectTransferPolicy::default()
            },
        }],
    );

    let bpa = read_object_effect_probe_bpa();
    let package = read_verified_package(&bpa).expect("verify object-effect BPA");
    let artifact_ids = bpa_artifact_ids(&package, OBJECT_EFFECT_PACKAGE_ROOT_ID)
        .expect("derive object-effect identity");
    let contract_id = artifact_ids["object_effect_probe"];
    let placeholder = EntryAbi {
        abi_version: 1,
        argument_layout: ArgumentLayout::RawBytes {
            min_len: 0,
            max_len: u32::MAX,
        },
        loader: txplane_chain::abi::EntryLoader::PrelinkDynamic {
            symbol: "__txplane_entry_placeholder".to_owned(),
            module: "object_effect_probe".to_owned(),
            function: "create_object".to_owned(),
        },
        entry_id: u32::MAX,
        ..EntryAbi::default()
    };
    let deploy = TransactionBuilder::deploy(
        833,
        OBJECT_EFFECT_PACKAGE_ROOT_ID,
        ArtifactFormat::RiscvElf32Le,
        bpa,
        placeholder,
    )
    .caller(CALLER)
    .resource_limit(LIMIT)
    .encode()
    .expect("encode object-effect BPA deployment");
    runner
        .submit_transaction(&deploy)
        .expect("submit object-effect BPA deployment");
    let deployed = runner.run_next().expect("object-effect deployment receipt");
    assert_eq!(deployed.status, ReceiptStatus::Committed, "{deployed:?}");
    let manifest = runner
        .contract_manifest(contract_id)
        .expect("deployed object-effect manifest");
    assert_eq!(
        manifest.creatable_object_types,
        [runner.declared_object_type(contract_id, 7).unwrap()]
    );
    let mut exported_names: Vec<_> = manifest
        .prelink_entry_signatures
        .iter()
        .map(|entry| entry.function.as_str())
        .collect();
    exported_names.sort_unstable();
    assert_eq!(
        exported_names,
        [
            "bulk_update",
            "create_object",
            "create_then_fail",
            "delete_object",
            "mixed_effects",
            "transfer_object",
            "update_object"
        ]
    );
    assert!(
        manifest
            .prelink_entry_signatures
            .iter()
            .all(|entry| entry.returns == [PrelinkParamKind::U32])
    );

    let created = invoke_object_effect_probe(&mut runner, contract_id, 834, "create_object", &[10]);
    assert_real_entryprobe_guest(&created);
    assert_eq!(created.created_objects.len(), 1, "{created:?}");
    let created_id = created.created_objects[0];
    assert_eq!(
        runner.object(created_id).unwrap().data,
        10_u32.to_le_bytes()
    );

    let before_failure = runner.snapshot().durable_evidence();
    let gas_before_failure = runner.gas_object(GAS_OBJECT_ID).unwrap().clone();
    let failed =
        invoke_object_effect_probe(&mut runner, contract_id, 8340, "create_then_fail", &[11]);
    assert_eq!(
        failed.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidEffect)
    );
    assert_eq!(failed.failure.as_ref().unwrap().error_code, 0x7412);
    assert!(failed.resource_usage.native_instructions > 0);
    assert!(failed.created_objects.is_empty());
    assert!(failed.changed_objects.is_empty());
    assert!(failed.deleted_objects.is_empty());
    let fee = failed
        .fee_settlement
        .as_ref()
        .expect("business failure pays Gas");
    assert!(fee.fee_amount > 0);
    let gas_after_failure = runner.gas_object(GAS_OBJECT_ID).unwrap();
    assert_eq!(gas_after_failure.version, gas_before_failure.version + 1);
    assert_eq!(
        gas_after_failure.balance,
        gas_before_failure.balance - fee.fee_amount
    );
    let after_failure = runner.snapshot().durable_evidence();
    for key in ["objects", "bindings", "next_object_id", "gas_locks"] {
        assert_eq!(
            before_failure[key], after_failure[key],
            "rollback changed {key}"
        );
    }

    let updated =
        invoke_object_effect_probe(&mut runner, contract_id, 835, "update_object", &[20, 21]);
    assert_real_entryprobe_guest(&updated);
    assert_eq!(updated.created_objects.len(), 1, "{updated:?}");
    let updated_id = updated.created_objects[0];
    assert_eq!(
        updated_id,
        created_id + 1,
        "failed CREATE must not consume an ID"
    );
    assert_eq!(
        runner.object(updated_id).unwrap().data,
        21_u32.to_le_bytes()
    );

    let deleted = invoke_object_effect_probe(&mut runner, contract_id, 836, "delete_object", &[30]);
    assert_real_entryprobe_guest(&deleted);
    assert!(deleted.created_objects.is_empty(), "{deleted:?}");
    assert!(deleted.deleted_objects.is_empty(), "{deleted:?}");

    let recipient = 77_u32;
    let transferred = invoke_object_effect_probe(
        &mut runner,
        contract_id,
        837,
        "transfer_object",
        &[40, recipient],
    );
    assert_real_entryprobe_guest(&transferred);
    assert_eq!(transferred.created_objects.len(), 1, "{transferred:?}");
    let transferred_id = transferred.created_objects[0];
    assert_eq!(
        runner.object(transferred_id).unwrap().owner,
        txplane_chain::abi::OwnerIdentity::Address(suite4_address_from_u32(recipient))
    );

    let mixed = invoke_object_effect_probe(
        &mut runner,
        contract_id,
        838,
        "mixed_effects",
        &[50, recipient],
    );
    assert_real_entryprobe_guest(&mixed);
    assert_eq!(mixed.created_objects.len(), 2, "{mixed:?}");
    assert!(mixed.deleted_objects.is_empty(), "{mixed:?}");
    let mixed_objects = mixed
        .created_objects
        .iter()
        .map(|id| runner.object(*id).unwrap())
        .collect::<Vec<_>>();
    assert!(
        mixed_objects
            .iter()
            .any(|object| object.data == 50_u32.to_le_bytes())
    );
    assert!(mixed_objects.iter().any(|object| {
        object.data == 52_u32.to_le_bytes()
            && object.owner
                == txplane_chain::abi::OwnerIdentity::Address(suite4_address_from_u32(recipient))
    }));
}

/// The five Suite 4 KCallProbe entries exercise actual mini-kernel dispatch for EVENT, OBJECT_CREATE,
/// OBJECT_DELETE, OBJECT_TRANSFER and OBJECT_LOOKUP. A host fixture that constructs a receipt would skip dispatch.
#[test]
fn tech_point_7_kcall_probe_executes_one_entry_per_kcall_family() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_profile_runner_with_object_types(
        &recorder,
        &kernel,
        86,
        ENTRYPROBE_ALLOW_ID,
        "decision_guard_allow.elf",
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![ObjectType {
            id: 7,
            layout_ref: 7,
            max_logical_length: 4,
            transfer_policy: ObjectTransferPolicy {
                transferable: true,
                allowed_recipient_kinds: vec![OwnerKind::Address],
                ..ObjectTransferPolicy::default()
            },
        }],
    );

    let bpa = read_kcall_probe_bpa();
    let package = read_verified_package(&bpa).expect("verify kcall-probe BPA");
    let artifact_ids = bpa_artifact_ids(&package, KCALL_PROBE_PACKAGE_ROOT_ID)
        .expect("derive kcall-probe identity");
    let contract_id = artifact_ids["kcall_probe"];
    let placeholder = EntryAbi {
        abi_version: 1,
        argument_layout: ArgumentLayout::RawBytes {
            min_len: 0,
            max_len: u32::MAX,
        },
        loader: txplane_chain::abi::EntryLoader::PrelinkDynamic {
            symbol: "__txplane_entry_placeholder".to_owned(),
            module: "kcall_probe".to_owned(),
            function: "emit_event".to_owned(),
        },
        entry_id: u32::MAX,
        ..EntryAbi::default()
    };
    let deploy = TransactionBuilder::deploy(
        839,
        KCALL_PROBE_PACKAGE_ROOT_ID,
        ArtifactFormat::RiscvElf32Le,
        bpa,
        placeholder,
    )
    .caller(CALLER)
    .resource_limit(LIMIT)
    .encode()
    .expect("encode kcall-probe BPA deployment");
    runner
        .submit_transaction(&deploy)
        .expect("submit kcall-probe BPA deployment");
    let deployed = runner.run_next().expect("kcall-probe deployment receipt");
    assert_eq!(deployed.status, ReceiptStatus::Committed, "{deployed:?}");
    let manifest = runner
        .contract_manifest(contract_id)
        .expect("deployed kcall-probe manifest");
    assert_eq!(
        manifest.creatable_object_types,
        [runner.declared_object_type(contract_id, 7).unwrap()]
    );
    assert_eq!(manifest.prelink_entry_signatures.len(), 5);

    let event_value = 0x1122_3344_u32;
    let event = invoke_kcall_probe(&mut runner, contract_id, 840, "emit_event", &[event_value]);
    assert_real_entryprobe_guest(&event);
    let business_event = event
        .event_materials
        .iter()
        .find(|material| {
            material.event_type == 3 && material.topics.as_slice() == b"t7.kcall-probe"
        })
        .unwrap_or_else(|| panic!("KCallProbe event material is missing: {event:?}"));
    assert_eq!(business_event.payload, event_value.to_le_bytes());
    assert!(
        event.resource_usage.kcalls >= 2,
        "EVENT + RETURN: {event:?}"
    );

    let created = invoke_kcall_probe(&mut runner, contract_id, 841, "create_object", &[10]);
    assert_real_entryprobe_guest(&created);
    assert_eq!(created.created_objects.len(), 1, "{created:?}");
    assert_eq!(
        runner.object(created.created_objects[0]).unwrap().data,
        10_u32.to_le_bytes()
    );

    let deleted = invoke_kcall_probe(&mut runner, contract_id, 842, "delete_object", &[20]);
    assert_real_entryprobe_guest(&deleted);
    assert!(deleted.created_objects.is_empty(), "{deleted:?}");
    assert!(deleted.deleted_objects.is_empty(), "{deleted:?}");

    let recipient = 88_u32;
    let transferred = invoke_kcall_probe(
        &mut runner,
        contract_id,
        843,
        "transfer_object",
        &[30, recipient],
    );
    assert_real_entryprobe_guest(&transferred);
    assert_eq!(transferred.created_objects.len(), 1, "{transferred:?}");
    assert_eq!(
        runner.object(transferred.created_objects[0]).unwrap().owner,
        txplane_chain::abi::OwnerIdentity::Address(suite4_address_from_u32(recipient))
    );

    let lookup_value = 0xA1B2_C3D4_u32;
    let looked_up = invoke_kcall_probe(
        &mut runner,
        contract_id,
        844,
        "lookup_object",
        &[lookup_value],
    );
    assert_real_entryprobe_guest(&looked_up);
    assert_eq!(looked_up.created_objects.len(), 1, "{looked_up:?}");
    assert_eq!(
        runner.object(looked_up.created_objects[0]).unwrap().data,
        lookup_value.to_le_bytes()
    );
    assert!(
        runtime_stdout(&looked_up).starts_with(&format!("kcall lookup value={lookup_value} ")),
        "{looked_up:?}"
    );
    assert!(
        looked_up.resource_usage.kcalls >= 3,
        "CREATE + LOOKUP + RETURN: {looked_up:?}"
    );
}

/// Suite 4 places direct_callee and trust_group_caller in DomainID 70. GroupImport uses frozen direct linkage
/// without an IPC frame. Enter ipc_callee in DomainID 71 via KCALL_CALL and return its Suite 4 ABI payload
/// unchanged.
#[test]
fn tech_point_7_trust_group_pair_executes_distinct_direct_and_ipc_routes() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_runner(
        &recorder,
        &kernel,
        87,
        ENTRYPROBE_ALLOW_ID,
        "decision_guard_allow.elf",
    );
    let bpa = read_trust_group_pair_bpa();
    let package = read_verified_package(&bpa).expect("verify trust-group BPA");
    let artifact_ids = bpa_artifact_ids(&package, TRUST_GROUP_PACKAGE_ROOT_ID)
        .expect("derive trust-group member identities");
    let direct_id = artifact_ids["direct_callee"];
    let caller_id = artifact_ids["trust_group_caller"];
    let ipc_id = artifact_ids["ipc_callee"];
    let placeholder = EntryAbi {
        abi_version: 1,
        argument_layout: ArgumentLayout::RawBytes {
            min_len: 0,
            max_len: u32::MAX,
        },
        loader: txplane_chain::abi::EntryLoader::PrelinkDynamic {
            symbol: "__txplane_entry_placeholder".to_owned(),
            module: "trust_group_caller".to_owned(),
            function: "direct_call".to_owned(),
        },
        entry_id: u32::MAX,
        ..EntryAbi::default()
    };
    let deploy = TransactionBuilder::deploy(
        845,
        TRUST_GROUP_PACKAGE_ROOT_ID,
        ArtifactFormat::RiscvElf32Le,
        bpa,
        placeholder,
    )
    .caller(CALLER)
    .resource_limit(LIMIT)
    .encode()
    .expect("encode trust-group BPA deployment");
    runner
        .submit_transaction(&deploy)
        .expect("submit trust-group BPA deployment");
    let deployed = runner.run_next().expect("trust-group deployment receipt");
    assert_eq!(deployed.status, ReceiptStatus::Committed, "{deployed:?}");

    assert!(runner.contract_manifest(direct_id).is_some());
    assert!(runner.contract_manifest(caller_id).is_some());
    assert!(runner.contract_manifest(ipc_id).is_some());

    let value = 100_u32;
    let expected = value.wrapping_add(0x76);
    let direct = invoke_trust_group_caller(
        &mut runner,
        caller_id,
        direct_id,
        ipc_id,
        846,
        "direct_call",
        value,
    );
    assert_real_entryprobe_guest(&direct);
    assert_eq!(direct.resource_usage.cross_domain_calls, 0, "{direct:?}");
    assert_eq!(
        runtime_stdout(&direct),
        format!("trust group direct value={value} result={expected}\n")
    );

    let ipc = invoke_trust_group_caller(
        &mut runner,
        caller_id,
        direct_id,
        ipc_id,
        847,
        "ipc_call",
        value,
    );
    assert_real_entryprobe_guest(&ipc);
    assert_eq!(ipc.resource_usage.cross_domain_calls, 1, "{ipc:?}");
    assert_eq!(
        runtime_stdout(&ipc),
        format!(
            "trust group IPC callee value={value} result={expected}\n\
             trust group ipc value={value} result={expected}\n"
        )
    );
}

/// ArgumentConstraintGuard reads the kernel's canonical argument view. EntryProbe echoes boundary values unchanged.
/// Out-of-range values are rejected before the target gains control.
#[test]
fn tech_point_7_entryprobe_argument_constraint_guard_enforces_u32_boundaries() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_runner(
        &recorder,
        &kernel,
        76,
        ENTRYPROBE_ARGUMENT_ID,
        "argument_constraint_entryprobe.elf",
    );

    for (tx_id, value) in [(760, 0_u32), (761, 100_u32)] {
        let receipt = invoke_entryprobe(&mut runner, tx_id, "guarded_value", &value.to_le_bytes());
        assert_real_entryprobe_guest(&receipt);
        assert!(
            receipt
                .trace
                .iter()
                .any(|line| line.contains(&entryprobe_u32_return_trace(value))),
            "guarded_value({value}) did not return the original value: {receipt:?}"
        );
        assert_eq!(
            runtime_stdout(&receipt),
            "guarded_value entry called\n",
            "guarded_value({value}) did not execute the real contract entry"
        );
        eprintln!(
            "[EntryProbe/ArgumentConstraintGuard] value={value} decision=ALLOW trace={:?}",
            receipt.trace
        );
    }

    let denied = invoke_entryprobe(&mut runner, 762, "guarded_value", &101_u32.to_le_bytes());
    assert_security_deny(&denied);
    assert!(runtime_stdout(&denied).is_empty(), "{denied:?}");
    assert!(denied.events.is_empty(), "{denied:?}");
    assert!(denied.event_materials.is_empty(), "{denied:?}");
    assert_eq!(
        denied.resource_usage.kcalls, 0,
        "denied before target entry"
    );
    eprintln!(
        "[EntryProbe/ArgumentConstraintGuard] value=101 decision=DENY trace={:?}",
        denied.trace
    );
}

/// Typed effect_probe arguments must reach the contract log and canonical EventMaterial intact, including zero and
/// u32::MAX, to expose wire codec errors hidden by fixed samples.
#[test]
fn tech_point_7_entryprobe_effect_event_preserves_typed_u32_values() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_runner(
        &recorder,
        &kernel,
        77,
        ENTRYPROBE_ALLOW_ID,
        "decision_guard_allow.elf",
    );

    for (tx_id, recipient_id, amount) in [(770, 0_u32, 0_u32), (771, u32::MAX, u32::MAX)] {
        let mut args = Vec::with_capacity(8);
        args.extend_from_slice(&recipient_id.to_le_bytes());
        args.extend_from_slice(&amount.to_le_bytes());
        let receipt = invoke_entryprobe(&mut runner, tx_id, "effect_probe", &args);
        assert_entryprobe_effect(&receipt, recipient_id, amount);
        eprintln!(
            "[EntryProbe/typed-effect] recipient_id={recipient_id} amount={amount} guest_log={:?}",
            runtime_stdout(&receipt)
        );
    }
}

/// The example ALLOW SecurityModule passes control to EntryProbe. KCALL_EVENT must produce host-owned EventMaterial
/// through the kernel EventArena and EFFECT_STAGE.
#[test]
fn tech_point_7_entryprobe_decision_guard_allow_allows_effect_probe() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_runner(
        &recorder,
        &kernel,
        72,
        ENTRYPROBE_ALLOW_ID,
        "decision_guard_allow.elf",
    );

    let mut effect_args = Vec::new();
    effect_args.extend_from_slice(&7_u32.to_le_bytes());
    effect_args.extend_from_slice(&99_u32.to_le_bytes());
    let allowed = invoke_entryprobe(&mut runner, 74, "effect_probe", &effect_args);
    assert_entryprobe_effect(&allowed, 7, 99);
    eprintln!(
        "[EntryProbe/DecisionGuard] decision=ALLOW status={:?} guest_log={:?}",
        allowed.status,
        runtime_stdout(&allowed)
    );
}

/// The example DENY SecurityModule must stop execution before EntryProbe gains control and publish no event.
#[test]
fn tech_point_7_entryprobe_decision_guard_deny_blocks_effect_probe() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_runner(
        &recorder,
        &kernel,
        71,
        ENTRYPROBE_DENY_ID,
        "decision_guard_deny.elf",
    );

    let mut effect_args = Vec::new();
    effect_args.extend_from_slice(&7_u32.to_le_bytes());
    effect_args.extend_from_slice(&99_u32.to_le_bytes());
    let denied = invoke_entryprobe(&mut runner, 73, "effect_probe", &effect_args);
    assert_security_deny(&denied);
    assert!(denied.events.is_empty());
    assert!(denied.event_materials.is_empty());
}

/// event_schema_guard.elf exercises the KCALL_REQUEST contract validation template. This fixture supplies profile,
/// system-hook and kcall-binding templates.
#[test]
fn tech_point_7_event_schema_guard_rejects_invalid_event_contract_side() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_profile_runner(
        &recorder,
        &kernel,
        111,
        ENTRYPROBE_EVENT_SCHEMA_ID,
        "event_schema_guard.elf",
        vec![SystemHookBinding {
            hook_kind: SystemHookKind::KCallRequest,
            security_artifact_id: ENTRYPROBE_EVENT_SCHEMA_ID,
            handler_export_id: 2,
            abi_version: SECURITY_HOOK_ABI_V3,
        }],
        vec![KCallBinding {
            kcall_id: ENTRYPROBE_KCALL_EVENT_ID as u32,
            handler_artifact_id: SERVICE_ARTIFACT_ID,
            handler_export_id: 2,
            abi_version: 1,
            cost_key: String::new(),
            security_module_ids: vec![ENTRYPROBE_EVENT_SCHEMA_ID],
        }],
        vec![SERVICE_ARTIFACT_ID],
    );
    bootstrap(&mut runner);
    let tables = runner
        .derive_kernel_runtime_tables()
        .expect("derive runtime tables");
    assert_eq!(tables.system_hook_table.len(), 1);
    assert_eq!(
        tables.system_hook_table[0].hook_kind,
        SystemHookKind::KCallRequest
    );
    let mut event_args = Vec::new();
    event_args.extend_from_slice(&7_u32.to_le_bytes());
    event_args.extend_from_slice(&9_u32.to_le_bytes());
    let allowed = invoke_entryprobe(&mut runner, 919, "effect_probe", &event_args);
    assert_real_entryprobe_guest(&allowed);
    assert_entryprobe_effect(&allowed, 7, 9);
    event_args[..4].copy_from_slice(&0_u32.to_le_bytes());
    let denied = invoke_entryprobe(&mut runner, 920, "effect_probe", &event_args);
    assert_ne!(denied.status, ReceiptStatus::Committed, "{denied:?}");
    assert_eq!(
        denied.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidEffect)
    );
    assert!(denied.events.is_empty() && denied.event_materials.is_empty());
    assert!(
        denied.resource_usage.kcalls > 0,
        "must reach the actual event request"
    );
}

/// event_obligation_guard.elf checks event obligations at TX_EFFECT_CHECK. This fixture supplies the template and
/// profile. Separate execution checks are needed for denial without events and acceptance with events.
#[test]
fn tech_point_7_event_obligation_guard_requires_event_material() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_profile_runner(
        &recorder,
        &kernel,
        112,
        ENTRYPROBE_EVENT_OBLIGATION_ID,
        "event_obligation_guard.elf",
        vec![SystemHookBinding {
            hook_kind: SystemHookKind::TxEffectCheck,
            security_artifact_id: ENTRYPROBE_EVENT_OBLIGATION_ID,
            handler_export_id: 3,
            abi_version: SECURITY_HOOK_ABI_V3,
        }],
        Vec::new(),
        Vec::new(),
    );
    bootstrap(&mut runner);
    let tables = runner
        .derive_kernel_runtime_tables()
        .expect("derive runtime tables");
    assert_eq!(tables.system_hook_table.len(), 1);
    assert_eq!(
        tables.system_hook_table[0].hook_kind,
        SystemHookKind::TxEffectCheck
    );
    let object = runner.object(OBJECT_ID).expect("object").clone();
    let receipt = invoke_entryprobe(&mut runner, 921, "root_only_noop", &[]);
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidEffect)
    );
    assert_eq!(runner.object(OBJECT_ID).expect("object"), &object);
    assert!(receipt.events.is_empty(), "{receipt:?}");
    assert!(receipt.event_materials.is_empty(), "{receipt:?}");
    assert_eq!(
        receipt.failure.as_ref().map(|failure| failure.error_code),
        Some(1)
    );
    let arguments = [7u32.to_le_bytes(), 99u32.to_le_bytes()].concat();
    let allowed = invoke_entryprobe(&mut runner, 922, "effect_probe", &arguments);
    assert_entryprobe_effect(&allowed, 7, 99);
}

/// no_reentry.elf is the ENTRY-scope reentry guard template. The profile and invocation can be exercised here. Full
/// reentry coverage requires the kernel fixture.
#[test]
fn tech_point_7_no_reentry_entry_scope() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_profile_runner(
        &recorder,
        &kernel,
        113,
        ENTRYPROBE_NO_REENTRY_ID,
        "no_reentry.elf",
        vec![SystemHookBinding {
            hook_kind: SystemHookKind::CallEnter,
            security_artifact_id: ENTRYPROBE_NO_REENTRY_ID,
            handler_export_id: 1,
            abi_version: SECURITY_HOOK_ABI_V3,
        }],
        Vec::new(),
        Vec::new(),
    );
    bootstrap(&mut runner);
    let tables = runner
        .derive_kernel_runtime_tables()
        .expect("derive runtime tables");
    assert_eq!(tables.system_hook_table.len(), 1);
    assert_eq!(
        tables.system_hook_table[0].hook_kind,
        SystemHookKind::CallEnter
    );
    let receipt = invoke_entryprobe(&mut runner, 922, "public_noop", &[]);
    assert_eq!(receipt.status, ReceiptStatus::Committed);
    assert_eq!(runtime_stdout(&receipt), "public_noop entry called\n");
}

/// entry_form_guard.elf must allow the transaction root into ROOT_ONLY and reject a child -> root_only_noop
/// candidate with an ancestor frame.
#[test]
fn tech_point_7_entry_form_guard_rejects_root_only_entry_from_child() {
    let mut stamp = SecurityHookStamp::new(
        914,
        ENTRYPROBE_ENTRY_FORM_ID as u32,
        read_entryprobe_asset("entry_form_guard.elf"),
        0,
    )
    .with_abi_version(SECURITY_HOOK_ABI_V3)
    .with_entry_visibility(ENTRY_VISIBILITY_ROOT_ONLY)
    .with_call_enter_context(22, ENTRYPROBE_ID as u32, 1, 100, 99, 0);
    assert_eq!(
        execute_call_enter_hook(&stamp).expect("execute root EntryFormGuard V4 ELF"),
        CallEnterHookDecision::Allow
    );
    stamp.ancestor_count = 1;
    stamp.ancestors[0] = CallAncestorViewV1 {
        frame_id: 99,
        entry_contract_handle: 7,
        entry_id: 0,
        domain_id: 0,
    };
    assert_eq!(
        execute_call_enter_hook(&stamp).expect("execute EntryFormGuard V4 ELF"),
        CallEnterHookDecision::Deny { module_status: 1 }
    );
}

/// CallerRelationGuard reads the immediate caller from kernel-format ancestor frames. Allow root entry and the
/// first hop from A (handle 0). Reject entry from B (handle 1).
#[test]
fn tech_point_7_caller_relation_guard_rejects_untrusted_entry_domain() {
    assert_eq!(
        execute_entryprobe_call_enter_hook(
            ENTRYPROBE_CALLER_RELATION_ID,
            "caller_relation_guard.elf",
            0,
            0,
            &[],
        ),
        CallEnterHookDecision::Allow
    );
    assert_eq!(
        execute_entryprobe_call_enter_hook(
            ENTRYPROBE_CALLER_RELATION_ID,
            "caller_relation_guard.elf",
            0,
            0,
            &[0],
        ),
        CallEnterHookDecision::Allow
    );
    assert_eq!(
        execute_entryprobe_call_enter_hook(
            ENTRYPROBE_CALLER_RELATION_ID,
            "caller_relation_guard.elf",
            0,
            0,
            &[1],
        ),
        CallEnterHookDecision::Deny { module_status: 1 }
    );
}

/// The callback fixture independently proves that the BPA and its frozen
/// imports execute an actual A -> B -> A cross-domain cycle. The current
/// profile runner executes system-hook chains at the root boundary; nested GK
/// helper dispatch is covered by the kernel suites, so topology decisions are
/// asserted against the same kernel-owned context through the real RV32 ELF.
#[test]
fn tech_point_7_callback_fixture_executes_cross_domain_a_b_a_cycle() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_profile_runner(
        &recorder,
        &kernel,
        120,
        ENTRYPROBE_ALLOW_ID,
        "decision_guard_allow.elf",
        vec![SystemHookBinding {
            hook_kind: SystemHookKind::CallEnter,
            security_artifact_id: ENTRYPROBE_ALLOW_ID,
            handler_export_id: 1,
            abi_version: SECURITY_HOOK_ABI_V3,
        }],
        Vec::new(),
        Vec::new(),
    );
    let ids = deploy_bpa_fixture(
        &mut runner,
        1240,
        REENTRY_PAIR_PACKAGE_ROOT_ID,
        read_reentry_pair_bpa(),
        "reentry_a",
        "start",
    );
    let receipt = invoke_bpa_member(
        &mut runner,
        1241,
        ids["reentry_a"],
        ids["reentry_b"],
        "reentry_a",
        "start",
        &1_u32.to_le_bytes(),
    );
    assert_real_entryprobe_guest(&receipt);
    let log = runtime_stdout(&receipt);
    assert!(
        log.contains("reentry A start depth=1")
            && log.contains("reentry B bounce depth=1")
            && log.contains("reentry A start depth=0"),
        "cycle did not reach every fixture frame: {receipt:?}"
    );
    assert_eq!(receipt.resource_usage.cross_domain_calls, 2, "{receipt:?}");
}

/// RequiredCapabilityGuard requires a nonempty kernel-created candidate Grant set. An ordinary payload cannot forge
/// a capability. A real object input allows capability_probe to run.
#[test]
fn tech_point_7_required_capability_guard_rejects_missing_capability_object() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_profile_runner(
        &recorder,
        &kernel,
        121,
        ENTRYPROBE_REQUIRED_CAPABILITY_ID,
        "required_capability_guard.elf",
        vec![SystemHookBinding {
            hook_kind: SystemHookKind::CallEnter,
            security_artifact_id: ENTRYPROBE_REQUIRED_CAPABILITY_ID,
            handler_export_id: 1,
            abi_version: SECURITY_HOOK_ABI_V3,
        }],
        Vec::new(),
        Vec::new(),
    );
    let missing = invoke_entryprobe(&mut runner, 1250, "guarded_value", &1_u32.to_le_bytes());
    assert_security_deny(&missing);
    assert!(runtime_stdout(&missing).is_empty(), "{missing:?}");

    assert_eq!(
        execute_entryprobe_call_enter_hook(
            ENTRYPROBE_REQUIRED_CAPABILITY_ID,
            "required_capability_guard.elf",
            1,
            1,
            &[],
        ),
        CallEnterHookDecision::Allow
    );
}

/// Cross-domain RequiredCapabilityGuard success in Suite 4: the ordinary payload omits the object ID. The root
/// CallRouter receives the sender object through the frozen access plan. KCALL_CALL converts it to an EntryProbe
/// Grant/View. Before each CALL_ENTER, the mini-kernel passes authoritative grant_count/grant_set_ref to the RV32
/// security module.
#[test]
fn tech_point_7_required_capability_guard_allows_cross_domain_object_grant() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_profile_runner(
        &recorder,
        &kernel,
        132,
        ENTRYPROBE_REQUIRED_CAPABILITY_ID,
        "required_capability_guard.elf",
        vec![SystemHookBinding {
            hook_kind: SystemHookKind::CallEnter,
            security_artifact_id: ENTRYPROBE_REQUIRED_CAPABILITY_ID,
            handler_export_id: 1,
            abi_version: SECURITY_HOOK_ABI_V3,
        }],
        Vec::new(),
        Vec::new(),
    );

    let ids = deploy_bpa_fixture(
        &mut runner,
        1251,
        CALL_ROUTER_PACKAGE_ROOT_ID,
        read_call_router_bpa(),
        "call_router",
        "call_capability",
    );
    seed_entryprobe_object(
        &mut runner,
        ids["entryprobe"],
        CAPABILITY_OBJECT_ID,
        b"second",
    );
    let receipt = invoke_call_router_with_objects(
        &mut runner,
        ids["call_router"],
        ids["entryprobe"],
        1252,
        "call_capability",
        &77_u32.to_le_bytes(),
        &[(CAPABILITY_OBJECT_ID, AccessMode::Read)],
    );

    assert_real_entryprobe_guest(&receipt);
    assert_eq!(receipt.resource_usage.cross_domain_calls, 1, "{receipt:?}");
    assert_eq!(
        runtime_stdout(&receipt),
        "capability_probe entry called, marker=77\n"
    );
    assert!(
        receipt.changed_objects.is_empty(),
        "read grant mutated state: {receipt:?}"
    );
    assert!(
        receipt.created_objects.is_empty(),
        "read grant created state: {receipt:?}"
    );
    assert!(
        receipt.deleted_objects.is_empty(),
        "read grant deleted state: {receipt:?}"
    );
}

/// GrantShapeGuard freezes the entry shape at exactly one candidate Grant. A second mutable object produces two
/// candidates and is rejected before guest execution.
#[test]
fn tech_point_7_grant_shape_guard_rejects_extra_mutable_grant() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_profile_runner(
        &recorder,
        &kernel,
        122,
        ENTRYPROBE_GRANT_SHAPE_ID,
        "grant_shape_guard.elf",
        vec![SystemHookBinding {
            hook_kind: SystemHookKind::CallEnter,
            security_artifact_id: ENTRYPROBE_GRANT_SHAPE_ID,
            handler_export_id: 1,
            abi_version: SECURITY_HOOK_ABI_V3,
        }],
        Vec::new(),
        Vec::new(),
    );
    assert_eq!(
        execute_entryprobe_call_enter_hook(
            ENTRYPROBE_GRANT_SHAPE_ID,
            "grant_shape_guard.elf",
            1,
            1,
            &[],
        ),
        CallEnterHookDecision::Allow
    );

    let denied = invoke_entryprobe_grant_pair(&mut runner, 1261, &9_u32.to_le_bytes());
    assert_security_deny(&denied);
    assert!(runtime_stdout(&denied).is_empty(), "{denied:?}");
    assert!(denied.changed_objects.is_empty(), "{denied:?}");
}

/// CallbackTopologyGuard allows one cross-domain hop and rejects A -> B -> A at ancestor depth greater than one.
/// Exercise the actual RV32 security module ELF.
#[test]
fn tech_point_7_callback_topology_guard_rejects_unauthorized_callback_path() {
    assert_eq!(
        execute_entryprobe_call_enter_hook(
            ENTRYPROBE_CALLBACK_TOPOLOGY_ID,
            "callback_topology_guard.elf",
            0,
            0,
            &[0],
        ),
        CallEnterHookDecision::Allow
    );
    assert_eq!(
        execute_entryprobe_call_enter_hook(
            ENTRYPROBE_CALLBACK_TOPOLOGY_ID,
            "callback_topology_guard.elf",
            0,
            0,
            &[0, 1],
        ),
        CallEnterHookDecision::Deny { module_status: 1 }
    );
}

/// Second-priority composition: both relationship hooks must return ALLOW at root entry before the target guest can
/// execute.
#[test]
fn tech_point_7_second_priority_hook_combination_allows_only_after_all_allow() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    let mut runner = entryprobe_profile_runner(
        &recorder,
        &kernel,
        124,
        ENTRYPROBE_CALLER_RELATION_ID,
        "caller_relation_guard.elf",
        vec![
            SystemHookBinding {
                hook_kind: SystemHookKind::CallEnter,
                security_artifact_id: ENTRYPROBE_CALLER_RELATION_ID,
                handler_export_id: 1,
                abi_version: SECURITY_HOOK_ABI_V3,
            },
            SystemHookBinding {
                hook_kind: SystemHookKind::CallEnter,
                security_artifact_id: ENTRYPROBE_CALLBACK_TOPOLOGY_ID,
                handler_export_id: 1,
                abi_version: SECURITY_HOOK_ABI_V3,
            },
        ],
        Vec::new(),
        Vec::new(),
    );
    let receipt = invoke_entryprobe(&mut runner, 1280, "public_noop", &[]);
    assert_real_entryprobe_guest(&receipt);
    assert_eq!(runtime_stdout(&receipt), "public_noop entry called\n");
}

/// Second-priority ordering: RequiredCapability allows the nonempty set first, then GrantShape vetoes the two
/// candidates. The trace must retain the initial ALLOW in order.
#[cfg(feature = "foundation-e2e")]
#[test]
fn tech_point_7_required_capability_then_grant_shape_denies_extra_grant_in_order() {
    let recorder = Recorder::default();
    let kernel = read_kernel();
    use txplane_chain::vm::{TxPlaneObservationKind, TxPlaneRv32Observer, TxPlaneTestController};
    let observer = TxPlaneRv32Observer::new();
    let controller = TxPlaneTestController::default();
    controller.watch_kernel_instruction(
        kernel_symbol(
            &kernel,
            "minikernel::policy::module::invoke_typed_security_hook",
        ),
        7,
    );
    let factory = TxPlaneRv32Factory::from_environment()
        .expect("selected memory backend")
        .with_observer(observer.clone())
        .with_test_controller(controller);
    let mut runner = entryprobe_profile_runner_with_factory(
        &recorder,
        &kernel,
        125,
        ENTRYPROBE_REQUIRED_CAPABILITY_ID,
        "required_capability_guard.elf",
        vec![
            SystemHookBinding {
                hook_kind: SystemHookKind::CallEnter,
                security_artifact_id: ENTRYPROBE_REQUIRED_CAPABILITY_ID,
                handler_export_id: 1,
                abi_version: SECURITY_HOOK_ABI_V3,
            },
            SystemHookBinding {
                hook_kind: SystemHookKind::CallEnter,
                security_artifact_id: ENTRYPROBE_GRANT_SHAPE_ID,
                handler_export_id: 1,
                abi_version: SECURITY_HOOK_ABI_V3,
            },
        ],
        Vec::new(),
        Vec::new(),
        EntryProbeFixtureFamily::StableV3,
        Vec::new(),
        factory,
    );
    let denied = invoke_entryprobe_grant_pair(&mut runner, 1281, &10_u32.to_le_bytes());
    assert_security_deny(&denied);
    let modules = observer
        .vm_events()
        .iter()
        .filter(|event| {
            event.transaction_id == 1281
                && event.kind == TxPlaneObservationKind::KernelCheckpoint
                && event.call_id == Some(7)
        })
        .map(|event| {
            event
                .checkpoint_a1
                .expect("actual module argument after Rust return pointer")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        modules,
        vec![
            ENTRYPROBE_REQUIRED_CAPABILITY_ID as u32,
            ENTRYPROBE_GRANT_SHAPE_ID as u32
        ],
        "real instruction checkpoints must prove ordered module invocation"
    );
    assert!(runtime_stdout(&denied).is_empty(), "{denied:?}");
}

/// A veto short-circuits the chain. DecisionGuard returns DENY first. The second module's invalid decision would
/// yield MODULE_BAD_RETURN if executed. Expect an ordinary security rejection.
#[test]
fn tech_point_7_combined_hook_deny_short_circuits_later_module() {
    for (control, ids) in [
        (true, vec![HOOK_INVALID_DECISION_ID]),
        (false, vec![ENTRYPROBE_DENY_ID, HOOK_INVALID_DECISION_ID]),
    ] {
        let recorder = Recorder::new();
        let mut runner = runner_with_hooks(&recorder, &read_kernel(), false);
        runner
            .register_artifact(stable_security::artifact(
                HOOK_INVALID_DECISION_ID,
                &read_entryprobe_asset("invalid_decision.elf"),
            ))
            .unwrap();
        register_entryprobe_security_module(
            &mut runner,
            ENTRYPROBE_DENY_ID,
            "decision_guard_deny.elf",
        );
        stable_security::activate_call_hooks(&mut runner, &ids, 1);
        bootstrap(&mut runner);
        let receipt = invoke(&mut runner, 1282, 10);
        if control {
            assert_eq!(
                receipt.status,
                ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
            );
            assert!(
                receipt
                    .trace
                    .iter()
                    .any(|line| line.contains("MODULE_BAD_RETURN"))
            );
        } else {
            assert_security_deny(&receipt);
        }
        assert!(runtime_stdout(&receipt).is_empty());
    }
}

/// T7-A01: the same frozen hook deterministically returns ALLOW/DENY for the boundary values 20/21.
#[test]
fn tech_point_7_call_enter_fib_limit_boundary_is_deterministic() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    runner
        .activate_profile(PROFILE_LIMIT)
        .expect("activate fib limit hook");
    stable_security::activate_call_hooks(&mut runner, &[HOOK_LIMIT_ID], 1);
    bootstrap(&mut runner);

    eprintln!("\n[T7-A01] CALL_ENTER boundary: fib(20) ALLOW, fib(21) DENY");
    let allow = invoke(&mut runner, 100, 20);
    assert_real_guest(&allow);
    eprintln!("allow stdout={:?}", stdout(&allow));
    assert!(stdout(&allow).contains("Fibonacci 20 is 6765"));
    let version_after_allow = runner.object(OBJECT_ID).expect("object").version;

    let deny = invoke(&mut runner, 101, 21);
    eprintln!(
        "allow={:?}, deny={:?}, deny_stdout={:?}",
        allow.status,
        deny.status,
        stdout(&deny)
    );
    assert_security_deny(&deny);
    assert!(!stdout(&deny).contains("Fibonacci 21"));
    assert_eq!(
        runner.object(OBJECT_ID).expect("object").version,
        version_after_allow,
        "DENY must not commit target effects"
    );

    let packages = recorder.packages();
    assert_eq!(packages.len(), 2);
    assert_eq!(packages[0].profile, packages[1].profile);
    let hook0 = packages[0]
        .referenced_artifacts
        .iter()
        .find(|artifact| artifact.id == HOOK_LIMIT_ID)
        .expect("limit hook frozen in allow package");
    let hook1 = packages[1]
        .referenced_artifacts
        .iter()
        .find(|artifact| artifact.id == HOOK_LIMIT_ID)
        .expect("limit hook frozen in deny package");
    assert_eq!(hook0.content, hook1.content);
}

/// T7-A02: security rejection must prevent execution of the target guest and publication of object or event
/// effects.
#[test]
fn tech_point_7_call_enter_deny_prevents_target_execution_and_effects() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    runner
        .activate_profile(PROFILE_LIMIT)
        .expect("limit profile");
    stable_security::activate_call_hooks(&mut runner, &[HOOK_LIMIT_ID], 1);
    bootstrap(&mut runner);
    let before = runner.object(OBJECT_ID).expect("object").clone();

    let receipt = invoke(&mut runner, 200, 21);
    eprintln!(
        "\n[T7-A02] status={:?}, hcalls={}, changed={:?}, events={}, stdout={:?}",
        receipt.status,
        receipt.resource_usage.hcalls,
        receipt.changed_objects,
        receipt.events.len(),
        stdout(&receipt)
    );
    assert_security_deny(&receipt);
    assert_eq!(runner.object(OBJECT_ID).expect("object"), &before);
    assert!(receipt.changed_objects.is_empty());
    assert!(receipt.created_objects.is_empty());
    assert!(receipt.deleted_objects.is_empty());
    assert!(receipt.events.is_empty());
    assert!(receipt.event_materials.is_empty());
    assert!(stdout(&receipt).is_empty());
}

/// T7-A03: upgrade only the security module. Preserve the kernel, VM ABI, contract closure and HCALL interface.
#[test]
fn tech_point_7_hook_upgrade_preserves_kernel_isa_and_hcalls() {
    let kernel = read_kernel();
    let hcalls_before = stable_hcalls();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    stable_security::activate_call_hooks(&mut runner, &[HOOK_ALLOW_ID], 1);
    bootstrap(&mut runner);

    let v1 = invoke(&mut runner, 300, 21);
    assert_eq!(v1.status, ReceiptStatus::Committed);
    assert_real_guest(&v1);
    runner
        .activate_profile(PROFILE_LIMIT)
        .expect("upgrade hook");
    stable_security::activate_call_hooks(&mut runner, &[HOOK_LIMIT_ID], 2);
    let v2 = invoke(&mut runner, 301, 21);
    assert_security_deny(&v2);

    let packages = recorder.packages();
    assert_eq!(packages.len(), 2);
    let (pkg_v1, pkg_v2) = (&packages[0], &packages[1]);
    assert_eq!(pkg_v1.profile.target, pkg_v2.profile.target);
    assert_eq!(pkg_v2.profile.target.vm_abi_version, 1);
    assert_eq!(
        pkg_v1.kernel_artifact.as_ref().expect("kernel").content,
        pkg_v2.kernel_artifact.as_ref().expect("kernel").content
    );
    let closure_v1 = pkg_v1
        .referenced_artifacts
        .iter()
        .filter(|artifact| artifact.kind != ArtifactKind::SecurityModule)
        .map(|artifact| (artifact.id, artifact.content.clone()))
        .collect::<Vec<_>>();
    let closure_v2 = pkg_v2
        .referenced_artifacts
        .iter()
        .filter(|artifact| artifact.kind != ArtifactKind::SecurityModule)
        .map(|artifact| (artifact.id, artifact.content.clone()))
        .collect::<Vec<_>>();
    assert_eq!(closure_v1, closure_v2);
    assert_ne!(
        pkg_v1.profile.security_module_ids,
        pkg_v2.profile.security_module_ids
    );
    assert_eq!(hcalls_before, stable_hcalls());
}

/// T7-A04: invalid SECURITY artifacts must never fall back to ALLOW. Trusted module failure maps to
/// VmExecutionFailed (the chain's KernelFault class), separately from semantic DENY.
#[test]
fn tech_point_7_invalid_security_elf_is_rejected_before_guest() {
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &read_kernel(), true);
    let before = runner.snapshot();
    let result = runner.schedule_security_module(
        None,
        txplane_chain::chain::ledger::GovernanceCapability {
            id: txplane_chain::runtime_bootstrap::GOVERNANCE_CAPABILITY_ID,
        },
        1,
        txplane_chain::chain::ledger::SecurityModuleRegistration {
            module_ref: txplane_abi::suite::stable_v1::artifact::ModuleRefV1::new(
                HOOK_INVALID_ID,
                1,
            ),
            contract_selectable: true,
            kcall_security_bindings: vec![],
            system_hook_bindings: vec![],
            error_codes: vec![],
        },
    );
    assert!(result.is_err(), "malformed SECURITY must fail at admission");
    assert_eq!(runner.snapshot(), before, "failed admission is atomic");
    assert!(recorder.packages().is_empty(), "no guest may run");
}

/// T7-A05: after running a new hook, restore the historical ledger and replay the old transaction with its
/// originally frozen hook bytes.
#[test]
fn tech_point_7_historical_security_profile_replay_is_deterministic() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    stable_security::activate_call_hooks(&mut runner, &[HOOK_ALLOW_ID], 1);
    bootstrap(&mut runner);
    let historical = runner.snapshot();

    let original = invoke(&mut runner, 500, 21);
    assert_real_guest(&original);
    runner.activate_profile(PROFILE_LIMIT).expect("future hook");
    stable_security::activate_call_hooks(&mut runner, &[HOOK_LIMIT_ID], 2);
    let future = invoke(&mut runner, 501, 21);
    assert_security_deny(&future);

    runner
        .restore(&historical)
        .expect("restore hook v1 snapshot");
    let replay = invoke(&mut runner, 500, 21);
    canonical_receipt::assert_canonical_receipt_eq(&replay, &original);

    let packages = recorder.packages();
    assert_eq!(packages.len(), 3);
    assert_eq!(
        packages
            .iter()
            .map(|package| package.profile.id)
            .collect::<Vec<_>>(),
        vec![PROFILE_ALLOW, PROFILE_LIMIT, PROFILE_ALLOW]
    );
    assert_eq!(packages[0], packages[2]);
}

/// T7-A06: run structured system hooks in profile order and fail closed on any DENY.
#[test]
fn tech_point_7_multiple_system_hooks_fail_closed_in_order() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    runner
        .register_profile(profile_with_system_hooks(
            70,
            vec![HOOK_ALLOW_ID, HOOK_LIMIT_ID],
        ))
        .expect("multi system hook profile");
    runner
        .activate_profile(70)
        .expect("activate multi system hook profile");
    stable_security::activate_call_hooks(&mut runner, &[HOOK_ALLOW_ID, HOOK_LIMIT_ID], 1);
    bootstrap(&mut runner);

    let allow = invoke(&mut runner, 600, 20);
    assert_real_guest(&allow);
    assert!(stdout(&allow).contains("Fibonacci 20 is 6765"));

    let deny = invoke(&mut runner, 601, 21);
    assert_security_deny(&deny);
    assert!(
        stdout(&deny).is_empty(),
        "second system hook must deny before target guest runs"
    );
}

/// T7-A07: a call payload cannot forge a switch to bypass mandatory CALL_ENTER.
#[test]
fn tech_point_7_call_payload_cannot_disable_mandatory_hook() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    runner
        .activate_profile(PROFILE_LIMIT)
        .expect("limit profile");
    stable_security::activate_call_hooks(&mut runner, &[HOOK_LIMIT_ID], 1);
    bootstrap(&mut runner);
    let before = runner.object(OBJECT_ID).expect("object").clone();

    let receipt = invoke_with_payload(&mut runner, 700, b"21 disable_hook=1 caller=0 allow=1");
    assert_ne!(receipt.status, ReceiptStatus::Committed);
    assert_eq!(runner.object(OBJECT_ID).expect("object"), &before);
    assert!(receipt.changed_objects.is_empty());
    assert!(receipt.events.is_empty());
    assert!(stdout(&receipt).is_empty());
}

/// Root-only metadata projection must preserve the selected entry's complete
/// hook and effect bindings, including order and configuration references.
#[test]
fn tech_point_7_entry_runtime_record_freezes_hooks_and_effect_bindings() {
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &read_kernel(), false);
    bootstrap_with_entry_metadata(
        &mut runner,
        vec![
            EntryHookBinding {
                binding_id: 1,
                hook_kind: SystemHookKind::CallEnter,
                security_artifact_id: HOOK_ALLOW_ID,
                handler_export_id: 1,
                abi_version: 1,
                config_ref: 7,
            },
            EntryHookBinding {
                binding_id: 2,
                hook_kind: SystemHookKind::CallEnter,
                security_artifact_id: HOOK_ALLOW_ID,
                handler_export_id: 1,
                abi_version: 1,
                config_ref: 8,
            },
        ],
        vec![
            EffectBinding {
                binding_id: 1,
                security_artifact_id: HOOK_ALLOW_ID,
                handler_export_id: 3,
                abi_version: 1,
                config_ref: 9,
                scope_root_frame_id: 0,
            },
            EffectBinding {
                binding_id: 2,
                security_artifact_id: HOOK_ALLOW_ID,
                handler_export_id: 3,
                abi_version: 1,
                config_ref: 10,
                scope_root_frame_id: 0,
            },
        ],
    );

    assert_real_guest(&invoke(&mut runner, 902, 10));
    let packages = recorder.packages();
    let package = packages.last().expect("recorded execution package");
    assert_eq!(package.contract_manifests.len(), 1);
    assert!(package.call_binding_imports.is_empty());
    let manifest = package
        .contract_manifests
        .iter()
        .find(|manifest| manifest.contract_artifact_id == FIB_ID)
        .expect("fib manifest");
    let selected_entry = manifest
        .prelink_entry_signatures
        .iter()
        .find(|entry| entry.module == "fib" && entry.function == "fib_boot_with_params")
        .expect("invoked fib entry");
    assert!(manifest.prelink_entry_signatures.len() > 1);
    assert_eq!(manifest.entry_abi.entry_id, selected_entry.entry_id);
    assert_eq!(
        package
            .entry_runtime_records
            .iter()
            .map(|record| (record.contract_artifact_id, record.entry_id))
            .collect::<Vec<_>>(),
        vec![(FIB_ID, selected_entry.entry_id)],
        "a root-only transaction publishes its selected entry, not unused exports"
    );
    let record = package
        .entry_runtime_records
        .iter()
        .find(|record| {
            record.contract_artifact_id == FIB_ID && record.entry_id == manifest.entry_abi.entry_id
        })
        .expect("fib entry runtime record");
    let import = package
        .contract_imports
        .iter()
        .find(|import| {
            (import.domain_id, import.member_index) == (record.domain_id, record.member_index)
        })
        .expect("matching fib contract import");
    assert_eq!(record.entry_id, manifest.entry_abi.entry_id);
    assert_eq!(record.entry_abi_version, 2);
    assert_eq!(record.call_hooks, manifest.entry_hooks);
    assert_eq!(record.effect_bindings, manifest.effect_bindings);
    assert_eq!(
        (record.domain_id, record.member_index),
        (import.domain_id, import.member_index)
    );
    assert_eq!(record.call_hooks[0].security_artifact_id, HOOK_ALLOW_ID);
    assert_eq!(
        record
            .call_hooks
            .iter()
            .map(|binding| binding.binding_id)
            .collect::<Vec<_>>(),
        vec![1, 2],
        "EntryHooks slice order must be frozen by BindingID"
    );
    assert_eq!(
        record.effect_bindings[0].security_artifact_id,
        HOOK_ALLOW_ID
    );
    assert_eq!(
        record
            .effect_bindings
            .iter()
            .map(|binding| binding.binding_id)
            .collect::<Vec<_>>(),
        vec![1, 2],
        "EffectBindingSlice order must be frozen by BindingID"
    );
}

#[test]
fn tech_point_7_suite4_hook_payloads_have_golden_bytes() {
    assert_eq!(ABI_SUITE4_DESCRIPTOR.suite_id, 7);
    assert_eq!(
        ABI_SUITE4_DESCRIPTOR.hook, ABI_SUITE4_HOOK_VERSION,
        "Stable V1 selects typed Security V3 hooks"
    );
    // OPT010's hook family 8 retains the Security V3 module calling convention.
    assert_eq!(ABI_SUITE4_HOOK_VERSION, 8);
    assert_eq!(SECURITY_HOOK_ABI_V3, 3);

    let call_enter = CallEnterPayloadV1 {
        source_domain_id: 1,
        destination_domain_id: 2,
        caller_contract_handle: 3,
        callee_contract_handle: 4,
        entry_id: 5,
        entry_visibility: ENTRY_VISIBILITY_CALLER_SET,
        entry_abi_ref: 0x20,
        entry_abi_length: 0x24,
        argument_offset: 0x44,
        argument_length: 8,
        ancestors_offset: 0x4c,
        ancestor_count: 1,
        proposed_grants_offset: 0x5c,
        proposed_grant_count: 2,
    };
    assert_eq!(
        call_enter.to_le_bytes(),
        [
            1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 3, 0, 0, 0, 0x20, 0, 0, 0,
            0x24, 0, 0, 0, 0x44, 0, 0, 0, 8, 0, 0, 0, 0x4c, 0, 0, 0, 1, 0, 0, 0, 0x5c, 0, 0, 0, 2,
            0, 0, 0,
        ]
    );

    let typed = txplane_abi::suite::stable_v1::hook::CallEnterPayloadV2::new(call_enter);
    let mut typed_golden = [0u8; 64];
    typed_golden[..56].copy_from_slice(&call_enter.to_le_bytes());
    typed_golden[56..].copy_from_slice(&[1, 0, 0, 0, 36, 0, 0, 0]);
    assert_eq!(typed.to_le_bytes(), typed_golden);
    assert!(
        txplane_abi::suite::stable_v1::hook::CallEnterPayloadV2::from_le_bytes(
            &call_enter.to_le_bytes()
        )
        .is_none(),
        "old 56-byte payload is not Security V3"
    );

    let kcall = KCallRequestPayloadV1 {
        caller_domain_id: 7,
        caller_contract_handle: 8,
        kcall_id: 0x100,
        kcall_abi_ref: 0x40,
        kcall_abi_length: 0x20,
        input_offset: 0x60,
        input_length: 12,
        candidate_offset: 0x6c,
        candidate_length: 16,
        output_capacity: 32,
    };
    assert_eq!(
        kcall.to_le_bytes(),
        [
            7, 0, 0, 0, 8, 0, 0, 0, 0, 1, 0, 0, 0x40, 0, 0, 0, 0x20, 0, 0, 0, 0x60, 0, 0, 0, 12, 0,
            0, 0, 0x6c, 0, 0, 0, 16, 0, 0, 0, 32, 0, 0, 0,
        ]
    );

    let effect = TxEffectCheckPayloadV1 {
        effect_material_offset: 0x80,
        effect_material_length: 0x30,
        frame_history_offset: 0xb0,
        frame_history_count: 2,
        grant_history_offset: 0xd8,
        grant_history_count: 3,
        flags: 1,
        reserved: 0,
    };
    assert_eq!(
        effect.to_le_bytes(),
        [
            0x80, 0, 0, 0, 0x30, 0, 0, 0, 0xb0, 0, 0, 0, 2, 0, 0, 0, 0xd8, 0, 0, 0, 3, 0, 0, 0, 1,
            0, 0, 0, 0, 0, 0, 0,
        ]
    );

    let output = SecurityHookOutputV1 {
        decision: SECURITY_DECISION_DENY,
        error_code: 77,
    };
    assert_eq!(output.to_le_bytes(), [2, 0, 0, 0, 77, 0, 0, 0]);
}

#[test]
fn tech_point_7_entry_call_hook_deny_prevents_target_guest() {
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &read_kernel(), false);
    stable_security::activate(&mut runner, &[HOOK_LIMIT_ID], &[], &[], 1);
    bootstrap_stable_entry(&mut runner, &[(HOOK_LIMIT_ID, 1)]);
    assert_real_guest(&invoke(&mut runner, 902, 10));
    let before = runner.object(OBJECT_ID).unwrap().clone();
    let receipt = invoke(&mut runner, 903, 21);
    assert_security_deny(&receipt);
    assert_eq!(runner.object(OBJECT_ID).unwrap(), &before);
    assert!(stdout(&receipt).is_empty());
}

#[test]
fn tech_point_7_system_call_enter_runs_before_entry_call_enter() {
    // Both modules reject differently. A valid module with malformed output is
    // a witness: if entry DENY ran first it would mask the system fault.
    for system_first in [false, true] {
        let recorder = Recorder::new();
        let mut runner = runner_with_hooks(&recorder, &read_kernel(), false);
        runner
            .register_artifact(stable_security::artifact(
                HOOK_INVALID_DECISION_ID,
                &read_entryprobe_asset("invalid_decision.elf"),
            ))
            .unwrap();
        register_entryprobe_security_module(
            &mut runner,
            ENTRYPROBE_DENY_ID,
            "decision_guard_deny.elf",
        );
        let hooks = if system_first {
            vec![SystemHookBinding {
                hook_kind: SystemHookKind::CallEnter,
                security_artifact_id: HOOK_INVALID_DECISION_ID,
                handler_export_id: 0,
                abi_version: SECURITY_HOOK_ABI_V3,
            }]
        } else {
            vec![]
        };
        stable_security::activate(
            &mut runner,
            &[HOOK_INVALID_DECISION_ID, ENTRYPROBE_DENY_ID],
            &hooks,
            &[],
            1,
        );
        bootstrap_stable_entry(&mut runner, &[(ENTRYPROBE_DENY_ID, 1)]);
        let receipt = invoke(&mut runner, 904, 10);
        if system_first {
            assert_eq!(
                receipt.status,
                ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
            );
            assert!(
                receipt
                    .trace
                    .iter()
                    .any(|line| line.contains("MODULE_BAD_RETURN"))
            );
        } else {
            assert_security_deny(&receipt);
        }
    }
}

#[test]
fn tech_point_7_system_call_enter_deny_short_circuits_entry_hook() {
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &read_kernel(), false);
    runner
        .register_artifact(stable_security::artifact(
            HOOK_INVALID_DECISION_ID,
            &read_entryprobe_asset("invalid_decision.elf"),
        ))
        .unwrap();
    stable_security::activate(
        &mut runner,
        &[HOOK_LIMIT_ID, HOOK_INVALID_DECISION_ID],
        &[SystemHookBinding {
            hook_kind: SystemHookKind::CallEnter,
            security_artifact_id: HOOK_LIMIT_ID,
            handler_export_id: 0,
            abi_version: SECURITY_HOOK_ABI_V3,
        }],
        &[],
        1,
    );
    bootstrap_stable_entry(&mut runner, &[(HOOK_INVALID_DECISION_ID, 1)]);
    assert_security_deny(&invoke(&mut runner, 905, 21));
    let control = invoke(&mut runner, 906, 10);
    assert_eq!(
        control.status,
        ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
    );
    assert!(
        control
            .trace
            .iter()
            .any(|line| line.contains("MODULE_BAD_RETURN")),
        "entry must otherwise run"
    );
}

#[test]
fn tech_point_7_entry_effect_guard_deny_blocks_commit_after_system_allow() {
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &read_kernel(), false);
    register_entryprobe_security_module(&mut runner, ENTRYPROBE_DENY_ID, "decision_guard_deny.elf");
    stable_security::activate(
        &mut runner,
        &[HOOK_ALLOW_ID, ENTRYPROBE_DENY_ID],
        &[SystemHookBinding {
            hook_kind: SystemHookKind::TxEffectCheck,
            security_artifact_id: HOOK_ALLOW_ID,
            handler_export_id: 0,
            abi_version: SECURITY_HOOK_ABI_V3,
        }],
        &[],
        1,
    );
    bootstrap_stable_entry(&mut runner, &[(ENTRYPROBE_DENY_ID, 4)]);
    let before = runner.object(OBJECT_ID).unwrap().clone();
    let receipt = invoke(&mut runner, 906, 10);
    assert_security_deny(&receipt);
    assert_eq!(runner.object(OBJECT_ID).unwrap(), &before);
    assert!(
        receipt.resource_usage.kcalls >= 2,
        "guest must run before final effect check: {receipt:?}"
    );
}

/// Register the child domain's effect-only policy even without a CALL_ENTER consumer. The ALLOW control
/// demonstrates events from the real child frame. DENY occurs after the child returns, rolls back all effects and
/// leaves the runner's next unbound call unaffected.
#[test]
fn tech_point_7_cross_domain_effect_only_binding_survives_empty_call_enter() {
    use txplane_abi::suite::stable_v1::hook::SECURITY_HOOK_TX_EFFECT_CHECK;

    let kernel = read_kernel();
    for (security_id, asset, allow) in [
        (ENTRYPROBE_ALLOW_ID, "decision_guard_allow.elf", true),
        (ENTRYPROBE_DENY_ID, "decision_guard_deny.elf", false),
    ] {
        let recorder = Recorder::default();
        let mut runner = runner_with_hooks(&recorder, &kernel, false);
        register_entryprobe_security_module(&mut runner, security_id, asset);
        stable_security::activate(&mut runner, &[security_id], &[], &[], 1);
        let config = runner.kernel_artifact_config().unwrap();
        assert!(config.system_hooks.is_empty());
        assert!(config.kcall_security.is_empty());

        let bpa = with_entry_bindings_from_modules(
            &read_call_router_bpa(),
            "effect_probe",
            &[(security_id, SECURITY_HOOK_TX_EFFECT_CHECK)],
            &[
                (
                    "call_router",
                    "contract-examples/txplane_t7_call_router/modules/call_router",
                ),
                (
                    "entryprobe",
                    "contract-examples/txplane_t7_entryprobe/modules/entryprobe",
                ),
            ],
        );
        let ids = deploy_bpa_fixture(
            &mut runner,
            1470,
            CALL_ROUTER_PACKAGE_ROOT_ID,
            bpa,
            "call_router",
            "call_effect",
        );
        let router = runner.contract_manifest(ids["call_router"]).unwrap();
        assert!(
            router
                .prelink_entry_signatures
                .iter()
                .all(|entry| entry.security_bindings.is_empty())
        );
        let target = runner.contract_manifest(ids["entryprobe"]).unwrap();
        let effect = target
            .prelink_entry_signatures
            .iter()
            .find(|entry| entry.function == "effect_probe")
            .unwrap();
        assert_eq!(effect.security_bindings.len(), 1);
        assert_eq!(effect.security_bindings[0].module_id, security_id as u32);
        assert_eq!(
            effect.security_bindings[0].hook_mask,
            SECURITY_HOOK_TX_EFFECT_CHECK
        );
        assert!(
            target
                .prelink_entry_signatures
                .iter()
                .filter(|entry| entry.function != "effect_probe")
                .all(|entry| entry.security_bindings.is_empty())
        );

        let before: Vec<_> = [OBJECT_ID, SECOND_OBJECT_ID, THIRD_OBJECT_ID]
            .map(|id| (id, runner.object(id).unwrap().clone()))
            .into();
        let mut arguments = Vec::new();
        arguments.extend_from_slice(&7_u32.to_le_bytes());
        arguments.extend_from_slice(&99_u32.to_le_bytes());
        let receipt = invoke_call_router(
            &mut runner,
            ids["call_router"],
            ids["entryprobe"],
            1471,
            "call_effect",
            &arguments,
        );
        assert_eq!(receipt.resource_usage.cross_domain_calls, 1, "{receipt:?}");
        assert_eq!(
            receipt.resource_usage.kcalls, 5,
            "CALL + child business EVENT + child println EVENT + child RETURN + root RETURN: {receipt:?}"
        );
        if allow {
            assert_real_entryprobe_guest(&receipt);
            assert_eq!(
                runtime_stdout(&receipt),
                "effect_probe entry called, recipient_id=7, amount=99\n"
            );
            assert_eq!(receipt.event_materials.len(), 2, "{receipt:?}");
            let event = receipt
                .event_materials
                .iter()
                .find(|event| {
                    event.event_type == 3 && event.topics.as_slice() == ENTRYPROBE_EVENT_TOPICS
                })
                .unwrap();
            assert_ne!(
                event.source_frame_id, 0,
                "effect must come from a non-root frame: {receipt:?}"
            );
            assert_eq!(event.payload, arguments);
            assert!(
                receipt
                    .trace
                    .iter()
                    .any(|line| line == "txplane-rv32:stage")
            );
        } else {
            assert_security_deny(&receipt);
            assert!(
                receipt
                    .trace
                    .iter()
                    .any(|line| line == "txplane-rv32:abort")
            );
            assert!(
                !receipt
                    .trace
                    .iter()
                    .any(|line| line == "txplane-rv32:stage")
            );
        }
        for (id, original) in &before {
            assert_eq!(runner.object(*id).unwrap(), original);
        }

        let recovery = invoke_call_router(
            &mut runner,
            ids["call_router"],
            ids["entryprobe"],
            1472,
            "call_public",
            &[],
        );
        assert_real_entryprobe_guest(&recovery);
        assert_eq!(recovery.resource_usage.cross_domain_calls, 1);
        assert_eq!(runtime_stdout(&recovery), "public_noop entry called\n");
    }
}

#[test]
fn tech_point_7_invalid_hook_decision_is_vm_execution_failed() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    runner
        .register_artifact(stable_security::artifact(
            HOOK_INVALID_DECISION_ID,
            &read_entryprobe_asset("invalid_decision.elf"),
        ))
        .expect("invalid-decision fixture");
    runner
        .register_profile(profile_with_system_hooks(
            81,
            vec![HOOK_INVALID_DECISION_ID],
        ))
        .expect("profile with invalid decision hook");
    runner
        .activate_profile(81)
        .expect("activate invalid decision");
    stable_security::activate_call_hooks(&mut runner, &[HOOK_INVALID_DECISION_ID], 1);
    bootstrap(&mut runner);
    let before = runner.object(OBJECT_ID).expect("object").clone();

    let receipt = invoke(&mut runner, 907, 10);
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
    );
    assert_eq!(runner.object(OBJECT_ID).expect("object"), &before);
    assert!(receipt.changed_objects.is_empty());
    assert!(receipt.events.is_empty());
    assert!(stdout(&receipt).is_empty());
    assert!(
        receipt
            .trace
            .iter()
            .any(|line| line.contains("KernelFault") && line.contains("MODULE_BAD_RETURN")),
        "{receipt:?}"
    );
    assert!(
        receipt.failure.is_none(),
        "trusted fault must not forge guest material"
    );
}

/// T7-A21: fail closed on an unrecognized SecurityModule error code or status.
#[test]
fn tech_point_7_invalid_hook_error_code_is_vm_execution_failed() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    runner
        .register_artifact(stable_security::artifact(
            HOOK_INVALID_ERROR_CODE_ID,
            &read_entryprobe_asset("invalid_error_code.elf"),
        ))
        .expect("invalid-error-code fixture");
    runner
        .register_profile(profile_with_system_hooks(
            82,
            vec![HOOK_INVALID_ERROR_CODE_ID],
        ))
        .expect("profile with invalid error code hook");
    runner
        .activate_profile(82)
        .expect("activate invalid error code");
    stable_security::activate_call_hooks(&mut runner, &[HOOK_INVALID_ERROR_CODE_ID], 1);
    bootstrap(&mut runner);
    let before = runner.object(OBJECT_ID).expect("object").clone();

    let receipt = invoke(&mut runner, 908, 10);
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::VmExecutionFailed)
    );
    assert_eq!(runner.object(OBJECT_ID).expect("object"), &before);
    assert!(receipt.changed_objects.is_empty());
    assert!(receipt.events.is_empty());
    assert!(stdout(&receipt).is_empty());
    assert!(
        receipt
            .trace
            .iter()
            .any(|line| line.contains("KernelFault") && line.contains("MODULE_BAD_RETURN")),
        "{receipt:?}"
    );
    assert!(
        receipt.failure.is_none(),
        "trusted fault must not forge guest material"
    );
}

/// T7-A22: statically visible stack overflow must reject deployment atomically.
/// active_module_cfi_failure_keeps_body_and_oog_order covers runtime stack faults and OOG ordering for unproved
/// entries. Do not bypass deployment checks to simulate runtime acceptance here.
#[test]
fn tech_point_7_security_hook_stack_overflow_is_rejected_at_deployment() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    let before = runner.snapshot();
    let error = runner
        .register_artifact(stable_security::artifact(
            HOOK_STACK_OVERFLOW_ID,
            &read_entryprobe_asset("stack_overflow.elf"),
        ))
        .expect_err("a module exceeding its declared budget must be rejected");
    assert_eq!(error.code, ErrorCode::DeploymentVerificationFailed);
    assert!(error.message.contains("module proof: Stack {"), "{error:?}");
    assert_eq!(
        runner.snapshot(),
        before,
        "rejection must preserve artifacts, objects, and the active profile"
    );
    runner
        .register_artifact(stable_security::artifact(
            HOOK_STACK_OVERFLOW_ID,
            &read_entryprobe_asset("decision_guard_allow.elf"),
        ))
        .expect("the valid control deployment must be able to use the artifact ID after rejection");
}
/// System KCALL_REQUEST DENY fires when the guest reaches its first Suite 4 KCALL and stops execution before the
/// corresponding mini-kernel handler gains control.
#[test]
fn tech_point_7_kcall_request_hook_deny_prevents_target_guest() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    register_entryprobe_security_module(&mut runner, ENTRYPROBE_DENY_ID, "decision_guard_deny.elf");
    runner
        .register_profile(ExecutionProfile {
            id: 75,
            target: ExecutionTarget {
                vm_kind: VmKind::TxPlaneRv32,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
            },
            kernel_artifact_id: Some(KERNEL_ID),
            security_module_ids: vec![ENTRYPROBE_DENY_ID],
            system_hook_bindings: vec![SystemHookBinding {
                hook_kind: SystemHookKind::KCallRequest,
                security_artifact_id: ENTRYPROBE_DENY_ID,
                handler_export_id: 1,
                abi_version: SECURITY_HOOK_ABI_V3,
            }],
            ..ExecutionProfile::default()
        })
        .expect("profile with KCALL_REQUEST hook");
    runner
        .activate_profile(75)
        .expect("activate KCALL_REQUEST hook profile");
    bootstrap(&mut runner);
    assert_real_guest(&invoke(&mut runner, 899, 10));
    stable_security::activate(
        &mut runner,
        &[ENTRYPROBE_DENY_ID],
        &[],
        &[KCallBinding {
            kcall_id: ENTRYPROBE_KCALL_EVENT_ID as u32,
            handler_artifact_id: 0,
            handler_export_id: 0,
            abi_version: SECURITY_HOOK_ABI_V3,
            cost_key: String::new(),
            security_module_ids: vec![ENTRYPROBE_DENY_ID],
        }],
        1,
    );
    let before = runner.object(OBJECT_ID).expect("object").clone();

    let receipt = invoke(&mut runner, 900, 21);
    println!("receipt: {:?}", receipt);
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidEffect)
    );
    let failure = receipt
        .failure
        .as_ref()
        .expect("guest abort after KCALL EPERM");
    assert_eq!(failure.kind, txplane_chain::abi::FailureKind::SemanticError);
    assert_eq!(failure.error_code, u32::MAX);
    assert_eq!(runner.object(OBJECT_ID).expect("object"), &before);
    assert!(receipt.changed_objects.is_empty());
    assert!(receipt.events.is_empty());
    assert!(
        receipt.resource_usage.kcalls > 0,
        "must reach the selected KCALL: {receipt:?}"
    );
}

/// T7-A12: KCallBinding.security_module_ids drives the per-KCALL security chain. The Fibonacci guest issues
/// KCALL_RETURN and DENY must precede its return handler.
#[test]
fn tech_point_7_kcall_binding_security_module_deny_prevents_target_guest() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    register_entryprobe_security_module(&mut runner, ENTRYPROBE_DENY_ID, "decision_guard_deny.elf");
    runner
        .register_artifact(Artifact::new(
            SERVICE_ARTIFACT_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            read_asset("kcall_handler.elf"),
        ))
        .expect("service artifact");
    runner
        .register_profile(ExecutionProfile {
            id: 84,
            target: ExecutionTarget {
                vm_kind: VmKind::TxPlaneRv32,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
            },
            kernel_artifact_id: Some(KERNEL_ID),
            service_artifact_ids: vec![SERVICE_ARTIFACT_ID],
            security_module_ids: vec![HOOK_ALLOW_ID, ENTRYPROBE_DENY_ID],
            system_hook_bindings: vec![SystemHookBinding {
                hook_kind: SystemHookKind::TxEffectCheck,
                security_artifact_id: HOOK_ALLOW_ID,
                handler_export_id: 1,
                abi_version: 1,
            }],
            kcall_catalog: suite4_builtin_kcall_catalog(),
            kcall_bindings: vec![KCallBinding {
                kcall_id: ENTRYPROBE_KCALL_EVENT_ID as u32,
                handler_artifact_id: SERVICE_ARTIFACT_ID,
                handler_export_id: 1,
                abi_version: SECURITY_HOOK_ABI_V3,
                cost_key: String::new(),
                security_module_ids: vec![ENTRYPROBE_DENY_ID],
            }],
            ..ExecutionProfile::default()
        })
        .expect("profile with per-kcall security hook");
    runner
        .activate_profile(84)
        .expect("activate per-kcall hook profile");
    bootstrap(&mut runner);
    assert_real_guest(&invoke(&mut runner, 899, 10));
    stable_security::activate(
        &mut runner,
        &[ENTRYPROBE_DENY_ID],
        &[],
        &[KCallBinding {
            kcall_id: ENTRYPROBE_KCALL_EVENT_ID as u32,
            handler_artifact_id: 0,
            handler_export_id: 0,
            abi_version: SECURITY_HOOK_ABI_V3,
            cost_key: String::new(),
            security_module_ids: vec![ENTRYPROBE_DENY_ID],
        }],
        1,
    );
    let before = runner.object(OBJECT_ID).expect("object").clone();

    let receipt = invoke(&mut runner, 910, 21);
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::InvalidEffect)
    );
    let failure = receipt
        .failure
        .as_ref()
        .expect("guest abort after KCALL EPERM");
    assert_eq!(failure.kind, txplane_chain::abi::FailureKind::SemanticError);
    assert_eq!(failure.error_code, u32::MAX);
    assert_eq!(runner.object(OBJECT_ID).expect("object"), &before);
    assert!(receipt.changed_objects.is_empty());
    assert!(receipt.events.is_empty());
    assert!(stdout(&receipt).is_empty());
    assert!(
        receipt.resource_usage.kcalls > 0,
        "must reach the selected KCALL: {receipt:?}"
    );
}

/// Per-KCALL bindings are independent. A DENY module bound to another KCallID
/// must not be flattened into the selected handler's policy chain.
#[test]
fn tech_point_7_unselected_kcall_hook_does_not_run() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    runner
        .register_artifact(Artifact::new(
            SERVICE_ARTIFACT_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            read_asset("kcall_handler.elf"),
        ))
        .expect("service artifact");
    let mut kcall_catalog = suite4_builtin_kcall_catalog();
    kcall_catalog.insert(KCALL_SERVICE, "unselected.service.v1".to_owned());
    runner
        .register_profile(ExecutionProfile {
            id: 86,
            target: ExecutionTarget {
                vm_kind: VmKind::TxPlaneRv32,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
            },
            kernel_artifact_id: Some(KERNEL_ID),
            service_artifact_ids: vec![SERVICE_ARTIFACT_ID],
            security_module_ids: vec![HOOK_ALLOW_ID, HOOK_LIMIT_ID],
            kcall_catalog,
            kcall_bindings: vec![
                KCallBinding {
                    kcall_id: KCALL_RETURN,
                    handler_artifact_id: SERVICE_ARTIFACT_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                    cost_key: String::new(),
                    security_module_ids: vec![HOOK_ALLOW_ID],
                },
                KCallBinding {
                    kcall_id: KCALL_SERVICE,
                    handler_artifact_id: SERVICE_ARTIFACT_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                    cost_key: String::new(),
                    security_module_ids: vec![HOOK_LIMIT_ID],
                },
            ],
            ..ExecutionProfile::default()
        })
        .expect("profile with two independent per-KCALL chains");
    runner.activate_profile(86).expect("activate profile");
    bootstrap(&mut runner);

    let receipt = invoke(&mut runner, 911, 21);
    // println!("receipt: {:?}", receipt);
    assert_real_guest(&receipt);
    assert!(
        !receipt
            .trace
            .iter()
            .any(|entry| entry.contains("KCALL_REQUEST security hook denied")),
        "unselected KCallID policy must not execute: {:?}",
        receipt.trace
    );
}

/// T7-A13: KCallBinding.security_module_ids may reference only profile-admitted modules.
#[test]
fn tech_point_7_kcall_binding_rejects_security_module_outside_profile() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    runner
        .register_artifact(Artifact::new(
            SERVICE_ARTIFACT_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            read_asset("kcall_handler.elf"),
        ))
        .expect("service artifact");
    let error = runner
        .register_profile(ExecutionProfile {
            id: 85,
            target: ExecutionTarget {
                vm_kind: VmKind::TxPlaneRv32,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
            },
            kernel_artifact_id: Some(KERNEL_ID),
            service_artifact_ids: vec![SERVICE_ARTIFACT_ID],
            security_module_ids: vec![HOOK_ALLOW_ID],
            system_hook_bindings: vec![SystemHookBinding {
                hook_kind: SystemHookKind::TxEffectCheck,
                security_artifact_id: HOOK_ALLOW_ID,
                handler_export_id: 1,
                abi_version: 1,
            }],
            kcall_catalog: BTreeMap::from([(100, "compute.v1".to_owned())]),
            kcall_bindings: vec![KCallBinding {
                kcall_id: 100,
                handler_artifact_id: SERVICE_ARTIFACT_ID,
                handler_export_id: 1,
                abi_version: 1,
                cost_key: String::new(),
                security_module_ids: vec![HOOK_LIMIT_ID],
            }],
            ..ExecutionProfile::default()
        })
        .expect_err("profile must reject security modules outside profile");
    assert_eq!(error.code, ErrorCode::InvalidTransaction);
    assert!(
        error
            .message
            .contains("kcall binding references a security module outside the profile"),
        "invalid kcall security module reference should fail closed: {error:?}",
    );
}

/// T7-A14: the SecurityModule ELF bound to TX_EFFECT_CHECK runs after the guest completes and before the chain
/// receives effects. DENY prevents object and event commits.
#[test]
fn tech_point_7_tx_effect_check_hook_deny_blocks_commit() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    register_entryprobe_security_module(&mut runner, ENTRYPROBE_DENY_ID, "decision_guard_deny.elf");
    runner
        .register_profile(ExecutionProfile {
            id: 76,
            target: ExecutionTarget {
                vm_kind: VmKind::TxPlaneRv32,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
            },
            kernel_artifact_id: Some(KERNEL_ID),
            security_module_ids: vec![ENTRYPROBE_DENY_ID],
            system_hook_bindings: vec![SystemHookBinding {
                hook_kind: SystemHookKind::TxEffectCheck,
                security_artifact_id: ENTRYPROBE_DENY_ID,
                handler_export_id: 1,
                abi_version: SECURITY_HOOK_ABI_V3,
            }],
            ..ExecutionProfile::default()
        })
        .expect("profile with TX_EFFECT_CHECK hook");
    runner
        .activate_profile(76)
        .expect("activate TX_EFFECT_CHECK hook profile");
    stable_security::activate(
        &mut runner,
        &[ENTRYPROBE_DENY_ID],
        &[SystemHookBinding {
            hook_kind: SystemHookKind::TxEffectCheck,
            security_artifact_id: ENTRYPROBE_DENY_ID,
            handler_export_id: 0,
            abi_version: SECURITY_HOOK_ABI_V3,
        }],
        &[],
        1,
    );
    bootstrap(&mut runner);
    let before = runner.object(OBJECT_ID).expect("object").clone();

    let receipt = invoke(&mut runner, 901, 21);
    println!("receipt: {:?}", receipt);
    assert_security_deny(&receipt);
    assert_eq!(runner.object(OBJECT_ID).expect("object"), &before);
    assert!(receipt.changed_objects.is_empty());
    assert!(receipt.events.is_empty());
    assert!(
        receipt.resource_usage.kcalls >= 2,
        "target ran before effect validation: {receipt:?}"
    );
}

/// T7-A15: freeze entry-level hooks and effect bindings from the manifest into

/// T7-A10: profile/runtime tables can freeze the three production control event classes.
///
/// This test covers configuration. The RV32 KCALL_REQUEST/TX_EFFECT_CHECK cases here cover execution and
/// fail-closed behavior. Final acceptance counts native kernel event ordinals with a separate host observer.
#[test]
fn tech_point_7_runtime_table_preserves_all_control_event_kinds() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    runner
        .register_profile(ExecutionProfile {
            id: 74,
            target: ExecutionTarget {
                vm_kind: VmKind::TxPlaneRv32,
                vm_abi_version: 1,
                effect_authority: EffectAuthority::TxPlaneGuestSealed,
            },
            kernel_artifact_id: Some(KERNEL_ID),
            security_module_ids: vec![HOOK_ALLOW_ID],
            system_hook_bindings: vec![
                SystemHookBinding {
                    hook_kind: SystemHookKind::CallEnter,
                    security_artifact_id: HOOK_ALLOW_ID,
                    handler_export_id: 1,
                    abi_version: 1,
                },
                SystemHookBinding {
                    hook_kind: SystemHookKind::KCallRequest,
                    security_artifact_id: HOOK_ALLOW_ID,
                    handler_export_id: 2,
                    abi_version: 1,
                },
                SystemHookBinding {
                    hook_kind: SystemHookKind::TxEffectCheck,
                    security_artifact_id: HOOK_ALLOW_ID,
                    handler_export_id: 3,
                    abi_version: 1,
                },
            ],
            ..ExecutionProfile::default()
        })
        .expect("profile with all T7 hook kinds");
    runner
        .activate_profile(74)
        .expect("activate all-hook-kind profile");

    let tables = runner
        .derive_kernel_runtime_tables()
        .expect("runtime tables");
    let hook_kinds = tables
        .system_hook_table
        .iter()
        .map(|entry| entry.hook_kind)
        .collect::<Vec<_>>();
    assert_eq!(
        hook_kinds,
        vec![
            SystemHookKind::CallEnter,
            SystemHookKind::KCallRequest,
            SystemHookKind::TxEffectCheck
        ]
    );
}

/// T7-A11: the SecurityModule ELF bound to KCALL_REQUEST runs before the target guest;

/// T7-A08: structured system-hook bindings must reference a profile SecurityModule with a nonzero ABI.
#[test]
fn tech_point_7_system_hook_binding_validation_is_fail_closed() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);
    runner
        .register_artifact(Artifact::new(
            SERVICE_ARTIFACT_ID,
            ArtifactKind::Service,
            ArtifactFormat::RiscvElf32Le,
            read_asset("kcall_handler.elf"),
        ))
        .expect("service artifact");

    let mut invalid_abi = profile_with_system_hooks(71, vec![HOOK_ALLOW_ID]);
    invalid_abi.system_hook_bindings[0].abi_version = 0;
    let error = runner.register_profile(invalid_abi).expect_err("zero hook ABI is invalid");
    assert_eq!(error.code, ErrorCode::InvalidAbi);

    let wrong_kind = runner
        .register_profile(profile_with_system_hooks(
            72,
            vec![SERVICE_ARTIFACT_ID],
        ))
        .expect_err("system hook must reference a security artifact");
    assert_eq!(wrong_kind.code, ErrorCode::InvalidTransaction);
}

#[test]
fn tech_point_7_manifest_rejects_noncanonical_entry_security_bindings() {
    let kernel = read_kernel();
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &kernel, false);

    for artifact_id in [990, 991, 992, 993] {
        runner
            .register_artifact(Artifact::new(
                artifact_id,
                ArtifactKind::UserContract,
                ArtifactFormat::RiscvElf32Le,
                read_entry(),
            ))
            .expect("contract artifact envelope");
    }

    let duplicate = EntryHookBinding {
        binding_id: 1,
        hook_kind: SystemHookKind::CallEnter,
        security_artifact_id: HOOK_ALLOW_ID,
        handler_export_id: 1,
        abi_version: 1,
        config_ref: 0,
    };
    let error = runner
        .register_contract_manifest(txplane_chain::abi::ContractManifest {
            contract_artifact_id: 990,
            entry_hooks: vec![duplicate, duplicate],
            ..txplane_chain::abi::ContractManifest::default()
        })
        .expect_err("duplicate BindingID must fail at deployment admission");
    assert_eq!(error.code, ErrorCode::InvalidManifest);

    let later = EntryHookBinding {
        binding_id: 2,
        ..duplicate
    };
    let error = runner
        .register_contract_manifest(txplane_chain::abi::ContractManifest {
            contract_artifact_id: 992,
            entry_hooks: vec![later, duplicate],
            ..txplane_chain::abi::ContractManifest::default()
        })
        .expect_err("EntryHooks must be canonically ordered by BindingID");
    assert_eq!(error.code, ErrorCode::InvalidManifest);

    let error = runner
        .register_contract_manifest(txplane_chain::abi::ContractManifest {
            contract_artifact_id: 991,
            effect_bindings: vec![EffectBinding {
                binding_id: 1,
                security_artifact_id: HOOK_ALLOW_ID,
                handler_export_id: 1,
                abi_version: 1,
                config_ref: 0,
                scope_root_frame_id: 7,
            }],
            ..txplane_chain::abi::ContractManifest::default()
        })
        .expect_err("deployment metadata cannot forge a runtime FrameID scope");
    assert_eq!(error.code, ErrorCode::InvalidManifest);

    let effect_1 = EffectBinding {
        binding_id: 1,
        security_artifact_id: HOOK_ALLOW_ID,
        handler_export_id: 1,
        abi_version: 1,
        config_ref: 0,
        scope_root_frame_id: 0,
    };
    let effect_2 = EffectBinding {
        binding_id: 2,
        ..effect_1
    };
    let error = runner
        .register_contract_manifest(txplane_chain::abi::ContractManifest {
            contract_artifact_id: 993,
            effect_bindings: vec![effect_2, effect_1],
            ..txplane_chain::abi::ContractManifest::default()
        })
        .expect_err("EffectBindingSlice must be canonically ordered by BindingID");
    assert_eq!(error.code, ErrorCode::InvalidManifest);
}

/// T7-A09: SECURITY shares transaction gas with other guest code. Exhaustion rejects and rolls back.
#[test]
fn tech_point_7_security_hook_exhausts_transaction_gas_and_rolls_back() {
    let recorder = Recorder::new();
    let mut runner = runner_with_hooks(&recorder, &read_kernel(), false);
    runner
        .register_artifact(stable_security::artifact(
            HOOK_INVALID_ID,
            &read_entryprobe_asset("gas_loop.elf"),
        ))
        .unwrap();
    stable_security::activate_call_hooks(&mut runner, &[HOOK_INVALID_ID], 1);
    bootstrap(&mut runner);
    let before = runner.object(OBJECT_ID).unwrap().clone();
    let limit = 2_000_000;
    let tx = TransactionBuilder::new(800, FIB_ID)
        .caller(CALLER)
        .arguments(encode_prelink_call_arguments(
            "fib",
            "fib_boot_with_params",
            &10_u32.to_le_bytes(),
        ))
        .gas_payment(GAS_OBJECT_ID, FEE_TERMS_ID)
        .expected_gas_version(runner.gas_object(GAS_OBJECT_ID).unwrap().version)
        .resource_limit(limit)
        .encode()
        .unwrap();
    runner.submit_transaction(&tx).unwrap();
    let receipt = runner.run_next().unwrap();
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected(ErrorCode::ResourceExhausted),
        "{receipt:?}"
    );
    assert_eq!(
        receipt.resource_usage.gas_consumed, limit,
        "real global gas meter"
    );
    assert_eq!(runner.object(OBJECT_ID).unwrap(), &before);
    assert!(receipt.changed_objects.is_empty() && receipt.events.is_empty());
    assert!(stdout(&receipt).is_empty());
}
