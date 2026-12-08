//! Genesis POLICY path: real ELF, host profile, VM, GK and chain commit.
#![cfg(feature = "riscv32-vm")]

#[path = "support/policy_bpa.rs"]
mod policy_bpa;

use std::{path::PathBuf, sync::OnceLock};
use txplane_abi::suite::stable_v1::{artifact::*, execution_profile::*, kernel_config::*};
use txplane_chain::{
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        AccessMode, ArgumentLayout, Artifact, ArtifactFormat, ArtifactKind, EffectAuthority,
        EntryAbi, ExecutionProfile, ExecutionTarget, FeeTerms, LedgerObject, ObjectType,
        OwnerIdentity, PolicySetEntry, ReceiptStatus, TransactionReceipt, VmKind,
    },
    chain::ledger::{GasObject, GovernanceCapability, KernelConfigGenesis},
    sdk::TransactionBuilder,
    runtime_bootstrap::kernel_release_artifact,
};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture(name: &str) -> Vec<u8> {
    static BUILD: OnceLock<()> = OnceLock::new();
    BUILD.get_or_init(|| {
        assert!(
            std::process::Command::new("bash")
                .arg(root().join("chain/txplane-chain/scripts/build-policy-fixtures.sh"))
                .status()
                .expect("build POLICY ELF fixtures")
                .success()
        );
    });
    std::fs::read(root().join("target/suite4-policy").join(name)).expect("real ELF fixture")
}

fn policy_artifact(mode: u32) -> Artifact {
    let manifest = txplane_kernel_module::PolicyModuleArtifactManifestV1 {
        module_id: 700,
        policy_id: 16,
        primary_export_id: 0,
        abi_requirement: txplane_kernel_module::ModuleAbiRequirementV1 {
            txplane_abi: txplane_abi::suite::stable_v1::MODULE_REQUIREMENT.txplane_abi,
            kcall_abi: txplane_abi::suite::stable_v1::MODULE_REQUIREMENT.kcall_abi,
            hcall_abi: txplane_abi::suite::stable_v1::MODULE_REQUIREMENT.hcall_abi,
            hook_abi: 0,
            kernel_module_abi: txplane_abi::suite::stable_v1::MODULE_REQUIREMENT.kernel_module_abi,
        },
        stack_budget: 128,
        trace_requirement: 1,
        required_hcalls: vec![],
        error_codes: vec![],
    };
    let elf = fixture(&format!("policy-{mode}.elf"));
    txplane_kernel_module::validate_suite4_module_elf(&elf, &[]).expect("immutable policy ELF");
    Artifact::new(
        22,
        ArtifactKind::PolicyModule,
        ArtifactFormat::TxPlaneArtifactV1,
        txplane_kernel_module::encode_policy_artifact(&manifest, &elf).expect("POLICY TXAR"),
    )
}

fn runner(
    mode: u32,
    policy_id: u32,
) -> Result<TransactionRunner<TxPlaneRv32Factory>, txplane_chain::ChainError> {
    runner_with_call(mode, policy_id, false)
}

fn runner_with_call(
    mode: u32,
    policy_id: u32,
    cross_domain: bool,
) -> Result<TransactionRunner<TxPlaneRv32Factory>, txplane_chain::ChainError> {
    let mut runner = TransactionRunner::new(
        TxPlaneRv32Factory::from_environment().expect("selected memory backend"),
        RunnerConfig {
            max_resource_limit: 8_000_000,
            ..RunnerConfig::default()
        },
    )?;
    runner.register_object_type(ObjectType {
        id: 7,
        layout_ref: 1,
        max_logical_length: 4096,
        transfer_policy: Default::default(),
    })?;
    runner.register_fee_terms(FeeTerms {
        id: 1,
        gas_price: 1,
        fee_asset: 1,
    })?;
    runner.put_gas_object(GasObject {
        id: 90,
        version: 0,
        owner: 42,
        balance: 100_000_000,
        object_type_id: 7,
    })?;
    let costs = HostWorkCostEntryV1 {
        cost_key: COST_KEY_EFFECT_OBSERVE_V1,
        base: 64,
        per_input_unit: 8,
        per_output_byte: 4,
    }
    .to_le_bytes()
    .to_vec();
    let types = ObjectTypeRuntimeEntryV1 {
        object_type_id: 7,
        object_layout_ref: 1,
        owner_access_rights: 3,
        transfer_flags: 0,
        delete_policy: OBJECT_DELETE_OWNER,
        effect_projection: 0,
        max_logical_length: 4096,
        capacity_length: 4096,
    }
    .to_le_bytes()
    .to_vec();
    let borrowed_type = runner.register_genesis_type_definition(10, 7)?;
    for (id, data) in [
        (30, costs),
        (31, ResourceLimitsV1::demo_limits().to_le_bytes().to_vec()),
        (32, types),
        (100, b"borrowed root".to_vec()),
    ] {
        runner.put_genesis_object(LedgerObject {
            id,
            version: 0,
            owner: OwnerIdentity::Account(42),
            object_type_id: if id == 100 { borrowed_type } else { 7 },
            data,
        })?;
    }
    let kernel_path = std::env::var_os("TXPLANE_RISCV32_KERNEL")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            assert_ne!(
                std::env::var_os("TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL").as_deref(),
                Some(std::ffi::OsStr::new("1")),
                "TXPLANE_RISCV32_KERNEL is required when TXPLANE_REQUIRE_SOURCE_BUILT_KERNEL=1"
            );
            root().join("kernel/kernel.elf")
        });
    runner.register_artifact(kernel_release_artifact(
        20,
        &std::fs::read(kernel_path).expect("real Kernel"),
    )?)?;
    runner.register_artifact(policy_artifact(mode))?;
    runner.initialize_kernel_config_genesis(KernelConfigGenesis {
        core_services: Vec::new(),
        object_id: 40,
        governance_capability: GovernanceCapability { id: 77 },
        governance_contract_id: None,
        base_kernel_release: KernelReleaseRefV1::new(20, 1),
        cost_schedule: ArtifactRefV1::new(30, 0),
        resource_limits: ArtifactRefV1::new(31, 0),
        object_type_directory: ArtifactRefV1::new(32, 0),
        trace_level: 2,
        policy_modules: vec![PolicyModuleActivationV1 {
            module_ref: ModuleRefV1::new(22, 1),
        }],
        function_modules: vec![],
        security_modules: vec![],
        function_kcalls: vec![],
        kcall_security: vec![],
        system_hooks: vec![],
        error_codes: vec![],
    })?;
    runner.register_profile(ExecutionProfile {
        id: 1,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(20),
        policy_set: vec![PolicySetEntry {
            policy_id: 1,
            artifact_id: None,
            abi_version: 1,
            entry_offset: 0,
            stack_budget: 0,
            trace_requirement: Default::default(),
        }],
        ..Default::default()
    })?;
    runner.activate_profile(1)?;
    let bytes = TransactionBuilder::deploy(
        90_000,
        10,
        ArtifactFormat::RiscvElf32Le,
        policy_bpa::package(policy_id, cross_domain),
        EntryAbi {
            entry_id: u32::MAX,
            argument_layout: ArgumentLayout::FixedBytes { len: 0 },
            ..EntryAbi::default()
        },
    )
    .caller(42)
    .resource_limit(8_000_000)
    .encode()?;
    runner.submit_transaction(&bytes)?;
    let receipt = runner.run_next().expect("queued POLICY deployment");
    if let ReceiptStatus::Rejected(code) = receipt.status {
        return Err(txplane_chain::ChainError::new(
            code,
            receipt.trace.join("; "),
        ));
    }
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
    Ok(runner)
}

fn execute(mode: u32) -> TransactionReceipt {
    let mut runner = runner(mode, 16).expect("genesis POLICY and entry admission");
    let bytes = TransactionBuilder::new(1, 10)
        .caller(42)
        .arguments(txplane_chain::sdk::encode_dynamic_entry_arguments(
            "policy_root",
            "root",
            &[],
        ))
        .resource_limit(8_000_000)
        .gas_payment(90, 1)
        .object(100, 0, AccessMode::Read)
        .encode()
        .unwrap();
    runner.submit_transaction(&bytes).unwrap();
    runner.run_next().unwrap()
}

#[test]
fn policy_registration_rejects_wire_valid_unknown_call_atomically() {
    let valid = policy_artifact(0);
    let mut bytes = valid.content.clone();
    let header = ArtifactObjectHeaderV1::from_le_bytes(&bytes).unwrap();
    let payload = header.payload_offset as usize;
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let phoff = payload + word(payload + 28) as usize;
    let count = u16::from_le_bytes(bytes[payload + 44..payload + 46].try_into().unwrap()) as usize;
    let code = (0..count)
        .find_map(|index| {
            let at = phoff + index * 32;
            (word(at) == 1 && word(at + 24) & 1 != 0).then(|| payload + word(at + 4) as usize)
        })
        .unwrap();
    bytes[code..code + 4].copy_from_slice(&0x000680e7u32.to_le_bytes());
    validate_module_artifact(&bytes).unwrap();
    let invalid = Artifact::new(valid.id, valid.kind, valid.format, bytes);
    let mut ledger = txplane_chain::chain::ledger::MemoryLedger::new();
    let error = ledger.register_artifact(invalid).unwrap_err();
    assert_eq!(
        error.code,
        txplane_chain::ErrorCode::DeploymentVerificationFailed
    );
    assert!(error.to_string().contains("POLICY static proof"));
    assert!(ledger.artifact(valid.id).is_err());
    let id = valid.id;
    assert_eq!(ledger.register_artifact(valid).unwrap(), id);
}

#[test]
fn genesis_policy_root_executes_real_elf_and_commits() {
    let receipt = execute(0);
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
    assert!(receipt.resource_usage.native_instructions > 0);
    assert!(receipt.changed_objects.is_empty());
}

#[test]
fn genesis_policy_root_deny_prevents_commit() {
    let receipt = execute(1);
    assert_ne!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
    assert!(
        receipt.failure.is_some(),
        "must be a real guest policy denial: {receipt:#?}"
    );
    assert!(
        receipt.resource_usage.native_instructions > 0,
        "{receipt:#?}"
    );
    assert_eq!(
        receipt.failure.as_ref().unwrap().error_code,
        u32::MAX,
        "{receipt:#?}"
    );
    assert!(receipt.changed_objects.is_empty());
}

#[test]
fn genesis_policy_root_cannot_escalate_host_authority() {
    let receipt = execute(2);
    assert_ne!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
    assert!(
        receipt.failure.is_some(),
        "must reach GK safety floor: {receipt:#?}"
    );
    assert!(
        receipt.resource_usage.native_instructions > 0,
        "{receipt:#?}"
    );
    assert_eq!(
        receipt.failure.as_ref().unwrap().error_code,
        u32::MAX,
        "{receipt:#?}"
    );
    assert!(receipt.changed_objects.is_empty());
}

#[test]
fn genesis_policy_missing_id_is_rejected_at_entry_admission() {
    let error = match runner(0, 17) {
        Ok(_) => panic!("missing policy admitted"),
        Err(error) => error,
    };
    assert!(
        error.message.contains("genesis PolicyTable"),
        "{error}"
    );
}

#[test]
fn genesis_policy_cross_domain_allows_denies_and_bounds_child_rights() {
    for mode in 0..3 {
        let mut runner = runner_with_call(mode, 1, true).expect("cross-domain POLICY runner");
        let original = runner.object(100).unwrap().clone();
        let bytes = TransactionBuilder::new(1, 10)
            .caller(42)
            .arguments(txplane_chain::sdk::encode_dynamic_entry_arguments(
                "policy_root",
                "root",
                &[],
            ))
            .resource_limit(8_000_000)
            .gas_payment(90, 1)
            .object(100, 0, AccessMode::Read)
            .contract_dependency(policy_bpa::child_id())
            .encode()
            .unwrap();
        runner.submit_transaction(&bytes).unwrap();
        let receipt = runner.run_next().unwrap();
        assert!(
            receipt.resource_usage.native_instructions > 0,
            "mode={mode}: {receipt:#?}"
        );
        if mode == 0 {
            assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
            assert_eq!(receipt.resource_usage.cross_domain_calls, 1);
        } else {
            assert_ne!(
                receipt.status,
                ReceiptStatus::Committed,
                "mode={mode}: {receipt:#?}"
            );
            assert!(receipt.failure.is_some(), "mode={mode}: {receipt:#?}");
        }
        assert_eq!(runner.object(100).unwrap(), &original);
    }
}
