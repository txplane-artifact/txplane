//! Real Rust members -> production BPA -> deployment -> VM/Kernel -> caller verification.
#![cfg(feature = "riscv32-vm")]
use std::{collections::BTreeMap, path::PathBuf};
use txplane_abi::suite::stable_v1::{artifact::*, execution_profile::*};
use txplane_chain::{
    abi::{
        ArgumentLayout, ArtifactFormat, EffectAuthority, EntryAbi, ExecutionProfile,
        ExecutionTarget, FeeTerms, LedgerObject, ObjectType, OwnerIdentity, PolicySetEntry,
        ReceiptStatus, TransactionReceipt, VmKind,
    },
    chain::ledger::{GasObject, GovernanceCapability, KernelConfigGenesis},
    sdk::TransactionBuilder,
    runtime_bootstrap::kernel_release_artifact,
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
};

#[path = "support/opt010_l02.rs"]
mod opt010_l02;
#[path = "support/opt010_l03.rs"]
mod opt010_l03;
#[path = "support/opt010_l05.rs"]
mod opt010_l05;
#[path = "support/opt010_objects.rs"]
#[cfg(feature = "foundation-e2e")]
mod opt010_objects;
#[path = "support/opt010_coin.rs"]
#[cfg(feature = "foundation-e2e")]
mod opt010_coin;
#[path = "support/opt010_events.rs"]
#[cfg(feature = "foundation-e2e")]
mod opt010_events;
#[path = "support/opt010_functions.rs"]
#[cfg(feature = "foundation-e2e")]
mod opt010_functions;

#[path = "support/grant_family.rs"]
#[cfg(feature = "foundation-e2e")]
mod grant_family;

#[path = "support/type_authority.rs"]
#[cfg(feature = "foundation-e2e")]
mod type_authority;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn package() -> Vec<u8> {
    std::fs::read(
        root().join("contract-examples/txplane_bytes_roundtrip/out/txplane_bytes_roundtrip.bpa"),
    )
    .expect("build with make -C contract-examples/txplane_bytes_roundtrip verify-bpa first")
}
fn runner(
    bpa: Vec<u8>,
) -> Result<TransactionRunner<TxPlaneRv32Factory>, txplane_chain::ChainError> {
    runner_with_factory(
        bpa,
        TxPlaneRv32Factory::from_environment().expect("selected memory backend"),
        8_000_000,
        100_000_000,
    )
}

fn runner_with_factory<F: chain_vm_api::VmFactory>(
    bpa: Vec<u8>,
    factory: F,
    resource_limit: u64,
    gas_balance: u64,
) -> Result<TransactionRunner<F>, txplane_chain::ChainError> {
    runner_with_factory_and_types(bpa, factory, resource_limit, gas_balance, &[ObjectTypeRuntimeEntryV1 {
        object_type_id: 7, object_layout_ref: 1, owner_access_rights: 3,
        transfer_flags: 0, delete_policy: OBJECT_DELETE_OWNER, effect_projection: 0,
        max_logical_length: 4096, capacity_length: 4096,
    }], false)
}

fn runner_with_factory_and_types<F: chain_vm_api::VmFactory>(
    bpa: Vec<u8>, factory: F, resource_limit: u64, gas_balance: u64,
    rules: &[ObjectTypeRuntimeEntryV1], transferable: bool,
) -> Result<TransactionRunner<F>, txplane_chain::ChainError> {
    runner_with_factory_and_types_and_trace(bpa, factory, resource_limit, gas_balance, rules, transferable, 2)
}

fn runner_with_factory_and_types_and_trace<F: chain_vm_api::VmFactory>(
    bpa: Vec<u8>, factory: F, resource_limit: u64, gas_balance: u64,
    rules: &[ObjectTypeRuntimeEntryV1], transferable: bool, trace_level: u32,
) -> Result<TransactionRunner<F>, txplane_chain::ChainError> {
    let caller = if rules.iter().any(|r| r.object_type_id == txplane_abi::suite::stable_v1::coin::TX_COIN_TYPE) { 0 } else { 42 };
    let mut runner = TransactionRunner::new(
        factory,
        RunnerConfig {
            max_resource_limit: resource_limit,
            ..RunnerConfig::default()
        },
    )?;
    for rule in rules {
        runner.register_object_type(ObjectType {
            id: rule.object_type_id, layout_ref: rule.object_layout_ref,
            max_logical_length: rule.max_logical_length,
            transfer_policy: txplane_chain::abi::ObjectTransferPolicy {
                transferable,
                allowed_recipient_kinds: if transferable { vec![txplane_chain::abi::OwnerKind::Account,
                    txplane_chain::abi::OwnerKind::Contract, txplane_chain::abi::OwnerKind::Address] } else { vec![] },
                ..Default::default()
            },
        })?;
    }
    let package = txplane_chain::bpa::read_verified_package(&bpa)?;
    let artifacts = txplane_chain::bpa_artifact_ids(&package, 10)?;
    let registered = runner.register_genesis_package_types(&package, &artifacts)?;
    runner.register_fee_terms(FeeTerms {
        id: 1,
        gas_price: 1,
        fee_asset: 1,
    })?;
    runner.put_gas_object(GasObject {
        id: 90,
        version: 0,
        owner: caller,
        balance: gas_balance,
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
    let types = rules.iter().flat_map(|rule| rule.to_le_bytes()).collect::<Vec<_>>();
    for (id, data) in [
        (30, costs),
        (31, ResourceLimitsV1::demo_limits().to_le_bytes().to_vec()),
        (32, types),
        (100, b"borrowed root".to_vec()),
    ] {
        runner.put_genesis_object(LedgerObject {
            id,
            version: 0,
            owner: OwnerIdentity::Account(caller),
            object_type_id: if id == 100 { registered.get(&7).copied().unwrap_or(7) } else { 7 },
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
    runner.initialize_kernel_config_genesis(KernelConfigGenesis {
        core_services: if rules.iter().any(|rule| rule.object_type_id == txplane_abi::suite::stable_v1::coin::TX_COIN_TYPE) {
            {
                let mut services = txplane_abi::suite::stable_v1::coin::basic::SERVICES.iter()
                    .map(|service| *service as u32)
                    .chain(txplane_abi::suite::stable_v1::context::services::IDS.iter().copied())
                    .map(txplane_abi::suite::stable_v1::kernel_config::CoreServiceBindingV1::new)
                    .collect::<Vec<_>>();
                services.sort_by_key(|row| row.kcall_id);
                services
            }
        } else { Vec::new() },
        object_id: 40,
        governance_capability: GovernanceCapability { id: 77 },
        governance_contract_id: None,
        base_kernel_release: KernelReleaseRefV1::new(20, 1),
        cost_schedule: ArtifactRefV1::new(30, 0),
        resource_limits: ArtifactRefV1::new(31, 0),
        object_type_directory: ArtifactRefV1::new(32, 0),
        trace_level,
        policy_modules: vec![],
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
        // Multi-page fixtures declare a 1 MiB body; its metadata and root result
        // also consume the independent transport budget. Production defaults
        // and the ledger's pre-borrow budget validation remain unchanged.
        max_effect_material_bytes: if transferable { 2 * 1024 * 1024 }
            else { txplane_chain::abi::DEFAULT_MAX_EFFECT_MATERIAL_BYTES },
        policy_set: (1..=if transferable { 3 } else { 1 }).map(|policy_id| PolicySetEntry {
            policy_id,
            artifact_id: None,
            abi_version: 1,
            entry_offset: 0,
            stack_budget: 0,
            trace_requirement: Default::default(),
        }).collect(),
        ..Default::default()
    })?;
    runner.activate_profile(1)?;
    let bytes = TransactionBuilder::deploy(
        90_000,
        10,
        ArtifactFormat::RiscvElf32Le,
        bpa,
        EntryAbi {
            entry_id: u32::MAX,
            argument_layout: ArgumentLayout::FixedBytes { len: 0 },
            ..EntryAbi::default()
        },
    )
    .caller(caller)
    .resource_limit(resource_limit)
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

fn call(
    runner: &mut TransactionRunner<TxPlaneRv32Factory>,
    ids: &BTreeMap<String, u64>,
    function: &str,
    value: u32,
    nonce: u64,
) -> TransactionReceipt {
    let tx = TransactionBuilder::new(nonce, ids["bytes_caller"])
        .caller(42)
        .arguments(txplane_chain::sdk::encode_dynamic_entry_arguments(
            "bytes_caller",
            function,
            &value.to_le_bytes(),
        ))
        .resource_limit(8_000_000)
        .gas_payment(90, 1)
        .expected_gas_version(runner.gas_object(90).unwrap().version)
        .contract_dependency(ids["bytes_echo"])
        .contract_dependency(ids["bytes_group"])
        .encode()
        .unwrap();
    runner.submit_transaction(&tx).unwrap();
    runner.run_next().unwrap()
}
#[test]
fn bpa_fixed_bytes_roundtrip_and_declared_heap_are_executable() {
    let bytes = package();
    let package = txplane_chain::bpa::read_verified_package(&bytes).unwrap();
    let ids = txplane_chain::bpa_artifact_ids(&package, 10).unwrap();
    let echo = package
        .modules
        .iter()
        .find(|m| m.name == "bytes_echo")
        .unwrap();
    assert_eq!(echo.contract_manifest.entries[0].returns, ["bytes256"]);
    assert_eq!(
        echo.contract_manifest.entries[1].parameters,
        vec!["bytes256"; 64]
    );
    assert_eq!(
        echo.contract_manifest.entries[1].returns,
        vec!["bytes256"; 64]
    );
    assert_eq!(echo.contract_manifest.instruction_budget, 0);
    let caller = package
        .modules
        .iter()
        .find(|m| m.name == "bytes_caller")
        .unwrap();
    assert_eq!(caller.contract_manifest.instruction_budget, 1);
    let mut runner = runner(bytes).unwrap();
    // Check the deployed typed signature, not just source-side preflight.
    let manifest = runner.contract_manifest(ids["bytes_echo"]).unwrap();
    assert_eq!(
        manifest.prelink_entry_signatures[1].returns,
        vec![txplane_chain::abi::PrelinkParamKind::Bytes256; 64]
    );
    for (nonce, mode) in [(1, 0), (2, 1), (3, 0), (4, 1)] {
        let receipt = call(&mut runner, &ids, "run", mode, nonce);
        assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
        assert!(receipt.resource_usage.native_instructions > 1);
        assert!(
            receipt
                .event_materials
                .iter()
                .any(|e| e.payload == b"bytes-roundtrip-ok"),
            "{receipt:#?}"
        );
    }
    let success = call(&mut runner, &ids, "heap_probe", 100_000, 5);
    assert_eq!(success.status, ReceiptStatus::Committed, "{success:#?}");
    assert!(success
        .event_materials
        .iter()
        .any(|e| e.payload == b"heap-probe-ok"));
    // 128 KiB declared heap has 114,672 ordinary bytes after the fixed envelope.
    // This used to succeed in the independent 512 KiB static buffer.
    let failure = call(&mut runner, &ids, "heap_probe", 130_000, 6);
    assert_ne!(failure.status, ReceiptStatus::Committed, "{failure:#?}");
    assert_eq!(
        failure.failure.as_ref().map(|material| material.kind),
        Some(txplane_chain::abi::FailureKind::UserPanic),
        "OOM must take the checked allocation-failure branch, not a memory fault or Gas rejection: {failure:#?}",
    );
    assert!(failure.event_materials.is_empty());
    // A failed activation must not poison allocator bounds in the next one.
    let again = call(&mut runner, &ids, "heap_probe", 100_000, 7);
    assert_eq!(again.status, ReceiptStatus::Committed, "{again:#?}");
}

/// Build txplane_object_handler with the current SDK, then supply its BPA.
/// Same source/local number in two code objects must produce distinct types.
#[test]
#[ignore = "requires TXPLANE_TYPE_REGISTRATION_BPA and a current Kernel"]
fn deployed_type_identity_and_create_cells_roundtrip() {
    let bytes = std::fs::read(std::env::var_os("TXPLANE_TYPE_REGISTRATION_BPA")
        .expect("path to txplane_object_handler BPA")).unwrap();
    let package = txplane_chain::bpa::read_verified_package(&bytes).unwrap();
    assert_eq!(package.modules.len(), 1);
    assert_eq!(package.modules[0].name, "counter");
    assert!(!package.modules[0].contract_manifest.entries.iter()
        .any(|entry| entry.name.contains("object_type")),
        "SDK type getters are private helpers, not ABI entries");
    let rules = [ObjectTypeRuntimeEntryV1 { object_type_id: 7, object_layout_ref: 9,
        owner_access_rights: 3, transfer_flags: 0, delete_policy: OBJECT_DELETE_OWNER,
        effect_projection: 0, max_logical_length: 4096, capacity_length: 4096 }];
    let mut runner = runner_with_factory_and_types(bytes.clone(),
        TxPlaneRv32Factory::from_environment().unwrap(), 8_000_000, 100_000_000,
        &rules, true).unwrap();
    let deployment = TransactionBuilder::deploy(90_001, 11, ArtifactFormat::RiscvElf32Le,
        bytes.clone(), EntryAbi { entry_id: u32::MAX,
            argument_layout: ArgumentLayout::FixedBytes { len: 0 }, ..Default::default() })
        .caller(42).resource_limit(8_000_000).encode().unwrap();
    runner.submit_transaction(&deployment).unwrap();
    let receipt = runner.run_next().unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
    let a = runner.declared_object_type(10, 7).unwrap();
    let b = runner.declared_object_type(11, 7).unwrap();
    assert_ne!(a, b);
    assert_ne!(a, 7);
    // Layout templates remain deployment-side; repeated deployments consume
    // exactly their registered runtime rows, not a redundant local-ID row.
    let directory = runner.kernel_artifact_config().unwrap().object_type_directory;
    let rows = &runner.object(directory.artifact_id).unwrap().data;
    let ids: Vec<_> = rows.chunks_exact(ObjectTypeRuntimeEntryV1::BYTE_LEN)
        .map(|bytes|ObjectTypeRuntimeEntryV1::from_le_bytes(bytes).unwrap().object_type_id)
        .collect();
    assert_eq!(ids, vec![a,b]);
    for (nonce, code, expected_type) in [(1, 10, a), (2, 11, b)] {
        let tx = TransactionBuilder::new(nonce, code).caller(42)
            .arguments(txplane_chain::sdk::encode_dynamic_entry_arguments("counter", "create", &[]))
            .resource_limit(8_000_000).gas_payment(90, 1)
            .expected_gas_version(runner.gas_object(90).unwrap().version).encode().unwrap();
        runner.submit_transaction(&tx).unwrap();
        let receipt = runner.run_next().unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
        assert_eq!(receipt.created_objects.len(), 1);
        let object = runner.object(receipt.created_objects[0]).unwrap();
        assert_eq!(object.object_type_id, expected_type);
        assert_eq!(object.owner, OwnerIdentity::Contract(code));
        assert_eq!(object.data, 0u64.to_le_bytes());
    }
    let before = runner.snapshot();
    // Fail after binding/allocating types, during contract admission. Unlike a
    // corrupt envelope, this exercises rollback of the new deployment state.
    let tx = TransactionBuilder::deploy(90_002, 12, ArtifactFormat::RiscvElf32Le,
        bytes.clone(), EntryAbi { entry_id: u32::MAX, ..Default::default() })
        .entry_hooks([txplane_chain::abi::EntryHookBinding { binding_id: 1,
            hook_kind: txplane_chain::abi::SystemHookKind::CallEnter,
            security_artifact_id: 999_999, handler_export_id: 1, abi_version: 0, config_ref: 0 }])
        .caller(42).resource_limit(8_000_000).encode().unwrap();
    runner.submit_transaction(&tx).unwrap();
    let rejected = runner.run_next().unwrap();
    assert!(matches!(rejected.status, ReceiptStatus::Rejected(_)), "{rejected:#?}");
    assert!(before.rollback_state_eq(&runner.snapshot()));
    assert_eq!(runner.declared_object_type(12, 7), None);
    let mut corrupt = bytes;
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    let tx = TransactionBuilder::deploy(90_003, 12, ArtifactFormat::RiscvElf32Le,
        corrupt, EntryAbi { entry_id: u32::MAX, ..Default::default() })
        .caller(42).resource_limit(8_000_000).encode().unwrap();
    runner.submit_transaction(&tx).unwrap();
    assert!(matches!(runner.run_next().unwrap().status, ReceiptStatus::Rejected(_)));
    assert!(before.rollback_state_eq(&runner.snapshot()));
    assert_eq!(runner.declared_object_type(12, 7), None);
}

#[cfg(feature = "foundation-e2e")]
#[path = "support/opt010_policies.rs"]
mod opt010_policies;
