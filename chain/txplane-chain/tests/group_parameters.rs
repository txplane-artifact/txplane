//! Real Rust members -> production BPA -> deployment -> VM/Kernel -> caller verification.
#![cfg(feature = "riscv32-vm")]
use std::{collections::BTreeMap, path::PathBuf};
use txplane_abi::suite::stable_v1::{artifact::*, execution_profile::*};
use txplane_chain::{
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        ArgumentLayout, ArtifactFormat, EffectAuthority, EntryAbi, ExecutionProfile,
        ExecutionTarget, FeeTerms, LedgerObject, ObjectType, OwnerIdentity, PolicySetEntry,
        ReceiptStatus, TransactionReceipt, VmKind,
    },
    chain::ledger::{GasObject, GovernanceCapability, KernelConfigGenesis},
    sdk::TransactionBuilder,
    runtime_bootstrap::kernel_release_artifact,
};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn runner(
    bpa: Vec<u8>,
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
        transfer_policy: txplane_chain::abi::ObjectTransferPolicy {
            transferable: true,
            allowed_recipient_kinds: vec![
                txplane_chain::abi::OwnerKind::Contract,
                txplane_chain::abi::OwnerKind::Address,
            ],
            ..Default::default()
        },
    })?;
    for (id, layout_ref) in [(8, 1), (9, 2)] {
        runner.register_object_type(ObjectType {
            id,
            layout_ref,
            max_logical_length: 4096,
            transfer_policy: Default::default(),
        })?;
    }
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
    let mut types = ObjectTypeRuntimeEntryV1 {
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
    for (id, layout_ref) in [(8, 1), (9, 2)] {
        types.extend_from_slice(
            &ObjectTypeRuntimeEntryV1 {
                object_type_id: id,
                object_layout_ref: layout_ref,
                owner_access_rights: 3,
                transfer_flags: 0,
                delete_policy: OBJECT_DELETE_OWNER,
                effect_projection: 0,
                max_logical_length: 4096,
                capacity_length: 4096,
            }
            .to_le_bytes(),
        );
    }
    for (id, data) in [
        (30, costs),
        (31, ResourceLimitsV1::demo_limits().to_le_bytes().to_vec()),
        (32, types),
    ] {
        runner.put_genesis_object(LedgerObject {
            id,
            version: 0,
            owner: OwnerIdentity::Account(42),
            object_type_id: 7,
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
        core_services: Vec::new(),
        object_id: 40,
        governance_capability: GovernanceCapability { id: 77 },
        governance_contract_id: None,
        base_kernel_release: KernelReleaseRefV1::new(20, 1),
        cost_schedule: ArtifactRefV1::new(30, 0),
        resource_limits: ArtifactRefV1::new(31, 0),
        object_type_directory: ArtifactRefV1::new(32, 0),
        trace_level: 2,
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
        policy_set: vec![
            PolicySetEntry {
                policy_id: 1,
                artifact_id: None,
                abi_version: 1,
                entry_offset: 0,
                stack_budget: 0,
                trace_requirement: Default::default(),
            },
            PolicySetEntry {
                policy_id: 2,
                artifact_id: None,
                abi_version: 1,
                entry_offset: 0,
                stack_budget: 0,
                trace_requirement: Default::default(),
            },
            PolicySetEntry {
                policy_id: 3,
                artifact_id: None,
                abi_version: 1,
                entry_offset: 0,
                stack_budget: 0,
                trace_requirement: Default::default(),
            },
        ],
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

fn invoke(
    runner: &mut TransactionRunner<TxPlaneRv32Factory>,
    ids: &BTreeMap<String, u64>,
    nonce: u64,
    member: &str,
    function: &str,
    payload: &[u8],
    inputs: &[(u64, u64, txplane_chain::abi::AccessMode)],
) -> TransactionReceipt {
    let mut builder = TransactionBuilder::new(nonce, ids[member])
        .caller(42)
        .arguments(txplane_chain::sdk::encode_dynamic_entry_arguments(
            member, function, payload,
        ))
        .resource_limit(8_000_000)
        .gas_payment(90, 1)
        .expected_gas_version(runner.gas_object(90).unwrap().version);
    for (name, id) in ids {
        if name != member {
            builder = builder.contract_dependency(*id);
        }
    }
    for (id, version, access) in inputs {
        builder = builder.object(*id, *version, *access);
    }
    let tx = builder.encode().unwrap();
    runner.submit_transaction(&tx).unwrap();
    runner.run_next().unwrap()
}
fn bcs_length(mut value: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (value & 127) as u8;
        value >>= 7;
        out.push(b | if value != 0 { 128 } else { 0 });
        if value == 0 {
            return out;
        }
    }
}
fn bcs_string(value: &str) -> Vec<u8> {
    let mut out = bcs_length(value.len());
    out.extend_from_slice(value.as_bytes());
    out
}
fn bcs_vector(value: &[u32]) -> Vec<u8> {
    let mut out = bcs_length(value.len());
    for v in value {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

#[test]
fn group_vector_real_acceptance() {
    let bytes = std::fs::read(
        root().join("contract-examples/txplane_group_parameters/out/txplane_group_parameters.bpa"),
    )
    .unwrap();
    let package = txplane_chain::bpa::read_verified_package(&bytes).unwrap();
    let ids = txplane_chain::bpa_artifact_ids(&package, 10).unwrap();
    let mut runner = runner(bytes).unwrap();
    let mut nonce = 3000;
    let mut count = 0;
    for n in [0usize, 1, 127, 128, 1024] {
        let values = (0..n as u32).collect::<Vec<_>>();
        let payload = bcs_vector(&values);
        let sum = values.iter().sum::<u32>();
        for entry in ["root", "relay", "repeat", "mixed"] {
            nonce += 1;
            let input = if entry == "mixed" {
                [9u32.to_le_bytes().to_vec(), payload.clone()].concat()
            } else {
                payload.clone()
            };
            let receipt = invoke(&mut runner, &ids, nonce, "group_values", entry, &input, &[]);
            assert_eq!(
                receipt.status,
                ReceiptStatus::Committed,
                "{entry} {n} {receipt:#?}"
            );
            let expected = sum + if entry == "mixed" { 9 } else { 0 };
            let hex = expected
                .to_le_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            assert!(
                receipt
                    .trace
                    .iter()
                    .any(|s| s.contains(&format!(";returned={hex}"))),
                "{receipt:#?}"
            );
            assert_eq!(receipt.resource_usage.cross_domain_calls, 0);
            count += 1;
        }
    }
    for which in 0u32..10 {
        nonce += 1;
        let before = runner.snapshot();
        let receipt = invoke(
            &mut runner,
            &ids,
            nonce,
            "group_values",
            "bad",
            &which.to_le_bytes(),
            &[],
        );
        assert!(
            matches!(receipt.status, ReceiptStatus::Rejected(_)),
            "{which} {receipt:#?}"
        );
        assert!(before.rollback_state_eq(&runner.snapshot()));
        assert!(receipt.event_materials.is_empty());
        assert_eq!(
            receipt.failure.as_ref().map(|f| f.error_code),
            Some(if which < 5 {
                0xF104
            } else if which < 8 {
                0xF103
            } else {
                0xF102
            }),
            "{which} {receipt:#?}"
        );
        count += 1;
    }
    for payload in [vec![], vec![128, 0], vec![1], bcs_vector(&vec![0; 1025])] {
        nonce += 1;
        let before = runner.snapshot();
        let receipt = invoke(
            &mut runner,
            &ids,
            nonce,
            "group_values",
            "root",
            &payload,
            &[],
        );
        assert!(matches!(receipt.status, ReceiptStatus::Rejected(_)));
        assert!(before.rollback_state_eq(&runner.snapshot()));
        count += 1;
    }
    nonce += 1;
    let before = runner.snapshot();
    let receipt = invoke(
        &mut runner,
        &ids,
        nonce,
        "group_values",
        "rollback",
        &bcs_vector(&[7, 2]),
        &[],
    );
    assert!(matches!(receipt.status, ReceiptStatus::Rejected(_)));
    assert_eq!(receipt.failure.as_ref().map(|f| f.error_code), Some(0xE503));
    assert!(before.rollback_state_eq(&runner.snapshot()));
    assert!(receipt.event_materials.is_empty());
    count += 1;
    eprintln!("GROUP_VECTOR_ACCEPTANCE passed={count} total={count}");
}

#[test]
fn group_struct_real_acceptance() {
    let bytes = std::fs::read(
        root().join("contract-examples/txplane_group_parameters/out/txplane_group_parameters.bpa"),
    )
    .unwrap();
    let package = txplane_chain::bpa::read_verified_package(&bytes).unwrap();
    let ids = txplane_chain::bpa_artifact_ids(&package, 10).unwrap();
    let mut runner = runner(bytes).unwrap();
    let mut nonce = 4000;
    let mut count = 0;
    for (a, b) in [(0u32, 0u32), (7, 2), (u32::MAX, 1)] {
        for entry in ["value", "value_relay"] {
            nonce += 1;
            let receipt = invoke(
                &mut runner,
                &ids,
                nonce,
                "group_values",
                entry,
                &[a.to_le_bytes(), b.to_le_bytes()].concat(),
                &[],
            );
            assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
            let expected = a.wrapping_add(b);
            let hex = expected
                .to_le_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            assert!(
                receipt
                    .trace
                    .iter()
                    .any(|s| s.contains(&format!(";returned={hex}")))
            );
            assert_eq!(receipt.resource_usage.cross_domain_calls, 0);
            count += 1;
        }
    }
    for n in [0usize, 1, 127, 128, 1024] {
        nonce += 1;
        let values = (0..n as u32).collect::<Vec<_>>();
        let payload = [7u32.to_le_bytes().to_vec(), bcs_vector(&values)].concat();
        let receipt = invoke(
            &mut runner,
            &ids,
            nonce,
            "group_values",
            "batch",
            &payload,
            &[],
        );
        assert_eq!(receipt.status, ReceiptStatus::Committed, "{receipt:#?}");
        let expected = 7 + values.iter().sum::<u32>();
        let hex = expected
            .to_le_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert!(
            receipt
                .trace
                .iter()
                .any(|s| s.contains(&format!(";returned={hex}")))
        );
        count += 1;
    }
    for (entry, payload) in [
        ("value", vec![0; 7]),
        ("value", vec![0; 9]),
        ("batch", vec![0; 4]),
        ("batch", [vec![0; 4], vec![128, 0]].concat()),
        ("batch", [vec![0; 4], bcs_vector(&vec![0; 1025])].concat()),
    ] {
        nonce += 1;
        let before = runner.snapshot();
        let receipt = invoke(
            &mut runner,
            &ids,
            nonce,
            "group_values",
            entry,
            &payload,
            &[],
        );
        assert!(matches!(receipt.status, ReceiptStatus::Rejected(_)));
        assert!(before.rollback_state_eq(&runner.snapshot()));
        count += 1;
    }
    for which in 10u32..13 {
        nonce += 1;
        let before = runner.snapshot();
        let receipt = invoke(
            &mut runner,
            &ids,
            nonce,
            "group_values",
            "bad",
            &which.to_le_bytes(),
            &[],
        );
        assert!(matches!(receipt.status, ReceiptStatus::Rejected(_)));
        assert_eq!(receipt.failure.as_ref().map(|f| f.error_code), Some(0xF103));
        assert!(before.rollback_state_eq(&runner.snapshot()));
        assert!(receipt.event_materials.is_empty());
        count += 1;
    }
    nonce += 1;
    let receipt = invoke(
        &mut runner,
        &ids,
        nonce,
        "group_values",
        "value",
        &[u32::MAX.to_le_bytes(), u32::MAX.to_le_bytes()].concat(),
        &[],
    );
    assert!(matches!(receipt.status, ReceiptStatus::Rejected(_)));
    assert_eq!(receipt.failure.as_ref().map(|f| f.error_code), Some(0xF101));
    count += 1;
    eprintln!("GROUP_STRUCT_ACCEPTANCE passed={count} total={count}");
}

#[test]
fn group_string_real_acceptance() {
    let bytes = std::fs::read(
        root().join("contract-examples/txplane_group_parameters/out/txplane_group_parameters.bpa"),
    )
    .unwrap();
    let package = txplane_chain::bpa::read_verified_package(&bytes).unwrap();
    let ids = txplane_chain::bpa_artifact_ids(&package, 10).unwrap();
    let mut runner = runner(bytes).unwrap();
    let mut nonce = 5000;
    let mut count = 0;
    for text in [
        "".to_string(),
        "\0".to_string(),
        "\u{4e2d}🙂".to_string(),
        "a".repeat(127),
        "a".repeat(128),
        "a".repeat(4096),
        "🙂".repeat(1024),
    ] {
        for entry in ["text", "text_relay", "order"] {
            nonce += 1;
            let payload = if entry == "order" {
                [7u32.to_le_bytes().to_vec(), bcs_string(&text)].concat()
            } else {
                bcs_string(&text)
            };
            let receipt = invoke(
                &mut runner,
                &ids,
                nonce,
                "group_values",
                entry,
                &payload,
                &[],
            );
            assert_eq!(
                receipt.status,
                ReceiptStatus::Committed,
                "{entry} {} {receipt:#?}",
                text.len()
            );
            let expected = text.len() as u32 + if entry == "order" { 7 } else { 0 };
            let hex = expected
                .to_le_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            assert!(
                receipt
                    .trace
                    .iter()
                    .any(|s| s.contains(&format!(";returned={hex}")))
            );
            assert_eq!(receipt.resource_usage.cross_domain_calls, 0);
            count += 1;
        }
    }
    for payload in [
        vec![1, 255],
        vec![128, 0],
        vec![2, 0],
        vec![0, 0],
        bcs_string(&"a".repeat(4097)),
    ] {
        nonce += 1;
        let before = runner.snapshot();
        let receipt = invoke(
            &mut runner,
            &ids,
            nonce,
            "group_values",
            "text",
            &payload,
            &[],
        );
        assert!(matches!(receipt.status, ReceiptStatus::Rejected(_)));
        assert!(before.rollback_state_eq(&runner.snapshot()));
        count += 1;
    }
    for which in 20u32..25 {
        nonce += 1;
        let before = runner.snapshot();
        let receipt = invoke(
            &mut runner,
            &ids,
            nonce,
            "group_values",
            "bad",
            &which.to_le_bytes(),
            &[],
        );
        assert!(matches!(receipt.status, ReceiptStatus::Rejected(_)));
        assert_eq!(receipt.failure.as_ref().map(|f| f.error_code), Some(0xF104));
        assert!(before.rollback_state_eq(&runner.snapshot()));
        assert!(receipt.event_materials.is_empty());
        count += 1;
    }
    eprintln!("GROUP_STRING_ACCEPTANCE passed={count} total={count}");
}
