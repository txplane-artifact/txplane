//! Genesis POLICY authorization, separate from SECURITY event workloads.
use super::*;
use crate::chain::ledger::KernelConfigGenesis;
use txplane_abi::suite::stable_v1::{artifact::*, execution_profile::*, kernel_config::*};

fn policy_artifact(elf: &[u8]) -> Result<Artifact, DynError> {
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
    txplane_kernel_module::validate_suite4_module_elf(elf, &[])
        .map_err(|e| format!("POLICY ELF: {e:?}"))?;
    Ok(Artifact::new(
        22,
        ArtifactKind::PolicyModule,
        ArtifactFormat::TxPlaneArtifactV1,
        txplane_kernel_module::encode_policy_artifact(&manifest, elf)
            .map_err(|e| format!("POLICY TXAR: {e:?}"))?,
    ))
}

fn prepare(kernel: &[u8], elf: &[u8], package: &bpa::VerifiedBpaPackage,
    artifacts: &BTreeMap<String, u64>) -> Result<TransactionRunner<VmRouter>, DynError> {
    let mut runner = TransactionRunner::new_with_runtime(
        VmRouter::new().with_backend(VmKind::TxPlaneRv32, TxPlaneRv32Factory::default()),
        RunnerConfig {
            max_resource_limit: 8_000_000,
            ..RunnerConfig::default()
        },
        super::super::runtime_configuration::selected()?,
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
    let types = runner.register_genesis_package_types(package, artifacts)?;
    let borrowed_type = *types.get(&7).ok_or("POLICY type missing/ambiguous")?;
    runner.put_gas_object(GasObject {
        id: 90,
        version: 0,
        owner: 42,
        balance: u64::MAX,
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
    runner.register_artifact(kernel_release_artifact(20, kernel)?)?;
    runner.register_artifact(policy_artifact(elf)?)?;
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
        trace_level: TraceLevel::Lineage,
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
    Ok(runner)
}

pub(super) fn run(
    kernel: &[u8],
    bpa: &[u8],
    elf: &[u8],
    route: &str,
    outcome: &str,
    samples: u32,
) -> Result<Value, DynError> {
    let package = bpa::read_verified_package(bpa)?;
    let artifacts = bpa_artifact_ids(&package, 10)?;
    let root = *artifacts.get("policy_root").ok_or("missing POLICY root")?;
    let custom = if outcome == "builtin" { 1 } else { 16 };
    let cross = route == "child";
    // Reject a mislabeled builtin or root/child package before timing.
    if package.modules.len() != if cross { 2 } else { 1 } {
        return Err("POLICY member count mismatch".into());
    }
    for member in &package.modules {
        let expected = if cross && member.name == "policy_root" {
            1
        } else {
            custom
        };
        if member.contract_manifest.entries.len() != 1
            || member.contract_manifest.entries[0].object_slots.len() != 1
            || member.contract_manifest.entries[0].object_slots[0].policy_id != expected
        {
            return Err("POLICY slot declaration mismatch".into());
        }
    }
    let deps = if cross {
        vec![*artifacts.get("policy_child").ok_or("missing child")?]
    } else {
        vec![]
    };
    let ids = artifacts
        .values()
        .enumerate()
        .map(|(i, id)| (*id, i))
        .collect();
    let mut runner = prepare(kernel, elf, &package, &artifacts)?;
    deploy(&mut runner, bpa, 10, 90_000)?;
    let original = runner.object(100).ok_or("missing object")?.clone();
    let clock = Instant::now();
    let mut rows = Vec::new();
    for i in 0..samples {
        let bytes = encode(
            &runner,
            i as u64 + 1,
            root,
            "policy_root",
            "root",
            &[(100, 0, AccessMode::Read)],
            &deps,
        )?;
        let (row, receipt) = execute(
            &mut runner,
            &bytes,
            &ids,
            deps.len(),
            clock,
            if i == 0 { "first" } else { "steady" },
        )?;
        let allow = matches!(outcome, "allow" | "builtin");
        if (receipt.status == ReceiptStatus::Committed) != allow
            || receipt.resource_usage.native_instructions == 0
            || !receipt.changed_objects.is_empty()
            || !receipt.created_objects.is_empty()
            || !receipt.deleted_objects.is_empty()
            || runner.object(100) != Some(&original)
            || (!allow
                && receipt.failure.as_ref().is_none_or(|f| {
                    f.error_code != u32::MAX || f.kind != FailureKind::SemanticError
                }))
            || receipt.resource_usage.cross_domain_calls != u64::from(cross)
        {
            return Err(format!("POLICY outcome/state mismatch: {receipt:?}").into());
        }
        rows.push(row);
    }
    Ok(
        json!({"workload":"policy","route":route,"outcome":outcome,"transactions":rows,
        "activation_policy":"genesis-before-clock","authorization_source":if cross {"child-grant"} else {"root-object"},
        "policy_artifact_sha256":hex_bytes(&Sha256::digest(policy_artifact(elf)?.content)),
        "state_unchanged":true,"fees_verified":true,"policy_invocation_count":"not separately instrumented"}),
    )
}
