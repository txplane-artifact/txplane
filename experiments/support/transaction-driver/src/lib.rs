//! Production execution and detached observations. No expected state or PASS is generated here.
#![recursion_limit = "256"]

use serde_json::{Value, json};
use std::collections::BTreeSet;
use txplane_abi::suite::stable_v1::execution_profile::{
    OBJECT_DELETE_OWNER, ObjectTypeRuntimeEntryV1,
};
use txplane_chain::vm::VmFactory;
use txplane_chain::{
    TransactionRunner,
    abi::{
        Artifact, ArtifactFormat, ArtifactKind, EffectAuthority, ExecutionProfile, ExecutionTarget,
        LedgerObject, OwnerIdentity, PolicySetEntry, TraceLevel, VmKind,
    },
    chain::ledger::{GovernanceCapability, KernelConfigGenesis},
    runtime_bootstrap::{BootstrapIds, kernel_release_artifact},
};
#[cfg(feature = "observations")]
use txplane_chain::vm::TxPlaneTestController;
mod receipt_projection;
pub use receipt_projection::{receipt, sha};
#[cfg(feature = "observations")]
mod observations;
#[cfg(feature = "observations")]
pub use observations::observed;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub const LIMIT: u64 = 8_000_000;
pub const TYPE: u32 = 61447;
pub fn native_state<F: VmFactory>(
    r: &TransactionRunner<F>,
    ids: &BTreeSet<u64>,
    gas_id: u64,
) -> Value {
    native_state_evidence(r, ids, gas_id, false)
}
/// Compact evidence is computed outside the service timer, and retains exact
/// content identity without writing MiB-sized byte arrays for every sample.
pub fn native_state_evidence<F: VmFactory>(
    r: &TransactionRunner<F>,
    ids: &BTreeSet<u64>,
    gas_id: u64,
    compact: bool,
) -> Value {
    let snap = r.snapshot();
    #[cfg(not(feature = "observations"))]
    let snap = {
        // Detached inspection, outside the service timer; never restore the live runner.
        let mut ledger = txplane_chain::chain::ledger::MemoryLedger::default();
        ledger.restore(&snap);
        ledger
    };
    let contracts = contract_closure(r, 100).expect("deployed manifest closure");
    let mut bindings = Vec::new();
    for contract in contracts {
        for slot in &r.contract_manifest(contract).unwrap().bound_state_slots {
            #[cfg(feature = "observations")]
            let binding = snap.bound_state_binding_for_experiment(contract, slot.bound_state_key);
            #[cfg(not(feature = "observations"))]
            let binding = snap.bound_state_binding(contract, slot.bound_state_key);
            bindings.push(json!([contract, slot.bound_state_key, binding]));
        }
    }
    json!({"objects":ids.iter().map(|id|json!({"id":id,"value":r.object(*id).map(|o| {
        if compact { json!({"owner":o.owner.to_string(),"version":o.version,"type":o.object_type_id,
            "byte_len":o.data.len(),"bytes_sha256":sha(&o.data),"prefix_hex":o.data.iter().take(4).map(|b|format!("{b:02x}")).collect::<String>()}) }
        else { json!({"owner":o.owner.to_string(),"version":o.version,"type":o.object_type_id,"bytes":o.data}) }
    })})).collect::<Vec<_>>(),
        "bindings":bindings,
        "gas":r.gas_object(gas_id).map(|g|json!({"id":g.id,"balance":g.balance,"version":g.version,"owner":g.owner}))})
}

pub fn contract_closure<F: VmFactory>(
    r: &TransactionRunner<F>,
    root: u64,
) -> Result<BTreeSet<u64>> {
    let mut visited = BTreeSet::new();
    let mut pending = vec![root];
    while let Some(id) = pending.pop() {
        if visited.insert(id) {
            pending.extend(
                r.contract_manifest(id)
                    .ok_or("missing deployed dependency")?
                    .dependencies
                    .iter()
                    .copied(),
            );
        }
    }
    Ok(visited)
}
pub fn install_profile<F: VmFactory>(
    r: &mut TransactionRunner<F>,
    kernel: &[u8],
    policies: &[Vec<u8>],
) -> Result<()> {
    install_profile_with_trace(r, kernel, policies, TraceLevel::Effect)
}

pub fn install_profile_with_trace<F: VmFactory>(
    r: &mut TransactionRunner<F>,
    kernel: &[u8],
    policies: &[Vec<u8>],
    trace_level: TraceLevel,
) -> Result<()> {
    install_profile_with_trace_and_types(
        r,
        kernel,
        policies,
        trace_level,
        &[ObjectTypeRuntimeEntryV1 {
            object_type_id: TYPE,
            object_layout_ref: 1,
            owner_access_rights: 3,
            transfer_flags: 0,
            delete_policy: OBJECT_DELETE_OWNER,
            effect_projection: 0,
            max_logical_length: 8192,
            capacity_length: 8192,
        }],
    )
}

/// Freeze the experiment's explicit type catalog during ordinary profile
/// activation. Registering a chain ObjectType alone does not extend this
/// Kernel-visible directory; the VM intentionally rejects unlisted imports.
pub fn install_profile_with_trace_and_types<F: VmFactory>(
    r: &mut TransactionRunner<F>,
    kernel: &[u8],
    policies: &[Vec<u8>],
    trace_level: TraceLevel,
    type_rules: &[ObjectTypeRuntimeEntryV1],
) -> Result<()> {
    if !matches!(trace_level, TraceLevel::Effect | TraceLevel::Lineage) {
        return Err("Stable V1 profile supports EFFECT or LINEAGE".into());
    }
    if type_rules.is_empty()
        || type_rules.len() > txplane_abi::suite::stable_v1::resource_budget::OBJECT_TYPES as usize
        || type_rules
            .windows(2)
            .any(|pair| pair[0].object_type_id >= pair[1].object_type_id)
        || type_rules.iter().any(|row| {
            row.object_type_id == 0
                || row.object_layout_ref == 0
                || row.execution_capacity_for(1).is_none()
        })
    {
        return Err(
            "experiment object-type directory must be canonical with valid frozen capacities"
                .into(),
        );
    }
    use txplane_abi::suite::stable_v1::{
        artifact::{ArtifactRefV1, KernelReleaseRefV1, ModuleRefV1},
        execution_profile::{COST_KEY_EFFECT_OBSERVE_V1, HostWorkCostEntryV1, ResourceLimitsV1},
        kernel_config::PolicyModuleActivationV1,
    };
    let ids = BootstrapIds::STANDALONE;
    let mut policy_modules = vec![];
    for (i, elf) in policies.iter().enumerate() {
        let requirement = txplane_abi::suite::stable_v1::MODULE_REQUIREMENT;
        let manifest = txplane_kernel_module::PolicyModuleArtifactManifestV1 {
            module_id: 700 + i as u32,
            policy_id: 16 + i as u32,
            primary_export_id: 0,
            abi_requirement: txplane_kernel_module::ModuleAbiRequirementV1 {
                txplane_abi: requirement.txplane_abi,
                kcall_abi: requirement.kcall_abi,
                hcall_abi: requirement.hcall_abi,
                hook_abi: 0,
                kernel_module_abi: requirement.kernel_module_abi,
            },
            stack_budget: 128,
            trace_requirement: 1,
            required_hcalls: vec![],
            error_codes: vec![],
        };
        txplane_kernel_module::validate_suite4_module_elf(elf, &[])?;
        let artifact = Artifact::new(
            70 + i as u64,
            ArtifactKind::PolicyModule,
            ArtifactFormat::TxPlaneArtifactV1,
            txplane_kernel_module::encode_policy_artifact(&manifest, elf)?,
        );
        r.register_artifact(artifact)?;
        policy_modules.push(PolicyModuleActivationV1 {
            module_ref: ModuleRefV1::new(70 + i as u64, 1),
        });
    }
    let cost = HostWorkCostEntryV1 {
        cost_key: COST_KEY_EFFECT_OBSERVE_V1,
        base: 64,
        per_input_unit: 8,
        per_output_byte: 4,
    }
    .to_le_bytes();
    let limits = ResourceLimitsV1::demo_limits().to_le_bytes();
    let types: Vec<u8> = type_rules
        .iter()
        .flat_map(|row| row.to_le_bytes())
        .collect();
    for (id, bytes) in [
        (ids.cost_schedule, cost.as_slice()),
        (ids.resource_limits, limits.as_slice()),
        (ids.object_type_directory, types.as_slice()),
    ] {
        r.put_genesis_object(LedgerObject {
            id,
            version: 0,
            owner: OwnerIdentity::Account(42),
            object_type_id: TYPE,
            data: bytes.to_vec(),
        })?;
    }
    let artifact = kernel_release_artifact(ids.kernel_artifact, kernel)?;
    let reference = artifact.as_artifact_ref();
    r.register_artifact(artifact)?;
    r.initialize_kernel_config_genesis(KernelConfigGenesis {
        core_services: Vec::new(),
        object_id: ids.config_root,
        governance_capability: GovernanceCapability { id: 0x535549544534 },
        governance_contract_id: None,
        base_kernel_release: KernelReleaseRefV1::new(
            reference.artifact_id,
            reference.artifact_version,
        ),
        cost_schedule: ArtifactRefV1::new(ids.cost_schedule, 0),
        resource_limits: ArtifactRefV1::new(ids.resource_limits, 0),
        object_type_directory: ArtifactRefV1::new(ids.object_type_directory, 0),
        trace_level: trace_level as u32,
        policy_modules,
        function_modules: vec![],
        security_modules: vec![],
        function_kcalls: vec![],
        kcall_security: vec![],
        system_hooks: vec![],
        error_codes: vec![],
    })?;
    activate_experiment_profile(r, ids, trace_level)
}

/// Install the basic Coin and trusted transaction context providers using the chain's
/// production bootstrap. Other experiments keep their existing type and service directory.
pub fn install_application_profile<F: VmFactory>(
    r: &mut TransactionRunner<F>, kernel: &[u8], types: &[u32],
) -> Result<()> {
    use txplane_chain::runtime_bootstrap::install_kernel_domain_with_object_types_and_trace_level;
    let ids = BootstrapIds::STANDALONE;
    r.register_artifact(kernel_release_artifact(ids.kernel_artifact, kernel)?)?;
    activate_experiment_profile(r, ids, TraceLevel::Effect)?;
    install_kernel_domain_with_object_types_and_trace_level(
        r, kernel, 42, TYPE, types, ids, TraceLevel::Effect as u32,
    )?;
    Ok(())
}

fn activate_experiment_profile<F: VmFactory>(
    r: &mut TransactionRunner<F>, ids: BootstrapIds, trace_level: TraceLevel,
) -> Result<()> {
    #[allow(unused_mut)] // Only the opt-in R05 builtin/Host recipes extend this catalog.
    let mut kcall_catalog = txplane_abi::suite::stable_v1::kcall::BUILTIN_KCALL_IDS
        .into_iter()
        .map(|id| (id, format!("KCALL_{id}")))
        .collect::<std::collections::BTreeMap<_, _>>();
    #[cfg(any(feature = "e07-function-builtin", feature = "e07-function-host"))]
    kcall_catalog.insert(0x705, "SyntheticFunctionV1".into());
    r.register_profile(ExecutionProfile {
        id: 1,
        target: ExecutionTarget {
            vm_kind: VmKind::TxPlaneRv32,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::TxPlaneGuestSealed,
        },
        kernel_artifact_id: Some(ids.kernel_artifact),
        trace_level,
        policy_set: (1..=3)
            .map(|policy_id| PolicySetEntry {
                policy_id,
                artifact_id: None,
                abi_version: 1,
                entry_offset: 0,
                stack_budget: 0,
                trace_requirement: TraceLevel::Effect,
            })
            .collect(),
        kcall_catalog,
        ..Default::default()
    })?;
    r.activate_profile(1)?;
    Ok(())
}

/// Read-only observation of the current build's Grant count. The private
/// repr(C) table layout is checked against its actual ELF symbol size.
#[cfg(any(feature = "e07-sec-trace", feature = "e08-sec-trace"))]
pub fn watch_grant_count(symbols: &str, controller: &TxPlaneTestController) -> Result<Value> {
    let name = "minikernel::grant::TABLE";
    let rows: Vec<_> = symbols.lines().filter(|row| row.ends_with(name)).collect();
    if rows.len() != 1 {
        return Err("missing unique Grant table symbol".into());
    }
    let fields: Vec<_> = rows[0].split_whitespace().collect();
    let base = u32::from_str_radix(fields.first().ok_or("missing Grant address")?, 16)?;
    let size = u32::from_str_radix(fields.get(1).ok_or("missing Grant size")?, 16)?;
    let capacity = txplane_abi::suite::stable_v1::resource_budget::GRANT_HISTORY_ROWS;
    let offset = capacity
        .checked_mul(52)
        .and_then(|n| n.checked_add(4))
        .ok_or("Grant table overflow")?;
    if size != offset + 4 {
        return Err("Grant count private layout changed".into());
    }
    let address = base.checked_add(offset).ok_or("Grant address overflow")?;
    controller.watch_kernel_memory(address, 4, 15);
    Ok(
        json!({"tag":15,"symbol":name,"symbol_address":base,"symbol_size":size,
        "address":address,"length":4,"initial":[0,0,0,0],"capacity":capacity,
        "row_bytes":52,"schema":"txplane.g3-grant-count-watch.v1"}),
    )
}

// Private same-build observations, never interpreted as shared wire or authorization.
#[cfg(any(feature = "capacity-trace", feature = "e07-sec-trace", feature = "e08-sec-trace"))]
pub fn watch_resource_ledger(symbols: &str, controller: &TxPlaneTestController) -> Result<Value> {
    use txplane_abi::suite::stable_v1::resource_ledger::{
        RESOURCE_LEDGER_MAGIC, RESOURCE_LEDGER_VERSION, ResourceLedgerV1,
    };
    let name = "minikernel::resource_ledger::LEDGER";
    let rows: Vec<_> = symbols.lines().filter(|row| row.ends_with(name)).collect();
    if rows.len() != 1 {
        return Err("missing unique ResourceLedger symbol".into());
    }
    let fields: Vec<_> = rows[0].split_whitespace().collect();
    let base = u32::from_str_radix(fields[0], 16)?;
    let size = u32::from_str_radix(fields[1], 16)?;
    // SingleHartCell's byte borrow flag precedes the aligned repr(C) ledger.
    if size != ResourceLedgerV1::BYTE_LEN + 4 {
        return Err("ResourceLedger private layout changed".into());
    }
    let address = base
        .checked_add(4)
        .ok_or("ResourceLedger symbol overflow")?;
    controller.watch_kernel_memory(address, ResourceLedgerV1::BYTE_LEN, 14);
    let initial: Vec<_> = [
        RESOURCE_LEDGER_MAGIC,
        RESOURCE_LEDGER_VERSION,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    Ok(
        json!({"tag":14,"symbol":name,"address":address,"length":ResourceLedgerV1::BYTE_LEN,"initial":initial}),
    )
}

/// Observe the production CHECK entry and its success-only continuation.
/// No diagnostic Kernel feature or guest-visible state is introduced.
#[cfg(feature = "observations")]
pub fn watch_effect_checkpoints(symbols: &str, c: &TxPlaneTestController) -> Result<Value> {
    let mut checkpoints = vec![];
    for (tag, name) in [
        (106, "minikernel::hook::dispatch_tx_effect_seal"),
        (107, "minikernel::grant::stamp_authority_to_metadata_page"),
    ] {
        let rows: Vec<_> = symbols.lines().filter(|row| row.ends_with(name)).collect();
        if rows.len() != 1 {
            return Err(format!("missing unique CHECK checkpoint {name}").into());
        }
        let fields: Vec<_> = rows[0].split_whitespace().collect();
        let address = u32::from_str_radix(fields.first().ok_or("missing CHECK address")?, 16)?;
        let size = u32::from_str_radix(fields.get(1).ok_or("missing CHECK size")?, 16)?;
        if size == 0 {
            return Err("empty CHECK checkpoint symbol".into());
        }
        c.watch_kernel_instruction(address, tag);
        checkpoints.push(json!({"tag":tag,"symbol":name,"address":address,"size":size}));
    }
    Ok(json!(checkpoints))
}

#[cfg(feature = "observations")]
pub fn watch(kernel: &[u8], symbols: &str, c: &TxPlaneTestController) -> Result<Value> {
    fn u32_at(b: &[u8], at: usize) -> Result<u32> {
        Ok(u32::from_le_bytes(
            b.get(at..at + 4).ok_or("short ELF32")?.try_into()?,
        ))
    }
    fn u16_at(b: &[u8], at: usize) -> Result<usize> {
        Ok(u16::from_le_bytes(b.get(at..at + 2).ok_or("short ELF32")?.try_into()?) as usize)
    }
    if kernel.get(..6) != Some(b"\x7fELF\x01\x01".as_slice()) {
        return Err("wrong ELF format".into());
    }
    let mut watches = vec![];
    for (tag, name) in [
        (100, "minikernel::grant::mint_root_argument_policy"),
        (101, "minikernel::grant::stage_call_object_slots"),
        (
            102,
            "minikernel::object_table::collect_current_effect_object_materials",
        ),
        (103, "minikernel::grant::prepare_child_return_refs"),
        (104, "minikernel::grant::rewrite_pending_views"),
        (
            105,
            "minikernel::object_table::collect_current_effect_ownership_materials",
        ),
    ] {
        let rows: Vec<_> = symbols.lines().filter(|l| l.ends_with(name)).collect();
        if rows.len() != 1 {
            return Err(format!("missing policy checkpoint {name}").into());
        }
        let address = u32::from_str_radix(rows[0].split_whitespace().next().unwrap(), 16)?;
        c.watch_kernel_instruction(address, tag);
    }
    // These are private, same-build layouts, not shared GrantRecord wire rows.
    // Capacity is compiled from the same resolved txplane.toml as the Kernel;
    // row sizes are reviewed against the Kernel's repr(C) layout assertions.
    // In particular Projection now includes its write epoch (seven u32s).
    use txplane_abi::suite::stable_v1::resource_budget as budget;
    let grants = budget::GRANT_HISTORY_ROWS;
    let objects = budget::DISTINCT_OBJECTS_PER_TX;
    // On RV32 SingleHartCell has a borrow flag; LocalArray stores only its elements.
    for (tag, name, capacity, row_bytes, tail_bytes, value_offset) in [
        (6, "minikernel::grant::TABLE", grants, 52u32, 4u32, 4u32),
        (
            7,
            "minikernel::grant::PROJECTIONS",
            budget::ACTIVE_PROJECTIONS,
            28,
            0,
            4,
        ),
        (8, "minikernel::grant::GRANT_KEYS", grants, 4, 0, 0),
        (9, "minikernel::object_table::TABLE", objects, 60, 12, 4),
        (10, "minikernel::grant::DOMAIN_EPOCH", budget::LOADED_DOMAINS, 4, 0, 0),
        (
            11,
            "minikernel::grant::FRAME_EPOCH",
            budget::FRAME_HISTORY_ROWS,
            4,
            0,
            0,
        ),
        (
            13,
            "minikernel::grant::GRANT_CARRIES_OWNERSHIP",
            grants,
            1,
            0,
            0,
        ),
    ] {
        let rows_bytes = capacity
            .checked_mul(row_bytes)
            .ok_or("private table overflow")?;
        let length = rows_bytes
            .checked_add(tail_bytes)
            .ok_or("private table overflow")?;
        let matches: Vec<_> = symbols.lines().filter(|l| l.ends_with(name)).collect();
        if matches.len() != 1 {
            return Err(format!("ambiguous private symbol {name}").into());
        }
        let fields: Vec<_> = matches[0].split_whitespace().collect();
        let base = u32::from_str_radix(fields.first().ok_or("missing address")?, 16)?;
        let size = u32::from_str_radix(fields.get(1).ok_or("missing size")?, 16)?;
        if size != length + value_offset {
            return Err(format!("private layout changed: {name} {size}").into());
        }
        let address = base.checked_add(value_offset).ok_or("symbol overflow")?;
        let mut initial = None;
        for i in 0..u16_at(kernel, 44)? {
            let h = u32_at(kernel, 28)? as usize + i * u16_at(kernel, 42)?;
            if u32_at(kernel, h)? != 1 {
                continue;
            }
            let va = u32_at(kernel, h + 8)?;
            let mem = u32_at(kernel, h + 20)?;
            let Some(offset) = address.checked_sub(va) else {
                continue;
            };
            if offset.checked_add(length).is_none_or(|end| end > mem) {
                continue;
            }
            let file = u32_at(kernel, h + 4)?;
            let stored = u32_at(kernel, h + 16)?;
            let mut bytes = vec![0; length as usize];
            for (j, b) in bytes.iter_mut().enumerate() {
                if offset + (j as u32) < stored {
                    *b = *kernel
                        .get(file as usize + offset as usize + j)
                        .ok_or("short segment")?;
                }
            }
            initial = Some(bytes);
            break;
        }
        c.watch_kernel_memory(address, length, tag);
        watches.push(
            json!({"tag":tag,"symbol":name,"symbol_address":base,"symbol_size":size,
            "value_offset":value_offset,"address":address,"length":length,
            "layout":{"schema":"txplane-private-watch-v3","capacity":capacity,"row_bytes":row_bytes,
                "count_offset":if tail_bytes != 0 {Some(rows_bytes)} else {None}},
            "initial":initial.ok_or("unmapped symbol")?}),
        );
    }
    Ok(json!(watches))
}
