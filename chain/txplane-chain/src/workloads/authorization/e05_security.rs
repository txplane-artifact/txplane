//! E05 security evolution: real GOV4 writes, frozen block profiles and exact replay.
//! The producer records execution; the Python oracle owns outcome expectations.
use super::*;
use txplane_abi::suite::stable_v1::{MODULE_REQUIREMENT, kernel_config as config};

fn security_artifact(elf: &[u8]) -> Result<Artifact, DynError> {
    use txplane_kernel_module::*;
    let bytes = encode_suite4_security_artifact(
        &SecurityModuleArtifactManifestV1 {
            metadata_version: 2,
            module_id: 2501,
            module_kind: KernelModuleKindV1::Security,
            primary_export_id: 0,
            abi_requirement: ModuleAbiRequirementV1 {
                txplane_abi: MODULE_REQUIREMENT.txplane_abi,
                kcall_abi: MODULE_REQUIREMENT.kcall_abi,
                hcall_abi: MODULE_REQUIREMENT.hcall_abi,
                hook_abi: MODULE_REQUIREMENT.hook_abi,
                kernel_module_abi: MODULE_REQUIREMENT.kernel_module_abi,
            },
            security_hook_mask: 1,
            stack_budget: 512,
            trace_requirement: 2,
            flags: 0,
            exports: vec![ModuleExportArtifactV1 {
                export_id: 0,
                entry_offset: u32::from_le_bytes(elf.get(24..28).ok_or("short ELF")?.try_into()?),
                abi_ref: 0,
                flags: 0,
            }],
            required_hcalls: vec![],
            config_table: vec![],
            config_bytes: vec![],
        },
        &[1],
        elf,
    )?;
    Ok(Artifact::new(
        80,
        ArtifactKind::SecurityModule,
        ArtifactFormat::TxPlaneArtifactV1,
        bytes,
    ))
}

fn state(runner: &TransactionRunner<VmRouter>, height: u64) -> Result<Value, DynError> {
    let root = runner.encode_kernel_artifact_config()?;
    let active = runner
        .workload_active_config_bytes()
        .ok_or("missing frozen config")?;
    let header = config::KernelDomainConfigV2::decode_and_validate(&root)
        .map_err(|e| format!("config: {e:?}"))?;
    Ok(json!({"height":height,"root_hex":hex_bytes(&root),
        "root_sha256":hex_bytes(&Sha256::digest(&root)),
        "active_config_hex":hex_bytes(active),"active_config_sha256":hex_bytes(&Sha256::digest(active)),
        "security_module_count":header.security_modules.count,"system_hook_count":header.system_hooks.count,
        "config_object_version":runner.object(91).ok_or("config object missing")?.version}))
}

#[cfg(feature = "foundation-e2e")]
fn capture(row: &mut Value, observer: &crate::vm::TxPlaneRv32Observer) -> Result<(), DynError> {
    let transaction = row["receipt"]["transaction_id"]
        .as_u64()
        .ok_or("missing transaction")?;
    row["kernel_security_evidence"] = json!(
        observer
            .security_evidence()
            .iter()
            .filter(|(id, _)| *id == transaction)
            .map(|(_, bytes)| hex_bytes(bytes))
            .collect::<Vec<_>>()
    );
    row["vm_terminations"] = json!(
        observer
            .terminations()
            .iter()
            .filter(|(id, _, _)| *id == transaction)
            .map(|(_, status, gas)| json!({"status":format!("{status:?}"),"gas_remaining":gas}))
            .collect::<Vec<_>>()
    );
    row["vm_terminal_workloads"] = json!(
        observer
            .terminal_workloads()
            .iter()
            .filter(|(id, _)| *id == transaction)
            .map(|(_, value)| value)
            .collect::<Vec<_>>()
    );
    let meters = observer.functional_evidence();
    let meter = meters
        .get(&transaction)
        .ok_or("missing actual VM instruction evidence")?;
    row["vm_meter"] = json!({"transaction_id":transaction,"instruction_classes":meter.instruction_classes,
        "instruction_charge_failed":meter.instruction_charge_failed,"failed_instruction":meter.failed_instruction,
        "hcall_charges":meter.hcall_charges});
    Ok(())
}

pub(super) fn run(
    kernel: &[u8],
    governance: &[u8],
    business: &[u8],
    elf: &[u8],
    variant: &str,
    execution: &protocol::ExecutionRequest,
) -> Result<Value, DynError> {
    if !matches!(
        variant,
        "range" | "invalid-decision" | "invalid-error" | "stack" | "gas"
    ) {
        return Err("unknown E05 security variant".into());
    }
    let gov_package = bpa::read_verified_package(governance)?;
    let gov_ids = bpa_artifact_ids(&gov_package, 1000)?;
    let gov = *gov_ids
        .get("kernel_governance")
        .ok_or("missing governance")?;
    let gov_deps = contract_closure(&gov_package, &gov_ids, "kernel_governance")?;
    let ordinary_ids = bpa_artifact_ids(&gov_package, 3000)?;
    let package = bpa::read_verified_package(business)?;
    let business_ids = bpa_artifact_ids(&package, 2000)?;
    let fib = *business_ids.get("fib").ok_or("missing fib")?;
    let deps = contract_closure(&package, &business_ids, "fib")?;
    let ids = gov_ids
        .values()
        .chain(business_ids.values())
        .chain(ordinary_ids.values())
        .enumerate()
        .map(|(i, id)| (*id, i))
        .collect();
    #[cfg(feature = "foundation-e2e")]
    let observer = crate::vm::TxPlaneRv32Observer::default();
    #[cfg(feature = "foundation-e2e")]
    let probe = WorkloadProbe::Capture(observer.clone());
    #[cfg(not(feature = "foundation-e2e"))]
    let probe = WorkloadProbe::Off;
    let mut runner = build_runner_with_genesis(
        kernel,
        8_000_000,
        42,
        true,
        Some(gov),
        false,
        &[],
        probe,
        execution.formal_loop()?,
        "full",
        |_| Ok(()),
    )?;
    let artifact = security_artifact(elf)?;
    let artifact_hex = hex_bytes(&artifact.content);
    let metadata = artifact::validate_module_artifact(&artifact.content)
        .map_err(|e| format!("TXAR: {e:?}"))?;
    let errors = module_error_rows(&artifact.content, metadata)?;
    let before_admission = runner.snapshot();
    if let Err(error) = register_governance_artifact(&mut runner, artifact, 42) {
        return Ok(json!({"workload":"e05-security", "variant":variant,
            "security_evidence_version":2,
            "admission":{"status":"Rejected","code":format!("{:?}",error),
                "snapshot_unchanged":runner.snapshot()==before_admission},
            "artifact_hex":artifact_hex,"transactions":[],"replay":[],"fees_verified":true}));
    }
    let proposal = governance_request(
        80,
        10,
        &[],
        &[],
        &[SystemHookBindingV1 {
            event_kind: SYSTEM_HOOK_CALL_ENTER_V1,
            security_module_index: 0,
            module_config_index: 0,
        }],
        &errors,
        0,
    )?;
    put_governance_proposal(&mut runner, 110, &proposal, 42)?;
    let mut deployments = Vec::new();
    for (label, code, id, tx) in [
        ("governance", governance, 1000, 90_000),
        ("business", business, 2000, 90_001),
        ("ordinary-governance-copy", governance, 3000, 90_002),
    ] {
        let wire = TransactionBuilder::deploy(
            tx,
            id,
            ArtifactFormat::RiscvElf32Le,
            code.to_vec(),
            metadata_placeholder_abi(),
        )
        .caller(42)
        .resource_limit(8_000_000)
        .encode()?;
        let before = runner.snapshot();
        runner.submit_transaction(&wire)?;
        let receipt = runner.run_next().ok_or("missing deployment receipt")?;
        if label != "ordinary-governance-copy" && receipt.status != ReceiptStatus::Committed {
            return Err(format!("E05 {label} deployment: {receipt:?}").into());
        }
        deployments.push(
            json!({"role":label,"receipt":receipt_json(&receipt,&ids,0,true)?,
            "snapshot_unchanged":runner.snapshot()==before}),
        );
    }
    let snapshot = runner.snapshot();
    let initial = state(&runner, 1)?;
    let clock = Instant::now();
    let mut rows = Vec::new();
    let mut activations = Vec::new();
    let mut scheduled_snapshot = None;
    let mut transaction = 1u64;
    for phase in [
        "before",
        "unauthorized",
        "governance",
        "scheduled",
        "active",
    ] {
        let height = if phase == "active" {
            10
        } else if phase == "scheduled" {
            9
        } else {
            1
        };
        if matches!(phase, "scheduled" | "active") {
            let start = Instant::now();
            runner.set_block_height(height)?;
            let elapsed = evidence::ns(start);
            let observation = runner.last_candidate_activation();
            activations.push(json!({"height":height,"switch_ns":elapsed,"configuration":state(&runner,height)?,
                "candidate":observation.map(|a| json!({"supported":a.supported,"prepare_ns":a.prepare_ns,
                "wait_ns":a.activation_wait_ns,"active_revision_digest":hex_bytes(&a.active_revision_digest)}))}));
            if phase == "scheduled" {
                scheduled_snapshot = Some(runner.snapshot());
            }
        }
        let values: Vec<Option<u32>> = if matches!(phase, "before" | "scheduled" | "active") {
            if variant == "range" {
                vec![Some(0), Some(10), Some(20), Some(21), Some(48)]
            } else {
                vec![Some(10)]
            }
        } else {
            vec![None]
        };
        for value in values {
            let (contract, module, entry, objects, dependencies, payload) = match value {
                Some(n) => (
                    fib,
                    "fib",
                    "fib_boot_with_params",
                    vec![],
                    &deps,
                    n.to_le_bytes().to_vec(),
                ),
                None => (
                    gov,
                    "kernel_governance",
                    "extend_security_module",
                    vec![
                        (80, 1, AccessMode::Read),
                        (
                            if phase == "unauthorized" { 96 } else { 95 },
                            0,
                            AccessMode::Read,
                        ),
                        (110, 0, AccessMode::Read),
                    ],
                    &gov_deps,
                    vec![],
                ),
            };
            let wire = encode_payload(
                &runner,
                transaction,
                contract,
                module,
                entry,
                &objects,
                dependencies,
                &payload,
            )?;
            let before = state(&runner, height)?;
            #[cfg(feature = "foundation-e2e")]
            observer.clear();
            let (mut row, _) = execute(&mut runner, &wire, &ids, dependencies.len(), clock, phase)?;
            row["input"] = json!(value);
            row["height"] = json!(height);
            row["configuration_before"] = before;
            row["configuration_after"] = state(&runner, height)?;
            row["dependency_count"] = json!(dependencies.len());
            #[cfg(feature = "foundation-e2e")]
            capture(&mut row, &observer)?;
            rows.push(row);
            transaction += 1;
        }
    }
    let final_state = state(&runner, 10)?;
    let mut activation_pairs = Vec::new();
    let paired_state = scheduled_snapshot.ok_or("missing h9 state")?;
    for n in if variant == "range" {
        vec![0u32, 10, 20, 21, 48]
    } else {
        vec![10]
    } {
        runner.restore(&paired_state)?;
        let wire = encode_payload(
            &runner,
            50_000 + u64::from(n),
            fib,
            "fib",
            "fib_boot_with_params",
            &[],
            &deps,
            &n.to_le_bytes(),
        )?;
        let before_state = state(&runner, 9)?;
        #[cfg(feature = "foundation-e2e")]
        observer.clear();
        let (before, _) = execute(&mut runner, &wire, &ids, deps.len(), clock, "pair-v1")?;
        #[cfg(feature = "foundation-e2e")]
        let mut before = before;
        #[cfg(feature = "foundation-e2e")]
        capture(&mut before, &observer)?;
        runner.restore(&paired_state)?;
        runner.set_block_height(10)?;
        let after_state = state(&runner, 10)?;
        #[cfg(feature = "foundation-e2e")]
        observer.clear();
        let (after, _) = execute(&mut runner, &wire, &ids, deps.len(), clock, "pair-v2")?;
        #[cfg(feature = "foundation-e2e")]
        let mut after = after;
        #[cfg(feature = "foundation-e2e")]
        capture(&mut after, &observer)?;
        activation_pairs.push(json!({"input":n,"before":before,"after":after,
            "v1_configuration":before_state,"v2_configuration":after_state}));
    }
    // A fresh backend receives the saved pre-governance ledger and the original
    // canonical bytes. Current configuration is never consulted by this replay.
    runner.restore(&snapshot)?;
    let mut replay = Vec::new();
    let mut height = 1;
    for original in &rows {
        let next = original["height"].as_u64().ok_or("missing height")?;
        if next != height {
            runner.set_block_height(next)?;
            height = next;
        }
        let bytes = parse_hex(
            original["transaction_hex"].as_str().ok_or("missing wire")?,
            "E05 replay wire",
        )?;
        let before = state(&runner, height)?;
        #[cfg(feature = "foundation-e2e")]
        observer.clear();
        let (mut row, _) = execute(
            &mut runner,
            &bytes,
            &ids,
            original["dependency_count"]
                .as_u64()
                .ok_or("missing dependencies")? as usize,
            clock,
            "replay",
        )?;
        row["original_phase"] = original["phase"].clone();
        row["height"] = json!(height);
        row["input"] = original["input"].clone();
        row["dependency_count"] = original["dependency_count"].clone();
        row["configuration_before"] = before;
        row["configuration_after"] = state(&runner, height)?;
        #[cfg(feature = "foundation-e2e")]
        capture(&mut row, &observer)?;
        replay.push(row);
    }
    Ok(
        json!({"workload":"e05-security","variant":variant,"admission":{"status":"Accepted"},
        "security_evidence_version":2,
        "artifact_hex":artifact_hex,"proposal_hex":hex_bytes(&proposal),"initial_configuration":initial,"deployments":deployments,
        "final_configuration":final_state,"transactions":rows,"replay":replay,"activations":activations,
        "activation_pairs":activation_pairs,
        "activation_policy":"ordinary-governance-transactions-then-height-barrier",
        "history_status":"EXACT_WIRE_REPLAY","fees_verified":true,
        "mandatory_hooks":["entry/argument-validation","execution-mode","gas","effect-sealing"],
        "bound_optional_hooks":["system/CALL_ENTER/2501"],"unbound_hooks":["KCALL_REQUEST","TX_EFFECT_CHECK"]}),
    )
}
