//! E05 C3: real guest governance and typed FUNCTION calls, isolated from callbacks.
use super::*;
use txplane_abi::suite::stable_v1::kernel_config as config;

fn state(runner: &TransactionRunner<VmRouter>, height: u64) -> Result<Value, DynError> {
    let bytes = runner
        .workload_active_config_bytes()
        .ok_or("missing active config")?;
    let header = config::KernelDomainConfigV2::decode_and_validate(bytes)
        .map_err(|e| format!("config: {e:?}"))?;
    let updates = (0..header.scheduled_updates.count)
        .map(|i| config::scheduled_update_at(bytes, header, i).ok_or("missing schedule"))
        .collect::<Result<Vec<_>, _>>()?;
    let active = config::replay_scheduled_updates(
        &updates,
        height,
        header.base_kernel_release_ref,
        config::ReplayTableCountsV1::from_config(&header),
    )
    .map_err(|e| format!("replay: {e:?}"))?;
    let active_kernel = active.kernel_release_ref.artifact_id;
    Ok(
        json!({"height":height,"active_config_sha256":hex_bytes(&Sha256::digest(bytes)),
        "active_config_hex":hex_bytes(bytes),"root_hex":hex_bytes(&runner.encode_kernel_artifact_config()?),
        "root_sha256":hex_bytes(&Sha256::digest(runner.encode_kernel_artifact_config()?)),
        "active_function_count":active.function_module_count,
        "active_kernel_artifact":active_kernel}),
    )
}

pub(super) fn run(
    kernel: &[u8],
    governance: &[u8],
    business: &[u8],
    function: &[u8],
    execution: &protocol::ExecutionRequest,
) -> Result<Value, DynError> {
    let gp = bpa::read_verified_package(governance)?;
    let gi = bpa_artifact_ids(&gp, 1000)?;
    let gov = *gi.get("kernel_governance").ok_or("missing governance")?;
    let gd = contract_closure(&gp, &gi, "kernel_governance")?;
    let bp = bpa::read_verified_package(business)?;
    let bi = bpa_artifact_ids(&bp, 2000)?;
    let user = *bi
        .get("function_kcall_acceptance")
        .ok_or("missing business")?;
    let bd = contract_closure(&bp, &bi, "function_kcall_acceptance")?;
    let oi = bpa_artifact_ids(&gp, 3000)?;
    let ids = gi
        .values()
        .chain(bi.values())
        .chain(oi.values())
        .enumerate()
        .map(|(i, id)| (*id, i))
        .collect();
    #[cfg(feature = "foundation-e2e")]
    let observer = crate::vm::TxPlaneRv32Observer::default();
    let new_runner = || {
        #[cfg(feature = "foundation-e2e")]
        let probe = WorkloadProbe::Capture(observer.clone());
        #[cfg(not(feature = "foundation-e2e"))]
        let probe = WorkloadProbe::Trace;
        build_runner_with_genesis(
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
        )
    };
    let mut runner = new_runner()?;
    let metadata =
        artifact::validate_module_artifact(function).map_err(|e| format!("module: {e:?}"))?;
    let errors = module_error_rows(function, metadata)?;
    let (manifest, elf) = txplane_kernel_module::artifact::decode_function_artifact(function)?;
    // Isolated cold/cache-hit trials of the same production ELF loader. These
    // are neither activation latency nor the first transaction's service time.
    let mut module_load = crate::vm::TxPlaneRv32Factory::measure_function_module_load(elf)?;
    module_load["artifact_sha256"] = json!(hex_bytes(&Sha256::digest(function)));
    let mut admissions = Vec::new();
    for (id, kind) in [(80, "valid"), (81, "incompatible"), (82, "over-limit")] {
        let mut variant = manifest.clone();
        variant.module_id += (id - 80) as u32;
        if kind == "incompatible" {
            variant.abi_requirement.kernel_module_abi = 2 << 16;
        }
        if kind == "over-limit" {
            variant.stack_budget = 1 << 20;
        }
        let bytes = txplane_kernel_module::artifact::encode_function_artifact(&variant, elf)?;
        let candidate = Artifact::new(
            id,
            ArtifactKind::Service,
            ArtifactFormat::TxPlaneArtifactV1,
            bytes.clone(),
        );
        let registration = register_governance_artifact(&mut runner, candidate, 42);
        admissions.push(json!({"variant":kind,"artifact_hex":hex_bytes(&bytes),
            "status":if registration.is_ok(){"Accepted"}else{"Rejected"},
            "error":registration.as_ref().err().map(|e|e.to_string())}));
        if let Err(error) = registration {
            if kind != "over-limit" {
                return Err(error);
            }
            // Invalid bytes remain a read-only proposal object; admission never
            // puts this rejected module in the executable artifact registry.
            runner.put_genesis_object(LedgerObject {
                id,
                version: 1,
                owner: OwnerIdentity::Account(42),
                object_type_id: GOVERNANCE_ARTIFACT_OBJECT_TYPE_ID,
                data: bytes,
            })?;
        }
    }
    let binding = FunctionKCallBindingV1 {
        kcall_id: 100,
        handler_export_id: 0,
    };
    for (proposal, artifact, bindings) in [
        (110, 80, vec![binding]),
        (111, 80, vec![binding, binding]),
        (112, 81, vec![binding]),
        (113, 82, vec![binding]),
    ] {
        put_governance_proposal(
            &mut runner,
            proposal,
            &governance_request(artifact, 10, &bindings, &[], &[], &errors, 0)?,
            42,
        )?;
    }
    deploy(&mut runner, governance, 1000, 90_000)?;
    deploy(&mut runner, business, 2000, 90_001)?;
    let forbidden_wire = TransactionBuilder::deploy(
        90_002,
        3000,
        ArtifactFormat::RiscvElf32Le,
        governance.to_vec(),
        metadata_placeholder_abi(),
    )
    .caller(42)
    .resource_limit(8_000_000)
    .encode()?;
    let forbidden_before = state(&runner, 1)?;
    runner.submit_transaction(&forbidden_wire)?;
    let forbidden = runner.run_next().ok_or("missing forbidden deployment")?;
    ensure_rejected("ordinary cannot bind governance config", &forbidden)?;
    let ordinary_deployment = json!({"receipt":receipt_json(&forbidden,&ids,0,true)?,
        "configuration_before":forbidden_before,"configuration_after":state(&runner,1)?,
        "transaction_hex":hex_bytes(&forbidden_wire)});
    let initial = runner.snapshot();
    let kernel_sha = hex_bytes(&Sha256::digest(kernel));
    let build_wire = |function: &str, limit: u64, version: u64| -> Result<Vec<u8>, DynError> {
        // Scheduled v1 and active v2 use the same post-governance gas version;
        // pre-governance baselines have their own exact historical transaction.
        let mut tx = TransactionBuilder::new(500, user)
            .caller(42)
            .resource_limit(limit)
            .gas_payment(90, 1)
            .expected_gas_version(version)
            .arguments(encode_prelink_call_arguments(
                "function_kcall_acceptance",
                function,
                &[],
            ));
        for id in &bd {
            tx = tx.contract_dependency(*id);
        }
        Ok(tx.encode()?)
    };
    let old_before = build_wire("old_abi", 8_000_000, 0)?;
    let new_before = build_wire("verify_known_pair", 8_000_000, 0)?;
    let old_wire = build_wire("old_abi", 8_000_000, 1)?;
    let new_wire = build_wire("verify_known_pair", 8_000_000, 1)?;
    let mut transactions = Vec::new();
    let mut replay = Vec::new();
    let mut activations = Vec::new();
    for pass in 0..2 {
        if pass == 1 {
            drop(runner);
            runner = new_runner()?;
            runner.restore(&initial)?;
        }
        let mut height = 1;
        let clock = Instant::now();
        for phase in [
            "old-v1",
            "new-before",
            "governance-unauthorized",
            "governance-duplicate-id",
            "governance-incompatible-abi",
            "governance-over-limit",
            "governance-function",
            "new-scheduled",
            "old-scheduled",
            "new-active",
            "old-active",
            "governance-rebind",
            "module-error",
            "handler-fault",
            "illegal-hcall",
            "gas-exhaustion",
        ] {
            if phase == "new-active" {
                height = 10;
                let start = Instant::now();
                runner.set_block_height(height)?;
                runner.verify_active_candidate_cache()?;
                if pass == 0 {
                    let activation = runner
                        .last_candidate_activation()
                        .ok_or("missing candidate activation")?;
                    activations.push(json!({"height":height,"switch_ns":evidence::ns(start),
                        "prepare_ns":activation.prepare_ns,"wait_ns":activation.activation_wait_ns,
                        "cache_hit":activation.cache_hit}));
                }
            }
            let is_governance = phase.starts_with("governance-");
            let wire = if is_governance {
                let (artifact, proposal, capability) = match phase {
                    "governance-unauthorized" => (80, 110, 96),
                    "governance-duplicate-id" => (80, 111, 95),
                    "governance-incompatible-abi" => (81, 112, 95),
                    "governance-over-limit" => (82, 113, 95),
                    _ => (80, 110, 95),
                };
                encode(
                    &runner,
                    if phase == "governance-rebind" {
                        101
                    } else {
                        100
                    },
                    gov,
                    "kernel_governance",
                    "extend_function_module",
                    &[
                        (artifact, 1, AccessMode::Read),
                        (capability, 0, AccessMode::Read),
                        (proposal, 0, AccessMode::Read),
                    ],
                    &gd,
                )?
            } else {
                match phase {
                    "old-v1" => old_before.clone(),
                    "new-before" => new_before.clone(),
                    "old-scheduled" | "old-active" => old_wire.clone(),
                    "module-error" => build_wire("invalid_request", 8_000_000, 1)?,
                    "handler-fault" => build_wire("handler_fault", 8_000_000, 1)?,
                    "illegal-hcall" => build_wire("illegal_hcall", 8_000_000, 1)?,
                    "gas-exhaustion" => build_wire("gas_exhaustion", 1_000_000, 1)?,
                    _ => new_wire.clone(),
                }
            };
            let snapshot = runner.snapshot();
            let before = state(&runner, height)?;
            #[cfg(feature = "foundation-e2e")]
            observer.clear();
            let (mut row, receipt) = execute(
                &mut runner,
                &wire,
                &ids,
                if is_governance { gd.len() } else { bd.len() },
                clock,
                phase,
            )?;
            #[cfg(feature = "foundation-e2e")]
            {
                row["vm_terminations"]=json!(observer.terminations().iter().map(|(id,status,gas)|json!({
                    "transaction_id":id,"class":format!("{:?}",status.class),"detail":status.detail,"gas_left":gas})).collect::<Vec<_>>());
                row["instruction_classes"] = json!(
                    observer
                        .functional_evidence()
                        .get(&receipt.transaction_id)
                        .map(|e| e.instruction_classes)
                );
            }
            #[cfg(all(feature = "foundation-e2e", feature = "workload-measurement"))]
            {
                row["vm_terminal_workloads"] = json!(
                    observer
                        .terminal_workloads()
                        .iter()
                        .filter(|(id, _)| *id == receipt.transaction_id)
                        .map(|(_, value)| value)
                        .collect::<Vec<_>>()
                );
            }
            row["configuration_before"] = before;
            row["configuration_after"] = state(&runner, height)?;
            row["kernel_sha256"] = json!(kernel_sha);
            row["height"] = json!(height);
            if !matches!(
                phase,
                "governance-function" | "old-v1" | "old-scheduled" | "old-active" | "new-active"
            ) {
                ensure_rejected(phase, &receipt)
                    .map_err(|e| format!("{e}; {:?}", receipt.failure))?;
            } else {
                ensure_committed(phase, &receipt)
                    .map_err(|e| format!("{e}; {:?}; {:?}", receipt.failure, receipt.trace))?;
            }
            if pass == 0 {
                transactions.push(row);
            } else {
                replay.push(row);
            }
            // Probe branches preserve the full prestate, including fee and tx-id
            // history. Only the accepted governance transaction is persistent.
            if phase != "governance-function" {
                runner.restore(&snapshot)?;
            }
        }
    }
    // Read the actual ledger objects after both histories, outside transaction
    // service timing. The offline oracle independently encodes each GOV4 input.
    let proposals = [110, 111, 112, 113]
        .into_iter()
        .map(|id| {
            let object = runner
                .object(id)
                .ok_or("missing FUNCTION proposal object")?;
            Ok(json!({"object_id":object.id,"version":object.version,
                "owner":format!("{:?}",object.owner),"object_type_id":object.object_type_id,
                "bytes_hex":hex_bytes(&object.data)}))
        })
        .collect::<Result<Vec<Value>, DynError>>()?;
    Ok(
        json!({"workload":"e05-function","transactions":transactions,"replay":replay,
        "admissions":admissions,"ordinary_deployment":ordinary_deployment,"proposals":proposals,
        "activations":activations,"activation_height":10,"governance_height":1,
        "module_load":module_load,
        "fees_verified":true,"history_status":"EXACT_WIRE_REPLAY_VALIDATED",
        "activation_policy":"ordinary-governance-transactions-then-height-barrier",
        "kernel_sha256":kernel_sha,"business_sha256":hex_bytes(&Sha256::digest(business)),
        "function_sha256":hex_bytes(&Sha256::digest(function)),
        "typed_abi":{"kcall_id":100,"module_id":32,"export_id":0,"request_bytes":96,
            "result_bytes":1,"guest_return_type":"u32","guest_return_value":1,
            "leaf_hex":"11".repeat(32),"sibling_hex":"22".repeat(32),
            "root_hex":"5189c77d29fe5d546a045ec46986852785fea5c13ac7da9c115ff5fb6edf817c"},
        "scope":"append-only FUNCTION extension; no callback; probe branches restore full prestate",
        "limits":{"replacement":false,"deactivation":false,"performance_claim":false}}),
    )
}
