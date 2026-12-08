//! Actual governance writes followed by height barriers and ordinary FUNCTION calls.
//! Replay restores the pre-governance snapshot and resubmits identical wire bytes.
use super::*;
use txplane_abi::suite::stable_v1::kernel_config as config;

fn configuration(runner: &TransactionRunner<VmRouter>, height: u64) -> Result<Value, DynError> {
    let frozen = runner
        .workload_active_config_bytes()
        .ok_or("missing active config")?;
    let header = config::KernelDomainConfigV2::decode_and_validate(frozen)
        .map_err(|e| format!("invalid active config: {e:?}"))?;
    let updates = (0..header.scheduled_updates.count)
        .map(|i| config::scheduled_update_at(frozen, header, i).ok_or("invalid schedule"))
        .collect::<Result<Vec<_>, _>>()?;
    let active = config::replay_scheduled_updates(
        &updates,
        height,
        header.base_kernel_release_ref,
        config::ReplayTableCountsV1::from_config(&header),
    )
    .map_err(|e| format!("schedule: {e:?}"))?;
    let active_kernel = active.kernel_release_ref.artifact_id;
    Ok(
        json!({"height":height,"active_config_sha256":hex_bytes(&Sha256::digest(frozen)),
        "root_sha256":hex_bytes(&Sha256::digest(runner.encode_kernel_artifact_config()?)),
        "active_kernel_artifact":active_kernel}),
    )
}

fn switch(
    runner: &mut TransactionRunner<VmRouter>,
    height: u64,
    expected_kernel: u64,
) -> Result<Value, DynError> {
    let start = Instant::now();
    runner.set_block_height(height)?;
    let switch_ns = evidence::ns(start);
    runner.verify_active_candidate_cache()?;
    let active = runner
        .last_candidate_activation()
        .ok_or("missing actual activation")?;
    if !active.supported {
        return Err("activation barrier unsupported".into());
    }
    let state = configuration(runner, height)?;
    if state["active_kernel_artifact"] != expected_kernel {
        return Err("wrong active Kernel".into());
    }
    Ok(
        json!({"height":height,"switch_ns":switch_ns,"prepare_ns":active.prepare_ns,
        "overlap_ns":active.overlap_ns,"exposed_ns":active.exposed_ns,"wait_ns":active.activation_wait_ns,
        "background":active.background,"cache_hit":active.cache_hit,"configuration":state,
        "timing_note":"prepare/overlap/wait are backend observations, not additive service phases"}),
    )
}

pub(super) fn run(
    kernel: &[u8],
    upgrade: &[u8],
    governance: &[u8],
    business: &[u8],
    function: &[u8],
    samples: u32,
    extra_kernel_activations: u32,
    extra_function_activations: u32,
    execution: &protocol::ExecutionRequest,
    stream: Option<(PathBuf, journal::Limits)>,
) -> Result<Value, DynError> {
    if kernel == upgrade {
        return Err("upgrade requires byte-distinct Kernel".into());
    }
    let gov_package = bpa::read_verified_package(governance)?;
    let gov_ids = bpa_artifact_ids(&gov_package, 1000)?;
    let gov = *gov_ids
        .get("kernel_governance")
        .ok_or("governance member missing")?;
    let gov_deps = contract_closure(&gov_package, &gov_ids, "kernel_governance")?;
    let business_package = bpa::read_verified_package(business)?;
    let business_ids = bpa_artifact_ids(&business_package, 2000)?;
    let business_id = *business_ids
        .get("function_caller")
        .ok_or("business member missing")?;
    let business_deps = contract_closure(&business_package, &business_ids, "function_caller")?;
    let ids = gov_ids
        .values()
        .chain(business_ids.values())
        .enumerate()
        .map(|(i, id)| (*id, i))
        .collect();
    let new_runner = || {
        build_runner_with_genesis(
            kernel,
            8_000_000,
            42,
            true,
            Some(gov),
            false,
            &[],
            false,
            execution.formal_loop()?,
            "full",
            |_| Ok(()),
        )
    };
    let mut runner = new_runner()?;
    let metadata =
        artifact::validate_module_artifact(function).map_err(|e| format!("FUNCTION: {e:?}"))?;
    let errors = module_error_rows(function, metadata)?;
    register_governance_artifact(
        &mut runner,
        Artifact::new(
            80,
            ArtifactKind::Service,
            ArtifactFormat::TxPlaneArtifactV1,
            function.to_vec(),
        ),
        42,
    )?;
    register_governance_artifact(&mut runner, kernel_release_artifact(82, upgrade)?, 42)?;
    for cycle in 0..extra_function_activations {
        // Distinct module IDs are required by the on-chain directory. Derive
        // containers deterministically before timing, preserving ELF and ABI.
        let (mut manifest, payload) =
            txplane_kernel_module::artifact::decode_function_artifact(function)?;
        manifest.module_id = 33 + cycle;
        let variant =
            txplane_kernel_module::artifact::encode_function_artifact(&manifest, payload)?;
        // Artifact IDs stay below config root 91, matching GOV4's sorted
        // import handles (artifact=0, config=1, capability=2).
        let artifact = 85 + u64::from(cycle);
        register_governance_artifact(
            &mut runner,
            Artifact::new(
                artifact,
                ArtifactKind::Service,
                ArtifactFormat::TxPlaneArtifactV1,
                variant.clone(),
            ),
            42,
        )?;
        put_governance_proposal(
            &mut runner,
            200 + u64::from(cycle),
            &governance_request(
                artifact,
                100 + 10 * u64::from(cycle),
                &[FunctionKCallBindingV1 {
                    kcall_id: 0x831 + cycle,
                    handler_export_id: 0,
                }],
                &[],
                &[],
                // The same errors were activated by the first module. The
                // global directory must not append duplicate error codes.
                &[],
                0,
            )?,
            42,
        )?;
    }
    if extra_kernel_activations != 0 {
        register_governance_artifact(&mut runner, kernel_release_artifact(84, kernel)?, 42)?;
        for cycle in 0..extra_kernel_activations {
            let artifact = if cycle % 2 == 0 { 84 } else { 82 };
            put_governance_proposal(
                &mut runner,
                114 + u64::from(cycle),
                &governance_request(artifact, 30 + 10 * u64::from(cycle), &[], &[], &[], &[], 0)?,
                42,
            )?;
        }
    }
    put_governance_proposal(
        &mut runner,
        110,
        &governance_request(
            80,
            10,
            &[FunctionKCallBindingV1 {
                kcall_id: 0x830,
                handler_export_id: 0,
            }],
            &[],
            &[],
            &errors,
            0,
        )?,
        42,
    )?;
    put_governance_proposal(
        &mut runner,
        112,
        &governance_request(82, 20, &[], &[], &[], &[], 0)?,
        42,
    )?;
    deploy(&mut runner, governance, 1000, 90_000)?;
    deploy(&mut runner, business, 2000, 90_001)?;
    let snapshot = runner.snapshot();
    let initial_config = runner.encode_kernel_artifact_config()?;
    let base_kernel = BootstrapIds::STANDALONE.kernel_artifact;
    let clock = Instant::now();
    let (root, limits) = stream.map_or((None, None), |(p, l)| (Some(p), Some(l)));
    let mut journal = journal::Journal::new(root, limits, execution)?;
    let mut activations = Vec::new();
    let mut height = 1;
    let mut tx = 1;
    // Exactly one first transaction per independent activation, never N pseudo-first samples.
    let phases = [
        "before-function",
        "governance-function",
        "scheduled-not-active",
        "function-first",
        "function-steady",
        "governance-kernel",
        "before-kernel",
        "kernel-first",
        "kernel-steady",
    ];
    let mut business_digest = None;
    for phase in phases {
        if phase == "function-first" {
            height = 10;
            activations.push(switch(&mut runner, height, base_kernel)?);
        } else if phase == "kernel-first" {
            height = 20;
            activations.push(switch(&mut runner, height, 82)?);
        }
        let count = if phase.ends_with("steady") {
            samples
        } else {
            1
        };
        for _ in 0..count {
            let (contract, module, name, objects, deps) = if phase == "governance-function" {
                (
                    gov,
                    "kernel_governance",
                    "extend_function_module",
                    vec![
                        (80, 1, AccessMode::Read),
                        (95, 0, AccessMode::Read),
                        (110, 0, AccessMode::Read),
                    ],
                    &gov_deps,
                )
            } else if phase == "governance-kernel" {
                (
                    gov,
                    "kernel_governance",
                    "update_kernel",
                    vec![
                        (82, 1, AccessMode::Read),
                        (95, 0, AccessMode::Read),
                        (112, 0, AccessMode::Read),
                    ],
                    &gov_deps,
                )
            } else {
                (
                    business_id,
                    "function_caller",
                    "verify_known_pair",
                    vec![],
                    &business_deps,
                )
            };
            let wire = encode(&runner, tx, contract, module, name, &objects, deps)?;
            tx += 1;
            let before = runner.encode_kernel_artifact_config()?;
            let (mut row, receipt) = execute(&mut runner, &wire, &ids, deps.len(), clock, phase)?;
            let rejected = matches!(phase, "before-function" | "scheduled-not-active");
            if rejected {
                ensure_rejected(phase, &receipt)?;
                if receipt.failure.as_ref().is_none_or(|f| {
                    f.kind != FailureKind::UserTrap
                        || f.error_code
                            != txplane_abi::suite::stable_v1::status::STATUS_UNKNOWN_KCALL as u32
                }) || receipt.resource_usage.native_instructions == 0
                {
                    return Err("pre-activation failure did not reach guest".into());
                }
            } else {
                ensure_committed(phase, &receipt)?;
            }
            if phase.starts_with("governance-") {
                if receipt.changed_objects != [BootstrapIds::STANDALONE.config_root]
                    || receipt.events.len() != 1
                    || before == runner.encode_kernel_artifact_config()?
                {
                    return Err("governance did not write config and emit one event".into());
                }
            } else {
                if before != runner.encode_kernel_artifact_config()?
                    || !receipt.changed_objects.is_empty()
                    || !receipt.created_objects.is_empty()
                    || !receipt.deleted_objects.is_empty()
                {
                    return Err("business invocation mutated config/state".into());
                }
                if !rejected {
                    let digest = receipt_semantic_digest(&receipt);
                    if business_digest.is_some_and(|expected| expected != digest) {
                        return Err(
                            "FUNCTION business result changed across Kernel activation".into()
                        );
                    }
                    business_digest = Some(digest);
                    if !receipt.events.iter().any(|e| {
                        e.windows(b"FunctionKCall merkle verification passed".len())
                            .any(|w| w == b"FunctionKCall merkle verification passed")
                    }) {
                        return Err("missing independently checked FUNCTION success event".into());
                    }
                }
            }
            row["configuration"] = configuration(&runner, height)?;
            journal.push(height, deps.len(), row, &mut runner)?;
        }
    }
    // Sequential, ordinary governance transactions on the SAME ledger. Each
    // activation gets exactly one first call; steady calls never count as first.
    for cycle in 0..extra_kernel_activations {
        let artifact = if cycle % 2 == 0 { 84 } else { 82 };
        let next_height = 30 + 10 * u64::from(cycle);
        for phase in [
            "governance-kernel-repeat",
            "before-kernel-repeat",
            "kernel-repeat-first",
            "kernel-repeat-steady",
        ] {
            if phase == "kernel-repeat-first" {
                height = next_height;
                activations.push(switch(&mut runner, height, artifact)?);
            }
            for _ in 0..if phase == "kernel-repeat-steady" {
                samples
            } else {
                1
            } {
                let governance_call = phase == "governance-kernel-repeat";
                let objects = if governance_call {
                    vec![
                        (artifact, 1, AccessMode::Read),
                        (95, 0, AccessMode::Read),
                        (114 + u64::from(cycle), 0, AccessMode::Read),
                    ]
                } else {
                    vec![]
                };
                let (contract, module, function, deps) = if governance_call {
                    (gov, "kernel_governance", "update_kernel", &gov_deps)
                } else {
                    (
                        business_id,
                        "function_caller",
                        "verify_known_pair",
                        &business_deps,
                    )
                };
                let before = runner.encode_kernel_artifact_config()?;
                let wire = encode(&runner, tx, contract, module, function, &objects, deps)?;
                tx += 1;
                let (mut row, receipt) =
                    execute(&mut runner, &wire, &ids, deps.len(), clock, phase)?;
                ensure_committed(phase, &receipt)?;
                if governance_call {
                    if receipt.changed_objects != [BootstrapIds::STANDALONE.config_root]
                        || receipt.events.len() != 1
                        || before == runner.encode_kernel_artifact_config()?
                    {
                        return Err("repeated governance did not update config/event".into());
                    }
                } else if before != runner.encode_kernel_artifact_config()?
                    || Some(receipt_semantic_digest(&receipt)) != business_digest
                {
                    return Err("repeated activation changed business/config".into());
                }
                row["cycle"] = json!(cycle);
                row["configuration"] = configuration(&runner, height)?;
                journal.push(height, deps.len(), row, &mut runner)?;
            }
        }
    }
    for cycle in 0..extra_function_activations {
        let kcall = 0x831u32 + cycle;
        for phase in [
            "before-function-repeat",
            "governance-function-repeat",
            "scheduled-function-repeat",
            "function-repeat-first",
            "function-repeat-steady",
        ] {
            if phase == "function-repeat-first" {
                height = 100 + 10 * u64::from(cycle);
                let expected_kernel = if extra_kernel_activations % 2 == 1 {
                    84
                } else {
                    82
                };
                activations.push(switch(&mut runner, height, expected_kernel)?);
            }
            for _ in 0..if phase == "function-repeat-steady" {
                samples
            } else {
                1
            } {
                let is_governance = phase == "governance-function-repeat";
                let wire = if is_governance {
                    encode(
                        &runner,
                        tx,
                        gov,
                        "kernel_governance",
                        "extend_function_module",
                        &[
                            (85 + u64::from(cycle), 1, AccessMode::Read),
                            (95, 0, AccessMode::Read),
                            (200 + u64::from(cycle), 0, AccessMode::Read),
                        ],
                        &gov_deps,
                    )?
                } else {
                    encode_payload(
                        &runner,
                        tx,
                        business_id,
                        "function_caller",
                        "verify_at",
                        &[],
                        &business_deps,
                        &kcall.to_le_bytes(),
                    )?
                };
                tx += 1;
                let before = runner.encode_kernel_artifact_config()?;
                let deps = if is_governance {
                    gov_deps.len()
                } else {
                    business_deps.len()
                };
                let (mut row, receipt) = execute(&mut runner, &wire, &ids, deps, clock, phase)?;
                let rejected = matches!(
                    phase,
                    "before-function-repeat" | "scheduled-function-repeat"
                );
                if rejected {
                    ensure_rejected(phase, &receipt)?;
                    if receipt.failure.as_ref().is_none_or(|f| {
                        f.kind != FailureKind::UserTrap
                            || f.error_code
                                != txplane_abi::suite::stable_v1::status::STATUS_UNKNOWN_KCALL
                                    as u32
                    }) {
                        return Err(
                            "new FUNCTION binding unexpectedly active before governance barrier"
                                .into(),
                        );
                    }
                } else {
                    ensure_committed(phase, &receipt).map_err(|error| {
                        format!(
                            "{error}; failure={:?}; trace={:?}",
                            receipt.failure, receipt.trace
                        )
                    })?;
                }
                if is_governance {
                    if receipt.changed_objects != [BootstrapIds::STANDALONE.config_root]
                        || receipt.events.len() != 1
                        || before == runner.encode_kernel_artifact_config()?
                    {
                        return Err(
                            "repeated FUNCTION governance did not update config/event".into()
                        );
                    }
                } else if before != runner.encode_kernel_artifact_config()?
                    || !receipt.changed_objects.is_empty()
                    || !receipt.created_objects.is_empty()
                    || !receipt.deleted_objects.is_empty()
                    || (!rejected && Some(receipt_semantic_digest(&receipt)) != business_digest)
                {
                    return Err("repeated FUNCTION business/config mismatch".into());
                }
                row["cycle"] = json!(cycle);
                row["kcall_id"] = json!(kcall);
                row["configuration"] = configuration(&runner, height)?;
                journal.push(height, deps, row, &mut runner)?;
            }
        }
    }
    // A fresh VM/cache view of a historical ledger, not a rewind of the live ledger.
    journal.seal(&mut runner)?;
    drop(runner); // Never retain two live long-run ledgers at once.
    let mut replay = new_runner()?;
    replay.restore(&snapshot)?;
    if replay.encode_kernel_artifact_config()? != initial_config {
        return Err("historical snapshot lost old config".into());
    }
    let replay_rows = journal.replay(&mut replay, |replay, item| {
        let height = item["height"].as_u64().ok_or("journal height missing")?;
        let deps = item["deps"].as_u64().ok_or("journal deps missing")? as usize;
        let expected = &item["row"];
        let wire = parse_hex(
            expected["transaction_hex"]
                .as_str()
                .ok_or("journal wire missing")?,
            "journal wire",
        )?;
        replay.set_block_height(height)?;
        let (mut actual, _) = execute(replay, &wire, &ids, deps, clock, "historical-replay")?;
        actual["configuration"] = configuration(replay, height)?;
        for field in [
            "transaction_sha256",
            "semantic_sha256",
            "gas_after",
            "configuration",
        ] {
            if actual[field] != expected[field] {
                return Err(format!("historical replay mismatch: {field}").into());
            }
        }
        actual["original_phase"] = expected["phase"].clone();
        Ok(actual)
    })?;
    Ok(
        json!({"workload":"governance","transactions":journal.rows(),"stream":journal.summary(),"replay":replay_rows,"activations":activations,
        "activation_policy":"ordinary-governance-transactions-then-height-barrier",
        "history_status":"EXACT_WIRE_REPLAY_VALIDATED","fees_verified":true,
        "snapshot_scope":"post-deployment/pre-governance ledger and frozen block config",
        "kernel_before_sha256":hex_bytes(&Sha256::digest(kernel)),"kernel_after_sha256":hex_bytes(&Sha256::digest(upgrade)),
        "extra_kernel_activations":extra_kernel_activations,
        "extra_function_activations":extra_function_activations,
        "pending":["SECURITY governance with bound business","tail admission","FUNCTION existing-binding replacement"]}),
    )
}
