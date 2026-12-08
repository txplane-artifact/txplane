//! Real capacity pressure and an ordinary governance transaction on one ledger.
use super::*;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Residency {
    pub cache_entries: usize,
    pub access_cycle: Vec<String>,
    pub before_cycles: u64,
    pub after_cycles: u64,
    pub governance_bpa: PathBuf,
    pub governance_sha256: String,
    pub security_txar: PathBuf,
    pub security_sha256: String,
}

impl Residency {
    pub(super) fn validate(&self, request: &Request) -> Result<(), DynError> {
        let len = self.access_cycle.len() as u64;
        if request.mix.is_some()
            || request.workload != "cache-activation"
            || !(1..=128).contains(&self.cache_entries)
            || !(1..=256).contains(&len)
            || self
                .access_cycle
                .iter()
                .any(|s| !matches!(s.as_str(), "bench" | "state" | "depth3"))
            || self.before_cycles == 0
            || self.after_cycles == 0
            || self
                .before_cycles
                .checked_add(self.after_cycles)
                .and_then(|n| n.checked_mul(len))
                .and_then(|n| n.checked_add(3))
                != Some(request.max_transactions)
        {
            return Err("invalid frozen cache/activation sequence".into());
        }
        Ok(())
    }
}

fn active_digest(runner: &TransactionRunner<VmRouter>) -> Result<Vec<u8>, DynError> {
    Ok(Sha256::digest(
        runner
            .workload_active_config_bytes()
            .ok_or("no frozen config")?,
    )
    .to_vec())
}

pub(super) fn produce(
    request: &Request,
    spec: &Residency,
    archive: &mut Archive,
) -> Result<Value, DynError> {
    let code = checked_bytes(&request.bpa, &request.bpa_sha256)?;
    let governance = checked_bytes(&spec.governance_bpa, &spec.governance_sha256)?;
    let security = checked_bytes(&spec.security_txar, &spec.security_sha256)?;
    let kernel = protocol::checked_kernel(&request.kernel, &request.kernel_sha256)?;
    let package = bpa::read_verified_package(&code)?;
    let gov_package = bpa::read_verified_package(&governance)?;
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let gov_artifacts = bpa_artifact_ids(&gov_package, 1000)?;
    let gov_id = *gov_artifacts
        .get("kernel_governance")
        .ok_or("missing governance member")?;
    let mut indexes: BTreeMap<_, _> = package
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| (artifacts[&m.name], i))
        .collect();
    indexes.extend(
        gov_package
            .modules
            .iter()
            .enumerate()
            .map(|(i, m)| (gov_artifacts[&m.name], i)),
    );
    let mut runner = build_runner_with_genesis(
        &kernel,
        request.resource_limit,
        CALLER,
        true,
        Some(gov_id),
        false,
        &package.modules.iter().flat_map(|m| m.contract_manifest.creatable_object_types.iter().copied())
            .filter(|id| *id != OBJECT_TYPE_ID).collect::<Vec<_>>(),
        false,
        request.execution.formal_loop()?,
        request.execution.static_validation()?,
        |runner| {
            let types = runner.register_genesis_package_types(&package, &artifacts)?;
            runner.put_genesis_object(LedgerObject {
                id: 97,
                version: 0,
                owner: OwnerIdentity::Account(CALLER),
                object_type_id: *types.get(&OBJECT_TYPE_ID).ok_or("residency type missing/ambiguous")?,
                data: vec![0; 4096],
            })?;
            Ok(())
        },
    )?;
    runner.workload_set_domain_cache_capacity(spec.cache_entries)?;
    let metadata = artifact::validate_module_artifact(&security)
        .map_err(|e| format!("security TXAR: {e:?}"))?;
    let errors = module_error_rows(&security, metadata)?;
    if metadata.config_table.count != 1 {
        return Err("activation workload requires exactly one guard configuration".into());
    }
    register_governance_artifact(
        &mut runner,
        Artifact::new(
            SECURITY_MODULE_ARTIFACT_ID,
            ArtifactKind::SecurityModule,
            ArtifactFormat::TxPlaneArtifactV1,
            security,
        ),
        CALLER,
    )?;
    let proposal = governance_request(
        SECURITY_MODULE_ARTIFACT_ID,
        2,
        &[],
        &[],
        &[SystemHookBindingV1 {
            event_kind: SYSTEM_HOOK_CALL_ENTER_V1,
            security_module_index: 0,
            module_config_index: 1,
        }],
        &errors,
        0,
    )?;
    put_governance_proposal(
        &mut runner,
        GOVERNANCE_SECURITY_PROPOSAL_OBJECT_ID,
        &proposal,
        CALLER,
    )?;
    let initial_config = runner
        .kernel_artifact_config()
        .ok_or("config missing")?
        .clone();
    let initial_digest = active_digest(&runner)?;
    let gov_deps = contract_closure(&gov_package, &gov_artifacts, "kernel_governance")?;
    let before = spec.before_cycles * spec.access_cycle.len() as u64;
    let clock = Instant::now();
    let mut completed = 0;
    let mut writes = 0u64;
    let mut service_ns = 0;
    let mut peak = rss_kib()?;
    let mut tx = 1;
    let mut stopped = request.stop(0, 0, peak, 0, archive.bytes);
    let mut activation_record = Value::Null;
    while stopped.is_none() {
        let preparing_ns = ns(clock);
        let role = if tx <= 2 {
            "deploy"
        } else if completed < before {
            "before"
        } else if completed == before {
            "governance"
        } else if completed == before + 1 {
            "scheduled-before-activation"
        } else if completed == before + 2 {
            "activation-first"
        } else if completed == before + 3 {
            "post-activation-first-normal"
        } else {
            "post-activation-followup"
        };
        if role == "activation-first" {
            let start = ns(clock);
            runner.set_block_height(2)?;
            let end = ns(clock);
            let a = runner
                .last_candidate_activation()
                .ok_or("activation observation missing")?;
            if !a.supported || active_digest(&runner)? == initial_digest {
                return Err("scheduled update did not activate at the real barrier".into());
            }
            activation_record = json!({"height":2,"start_ns":start,"end_ns":end,
                "prepare_ns":a.prepare_ns,"overlap_ns":a.overlap_ns,"exposed_ns":a.exposed_ns,
                "wait_ns":a.activation_wait_ns,"background":a.background,"cache_hit":a.cache_hit,
                "invalidated_previous":a.invalidated_previous,"active_revision_digest":hex_bytes(&a.active_revision_digest)});
        }
        let mut imports = Vec::new();
        let module;
        let function;
        let expected;
        let dependencies;
        if tx <= 2 {
            module = "";
            function = "";
            expected = String::new();
            dependencies = Vec::new();
            let (id, bytes) = if tx == 1 {
                (DEFAULT_CONTRACT_ID, code.clone())
            } else {
                (1000, governance.clone())
            };
            runner.submit_transaction(
                &TransactionBuilder::deploy(
                    tx,
                    id,
                    ArtifactFormat::RiscvElf32Le,
                    bytes,
                    metadata_placeholder_abi(),
                )
                .caller(CALLER)
                .resource_limit(request.resource_limit)
                .encode()?,
            )?;
        } else if role == "governance" {
            module = "kernel_governance";
            function = "extend_security_module";
            expected = String::new();
            dependencies = gov_deps.clone();
            imports = vec![
                (SECURITY_MODULE_ARTIFACT_ID, 1, AccessMode::Read),
                (GOVERNANCE_CAPABILITY_OBJECT_ID, 0, AccessMode::Read),
                (GOVERNANCE_SECURITY_PROPOSAL_OBJECT_ID, 0, AccessMode::Read),
            ];
            submit_contract_with_objects(
                &mut runner,
                tx,
                gov_id,
                CALLER,
                request.resource_limit,
                module,
                function,
                &[],
                &dependencies,
                &imports,
            )?;
        } else {
            let probing = matches!(role, "scheduled-before-activation" | "activation-first");
            let position = if probing {
                0
            } else if completed < before {
                completed
            } else {
                completed - before - 3
            };
            module = if probing {
                "state"
            } else {
                &spec.access_cycle[position as usize % spec.access_cycle.len()]
            };
            let payload;
            match module {
                "bench" => {
                    function = "minimal";
                    payload = vec![];
                    expected = String::new();
                }
                "state" => {
                    function = if probing { "update" } else { "scan" };
                    payload = vec![if probing { 1 } else { 2 }, 0, 0, 0];
                    imports.push((97, writes, AccessMode::Write));
                    expected = if role == "activation-first" {
                        String::new()
                    } else {
                        hex_bytes(&((writes as u32 + 1).wrapping_mul(1024)).to_le_bytes())
                    };
                }
                "depth3" => {
                    function = "walk";
                    payload = vec![0; 8];
                    let mut v = 4u32;
                    for _ in 0..256 {
                        v = v.wrapping_mul(1664525).wrapping_add(1013904223);
                    }
                    expected = hex_bytes(&v.to_le_bytes());
                }
                _ => unreachable!(),
            }
            dependencies = contract_closure(&package, &artifacts, module)?;
            submit_contract_with_objects(
                &mut runner,
                tx,
                artifacts[module],
                CALLER,
                request.resource_limit,
                module,
                function,
                &payload,
                &dependencies,
                &imports,
            )?;
        }
        let stages = request
            .execution
            .stages()
            .then(crate::workload_stages::Session::start_transaction);
        let (start, end, receipt) = execute_next(&mut runner, clock)?;
        let stages = stages.map(crate::workload_stages::Session::finish);
        let cache = runner.workload_domain_cache_observation();
        let record = receipt_json(&receipt, &indexes, dependencies.len(), tx <= 2)?;
        let denied = role == "activation-first";
        let status_ok = if denied {
            receipt.status == ReceiptStatus::Rejected(ChainErrorCode::InvalidEffect)
                && receipt.failure.as_ref().is_some_and(|f| f.error_code == 77)
        } else {
            receipt.status == ReceiptStatus::Committed
        };
        let state_write = tx > 2 && module == "state" && !denied;
        let effects_ok = tx <= 2
            || if role == "governance" {
                receipt.changed_objects == [BootstrapIds::STANDALONE.config_root]
                    && receipt.events.len() == 1
            } else {
                receipt.changed_objects == if state_write { vec![97] } else { vec![] }
                    && receipt.created_objects.is_empty()
                    && receipt.deleted_objects.is_empty()
                    && receipt.events.is_empty()
            };
        if state_write && status_ok {
            writes += 1;
        }
        let config = runner
            .kernel_artifact_config()
            .ok_or("config missing")?;
        let config_ok = if tx > 2 && completed >= before {
            config.version == initial_config.version + 1
                && config.security_modules.len() == 1
                && config.scheduled_updates.len() == 1
        } else {
            config == &initial_config
        };
        let config_version = config.version;
        if role == "governance" {
            let root = runner
                .object(BootstrapIds::STANDALONE.config_root)
                .ok_or("governance root missing")?;
            if root.version != config_version
                || root.data != runner.encode_kernel_artifact_config()?
            {
                return Err("governance root differs from canonical committed config".into());
            }
        }
        let digest = active_digest(&runner)?;
        let digest_ok = if tx > 2 && completed >= before + 2 {
            digest != initial_digest
        } else {
            digest == initial_digest
        };
        let rss = rss_kib()?;
        let sealed=archive.append(tx,&json!({"transaction_id":tx,"role":role,"module":module,"function":function,
            "preparing_ns":preparing_ns,"service_start_ns":start,"service_end_ns":end,"receipt":record,
            "imports":imports.iter().map(|(id,v,_)|json!({"id":id,"version":v})).collect::<Vec<_>>(),
            "cache":cache,"stages":stages,"process_rss_kib":rss,"object_version":runner.object(97).unwrap().version,
            "config_version":config_version,"frozen_config_sha256":hex_bytes(&digest),
            "activation":if denied {activation_record.clone()} else {Value::Null},
            "runner_history_counts_before_archive":runner.workload_history_counts()}))?;
        if sealed {
            runner.workload_release_archived_receipts(tx);
        }
        if tx > 2 {
            completed += 1;
            service_ns += end - start;
        }
        peak = peak.max(rss);
        stopped = if !status_ok
            || !effects_ok
            || !config_ok
            || !digest_ok
            || (tx > 2 && record["returned_hex"] != json!(expected))
        {
            Some("semantic-failure")
        } else {
            request.stop(
                completed,
                clock.elapsed().as_millis(),
                rss,
                runner.workload_history_counts().1,
                archive.bytes,
            )
        };
        tx += 1;
    }
    archive.seal()?;
    runner.workload_release_archived_receipts(tx - 1);
    let object = runner.object(97).ok_or("state missing")?;
    let state_ok = object.version == writes
        && object.data.len() == 4096
        && object
            .data
            .chunks_exact(4)
            .all(|v| v == (writes as u32).to_le_bytes());
    if !state_ok {
        stopped = Some("semantic-failure");
    }
    let reason = stopped.unwrap();
    Ok(
        json!({"stop_reason":reason,"terminal_status":if reason=="transaction-limit" {"completed"} else {"stopped"},
        "completed_invocations":completed,"elapsed_ns":ns(clock),"service_ns":service_ns,"segments":archive.segments,
        "history_counts":runner.workload_history_counts(),"peak_sampled_process_rss_kib":peak,
        "final_object":{"id":97,"version":object.version,"data_hex":hex_bytes(&object.data),"valid":state_ok},
        "activation":activation_record,"cache_scope":"chain-domain-load-template-only",
        "cache_budget_unit":"entries; not bytes or VM residency","eviction_policy":"smallest-key-unleased",
        "governance":"ordinary-transaction; host only supplies genesis artifacts/capability/proposal",
        "science_pass":false}),
    )
}
