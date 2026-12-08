//! Opt-in complete fresh-runner lifecycle. Legacy first-invoke output is separate.
use super::*;

pub(super) fn validate(request: &Request, plan: &Value) -> Result<(), DynError> {
    if !cfg!(feature = "workload-measurement")
        || request.diagnostic
        || request.e06_first_invoke_sequence.is_none()
        || request.arrival.is_some()
        || !(2..=2048).contains(&request.steps.len())
    {
        return Err("fresh lifecycle requires a bounded measured first-invoke sequence (at most 2048 sessions)".into());
    }
    let sessions = request
        .steps
        .iter()
        .enumerate()
        .map(|(index, step)| {
            json!({
                "published_transaction_id":index + 2, "role":step.role,
                "deploy_receipt_transaction_id":1, "invoke_receipt_transaction_id":2,
            })
        })
        .collect::<Vec<_>>();
    let ids = request
        .steps
        .iter()
        .enumerate()
        .filter(|(_, step)| step.role == "measure")
        .map(|(index, _)| index + 2)
        .collect::<Vec<_>>();
    let expected = json!({
        "schema":"txplane.e06-lifecycle-plan.v3", "mode":"fresh-ledger-per-invoke",
        "boundary":"artifact-read-through-all-fresh-runner-drops",
        "numerator_includes":["setup","session-setup","module-prepare","activate","deploy","first-invoke","warmup","measure","recovery","session-finish","finish"],
        "numerator_excludes":["request-decode-and-validation","measurement-session-setup-and-finalization","output-publication-and-serialization","receipt-decoding-and-row-construction"],
        "session_policy":{"module_input":"unsupported","recovery":"unsupported","deployments_per_session":1,"invocations_per_session":1,"maximum_sessions":2048},
        "sessions":sessions,
        "denominator":{"policy":"published-measure-role-all-outcomes","transaction_ids":ids},
    });
    if *plan != expected {
        return Err("fresh lifecycle boundary/session/denominator mismatch".into());
    }
    // The existing validator owns business scope: plain bounded bench only,
    // no modules, recovery, arrivals, or alternate ledger semantics.
    request.validate_e06_first_invoke_sequence()
}

struct SessionRecord {
    identity: String,
    start: u64,
    setup_end: u64,
    deploy_prepare: u64,
    deploy_start: u64,
    deploy_end: u64,
    invoke_prepare: u64,
    invoke_start: u64,
    invoke_end: u64,
    end: u64,
    before: Vec<u8>,
    publication: Value,
    after: Vec<u8>,
    deployed: crate::abi::TransactionReceipt,
    invoked: crate::abi::TransactionReceipt,
}

pub(super) fn produce(
    request: &Request,
    code: &[u8],
    kernel: &[u8],
    artifacts: &BTreeMap<String, ArtifactId>,
    indexes: &BTreeMap<ArtifactId, usize>,
    dependency: &[ArtifactId],
    declarations: usize,
    clock: Instant,
) -> Result<Value, DynError> {
    let step = request
        .steps
        .first()
        .ok_or("missing fresh lifecycle step")?;
    let process = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos()
    );
    let mut records = Vec::with_capacity(request.steps.len());
    let setup_end = ns(clock);
    for index in 0..request.steps.len() {
        let start = ns(clock);
        let identity = format!("{process}:invoke:{index}");
        #[cfg(feature = "e06-transport")]
        let transport_scope = riscv32_vm::core::e06_transport::InvocationScope::start(&identity)?;
        let mut runner = build_runner_with_genesis(
            kernel,
            step.resource_limit,
            CALLER,
            true,
            None,
            false,
            &[],
            false,
            request.execution.formal_loop()?,
            request.execution.static_validation()?,
            |_| Ok(()),
        )?;
        let before = runner.encode_kernel_artifact_config()?;
        let session_setup_end = ns(clock);
        let deploy_prepare = ns(clock);
        let deployment = TransactionBuilder::deploy(
            1,
            DEFAULT_CONTRACT_ID,
            ArtifactFormat::RiscvElf32Le,
            code.to_vec(),
            metadata_placeholder_abi(),
        )
        .caller(CALLER)
        .resource_limit(step.resource_limit)
        .encode()?;
        runner.submit_transaction(&deployment)?;
        let (deploy_start, deploy_end, deployed) = execute_next(&mut runner, clock)?;
        if deployed.status != ReceiptStatus::Committed {
            return Err("fresh lifecycle deployment rejected".into());
        }
        let config_deployed = runner.encode_kernel_artifact_config()?;
        let invoke_prepare = ns(clock);
        ensure_deployed_selected_entry(
            &runner,
            artifacts[&step.module],
            &step.module,
            &step.function,
        )?;
        let payload = parse_hex(&step.payload_hex, "payload")?;
        submit_contract_with_objects(
            &mut runner,
            2,
            artifacts[&step.module],
            CALLER,
            step.resource_limit,
            &step.module,
            &step.function,
            &payload,
            dependency,
            &[],
        )?;
        let (invoke_start, invoke_end, invoked) = execute_next(&mut runner, clock)?;
        if !outcome(&invoked, &step.expected) {
            return Err("fresh lifecycle first invocation rejected".into());
        }
        let after = runner.encode_kernel_artifact_config()?;
        if config_deployed != after {
            return Err("fresh plain invocation changed the published configuration".into());
        }
        drop(runner);
        #[cfg(feature = "e06-transport")]
        drop(transport_scope);
        let end = ns(clock);
        records.push(SessionRecord {
            identity,
            start,
            setup_end: session_setup_end,
            deploy_prepare,
            deploy_start,
            deploy_end,
            invoke_prepare,
            invoke_start,
            invoke_end,
            end,
            before,
            publication: deployment_configuration(declarations, &config_deployed),
            after,
            deployed,
            invoked,
        });
    }
    let finish_start = records
        .last()
        .ok_or("missing fresh lifecycle sessions")?
        .end;
    let sequence_end = ns(clock);
    // No receipt decoding, output row construction or serialization occurs
    // before this boundary. The numerator is this single outer interval.
    let mut transactions = Vec::with_capacity(records.len() + 1);
    let mut sessions = Vec::with_capacity(records.len());
    let mut session_ids = Vec::with_capacity(records.len());
    let mut measure_start = 0;
    let mut measure_end = 0;
    for (index, record) in records.iter().enumerate() {
        let scheduled = &request.steps[index];
        let deploy_json = receipt_json(&record.deployed, indexes, dependency.len(), true)?;
        let mut invoke_json = receipt_json(&record.invoked, indexes, dependency.len(), false)?;
        if let Some(trace) = record
            .invoked
            .trace
            .iter()
            .find_map(|item| item.strip_prefix("txplane-workload-observation-v1;"))
        {
            invoke_json["workload_observation"] =
                serde_json::from_str(trace).unwrap_or(Value::Null);
        }
        if index == 0 {
            transactions.push(json!({"role":"deploy", "published_transaction_id":1,
                "prepare_start_ns":record.deploy_prepare, "service_start_ns":record.deploy_start,
                "service_end_ns":record.deploy_end, "lifecycle_phase":"deploy", "receipt":deploy_json}));
        }
        if scheduled.role == "measure" {
            if measure_start == 0 {
                measure_start = record.invoke_start;
            }
            measure_end = record.invoke_end;
        }
        let identity = &record.identity;
        let activation = json!({"before_hex":hex_bytes(&record.before), "active_hex":hex_bytes(&record.before),
            "deployment":record.publication,
            "final_hex":hex_bytes(&record.after), "module_sha256":null});
        session_ids.push(identity.clone());
        sessions.push(json!({"session_instance_id":identity, "ledger_instance_id":format!("{identity}:ledger"),
            "factory_instance_id":format!("{identity}:factory"), "published_transaction_id":index + 2,
            "role":scheduled.role, "clock":"process-relative std::time::Instant nanoseconds",
            "start_ns":record.start, "end_ns":record.end,
            "setup":{"start_ns":record.start,"end_ns":record.setup_end},
            "module_prepare":null,"activation_observation":null,"activation":activation,
            "deploy":{"start_ns":record.deploy_prepare,"service_start_ns":record.deploy_start,
                "end_ns":record.deploy_end,"receipt_transaction_id":record.deployed.transaction_id},
            "invoke":{"start_ns":record.invoke_prepare,"service_start_ns":record.invoke_start,
                "end_ns":record.invoke_end,"receipt_transaction_id":record.invoked.transaction_id},
            "finish":{"start_ns":record.invoke_end,"end_ns":record.end}}));
        transactions.push(json!({"role":scheduled.role, "published_transaction_id":index + 2,
            "prepare_start_ns":record.invoke_prepare, "service_start_ns":record.invoke_start,"service_end_ns":record.invoke_end,
            "module":step.module,"function":step.function,"entry_id":step.entry_id,
            "payload_hex":step.payload_hex,"resource_limit":step.resource_limit,
            "lifecycle_phase":"first-invoke", "session_instance_id":identity,
            "ledger_instance_id":format!("{identity}:ledger"),"factory_instance_id":format!("{identity}:factory"),
            "deployment_receipt":deploy_json,"imports":[],"objects_before":null,"objects_after":null,"receipt":invoke_json}));
    }
    let plan = request
        .lifecycle_cost_plan
        .as_ref()
        .ok_or("missing fresh lifecycle plan")?;
    let activation = sessions[0]["activation"].clone();
    let observation = json!({"schema":"txplane.e06-fresh-invoke-lifecycle-observation.v1",
        "clock":"process-relative std::time::Instant nanoseconds","sequence_start_ns":0,"sequence_end_ns":sequence_end,
        "setup":{"start_ns":0,"end_ns":setup_end},"finish":{"start_ns":finish_start,"end_ns":sequence_end},
        "sessions":sessions,"transaction_ids":(1..=records.len() + 1).collect::<Vec<_>>(),
        "denominator_transaction_ids":plan["denominator"]["transaction_ids"],
        "deployment_count":records.len(),"hidden_deployment_count":records.len() - 1});
    let mut value = json!({"schema":protocol::SCHEMA,"test_only":false,"workload_id":request.workload,
        "sequence_id":request.sequence_id,"cell_id":request.cell_id,"seed":request.seed,"repetition":request.repetition,
        "terminal_status":"completed","diagnostic":false,"process_instance_id":process,
        "ledger_instance_id":format!("{process}:ledger"),"factory_instance_id":format!("{process}:factory"),
        "backend":"TxPlaneRv32","fallback_count":FALLBACK_COUNT,"bpa_sha256":request.bpa_sha256,"kernel_sha256":request.kernel_sha256,
        "driver_sha256":hex_bytes(&Sha256::digest(std::fs::read(std::env::current_exe()?)?)),
        "objects_before":[],"objects_after":[],"member_artifact_ids":artifacts,"transactions":transactions,
        "measure_start_ns":measure_start,"measure_end_ns":measure_end,"resource_samples":[],"arrivals":null,
        "gas_before":null,"gas_after":null,"clock":"process-relative std::time::Instant nanoseconds","caller":CALLER,
        "activation":activation,"fresh_session_ids":session_ids,
        "unavailable_metrics":{"exclusive_stages":"not-collected","host_rss":"not-collected","pmu":"not-collected"}});
    value["lifecycle_cost_plan"] = plan.clone();
    value["lifecycle_observation"] = observation;
    Ok(value)
}
