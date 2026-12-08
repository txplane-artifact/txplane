//! E09-style shared state: one deployment, two fee payers, eight real calls.
//! Timed execution reads only endpoints; diagnostic readbacks stay outside run_next.
use super::*;

const CALLS: usize = 8;
const LIMIT: u64 = 5_000_000;
const OBJECT: u64 = 101;
const MODULE: &str = "shared_counter";

fn operation(request: &Request) -> Result<(&'static str, u32, u64), DynError> {
    match request.cell_id.as_str() {
        "shared-counter-increment" => Ok(("increment", 0, 0)),
        "shared-counter-read" => Ok(("read", 1, 7)),
        _ => Err("unknown shared counter scenario".into()),
    }
}

pub(super) fn validate(request: &Request) -> Result<(), DynError> {
    let (function, entry, _) = operation(request)?;
    if request.schema != "txplane.workload-sequence.request.v2"
        || request.workload != "counter"
        || request.genesis != "shared-counter"
        || request.sequence_id.is_empty()
        || request.object_bytes != 16
        || request.object_count != Some(1)
        || request.steps.len() != CALLS
        || request.module_input.is_some()
        || request.lifecycle_pilot
        || request.market_population.is_some()
        || request.market_mode.is_some()
        || request.arrival.is_some()
        || request.e06_failure_sequence.is_some()
        || request.e06_success_sequence.is_some()
        || request.e06_first_invoke_sequence.is_some()
        || request.lifecycle_cost_plan.is_some()
        || request.e06_path_registry.is_some()
        || request.e06_deployment_input.is_some()
        || request
            .execution
            .configuration
            .get("e06_path_proof")
            .is_some()
        || [&request.bpa_sha256, &request.kernel_sha256]
            .iter()
            .any(|hash| {
                hash.len() != 64
                    || !hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
    {
        return Err("invalid bounded shared counter identity/genesis/options".into());
    }
    for (index, step) in request.steps.iter().enumerate() {
        if step.module != MODULE
            || step.function != function
            || step.entry_id != entry
            || step.payload_hex != hex_bytes(&(index as u32).to_le_bytes())
            || step.role != "measure"
            || step.expected != "Committed"
            || step.resource_limit != LIMIT
            || step.access.is_some()
            || step.object_index.is_some()
        {
            return Err(
                "counter requires eight ordered calls and only bound-state authority".into(),
            );
        }
    }
    request.execution.validate(CALLER, request.diagnostic)
}

struct State {
    objects: Vec<LedgerObject>,
    gas: Value,
    bindings: Value,
}

fn state(runner: &TransactionRunner<VmRouter>) -> Result<State, DynError> {
    let gas = [90, 89]
        .iter()
        .map(|id| {
            let gas = runner.gas_object(*id).ok_or("counter gas missing")?;
            Ok(json!({"id":gas.id,"version":gas.version,"owner":gas.owner,
            "balance":gas.balance,"type_id":gas.object_type_id}))
        })
        .collect::<Result<Vec<_>, DynError>>()?;
    Ok(State {
        objects: vec![
            runner
                .object(OBJECT)
                .ok_or("counter object missing")?
                .clone(),
        ],
        gas: json!(gas),
        bindings: runner.snapshot().durable_evidence()["bindings"].clone(),
    })
}

struct Record {
    start: u64,
    end: u64,
    caller: u64,
    payer: Option<u64>,
    bytes: Vec<u8>,
    receipt: crate::abi::TransactionReceipt,
    cost: Value,
    before: Option<State>,
    after: Option<State>,
}

pub(super) fn produce(request: &Request) -> Result<Value, DynError> {
    let (_, _, initial_value) = operation(request)?;
    let code = checked_bytes(&request.bpa, &request.bpa_sha256)?;
    let kernel = protocol::checked_kernel(&request.kernel, &request.kernel_sha256)?;
    let package = bpa::read_verified_package(&code)?;
    if package.modules.len() != 1 || package.modules[0].name != MODULE {
        return Err("counter requires its single-member shared_counter package".into());
    }
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let indexes = BTreeMap::from([(DEFAULT_CONTRACT_ID, 0)]);
    let dependencies = contract_closure(&package, &artifacts, MODULE)?;
    for step in &request.steps {
        let entry = package.modules[0]
            .contract_manifest
            .entries
            .iter()
            .find(|entry| entry.name == step.function)
            .ok_or("counter entry missing")?;
        if entry.entry_id != step.entry_id
            || entry.parameters != ["u32"]
            || entry.returns != ["u32"]
        {
            return Err("counter entry identity/signature mismatch".into());
        }
    }
    let mut runner = build_runner_with_genesis(
        &kernel,
        LIMIT,
        CALLER,
        true,
        None,
        false,
        &[],
        request.diagnostic,
        request.execution.formal_loop()?,
        request.execution.static_validation()?,
        |runner| {
            let types = runner.register_genesis_package_types(&package, &artifacts)?;
            let object_type_id = *types.get(&OBJECT_TYPE_ID).ok_or("shared counter type is not defined")?;
            runner.put_genesis_object(LedgerObject {
                id: OBJECT,
                version: 0,
                owner: OwnerIdentity::Account(CALLER),
                object_type_id,
                data: [CALLER.to_le_bytes(), initial_value.to_le_bytes()].concat(),
            })?;
            runner.put_gas_object(GasObject {
                id: 89,
                version: 0,
                owner: 43,
                balance: u64::MAX,
                object_type_id: OBJECT_TYPE_ID,
            })?;
            Ok(())
        },
    )?;
    let genesis = state(&runner)?;
    let config_before = runner.encode_kernel_artifact_config()?;
    let clock = Instant::now();
    let bytes = TransactionBuilder::deploy(
        1,
        DEFAULT_CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        code,
        metadata_placeholder_abi(),
    )
    .caller(CALLER)
    .resource_limit(LIMIT)
    .encode()?;
    runner.submit_transaction(&bytes)?;
    let (start, end, receipt, cost) = execute_observed(&mut runner, clock, request.diagnostic)?;
    if receipt.status != ReceiptStatus::Committed {
        return Err(format!(
            "counter deployment rejected: {:?}, {:?}",
            receipt.status, receipt.failure
        )
        .into());
    }
    let config_deployed = runner.encode_kernel_artifact_config()?;
    let before = state(&runner)?;
    let mut rows = vec![Record {
        start,
        end,
        caller: CALLER,
        payer: None,
        bytes,
        receipt,
        cost,
        before: None,
        after: None,
    }];
    let mut ok = true;
    for (index, step) in request.steps.iter().enumerate() {
        let prior = request.diagnostic.then(|| state(&runner)).transpose()?;
        let caller = CALLER + (index % 2) as u64;
        let payer = GAS_OBJECT_ID - (index % 2) as u64;
        let mut tx = TransactionBuilder::new(index as u64 + 2, DEFAULT_CONTRACT_ID)
            .caller(caller)
            .resource_limit(LIMIT)
            .gas_payment(payer, FEE_TERMS_ID)
            .expected_gas_version(
                runner
                    .gas_object(payer)
                    .ok_or("counter payer missing")?
                    .version,
            )
            .arguments(encode_prelink_call_arguments(
                MODULE,
                &step.function,
                &parse_hex(&step.payload_hex, "counter round")?,
            ));
        for dependency in &dependencies {
            tx = tx.contract_dependency(*dependency);
        }
        // The sender never supplies the counter object. Deployment's persisted
        // binding is the only source of the object's execution authority.
        let bytes = tx.encode()?;
        runner.submit_transaction(&bytes)?;
        let (start, end, receipt, cost) = execute_observed(&mut runner, clock, request.diagnostic)?;
        ok = receipt.status == ReceiptStatus::Committed;
        let after = request.diagnostic.then(|| state(&runner)).transpose()?;
        rows.push(Record {
            start,
            end,
            caller,
            payer: Some(payer),
            bytes,
            receipt,
            cost,
            before: prior,
            after,
        });
        if !ok {
            break;
        }
    }
    let after = state(&runner)?;
    let config_after = runner.encode_kernel_artifact_config()?;
    let transactions = rows.iter().enumerate().map(|(i, row)| {
        let step = i.checked_sub(1).map(|index| &request.steps[index]);
        let mut receipt = receipt_json(&row.receipt, &indexes, if i == 0 {0} else {dependencies.len()}, i == 0)?;
        if let Some(trace) = row.receipt.trace.iter().find_map(|s| s.strip_prefix("txplane-workload-observation-v1;")) {
            receipt["workload_observation"] = serde_json::from_str(trace)?;
        }
        Ok(json!({"role":if i==0 {"deploy"} else {"measure"},"service_start_ns":row.start,"service_end_ns":row.end,
            "caller":row.caller,"gas_payer":row.payer,"transaction_hex":hex_bytes(&row.bytes),"receipt":receipt,"host_cost":row.cost,
            "module":step.map(|s| &s.module),"function":step.map(|s| &s.function),"entry_id":step.map(|s| s.entry_id),
            "payload_hex":step.map(|s| &s.payload_hex),"resource_limit":LIMIT,"imports":[],
            "lifecycle_phase":if i==0 {"deploy"} else if i==1 {"first-invoke"} else {"materials-reused-new-session"},
            "objects_before":row.before.as_ref().map(|s|s.objects.iter().map(object_json).collect::<Vec<_>>()),
            "objects_after":row.after.as_ref().map(|s|s.objects.iter().map(object_json).collect::<Vec<_>>()),
            "gas_accounts_before":row.before.as_ref().map(|s|&s.gas),"gas_accounts_after":row.after.as_ref().map(|s|&s.gas),
            "bindings_before":row.before.as_ref().map(|s|&s.bindings),"bindings_after":row.after.as_ref().map(|s|&s.bindings),
            "fee_settlement":row.receipt.fee_settlement.as_ref().map(|f|json!({"gas_object_id":f.gas_object_id,"gas_used":f.gas_used,"fee_amount":f.fee_amount}))}))
    }).collect::<Result<Vec<Value>,DynError>>()?;
    let process = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos()
    );
    let definition = runner.declared_object_type(DEFAULT_CONTRACT_ID, OBJECT_TYPE_ID).ok_or("shared counter definition lost")?;
    let create_set = runner.contract_manifest(DEFAULT_CONTRACT_ID).ok_or("shared counter deployment missing")?.creatable_object_types.as_slice();
    let mut value = json!({"schema":protocol::SCHEMA,"test_only":false,"workload_id":"counter","counter_model":"shared-bound-counter-v2",
        "type_binding":{"defining_artifact":DEFAULT_CONTRACT_ID,"local_type_id":OBJECT_TYPE_ID,"deployed_type_id":definition,"create_set":create_set},
        "sequence_id":request.sequence_id,"cell_id":request.cell_id,"seed":request.seed,"repetition":request.repetition,
        "terminal_status":if ok {"completed"} else {"unexpected-rejection"},"diagnostic":request.diagnostic,
        "process_instance_id":process,"ledger_instance_id":format!("{process}:ledger"),"factory_instance_id":format!("{process}:factory"),
        "backend":"TxPlaneRv32","fallback_count":FALLBACK_COUNT,"bpa_sha256":request.bpa_sha256,"kernel_sha256":request.kernel_sha256,
        "driver_sha256":hex_bytes(&Sha256::digest(std::fs::read(std::env::current_exe()?)?)),
        "member_artifact_ids":artifacts,"transactions":transactions,"measure_start_ns":rows[1].start,"measure_end_ns":rows.last().unwrap().end,
        "resource_samples":[],"arrivals":null,"clock":"process-relative std::time::Instant nanoseconds","caller":CALLER});
    for (suffix, state) in [("genesis", genesis), ("before", before), ("after", after)] {
        value[format!("objects_{suffix}")] =
            json!(state.objects.iter().map(object_json).collect::<Vec<_>>());
        value[format!("gas_accounts_{suffix}")] = state.gas;
        value[format!("bindings_{suffix}")] = state.bindings;
    }
    value["activation"] = json!({"before_hex":hex_bytes(&config_before),"active_hex":hex_bytes(&config_before),
        "deployment":deployment_configuration(declared_type_count(&package), &config_deployed),
        "final_hex":hex_bytes(&config_after),"module_sha256":null,"companion_sha256":[]});
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_rejects_sender_inputs_reordered_calls_and_extra_modes() {
        for (cell, function, entry) in [
            ("shared-counter-increment", "increment", 0),
            ("shared-counter-read", "read", 1),
        ] {
            let value = json!({"schema":"txplane.workload-sequence.request.v2","sequence_id":"counter-test",
                "cell_id":cell,"seed":0,"repetition":0,"workload":"counter","diagnostic":false,
                "bpa":"counter.bpa","kernel":"kernel.elf","bpa_sha256":"a".repeat(64),"kernel_sha256":"b".repeat(64),
                "genesis":"shared-counter","object_bytes":16,"object_count":1,"module_input":null,
                "execution":{"logical_sequence_id":"counter-test","attempt_id":1,
                    "configuration":protocol::configuration(CALLER,false)},
                "steps":(0..CALLS).map(|i| json!({"module":MODULE,"function":function,"entry_id":entry,
                    "payload_hex":hex_bytes(&(i as u32).to_le_bytes()),"role":"measure","resource_limit":LIMIT,
                    "access":null,"expected":"Committed"})).collect::<Vec<_>>()});
            let valid = |v: Value| {
                serde_json::from_value::<Request>(v)
                    .and_then(|r| r.validate().map_err(serde::de::Error::custom))
            };
            let result = valid(value.clone());
            if protocol::test_sequence_profile_available() {
                result.unwrap();
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "production sequence requires a build without observers, the reference loop and full validation"
                );
            }
            for (key, invalid) in [
                ("access", json!("Write")),
                ("object_index", json!(0)),
                ("payload_hex", json!("07000000")),
                ("expected", json!("OutOfGas")),
            ] {
                let mut bad = value.clone();
                bad["steps"][0][key] = invalid;
                assert!(
                    valid(bad)
                        .unwrap_err()
                        .to_string()
                        .contains("counter requires eight ordered calls"),
                    "wrong rejection for {key}"
                );
            }
            for (key, invalid) in [
                ("object_bytes", json!(8)),
                ("lifecycle_pilot", json!(true)),
                ("object_count", json!(2)),
            ] {
                let mut bad = value.clone();
                bad[key] = invalid;
                assert!(
                    valid(bad)
                        .unwrap_err()
                        .to_string()
                        .contains("invalid bounded shared counter"),
                    "wrong rejection for {key}"
                );
            }
            let mut bad = value.clone();
            bad["steps"].as_array_mut().unwrap().pop();
            assert!(
                valid(bad)
                    .unwrap_err()
                    .to_string()
                    .contains("invalid bounded shared counter")
            );
        }
    }
}
