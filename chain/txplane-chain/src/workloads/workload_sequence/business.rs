//! E09-style business sequences on the ordinary production runner.
//! Observe real committed state and fees; the independent Python oracle owns
//! expected outcomes. No restore, host-side transfer or per-call genesis reset.
use super::*;

const CALLS: usize = 8;
const LIMIT: u64 = 5_000_000;
const SECOND_CALLER: u64 = 43;

const FIRST_NATIVE_GAS: u64 = 90_090;
const SECOND_NATIVE_GAS: u64 = 90_089;
const NATIVE_FEE_TERMS: u32 = 2;
const GAS_FUNDING: u64 = 1_000_000_000;
const FIRST_BUSINESS_ID: u64 = 6;
const FIRST_CREATED_ID: u64 = 90_091;
const MODULE: &str = "business_coin";

use txplane_abi::suite::stable_v1::coin::{
    CURRENCY_REGISTRY_TYPE, METADATA_TYPE, TREASURY_TYPE, TX_COIN_TYPE,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    TransferOne,
    TransferThree,
    PayChange,
    MergePay,
}
impl Scenario {
    fn from_request(request: &Request) -> Result<Self, DynError> {
        match request.cell_id.as_str() {
            "business-coin-transfer-1" => Ok(Self::TransferOne),
            "business-coin-transfer-3" => Ok(Self::TransferThree),
            "business-coin-pay-change" => Ok(Self::PayChange),
            "business-coin-merge-pay" => Ok(Self::MergePay),
            _ => Err("unknown native Coin business scenario".into()),
        }
    }
    fn function(self) -> &'static str {
        match self {
            Self::TransferOne => "coin_transfer_1",
            Self::TransferThree => "coin_transfer_3",
            Self::PayChange => "coin_pay_change",
            Self::MergePay => "coin_merge_pay",
        }
    }
    fn entry(self) -> u32 {
        self as u32
    }
    fn count(self) -> u32 {
        match self {
            Self::TransferThree => 3,
            Self::MergePay => 9,
            _ => 1,
        }
    }
    fn transfers(self) -> bool {
        matches!(self, Self::TransferOne | Self::TransferThree)
    }
    fn access(self) -> &'static str {
        if self == Self::PayChange {
            "Write"
        } else {
            "WriteDelete"
        }
    }
    fn payer(self, index: usize) -> (u64, u64) {
        if self.transfers() && index % 2 == 1 {
            (SECOND_CALLER, SECOND_NATIVE_GAS)
        } else {
            (CALLER, FIRST_NATIVE_GAS)
        }
    }
    fn allocations(self) -> Vec<(u64, u64)> {
        let mut allocations = vec![(CALLER, GAS_FUNDING), (SECOND_CALLER, GAS_FUNDING)];
        match self {
            Self::TransferOne => allocations.push((CALLER, 1200)),
            Self::TransferThree => allocations.extend([(CALLER, 400); 3]),
            Self::PayChange => allocations.push((CALLER, 10_000)),
            Self::MergePay => {
                allocations.push((CALLER, 10_000));
                allocations.extend([(CALLER, 40); CALLS]);
            }
        }
        allocations
    }
    fn input_ids(self, index: usize, ids: &[u64]) -> Vec<(u64, AccessMode)> {
        match self {
            Self::TransferOne | Self::TransferThree => ids
                .iter()
                .map(|id| (*id, AccessMode::WriteDelete))
                .collect(),
            Self::PayChange => vec![(ids[0], AccessMode::Write)],
            Self::MergePay => vec![
                (ids[0], AccessMode::Write),
                (ids[index + 1], AccessMode::WriteDelete),
            ],
        }
    }
}

pub(super) fn validate(request: &Request) -> Result<(), DynError> {
    let scenario = Scenario::from_request(request)?;
    if request.schema != "txplane.workload-sequence.request.v2"
        || request.workload != "business"
        || request.genesis != "business-coin"
        || request.sequence_id.is_empty()
        || request.object_bytes != 40
        || request.object_count != Some(scenario.count())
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
        return Err("invalid bounded native Coin business identity/genesis/options".into());
    }
    for (index, step) in request.steps.iter().enumerate() {
        if step.module != MODULE
            || step.function != scenario.function()
            || step.entry_id != scenario.entry()
            || step.payload_hex != hex_bytes(&(index as u32).to_le_bytes())
            || step.role != "measure"
            || step.expected != "Committed"
            || step.resource_limit != LIMIT
            || step.access.as_deref() != Some(scenario.access())
            || step.object_index.is_some()
        {
            return Err(
                "business schedule must bind native Coin operations, inputs and round order".into(),
            );
        }
    }
    request.execution.validate(CALLER, request.diagnostic)
}

fn gas_accounts(runner: &TransactionRunner<VmRouter>) -> Result<Value, DynError> {
    [FIRST_NATIVE_GAS, SECOND_NATIVE_GAS]
        .iter()
        .map(|id| {
            let gas = runner
                .gas_object(*id)
                .ok_or("native business gas account missing")?;
            Ok(json!({"id":gas.id,"version":gas.version,"owner":gas.owner,
            "balance":gas.balance,"type_id":gas.object_type_id}))
        })
        .collect::<Result<Vec<Value>, DynError>>()
        .map(Value::Array)
}

fn native_economy(runner: &TransactionRunner<VmRouter>) -> Result<Value, DynError> {
    let state = runner
        .native_coin_economy()
        .ok_or("native business economy missing")?;
    Ok(
        json!({"initial_supply":state.initial_supply,"fee_pool":state.fee_pool,
        "gas_objects":state.gas_objects,"storage_price_per_byte":state.storage_price_per_byte,
        "storage_deposits":state.storage_deposits.iter().map(|(object,(gas,amount))|
            json!({"object_id":object,"gas_object_id":gas,"amount":amount})).collect::<Vec<_>>(),
        "stakes":state.stakes.iter().map(|(owner,amount)|json!({"owner":owner,"amount":amount})).collect::<Vec<_>>(),
        "last_reward_epoch":state.last_reward_epoch,"system_transactions":state.system_transactions}),
    )
}

struct State {
    objects: Vec<LedgerObject>,
    gas: Value,
    economy: Value,
}
fn state(runner: &TransactionRunner<VmRouter>, ids: &BTreeSet<u64>) -> Result<State, DynError> {
    Ok(State {
        objects: objects(runner, ids),
        gas: gas_accounts(runner)?,
        economy: native_economy(runner)?,
    })
}

struct Record {
    index: Option<usize>,
    transaction_start: u64,
    start: u64,
    end: u64,
    transaction_end: u64,
    caller: u64,
    gas_payer: Option<u64>,
    bytes: Vec<u8>,
    receipt: crate::abi::TransactionReceipt,
    cost: Value,
    imports: Vec<(u64, u64, AccessMode)>,
    state_before: Option<State>,
    state_after: Option<State>,
    fee_pool_before: u64,
    fee_pool_after: u64,
    registry_version_before: u64,
    registry_version_after: u64,
}

// Build large report objects in bounded macro expansions. These objects are
// assembled after all timing windows; no crate-wide recursion setting changes.
fn append_fields(target: &mut Value, fields: Value) {
    let Value::Object(fields) = fields else {
        unreachable!("business report fields are object literals");
    };
    target
        .as_object_mut()
        .expect("business report target is an object literal")
        .extend(fields);
}

pub(super) fn produce(request: &Request) -> Result<Value, DynError> {
    let clock = Instant::now();
    let scenario = Scenario::from_request(request)?;
    let code = checked_bytes(&request.bpa, &request.bpa_sha256)?;
    let kernel = protocol::checked_kernel(&request.kernel, &request.kernel_sha256)?;
    let package = bpa::read_verified_package(&code)?;
    if package.modules.len() != 1 || package.modules[0].name != MODULE {
        return Err(
            "native Coin scenario requires its own single-member business_coin package".into(),
        );
    }
    let manifest = &package.modules[0].contract_manifest;
    if !manifest.bound_objects.is_empty() {
        return Err("native Coin business package may not add contract-bound state".into());
    }
    let artifacts = bpa_artifact_ids(&package, DEFAULT_CONTRACT_ID)?;
    let indexes = BTreeMap::from([(DEFAULT_CONTRACT_ID, 0)]);
    for step in &request.steps {
        let entry = manifest
            .entries
            .iter()
            .find(|e| e.name == step.function)
            .ok_or("business entry absent")?;
        if entry.entry_id != step.entry_id
            || entry.parameters != ["u32"]
            || entry.returns != ["u32"]
            || !entry.object_slots.is_empty()
            || !entry.security_bindings.is_empty()
        {
            return Err("business entry metadata identity/signature mismatch".into());
        }
    }
    let dependencies = contract_closure(&package, &artifacts, MODULE)?;
    let mut business_ids = Vec::new();
    let coin_types = [
        TX_COIN_TYPE,
        TREASURY_TYPE,
        METADATA_TYPE,
        CURRENCY_REGISTRY_TYPE,
    ];
    let mut runner = build_runner_with_genesis(
        &kernel,
        LIMIT,
        CALLER,
        true,
        None,
        false,
        &coin_types,
        request.diagnostic,
        request.execution.formal_loop()?,
        request.execution.static_validation()?,
        |runner| {
            let allocations = runner.initialize_native_coin(
                0,
                crate::chain::ledger::NativeCoinGenesis {
                    decimals: 9,
                    symbol: b"TX".to_vec(),
                    name: b"Business TXCoin".to_vec(),
                    description: b"quick-perf native Coin".to_vec(),
                    allocations: scenario.allocations(),
                    storage_price_per_byte: 0,
                },
            )?;
            // The public genesis fixes UID ordinals and object IDs, independently
            // checked by the oracle. Funding Coins 4/5 are consumed exactly once.
            if allocations
                != (FIRST_BUSINESS_ID - 2..FIRST_BUSINESS_ID + u64::from(scenario.count()))
                    .collect::<Vec<_>>()
            {
                return Err("native Coin genesis allocation identity changed".into());
            }
            runner.deposit_coin_to_gas(
                CALLER,
                u64::MAX - 1,
                allocations[0],
                0,
                FIRST_NATIVE_GAS,
            )?;
            runner.deposit_coin_to_gas(
                SECOND_CALLER,
                u64::MAX,
                allocations[1],
                0,
                SECOND_NATIVE_GAS,
            )?;
            runner.register_fee_terms(FeeTerms {
                id: NATIVE_FEE_TERMS,
                gas_price: 1,
                fee_asset: TX_COIN_TYPE,
            })?;
            business_ids.extend_from_slice(&allocations[2..]);
            Ok(())
        },
    )?;
    let mut ids: BTreeSet<u64> = [1, 2, 3]
        .into_iter()
        .chain(business_ids.iter().copied())
        .collect();
    let genesis = state(&runner, &ids)?;
    let config_before = runner.encode_kernel_artifact_config()?;
    let setup_end = ns(clock);
    let fee_pool_before = runner
        .native_coin_economy()
        .ok_or("native economy missing")?
        .fee_pool;
    let registry_version_before = runner.object(3).ok_or("native registry missing")?.version;
    let transaction_start = ns(clock);
    let deploy_bytes = TransactionBuilder::deploy(
        1,
        DEFAULT_CONTRACT_ID,
        ArtifactFormat::RiscvElf32Le,
        code,
        metadata_placeholder_abi(),
    )
    .caller(CALLER)
    .resource_limit(LIMIT)
    .encode()?;
    runner.submit_transaction(&deploy_bytes)?;
    let (start, end, deployed, cost) = execute_observed(&mut runner, clock, request.diagnostic)?;
    let transaction_end = ns(clock);
    let fee_pool_after = runner
        .native_coin_economy()
        .ok_or("native economy missing")?
        .fee_pool;
    let registry_version_after = runner.object(3).ok_or("native registry missing")?.version;
    if deployed.status != ReceiptStatus::Committed {
        return Err(format!(
            "native Coin business deployment failed: {:?}, {:?}",
            deployed.status, deployed.failure
        )
        .into());
    }
    let config_deployed = runner.encode_kernel_artifact_config()?;
    let before = state(&runner, &ids)?;
    let mut rows = vec![Record {
        index: None,
        transaction_start,
        start,
        end,
        transaction_end,
        caller: CALLER,
        gas_payer: None,
        bytes: deploy_bytes,
        receipt: deployed,
        cost,
        imports: vec![],
        state_before: None,
        state_after: None,
        fee_pool_before,
        fee_pool_after,
        registry_version_before,
        registry_version_after,
    }];
    let mut ok = true;
    for (index, step) in request.steps.iter().enumerate() {
        // Diagnostic snapshots stay outside both measured boundaries. Production
        // captures only genesis, post-deploy and final native economic endpoints.
        let state_before = if request.diagnostic {
            Some(state(&runner, &ids)?)
        } else {
            None
        };
        let fee_pool_before = runner
            .native_coin_economy()
            .ok_or("native economy missing")?
            .fee_pool;
        let registry_version_before = runner.object(3).ok_or("native registry missing")?.version;
        let transaction_start = ns(clock);
        let (caller, gas_payer) = scenario.payer(index);
        let imports = scenario
            .input_ids(index, &business_ids)
            .into_iter()
            .map(|(id, access)| {
                let object = runner
                    .object(id)
                    .ok_or("native business input disappeared")?;
                Ok((id, object.version, access))
            })
            .collect::<Result<Vec<_>, DynError>>()?;
        let payload = parse_hex(&step.payload_hex, "business payload")?;
        let gas_version = runner
            .gas_object(gas_payer)
            .ok_or("native business fee payer disappeared")?
            .version;
        let mut transaction = TransactionBuilder::new(index as u64 + 2, artifacts[MODULE])
            .caller(caller)
            .resource_limit(step.resource_limit)
            .gas_payment(gas_payer, NATIVE_FEE_TERMS)
            .expected_gas_version(gas_version)
            .arguments(encode_prelink_call_arguments(
                MODULE,
                &step.function,
                &payload,
            ));
        for dependency in &dependencies {
            transaction = transaction.contract_dependency(*dependency);
        }
        for (id, version, access) in &imports {
            transaction = transaction.object(*id, *version, *access);
        }
        let bytes = transaction.encode()?;
        runner.submit_transaction(&bytes)?;
        let (start, end, receipt, cost) = execute_observed(&mut runner, clock, request.diagnostic)?;
        let transaction_end = ns(clock);
        let fee_pool_after = runner
            .native_coin_economy()
            .ok_or("native economy missing")?
            .fee_pool;
        let registry_version_after = runner.object(3).ok_or("native registry missing")?.version;
        ok = receipt.status == ReceiptStatus::Committed;
        // Keep every real created object in final evidence, even an unexpected
        // one: the oracle must reject extra assets rather than hide them.
        ids.extend(receipt.created_objects.iter().copied());
        let state_after = if request.diagnostic {
            Some(state(&runner, &ids)?)
        } else {
            None
        };
        rows.push(Record {
            index: Some(index),
            transaction_start,
            start,
            end,
            transaction_end,
            caller,
            gas_payer: Some(gas_payer),
            bytes,
            receipt,
            cost,
            imports,
            state_before,
            state_after,
            fee_pool_before,
            fee_pool_after,
            registry_version_before,
            registry_version_after,
        });
        if !ok {
            break;
        }
    }
    let after = state(&runner, &ids)?;
    let config_after = runner.encode_kernel_artifact_config()?;
    let sequence_end = ns(clock);
    let transactions=rows.iter().map(|row| {
        let step=row.index.map(|index|&request.steps[index]);
        let mut receipt=receipt_json(&row.receipt,&indexes,if step.is_some(){dependencies.len()}else{0},step.is_none())?;
        if let Some(trace)=row.receipt.trace.iter().find_map(|s|s.strip_prefix("txplane-workload-observation-v1;")) {
            receipt["workload_observation"]=serde_json::from_str(trace)?;
        }
        // Projection of the real event, not a model-generated payment value.
        // The oracle independently verifies emitter, kind, bytes and balances.
        let payment=row.receipt.event_materials.first().and_then(|e|e.payload.get(20..28))
            .map(|bytes|u64::from_le_bytes(bytes.try_into().unwrap()));
        let change=row.receipt.event_materials.first().and_then(|e|e.payload.get(28..36))
            .map(|bytes|u64::from_le_bytes(bytes.try_into().unwrap()));
        let effect_ids: BTreeSet<u64>=row.receipt.changed_objects.iter().chain(&row.receipt.created_objects)
            .chain(&row.receipt.deleted_objects).copied().filter(|id| ![1,2,3].contains(id)).collect();
        let mut value=json!({"role":if step.is_some(){"measure"}else{"deploy"},
            "service_start_ns":row.start,"service_end_ns":row.end,
            "transaction_start_ns":row.transaction_start,"transaction_end_ns":row.transaction_end,
            "caller":row.caller,"gas_payer":row.gas_payer,"transaction_hex":hex_bytes(&row.bytes),
            "receipt":receipt,"host_cost":row.cost,"business_effect_ids":effect_ids,
            "coin_payment":payment,"coin_change":change});
        append_fields(&mut value,json!({"fee_pool_before":row.fee_pool_before,"fee_pool_after":row.fee_pool_after,
            "registry_version_before":row.registry_version_before,"registry_version_after":row.registry_version_after,
            "system_effect_ids":if row.registry_version_before!=row.registry_version_after {vec![3u64]}else{vec![]}}));
        append_fields(&mut value,json!({"module":step.map(|s|&s.module),"function":step.map(|s|&s.function),
            "entry_id":step.map(|s|s.entry_id),"payload_hex":step.map(|s|&s.payload_hex),"resource_limit":LIMIT,
            "lifecycle_phase":if step.is_none(){"deploy"}else if row.index==Some(0){"first-invoke"}else{"materials-reused-new-session"},
            "imports":row.imports.iter().map(|(id,version,access)|json!({"id":id,"version":version,"access":format!("{access:?}")})).collect::<Vec<_>>() }));
        append_fields(&mut value,json!({
            "objects_before":row.state_before.as_ref().map(|s|s.objects.iter().map(object_json).collect::<Vec<_>>()),
            "objects_after":row.state_after.as_ref().map(|s|s.objects.iter().map(object_json).collect::<Vec<_>>()),
            "gas_accounts_before":row.state_before.as_ref().map(|s|&s.gas),"gas_accounts_after":row.state_after.as_ref().map(|s|&s.gas),
            "native_economy_before":row.state_before.as_ref().map(|s|&s.economy),"native_economy_after":row.state_after.as_ref().map(|s|&s.economy),
            "bindings_before":row.state_before.as_ref().map(|_|Vec::<Value>::new()),
            "bindings_after":row.state_after.as_ref().map(|_|Vec::<Value>::new()),
            "fee_settlement":row.receipt.fee_settlement.as_ref().map(|f|json!({"gas_object_id":f.gas_object_id,"gas_used":f.gas_used,"fee_amount":f.fee_amount}))}));
        Ok(value)
    }).collect::<Result<Vec<Value>,DynError>>()?;
    let process = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    );
    let mut value = json!({"schema":protocol::SCHEMA,"test_only":false,"workload_id":"business","business_model":"native-coin-v2",
        "sequence_id":request.sequence_id,"cell_id":request.cell_id,"seed":request.seed,"repetition":request.repetition,
        "terminal_status":if ok{"completed"}else{"unexpected-rejection"},"diagnostic":request.diagnostic});
    // The shared execution profile retains its ordinary default. Each native
    // Coin invoke explicitly selects the registered native terms in TXPL.
    value["business_fee_policy"] = json!({
        "execution_default_fee_terms_id":request.execution.configuration["fee_terms_id"],
        "actual_invoke_fee_terms_id":NATIVE_FEE_TERMS,
        "native_fee_asset_type_id":TX_COIN_TYPE,"gas_price":1,"deploy_charged":false});
    append_fields(
        &mut value,
        json!({"process_instance_id":process,"ledger_instance_id":format!("{process}:ledger"),"factory_instance_id":format!("{process}:factory"),
        "backend":"TxPlaneRv32","fallback_count":FALLBACK_COUNT,"bpa_sha256":request.bpa_sha256,"kernel_sha256":request.kernel_sha256,
        "driver_sha256":hex_bytes(&Sha256::digest(std::fs::read(std::env::current_exe()?)?))}),
    );
    append_fields(
        &mut value,
        json!({"objects_genesis":genesis.objects.iter().map(object_json).collect::<Vec<_>>(),
        "gas_accounts_genesis":genesis.gas,"native_economy_genesis":genesis.economy,
        "objects_before":before.objects.iter().map(object_json).collect::<Vec<_>>(),"objects_after":after.objects.iter().map(object_json).collect::<Vec<_>>(),
        "gas_accounts_before":before.gas,"gas_accounts_after":after.gas}),
    );
    append_fields(
        &mut value,
        json!({"native_economy_before":before.economy,"native_economy_after":after.economy,
        "gas_before":before.gas[0],"gas_after":after.gas[0],"bindings_before":[],"bindings_after":[],
        "member_artifact_ids":artifacts,"transactions":transactions}),
    );
    append_fields(
        &mut value,
        json!({"measure_start_ns":rows.get(1).map(|r|r.transaction_start),"measure_end_ns":rows.last().map(|r|r.end),
        "resource_samples":[],"arrivals":null,"clock":"process-relative std::time::Instant nanoseconds","caller":CALLER,
        "first_created_object_id":FIRST_CREATED_ID,"business_object_ids":business_ids}),
    );
    value["activation"] = json!({"before_hex":hex_bytes(&config_before),"active_hex":hex_bytes(&config_before),"final_hex":hex_bytes(&config_after),
        "deployment":deployment_configuration(declared_type_count(&package), &config_deployed),
        "module_sha256":null,"companion_sha256":[]});
    value["business_timing"] = json!({"schema":"txplane.business-timing.v1","setup_ns":setup_end,"observed_sequence_ns":sequence_end,
        "transaction_includes":["current-versions","transaction-encoding","submit","run_next","in-memory-commit","native-coin-fee-settlement"],
        "transaction_excludes":["deployment","diagnostic-readbacks","receipt-JSON","signatures","RPC","consensus","disk"],
        "native_coin_service":"profile-admitted-core-service","storage_price_per_byte":0,
        "deployment_fee_policy":"existing deployment path is uncharged; native fees apply to invokes",
        "sequence_gap_includes":["fee-pool-and-registry-version-readbacks","receipt-retention"],
        "per_transaction_scalar_readbacks":"four native economic u64 values outside transaction/service boundaries"});
    value["unavailable_metrics"] = json!({"exclusive_stages":"not-collected","host_rss":"not-collected","pmu":"not-collected"});
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    const CASES: [&str; 4] = [
        "business-coin-transfer-1",
        "business-coin-transfer-3",
        "business-coin-pay-change",
        "business-coin-merge-pay",
    ];
    fn request(case: &str) -> Value {
        let position = CASES
            .iter()
            .position(|candidate| *candidate == case)
            .unwrap();
        let scenario = [
            Scenario::TransferOne,
            Scenario::TransferThree,
            Scenario::PayChange,
            Scenario::MergePay,
        ][position];
        let steps=(0..CALLS).map(|index|json!({"module":MODULE,"function":scenario.function(),"entry_id":scenario.entry(),
            "payload_hex":hex_bytes(&(index as u32).to_le_bytes()),"role":"measure","resource_limit":LIMIT,
            "access":scenario.access(),"expected":"Committed"})).collect::<Vec<_>>();
        json!({"schema":"txplane.workload-sequence.request.v2","sequence_id":"unit-business","cell_id":case,"seed":0,"repetition":0,
            "workload":"business","diagnostic":false,"execution":{"logical_sequence_id":"unit-business","attempt_id":1,
                "configuration":protocol::configuration(42,false)},"bpa":"unit.bpa","kernel":"unit.elf","bpa_sha256":"00".repeat(32),
            "kernel_sha256":"00".repeat(32),"genesis":"business-coin","object_bytes":40,"object_count":scenario.count(),"module_input":null,"steps":steps})
    }
    fn valid(value: Value) -> Result<(), DynError> {
        serde_json::from_value::<Request>(value)?.validate()
    }
    #[test]
    fn native_business_schedules_bind_rounds_and_real_fee_payers() {
        for case in CASES {
            let result = valid(request(case));
            if protocol::test_sequence_profile_available() {
                result.unwrap();
            } else {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("production sequence requires")
                );
            }
        }
        assert_eq!(Scenario::TransferThree.payer(1), (43, SECOND_NATIVE_GAS));
        assert_eq!(Scenario::PayChange.payer(1), (42, FIRST_NATIVE_GAS));
        assert_eq!(Scenario::MergePay.payer(7), (42, FIRST_NATIVE_GAS));
        let mut changed = request(CASES[0]);
        changed["steps"][1]["payload_hex"] = json!("00000000");
        assert!(
            valid(changed)
                .unwrap_err()
                .to_string()
                .contains("business schedule")
        );
    }
    #[test]
    fn native_business_genesis_funds_fees_and_consumes_distinct_dust() {
        for scenario in [
            Scenario::TransferOne,
            Scenario::TransferThree,
            Scenario::PayChange,
            Scenario::MergePay,
        ] {
            let allocation = scenario.allocations();
            assert_eq!(&allocation[..2], &[(42, GAS_FUNDING), (43, GAS_FUNDING)]);
            assert_eq!(allocation.len(), scenario.count() as usize + 2);
            assert!(allocation.iter().all(|(_, value)| *value > 0));
        }
        let ids: Vec<_> = (FIRST_BUSINESS_ID..FIRST_BUSINESS_ID + 9).collect();
        for index in 0..CALLS {
            assert_eq!(
                Scenario::MergePay.input_ids(index, &ids),
                vec![
                    (6, AccessMode::Write),
                    (7 + index as u64, AccessMode::WriteDelete)
                ]
            );
        }
        assert_eq!(
            Scenario::PayChange.input_ids(0, &[6]),
            vec![(6, AccessMode::Write)]
        );
    }
    #[test]
    fn native_business_rejects_authority_and_schedule_substitution() {
        for (field, value) in [
            ("access", json!("Read")),
            ("payload_hex", json!("08000000")),
            ("entry_id", json!(0)),
            ("expected", json!("Deny77")),
            ("object_index", json!(0)),
        ] {
            let mut changed = request(CASES[2]);
            changed["steps"][0][field] = value;
            assert!(
                valid(changed)
                    .unwrap_err()
                    .to_string()
                    .contains("business schedule")
            );
        }
        for (field, value) in [
            ("workload", json!("application")),
            ("genesis", json!("rw-zero")),
            ("object_count", json!(4)),
            ("object_bytes", json!(16)),
            ("lifecycle_pilot", json!(true)),
            ("market_mode", json!("swap")),
            ("bpa_sha256", json!("bad")),
        ] {
            let mut changed = request(CASES[0]);
            changed[field] = value;
            assert!(valid(changed).is_err());
        }
        let mut changed = request(CASES[0]);
        changed["steps"].as_array_mut().unwrap().pop();
        assert!(valid(changed).is_err());
    }
}
