//! Deploy a package of independent domains per probe. Only genesis uses host-supplied state.
use super::{LIMIT, MODES, Runner, configuration};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    time::Instant,
};
use txplane_abi::suite::stable_v1::{
    coin::{self, transaction_uid},
    entry_abi::encode_vector_u32,
};
use txplane_chain::{
    abi::{
        AccessMode, ArgumentLayout, ArtifactFormat, EntryAbi, FeeTerms, LedgerObject,
        ObjectTransferPolicy, ObjectType, OwnerIdentity, OwnerKind, ReceiptStatus,
    },
    chain::ledger::GasObject,
    sdk::{encode_dynamic_entry_arguments, TransactionBuilder},
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
};
#[cfg(feature = "diagnostics")]
use txplane_chain::vm::{TxPlaneRv32Observer, TxPlaneTestController};
#[cfg(feature = "diagnostics")]
use txplane_experiment_driver::observed;
use txplane_experiment_driver::{
    Result, TYPE, install_application_profile, receipt, sha,
};

#[derive(Deserialize)]
struct Spec {
    case_id: String,
    module: String,
    objects: Vec<GenesisObject>,
    wallets: Vec<(u64, u64, u64)>, // ID/UID ordinal, owner, balance
    steps: Vec<Step>,
    #[serde(default)]
    trusted_clock: bool,
    #[serde(default)]
    members: Vec<String>,
    #[serde(default = "default_limit")]
    limit: u64,
}
fn default_limit() -> u64 {
    LIMIT
}
#[derive(Deserialize)]
struct GenesisObject {
    id: u64,
    kind: u32,
    owner: u64,
    words: Vec<u64>,
    definer: Option<String>,
}
#[derive(Deserialize)]
struct Step {
    name: String,
    caller: u64,
    entry: String,
    arg: Option<u32>,
    program: Option<Vec<u32>>,
    inputs: Vec<(u64, String)>,
    clock: Option<[u64; 2]>, // Node epoch and timestamp, never guest arguments.
    module: Option<String>,
}

const GAS: u64 = 1_000_000_000;
const PAYERS: [(u64, u64); 3] = [(0, 87), (42, 90), (43, 89)];

fn object(r: &mut Runner, id: u64, kind: u32, owner: u64, data: Vec<u8>) -> Result<()> {
    r.put_genesis_object(LedgerObject {
        id,
        object_type_id: kind,
        owner: OwnerIdentity::Account(owner),
        version: 0,
        data,
    })?;
    Ok(())
}

fn genesis(
    r: &mut Runner,
    spec: &Spec,
    kernel: &[u8],
    members: &BTreeMap<String, u64>,
) -> Result<BTreeSet<u64>> {
    let mut types = vec![
        TYPE,
        TYPE + 1,
        TYPE + 2,
        coin::TX_COIN_TYPE,
        coin::TREASURY_TYPE,
        coin::METADATA_TYPE,
        coin::CURRENCY_REGISTRY_TYPE,
    ];
    types.extend(spec.objects.iter().map(|o| o.kind));
    types.sort_unstable();
    types.dedup();
    for &id in &types {
        r.register_object_type(ObjectType {
            id,
            layout_ref: 1,
            max_logical_length: 4096,
            transfer_policy: ObjectTransferPolicy {
                transferable: true,
                allowed_recipient_kinds: vec![OwnerKind::Contract, OwnerKind::Address],
                ..Default::default()
            },
        })?;
    }
    r.register_fee_terms(FeeTerms {
        id: 1,
        gas_price: 1,
        fee_asset: 1,
    })?;
    for (owner, id) in PAYERS {
        r.put_gas_object(GasObject {
            id,
            owner,
            balance: GAS,
            version: 0,
            object_type_id: TYPE,
        })?;
    }
    let mut ids = BTreeSet::new();
    if !spec.wallets.is_empty() {
        // Basic Coin treasury is allowed to issue and burn. The fixed-supply native gas bank
        // is a different profile. Gas is settled through the ordinary E09 fee ledger.
        let supply: u64 = spec.wallets.iter().map(|w| w.2).sum();
        object(
            r,
            1,
            coin::TREASURY_TYPE,
            0,
            [transaction_uid(0, 1).as_slice(), &supply.to_le_bytes()].concat(),
        )?;
        let mut metadata = transaction_uid(0, 2).to_vec();
        metadata.extend_from_slice(b"\x09\x02TX\x03E09\x00\x00");
        metadata.resize(32 + coin::MAX_METADATA_BYTES, 0);
        object(r, 2, coin::METADATA_TYPE, 0, metadata)?;
        let mut registry = [
            transaction_uid(0, 3),
            transaction_uid(0, 1),
            transaction_uid(0, 2),
        ]
        .concat();
        registry.resize(162, 0);
        object(r, 3, coin::CURRENCY_REGISTRY_TYPE, 0, registry)?;
        ids.extend([1, 2, 3]);
        for &(id, owner, amount) in &spec.wallets {
            object(
                r,
                id,
                coin::TX_COIN_TYPE,
                owner,
                [transaction_uid(0, id).as_slice(), &amount.to_le_bytes()].concat(),
            )?;
            ids.insert(id);
        }
    }
    let kinds: BTreeSet<_> = spec
        .objects
        .iter()
        .map(|o| (o.kind, o.definer.as_ref().unwrap_or(&spec.module)))
        .collect();
    for (local, member) in kinds {
        r.register_genesis_type_definition(members[member], local)?;
    }
    for o in &spec.objects {
        let kind = r
            .declared_object_type(members[o.definer.as_ref().unwrap_or(&spec.module)], o.kind)
            .ok_or("unbound fixture type")?;
        object(
            r,
            o.id,
            kind,
            o.owner,
            o.words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        )?;
        ids.insert(o.id);
    }
    install_application_profile(r, kernel, &types)?;
    Ok(ids)
}

fn state(r: &Runner, ids: &BTreeSet<u64>, spec: &Spec, members: &BTreeMap<String, u64>) -> Value {
    let objects: Vec<_> = ids.iter().filter_map(|id| r.object(*id)).map(|o|
        json!({"id":o.id, "type":o.object_type_id, "version":o.version, "owner":o.owner.to_string(), "bytes":o.data})
    ).collect();
    let gas: Vec<_> = PAYERS
        .iter()
        .map(|(_, id)| {
            let g = r.gas_object(*id).expect("genesis fee account");
            json!({"id":g.id, "owner":g.owner, "balance":g.balance, "version":g.version})
        })
        .collect();
    let snap = r.snapshot();
    #[cfg(not(feature = "diagnostics"))]
    let snap = {
        // Read a detached snapshot outside timing; do not restore the live runner.
        let mut ledger = txplane_chain::chain::ledger::MemoryLedger::default();
        ledger.restore(&snap);
        ledger
    };
    let mut bindings = Vec::new();
    let ordered = if spec.members.is_empty() {
        vec![spec.module.clone()]
    } else {
        spec.members.clone()
    };
    for member in ordered {
        let id = members[&member];
        for slot in &r.contract_manifest(id).unwrap().bound_state_slots {
            #[cfg(feature = "diagnostics")]
            let binding = snap.bound_state_binding_for_experiment(id, slot.bound_state_key);
            #[cfg(not(feature = "diagnostics"))]
            let binding = snap.bound_state_binding(id, slot.bound_state_key);
            bindings.push(if spec.members.is_empty() {
                json!([slot.bound_state_key, binding])
            } else {
                json!([id, slot.bound_state_key, binding])
            });
        }
    }
    json!({"objects":objects,"gas":gas,"bindings":bindings})
}

fn encode_step(
    r: &Runner,
    spec: &Spec,
    step: &Step,
    id: u64,
    members: &BTreeMap<String, u64>,
) -> Result<Vec<u8>> {
    let gas = PAYERS
        .iter()
        .find(|(caller, _)| *caller == step.caller)
        .ok_or("unknown payer")?
        .1;
    let payload = match (&step.arg, &step.program) {
        (Some(arg), None) => arg.to_le_bytes().to_vec(),
        (None, Some(program)) if program.len() <= 64 => {
            let mut bytes = vec![0; 1 + 4 * program.len()];
            encode_vector_u32(program, &mut bytes).map_err(|_| "invalid BCS command vector")?;
            bytes
        }
        _ => return Err("expected scalar or command vector".into()),
    };
    let module = step.module.as_ref().unwrap_or(&spec.module);
    let contract = *members.get(module).ok_or("unknown step module")?;
    let mut tx = TransactionBuilder::new(id, contract)
        .caller(step.caller)
        .resource_limit(spec.limit)
        .gas_payment(gas, 1)
        .expected_gas_version(r.gas_object(gas).ok_or("payer")?.version)
        .arguments(encode_dynamic_entry_arguments(
            module,
            &step.entry,
            &payload,
        ));
    for dependency in r.contract_dependency_ids(contract)? {
        tx = tx.contract_dependency(dependency);
    }
    for (id, access) in &step.inputs {
        let access = match access.as_str() {
            "read" => AccessMode::Read,
            "write" => AccessMode::Write,
            "consume" => AccessMode::WriteDelete,
            _ => return Err("invalid object access".into()),
        };
        let obj = r
            .object(*id)
            .ok_or_else(|| format!("{} missing input {id}", step.name))?;
        tx = tx.object(*id, obj.version, access);
    }
    Ok(tx.encode()?)
}

pub(super) fn run(kernel: &[u8], bpa: &[u8], value: &Value, output: &str) -> Result<()> {
    let spec: Spec = serde_json::from_value(value.clone())?;
    let package = txplane_chain::bpa::read_verified_package(bpa)?;
    let members = txplane_chain::bpa_artifact_ids(&package, 100)?;
    let declared = if spec.members.is_empty() {
        vec![spec.module.clone()]
    } else {
        spec.members.clone()
    };
    if package
        .modules
        .iter()
        .map(|m| m.name.clone())
        .collect::<Vec<_>>()
        != declared
    {
        return Err("package member order differs from specification".into());
    }
    let mut variants = Vec::new();
    for &mode in MODES {
        #[cfg(feature = "diagnostics")]
        let observer = TxPlaneRv32Observer::new();
        #[cfg(feature = "diagnostics")]
        let controller = TxPlaneTestController::new();
        let trace = mode == "trace";
        #[allow(unused_mut)]
        let mut factory = TxPlaneRv32Factory::default().with_quiet_execution()?;
        #[cfg(feature = "diagnostics")]
        if trace {
            controller.enable_functional_evidence();
            factory = factory
                .with_observer(observer.clone())
                .with_test_controller(controller.clone());
        }
        let mut r = TransactionRunner::new(
            factory,
            RunnerConfig {
                max_resource_limit: spec.limit,
                block_height: 11,
                epoch: 22,
                timestamp: 33,
            },
        )?;
        #[cfg(feature = "diagnostics")]
        if trace {
            r.install_foundation_test_support(observer.clone(), controller);
        }
        let mut ids = genesis(&mut r, &spec, kernel, &members)?;
        let tx = TransactionBuilder::deploy(
            1,
            100,
            ArtifactFormat::RiscvElf32Le,
            bpa.to_vec(),
            EntryAbi {
                abi_version: 1,
                entry_id: u32::MAX,
                argument_layout: ArgumentLayout::RawBytes {
                    min_len: 0,
                    max_len: u32::MAX,
                },
                ..Default::default()
            },
        )
        .caller(42)
        .resource_limit(spec.limit)
        .encode()?;
        r.submit_transaction(&tx)?;
        let deployed = r.run_next().ok_or("missing deployment")?;
        if deployed.status != ReceiptStatus::Committed {
            return Err(format!("deploy: {deployed:?}").into());
        }
        let initial = state(&r, &ids, &spec, &members);
        let mut rows = Vec::new();
        let mut clock = [22, 33];
        for (i, step) in spec.steps.iter().enumerate() {
            let id = i as u64 + 2;
            if let Some(next) = step.clock {
                if !spec.trusted_clock {
                    return Err(
                        "clock steps require an explicit trusted-clock specification".into(),
                    );
                }
                r.advance_epoch(next[0], next[1])?;
                clock = next;
            }
            #[cfg(feature = "diagnostics")]
            observer.clear();
            let before = state(&r, &ids, &spec, &members);
            #[cfg(feature = "e06-clock-export")]
            let submitted = Instant::now();
            let tx = encode_step(&r, &spec, step, id, &members)?;
            r.submit_transaction(&tx)?;
            let start = Instant::now();
            #[cfg(feature = "diagnostics")]
            let (rc, counts) = if mode == "count-only" {
                txplane_chain::workload_probe::count_transaction(id, || r.run_next())
            } else {
                (r.run_next(), Value::Null)
            };
            #[cfg(not(feature = "diagnostics"))]
            let (rc, counts) = (r.run_next(), Value::Null);
            let end = Instant::now();
            let elapsed = (end - start).as_nanos() as u64;
            let rc = rc.ok_or("missing receipt")?;
            ids.extend(rc.created_objects.iter().copied());
            #[cfg(feature = "diagnostics")]
            let observation=if trace { observed(&observer) } else { Value::Null };
            #[cfg(not(feature = "diagnostics"))]
            let observation=Value::Null;
            let mut row = json!({"name":step.name,"transaction_bytes":tx,"before":before,"after":state(&r,&ids,&spec,&members),
                "receipt":receipt(&rc),"probe_counts":counts,"observation":observation,
                "elapsed_ns":elapsed});
            #[cfg(feature = "e06-clock-export")]
            {
                row["encode_to_receipt_ns"] = json!((end - submitted).as_nanos() as u64);
            }
            if spec.trusted_clock {
                row["clock"] = json!(clock);
            }
            rows.push(row);
        }
        variants.push(json!({"probe":mode,"observer_attached":trace,"controller_attached":trace,"initial":initial,
            "transactions":rows,"final":state(&r,&ids,&spec,&members),"deployment":{"receipt":receipt(&deployed),"bpa_sha256":sha(bpa),"kernel_sha256":sha(kernel),"members":members}}));
    }
    let record = json!({"schema_version":1,"case_id":spec.case_id,"run_kind":"production-real","fixture_kind":"production-deploy",
        "terminal_status":"recorded","variants":variants,"configuration":configuration(),"seed":env::var("TXPLANE_SEED")?.parse::<i64>()?,
        "iteration":env::var("TXPLANE_ITERATION")?.parse::<i64>()?});
    serde_json::to_writer(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)?,
        &record,
    )?;
    Ok(())
}
