//! Production execution and detached observations. No expected state or PASS is generated here.
use serde_json::{Value, json};
use std::{collections::BTreeSet, env, fs, path::Path};
use txplane_chain::{
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        AccessMode, ArgumentLayout, ArtifactFormat, EntryAbi, FeeTerms, LedgerObject,
        ObjectTransferPolicy, ObjectType, OwnerIdentity, OwnerKind,
    },
    chain::ledger::GasObject,
    sdk::{TransactionBuilder, encode_dynamic_entry_arguments},
    vm::{TxPlaneFaultPoint, TxPlaneRv32Observer, TxPlaneTestController},
};
use txplane_experiment_driver::{
    install_profile, native_state, observed, receipt, sha, watch, watch_effect_checkpoints,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Runner = TransactionRunner<TxPlaneRv32Factory>;
const LIMIT: u64 = 8_000_000;
const TYPE: u32 = 61447;
fn setup(
    kernel: &[u8],
    symbols: &str,
    bpa: &[u8],
    length: usize,
    object_layout: bool,
    policies: &[Vec<u8>],
) -> Result<(Runner, TxPlaneRv32Observer, TxPlaneTestController, Value)> {
    let o = TxPlaneRv32Observer::new();
    let c = TxPlaneTestController::new();
    c.enable_functional_evidence();
    let watched = watch(kernel, symbols, &c)?;
    let checkpoints = watch_effect_checkpoints(symbols, &c)?;
    let factory = TxPlaneRv32Factory::default()
        .with_observer(o.clone())
        .with_test_controller(c.clone());
    let mut r = Runner::new(
        factory,
        RunnerConfig {
            max_resource_limit: LIMIT,
            block_height: 11,
            epoch: 22,
            timestamp: 33,
        },
    )?;
    r.install_foundation_test_support(o.clone(), c.clone());
    r.register_object_type(ObjectType {
        id: TYPE,
        layout_ref: 1,
        max_logical_length: 8192,
        transfer_policy: ObjectTransferPolicy {
            transferable: true,
            allowed_recipient_kinds: vec![
                OwnerKind::Account,
                OwnerKind::Contract,
                OwnerKind::Address,
            ],
            ..Default::default()
        },
    })?;
    r.register_fee_terms(FeeTerms {
        id: 1,
        gas_price: 1,
        fee_asset: 1,
    })?;
    r.put_gas_object(GasObject {
        id: 90,
        version: 0,
        owner: 42,
        balance: 1_000_000_000,
        object_type_id: TYPE,
    })?;
    let _ = install_profile(&mut r, kernel, policies)?;
    let package = txplane_chain::bpa::read_verified_package(bpa)?;
    let artifacts = txplane_chain::bpa_artifact_ids(&package, 100)?;
    let types = r.register_genesis_package_types(&package, &artifacts)?;
    let mut data = vec![0; length];
    *data.first_mut().ok_or("zero object")? = 7;
    r.put_genesis_object(LedgerObject {
        id: 101,
        version: 0,
        owner: OwnerIdentity::Account(42),
        object_type_id: types[&TYPE],
        data,
    })?;
    let tx = TransactionBuilder::deploy(
        1,
        100,
        ArtifactFormat::RiscvElf32Le,
        bpa.to_vec(),
        EntryAbi {
            abi_version: 1,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 0,
                max_len: u32::MAX,
            },
            entry_id: u32::MAX,
            ..Default::default()
        },
    )
    .caller(42)
    .resource_limit(LIMIT)
    .encode()?;
    r.submit_transaction(&tx)?;
    let deployed = r.run_next().ok_or("no deploy result")?;
    if deployed.status != txplane_chain::abi::ReceiptStatus::Committed {
        return Err(format!("deploy rejected: {deployed:?}").into());
    }
    let deployed_type = r
        .declared_object_type(100, TYPE)
        .ok_or("missing root object type")?;
    if types.get(&TYPE) != Some(&deployed_type) {
        return Err("genesis input type differs from its deployed root definition".into());
    }
    let mut proof = json!({"transaction":tx,"receipt":receipt(&deployed),"kernel_sha256":sha(kernel),"bpa_sha256":sha(bpa),"suite_id":7,
        "input_type_binding":{"defining_contract":100,"local_type_id":TYPE,"deployed_type_id":deployed_type},
        "policy_elf_sha256":policies.iter().map(|p|sha(p)).collect::<Vec<_>>(),
        "manifest":format!("{:?}",r.contract_manifest(100).unwrap()),"watches":watched,"checkpoints":checkpoints});
    if !object_layout {
        return Err("E01 uses one sender-provided object layout".into());
    }
    proof["genesis_layout"] = json!({"source":"sender_provided", "owner":"account:42",
        "version":0,"initialization_transactions":0});
    proof["type_identity_scheme"] = json!("code-local-v1");
    proof["registered_types"] = json!(types);
    Ok((r, o, c, proof))
}

fn execute(
    r: &mut Runner,
    o: &TxPlaneRv32Observer,
    entry: &str,
    op: u32,
    mutation: &str,
    limit: u64,
    id: u64,
) -> Result<Value> {
    o.clear();
    let mut ids = BTreeSet::from([101]);
    if mutation != "none" {
        return Err("E01 does not mutate root authority".into());
    }
    let gas_id = 90;
    let before = native_state(r, &ids, gas_id);
    let mut builder = TransactionBuilder::new(id, 100)
        .caller(42)
        .arguments(encode_dynamic_entry_arguments(
            "exp_root",
            entry,
            &op.to_le_bytes(),
        ))
        .resource_limit(limit)
        .gas_payment(gas_id, 1)
        .expected_gas_version(r.gas_object(gas_id).unwrap().version);
    builder = builder.object(
        101,
        r.object(101).ok_or("missing input")?.version,
        AccessMode::Write,
    );
    for dependency in &r.contract_manifest(100).unwrap().dependencies {
        builder = builder.contract_dependency(*dependency);
    }
    let bytes = builder.encode()?;
    r.submit_transaction(&bytes)?;
    let value = r.run_next().ok_or("no execution result")?;
    ids.extend(value.created_objects.iter());
    Ok(
        json!({"input":bytes,"input_sha256":sha(&bytes),"op":op,"entry":entry,"limit":limit,"before":before,"after":native_state(r,&ids,gas_id),"receipt":receipt(&value),"observations":observed(o)}),
    )
}
fn fault(name: &str) -> Result<Option<TxPlaneFaultPoint>> {
    Ok(match name {
        "none" => None,
        "illegal" => Some(TxPlaneFaultPoint::UserInstructionCorrupted),
        "logical-resource" => Some(TxPlaneFaultPoint::MemoryServiceExhausted),
        "kernel" => Some(TxPlaneFaultPoint::KernelContextMalformed),
        "host" => Some(TxPlaneFaultPoint::MemoryBeforePublish),
        "host-resource" => Some(TxPlaneFaultPoint::HostResponseAllocation),
        _ => return Err("unknown injection".into()),
    })
}

fn main() -> Result<()> {
    let a: Vec<_> = env::args().skip(1).collect();
    if a.len() != 4 {
        return Err("driver <artifacts> <plan.json> <case> <new-result.json>".into());
    }
    let art = Path::new(&a[0]);
    let kernel = fs::read(art.join("kernel.elf"))?;
    if !kernel
        .windows(b"TXPLANE_ABI_SUITE_7".len())
        .any(|v| v == b"TXPLANE_ABI_SUITE_7")
    {
        return Err("wrong Suite".into());
    }
    let bpa = fs::read(art.join("workload.bpa"))?;
    let symbols = fs::read_to_string(art.join("kernel-symbols.txt"))?;
    let policies: Vec<Vec<u8>> = vec![];
    let plan: Value = serde_json::from_slice(&fs::read(&a[1])?)?;
    let variants: Vec<_> = plan["variants"]
        .as_array()
        .ok_or("missing inventory")?
        .iter()
        .filter(|v| v["case"] == a[2])
        .collect();
    if variants.is_empty() {
        return Err("empty case".into());
    }
    let mut runs = vec![];
    for v in variants {
        let entry = v["entry"].as_str().ok_or("entry")?;
        let op = v["op"].as_u64().ok_or("op")? as u32;
        let length = v["length"].as_u64().ok_or("length")? as usize;
        let (mut r, o, c, deployment) = setup(
            &kernel,
            &symbols,
            &bpa,
            length,
            v["layout"] == "object",
            &policies,
        )?;
        let mutation = v["mutation"].as_str().ok_or("mutation")?;
        if mutation != "none" {
            return Err("E01 has no adapter mutations".into());
        }
        let f = fault(v["fault"].as_str().ok_or("fault")?)?;
        let mut limit = LIMIT;
        let mut calibration = Value::Null;
        if v["budget"] == "hcall-oog" {
            let (mut cr, co, _, _) = setup(&kernel, &symbols, &bpa, length, true, &policies)?;
            calibration = execute(&mut cr, &co, "write", 0, "none", LIMIT, 10)?;
            let e = calibration["observations"]["vm"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["kind"] == "HcallCharge" && e["call"] == 0x82000001u32)
                .ok_or("missing charge boundary")?;
            let cost = 256
                + (e["a0"].as_u64().ok_or("length")? + 3) / 4
                + (e["a1"].as_u64().ok_or("capacity")? + 3) / 4;
            limit = LIMIT - e["gas_left"].as_u64().ok_or("gas")? + cost - 1;
        }
        if let Some(f) = f {
            c.arm_fault_for_owner(f, 1);
        }
        let execution = execute(&mut r, &o, entry, op, mutation, limit, 10)?;
        let hits = f.map(|p| c.fault_hits(p));
        let after = r.snapshot();
        let follow = execute(&mut r, &o, "write", 0, "none", LIMIT, 11)?;
        let (mut fresh, fo, _, _) = setup(&kernel, &symbols, &bpa, length, true, &policies)?;
        fresh.restore(&after)?;
        let cold = execute(&mut fresh, &fo, "write", 0, "none", LIMIT, 11)?;
        runs.push(json!({"variant":v,"deployment":deployment,"injection":null,
            "fault_hits":hits,"execution":execution,"followup":follow,"cold":cold,"calibration":calibration}));
        eprintln!("recorded {}", v["id"]);
    }
    let output = json!({"schema_version":1,"contract":"design-20260921","case_id":a[2],"suite_id":7,
        "seed":env::var("TXPLANE_SEED")?.parse::<u32>()?,"iteration":env::var("TXPLANE_ITERATION")?.parse::<i32>()?,
        "run_kind":"production-real","fixture_kind":"production-deploy","terminal_status":"recorded",
        "kernel_sha256":sha(&kernel),"bpa_sha256":sha(&bpa),"plan_sha256":sha(&fs::read(&a[1])?),"runs":runs});
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&a[3])?;
    serde_json::to_writer(file, &output)?;
    Ok(())
}
