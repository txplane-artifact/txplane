//! Production backends, one guest image, and a detached full-body oracle.
use serde::Deserialize;
use serde_json::{json, Value};
use std::{env, fs, io::Write, time::Instant};
use txplane_chain::{RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{AccessMode, ArgumentLayout, ArtifactFormat, EntryAbi, FeeTerms, LedgerObject,
        ObjectType, ObjectTransferPolicy, OwnerIdentity, OwnerKind, ReceiptStatus, TraceLevel},
    chain::ledger::{GasObject, MemoryLedger}, sdk::{TransactionBuilder, encode_dynamic_entry_arguments}};
use txplane_abi::suite::stable_v1::execution_profile::{ObjectTypeRuntimeEntryV1, OBJECT_DELETE_OWNER};
use txplane_experiment_driver::{Result, TYPE, contract_closure, install_profile_with_trace_and_types,
    receipt, sha};
const LIMIT: u64 = 1_000_000_000;
type Runner = TransactionRunner<TxPlaneRv32Factory>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    case_id: String, memory_ops: u32, active_pages: u32, mapped_pages: u32,
    calls: u32, seed: u32, warmup: u32, measured: u32,
}
fn configuration() -> Value {
    let backend = TxPlaneRv32Factory::default().memory_backend_kind().to_string();
    json!({"schema":"txplane.e08.crossover-driver.v1", "window":"TransactionRunner::run_next",
        "backend":backend,
        "formal_loop":if backend=="host-mmu" {"host-bounded-segment"} else {"reference-with-step-quiet"},
        "backend_only":cfg!(feature="host-mmu-only") ^ cfg!(feature="software-mmu-only"),
        "diagnostics_compiled":false, "workload":"w-backend-crossover-v1"})
}
// Independent closed-form count for every word. The guest uses a sequential loop.
// This full-body comparison runs only after the service clock stops.
fn expected(req: &Request, transactions: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(req.mapped_pages as usize * 4096);
    let pages = req.active_pages;
    let inverse = (0..pages).find(|n| (17*n)%pages == 1%pages).unwrap();
    let iterations = req.memory_ops / 2;
    for page in 0..req.mapped_pages {
        let residue = (page.wrapping_sub(req.seed).wrapping_mul(inverse)) & (pages-1);
        for word in 0..1024 {
            let first = word*pages + residue;
            let visits = if page < pages && first < iterations {
                1 + (iterations-1-first)/(pages*1024)
            } else { 0 };
            let initial = (page*1024+word+1).wrapping_mul(0x9e3779b9) ^ req.seed;
            out.extend(initial.wrapping_add(visits*transactions).to_le_bytes());
        }
    }
    out
}
fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args == ["--capabilities"] { println!("{}", configuration()); return Ok(()); }
    if args.len()!=4 { return Err("usage: driver kernel.elf workload.bpa request.json result.json".into()); }
    if env::var("TXPLANE_REPORT_MEMORY_BACKEND").as_deref()!=Ok("0") {
        return Err("set TXPLANE_REPORT_MEMORY_BACKEND=0".into());
    }
    let req: Request = serde_json::from_slice(&fs::read(&args[2])?)?;
    if req.memory_ops == 0 || req.memory_ops%2!=0 || req.memory_ops>10_000_000
        || !req.active_pages.is_power_of_two() || req.active_pages>req.mapped_pages
        || req.mapped_pages>256 || !(1..=32).contains(&req.calls)
        || req.memory_ops/2<req.calls || !(1..=10).contains(&req.measured) || req.warmup>10 {
        return Err("invalid crossover request".into());
    }
    let kernel = fs::read(&args[0])?; let bpa = fs::read(&args[1])?;
    let capacity = req.mapped_pages * 4096;
    let setup = Instant::now();
    let factory = TxPlaneRv32Factory::default().with_quiet_execution()?;
    let mut runner = Runner::new(factory, RunnerConfig {
        max_resource_limit: LIMIT, block_height: 11, epoch: 22, timestamp: 33 })?;
    runner.register_object_type(ObjectType { id: TYPE, layout_ref: 1, max_logical_length: capacity,
        transfer_policy: ObjectTransferPolicy { transferable: true,
            allowed_recipient_kinds: vec![OwnerKind::Account, OwnerKind::Contract, OwnerKind::Address],
            ..Default::default() } })?;
    runner.register_fee_terms(FeeTerms { id: 1, gas_price: 1, fee_asset: 1 })?;
    runner.put_gas_object(GasObject { id: 90, version: 0, owner: 42,
        balance: 100_000_000_000, object_type_id: TYPE })?;
    install_profile_with_trace_and_types(&mut runner, &kernel, &[], TraceLevel::Effect,
        &[ObjectTypeRuntimeEntryV1 { object_type_id: TYPE, object_layout_ref: 1,
            owner_access_rights: 3, transfer_flags: 0, delete_policy: OBJECT_DELETE_OWNER,
            effect_projection: 0, max_logical_length: capacity, capacity_length: capacity }])?;
    // A 1 MiB body needs room for the EFFECT_STAGE header as well. Clone the
    // fixture's published profile through its public snapshot API; keep every
    // policy/service identical, and change only this experiment's material cap.
    // This one-time fixture work precedes deployment and every service timer.
    let mut ledger = MemoryLedger::default();
    ledger.restore(&runner.snapshot());
    let mut profile = ledger.active_profile()?.clone();
    drop(ledger);
    profile.id = 2;
    profile.max_effect_material_bytes = 1_048_576 + 65_536;
    runner.register_profile(profile)?;
    runner.activate_profile(2)?;
    let deployment = TransactionBuilder::deploy(1, 100, ArtifactFormat::RiscvElf32Le, bpa.clone(),
        EntryAbi { abi_version: 1, argument_layout: ArgumentLayout::RawBytes { min_len: 0, max_len: u32::MAX },
            entry_id: u32::MAX, ..Default::default() }).caller(42).resource_limit(LIMIT).encode()?;
    runner.submit_transaction(&deployment)?;
    let deployed = runner.run_next().ok_or("missing deployment")?;
    if deployed.status != ReceiptStatus::Committed { return Err(format!("deploy: {deployed:?}").into()); }
    let contracts = contract_closure(&runner, 100)?;
    let types: Vec<u32> = contracts.iter().flat_map(|id|
        runner.contract_manifest(*id).unwrap().creatable_object_types.iter().copied()).collect();
    if types.len()!=1 || contracts.len()!=2 { return Err("expected two domains and one defining type".into()); }
    runner.put_genesis_object(LedgerObject { id: 101, version: 0, owner: OwnerIdentity::Account(42),
        object_type_id: types[0], data: expected(&req, 0) })?;
    let setup_ns = setup.elapsed().as_nanos() as u64;
    let mut rows = Vec::new();
    for index in 0..1+req.warmup+req.measured {
        let payload: Vec<u8> = [req.memory_ops/2, req.active_pages, req.calls, req.seed]
            .iter().flat_map(|v| v.to_le_bytes()).collect();
        let mut tx = TransactionBuilder::new(2+index as u64, 100).caller(42)
            .arguments(encode_dynamic_entry_arguments("backend_root", "run", &payload))
            .resource_limit(LIMIT).gas_payment(90, 1)
            .expected_gas_version(runner.gas_object(90).unwrap().version)
            .object(101, runner.object(101).unwrap().version, AccessMode::Write);
        for dependency in runner.contract_dependency_ids(100)? { tx = tx.contract_dependency(dependency); }
        let tx = tx.encode()?; runner.submit_transaction(&tx)?;
        let clock = Instant::now();
        let result = runner.run_next().ok_or("missing transaction")?;
        let service_ns = clock.elapsed().as_nanos() as u64;
        if result.status != ReceiptStatus::Committed { return Err(format!("transaction: {result:?}").into()); }
        let object = runner.object(101).ok_or("missing object")?;
        let expected = expected(&req, index+1);
        if object.data != expected || object.owner != OwnerIdentity::Account(42)
            || object.version != (index+1) as u64 || result.changed_objects != [101]
            || !result.created_objects.is_empty() || !result.deleted_objects.is_empty()
            || !result.events.is_empty() || result.resource_usage.cross_domain_calls != req.calls as u64 {
            return Err(format!("full-body/effect oracle failed at transaction {index}; receipt={result:?}").into());
        }
        let gas = runner.gas_object(90).unwrap();
        rows.push(json!({"role":if index==0 {"cold"} else if index<=req.warmup {"warmup"} else {"measure"},
            "service_ns":service_ns, "receipt":receipt(&result), "transaction_sha256":sha(&tx),
            "object":{"sha256":sha(&object.data),"bytes":object.data.len(),"owner":object.owner.to_string(),
                "version":object.version,"type":object.object_type_id},
            "gas":{"balance":gas.balance,"version":gas.version}, "full_body_checked":true}));
    }
    let output = json!({"schema":"txplane.e08.crossover-raw.v1", "case_id":req.case_id,
        "configuration":configuration(), "kernel_sha256":sha(&kernel), "bpa_sha256":sha(&bpa),
        "setup_ns":setup_ns,"deployment":receipt(&deployed),"transactions":rows});
    fs::OpenOptions::new().write(true).create_new(true).open(&args[3])?
        .write_all(serde_json::to_string_pretty(&output)?.as_bytes())?;
    Ok(())
}
fn main() { if let Err(error)=run() { eprintln!("{error}"); std::process::exit(1); } }
