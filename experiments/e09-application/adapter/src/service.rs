//! Application observations; independent Python oracle owns expected outcomes.
#[path = "scenarios.rs"]
mod scenarios;
use serde_json::{json, Value};
use std::{collections::BTreeSet, env, fs, io::Write, time::Instant};
use txplane_chain::{RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{AccessMode, ArgumentLayout, ArtifactFormat, EntryAbi, FeeTerms, LedgerObject,
          ObjectTransferPolicy, ObjectType, OwnerIdentity, OwnerKind},
    chain::ledger::GasObject, sdk::{TransactionBuilder, encode_dynamic_entry_arguments}};
#[cfg(feature = "diagnostics")]
use txplane_chain::vm::{TxPlaneRv32Observer, TxPlaneTestController};
#[cfg(feature = "diagnostics")]
use txplane_experiment_driver::observed;
use txplane_experiment_driver::{install_profile, native_state, receipt, sha, Result, TYPE};
const LIMIT: u64 = 5_000_000;
type Runner = TransactionRunner<TxPlaneRv32Factory>;
#[cfg(feature = "diagnostics")]
const MODES: &[&str] = &["off", "count-only", "trace"];
#[cfg(not(feature = "diagnostics"))]
const MODES: &[&str] = &["off"];

fn configuration() -> Value {
    let backend = TxPlaneRv32Factory::default().memory_backend_kind().to_string();
    json!({"schema":"txplane.e09.service-timing.v1", "memory_backend":backend,
        "diagnostics_compiled":cfg!(feature="diagnostics"),
        "window":"TransactionRunner::run_next", "progress_logging":false,
        "backend_reporting":env::var("TXPLANE_REPORT_MEMORY_BACKEND").ok(),
        "formal_loop":if backend == "host-mmu" {"host-bounded-segment"} else {"reference-with-step-quiet"},
        "backend_only":cfg!(feature="host-mmu-only") ^ cfg!(feature="software-mmu-only")})
}
fn state(r: &Runner) -> Value {
    let ids = if r.object(102).is_some() { BTreeSet::from([101,102,103]) } else { BTreeSet::from([101]) };
    let a = native_state(r, &ids, 90);
    let b = native_state(r, &ids, 89);
    json!({"objects":a["objects"],"bindings":a["bindings"],"gas":[a["gas"],b["gas"]]})
}
pub(super) fn run(a: &[String]) -> Result<()> {
    if a == ["--capabilities"] {
        println!("{}", configuration());
        return Ok(());
    }
    // Keep the original training panel in the same production executable.
    if a.first().is_some_and(|s| matches!(s.as_str(), "--t6-sequence" | "--workload-sequence")) {
        return txplane_chain::workloads::run_sequence(&a[0], &a[1..]);
    }
    if a.len()!=4 { return Err("usage: txplane-e09 <kernel> <bpa> <spec.json> <output>".into()); }
    #[cfg(not(feature = "diagnostics"))]
    if env::var("TXPLANE_REPORT_MEMORY_BACKEND").as_deref() != Ok("0") {
        return Err("production timing requires TXPLANE_REPORT_MEMORY_BACKEND=0; use e09_timing.py".into());
    }
    let kernel=fs::read(&a[0])?; let bpa=fs::read(&a[1])?;
    let spec: Value=serde_json::from_slice(&fs::read(&a[2])?)?;
    if spec.get("module").is_some() {
        return scenarios::run(&kernel, &bpa, &spec, &a[3]);
    }
    let counter=spec["case_id"] == "E09-COUNTER";
    let mut variants=Vec::new();
    for &mode in MODES {
        let tracing = mode == "trace";
        let origin=Instant::now();
        #[cfg(feature = "diagnostics")]
        let o=TxPlaneRv32Observer::new();
        #[cfg(feature = "diagnostics")]
        let c=TxPlaneTestController::new();
        #[allow(unused_mut)]
        let mut f=TxPlaneRv32Factory::default().with_quiet_execution()?;
        #[cfg(feature = "diagnostics")]
        if tracing { c.enable_functional_evidence(); f=f.with_observer(o.clone()).with_test_controller(c.clone()); }
        let mut r=Runner::new(f,RunnerConfig{max_resource_limit:LIMIT,block_height:11,epoch:22,timestamp:33})?;
        #[cfg(feature = "diagnostics")]
        if tracing { r.install_foundation_test_support(o.clone(),c); }
        r.register_object_type(ObjectType{id:TYPE,layout_ref:1,max_logical_length:8192,
            transfer_policy:ObjectTransferPolicy{transferable:true,allowed_recipient_kinds:vec![OwnerKind::Account,OwnerKind::Contract,OwnerKind::Address],..Default::default()}})?;
        r.register_fee_terms(FeeTerms{id:1,gas_price:1,fee_asset:1})?;
        for (id,owner) in [(90,42),(89,43)] { r.put_gas_object(GasObject{id,version:0,owner,balance:1_000_000_000,object_type_id:TYPE})?; }
        // Genesis objects use the same defining-code identity as deployed manifests.
        let asset_type = r.register_genesis_type_definition(100, TYPE)?;
        let mut data=if counter {42u64} else {1200u64}.to_le_bytes().to_vec();
        data.extend(if counter {0u64} else {7u64}.to_le_bytes());
        r.put_genesis_object(LedgerObject{id:101,version:0,owner:OwnerIdentity::Account(42),object_type_id:asset_type,data})?;
        if counter && spec["authorization_inputs"] == true {
            for (id,owner,version) in [(102,OwnerIdentity::Contract(200),0),(103,OwnerIdentity::Account(43),1)] {
                r.put_genesis_object(LedgerObject{id,version,owner,object_type_id:asset_type,
                    data:[43u64.to_le_bytes(),123u64.to_le_bytes()].concat()})?;
            }
        }
        install_profile(&mut r,&kernel,&[])?;
        let tx=TransactionBuilder::deploy(1,100,ArtifactFormat::RiscvElf32Le,bpa.clone(),EntryAbi{abi_version:1,
            argument_layout:ArgumentLayout::RawBytes{min_len:0,max_len:u32::MAX},entry_id:u32::MAX,..Default::default()})
            .caller(42).resource_limit(LIMIT).encode()?;
        r.submit_transaction(&tx)?; let deployed=r.run_next().ok_or("deployment missing")?;
        if deployed.status!=txplane_chain::abi::ReceiptStatus::Committed {return Err(format!("deploy: {deployed:?}").into());}
        let setup_ns=origin.elapsed().as_nanos() as u64;
        let initial=state(&r); let mut rows=Vec::new();
        let mut steady_start=0u64; let mut steady_end=0u64;
        for (i,step) in spec["steps"].as_array().ok_or("steps")?.iter().enumerate() {
            #[cfg(feature = "diagnostics")]
            o.clear();
            let before=state(&r);
            let caller=step["caller"].as_u64().ok_or("caller")?;
            let gas=if caller==42 {90} else {89};
            let payload = if counter {
                let mut p=(step["mode"].as_u64().ok_or("mode")? as u32).to_le_bytes().to_vec();
                p.extend(step["delta"].as_u64().ok_or("delta")?.to_le_bytes()); p
            } else {
                let mut p=(step["recipient"].as_u64().ok_or("recipient")? as u32).to_le_bytes().to_vec();
                p.extend((step["mode"].as_u64().ok_or("mode")? as u32).to_le_bytes()); p
            };
            let mut tx=TransactionBuilder::new(2+i as u64,100).caller(caller)
                .arguments(encode_dynamic_entry_arguments(if counter {"app_counter"} else {"app_transfer"},"run",&payload))
                .resource_limit(step["limit"].as_u64().ok_or("limit")?).gas_payment(gas,1)
                .expected_gas_version(r.gas_object(gas).ok_or("gas")?.version);
            if !counter {
                let version=step["version"].as_u64().unwrap_or(r.object(101).ok_or("asset")?.version);
                tx=tx.object(101,version,AccessMode::WriteDelete);
            }
            if counter {
                if let Some(id)=step["input_object"].as_u64() {
                    let version=step["input_version"].as_u64().unwrap_or(r.object(id).ok_or("input object")?.version);
                    tx=tx.object(id,version,AccessMode::WriteDelete);
                }
            }
            let tx=tx.encode()?;
            r.submit_transaction(&tx)?;
            let start=origin.elapsed().as_nanos() as u64;
            #[cfg(feature = "diagnostics")]
            let (rc, counts) = if mode == "count-only" {
                txplane_chain::workload_probe::count_transaction(2+i as u64, || r.run_next())
            } else { (r.run_next(), Value::Null) };
            #[cfg(not(feature = "diagnostics"))]
            let (rc, counts) = (r.run_next(), Value::Null);
            let end=origin.elapsed().as_nanos() as u64;
            let rc=rc.ok_or("receipt missing")?;
            if i==1 {steady_start=start;}
            if i==8 {steady_end=end;}
            #[cfg(feature = "diagnostics")]
            let observation=if tracing {observed(&o)} else {Value::Null};
            #[cfg(not(feature = "diagnostics"))]
            let observation=Value::Null;
            rows.push(json!({"name":step["name"],"before":before,"after":state(&r),
                "transaction_bytes":tx,"receipt":receipt(&rc),"observation":observation,
                "start_ns":start,"end_ns":end,"elapsed_ns":end-start,"probe_counts":counts}));
        }
        variants.push(json!({"probe":mode,"observer_attached":tracing,"controller_attached":tracing,
            "initial":initial,"final":state(&r),"transactions":rows,"setup_ns":setup_ns,
            "steady_start_ns":steady_start,"steady_end_ns":steady_end,"total_ns":origin.elapsed().as_nanos() as u64,
            "deployment":{"receipt":receipt(&deployed),"transaction_bytes":tx,"kernel_sha256":sha(&kernel),"bpa_sha256":sha(&bpa),"suite":7}}));
    }
    let value=json!({"schema_version":1,"case_id":if counter {"E09-COUNTER"} else {"E09-TRANSFER"},"run_kind":"production-real","fixture_kind":"production-deploy",
        "business_semantics":"specified","terminal_status":"recorded","variants":variants,
        "configuration":configuration(),
        "seed":env::var("TXPLANE_SEED")?.parse::<i64>()?,"iteration":env::var("TXPLANE_ITERATION")?.parse::<i64>()?});
    let mut out=fs::OpenOptions::new().write(true).create_new(true).open(&a[3])?;
    out.write_all(serde_json::to_string_pretty(&value)?.as_bytes())?; Ok(())
}
