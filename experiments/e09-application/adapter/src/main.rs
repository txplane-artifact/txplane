//! Application observations; independent Python oracle owns expected outcomes.
mod coin;
mod service;
mod probes;
use probes::Probes;
use serde_json::{Value, json};
use std::{collections::BTreeSet, env, fs, io::Write, time::Instant};
use txplane_chain::{
    RunnerConfig, TransactionRunner, TxPlaneRv32Factory,
    abi::{
        AccessMode, ArgumentLayout, ArtifactFormat, EntryAbi, FeeTerms, LedgerObject,
        ObjectTransferPolicy, ObjectType, OwnerIdentity, OwnerKind,
    },
    chain::ledger::GasObject,
    sdk::{TransactionBuilder, encode_dynamic_entry_arguments},
};
use txplane_experiment_driver::{Result, TYPE, install_profile, native_state, receipt, sha};
const LIMIT: u64 = 5_000_000;
type Runner = TransactionRunner<TxPlaneRv32Factory>;
fn state(r: &Runner) -> Value {
    let ids = if r.object(102).is_some() {
        BTreeSet::from([101, 102, 103])
    } else {
        BTreeSet::from([101])
    };
    let a = native_state(r, &ids, 90);
    let b = native_state(r, &ids, 89);
    json!({"objects":a["objects"],"bindings":a["bindings"],"gas":[a["gas"],b["gas"]]})
}
fn run_variant(kernel: &[u8], bpa: &[u8], spec: &Value, mode: &str, timed: bool) -> Result<Value> {
    if timed && mode != "off" {
        return Err("only the unobserved runner is timed".into());
    }
    let counter = spec["case_id"] == "E09-COUNTER";

    let tracing = mode == "trace";
    let origin = Instant::now();
    let (mut r, probes) = Probes::runner(
        RunnerConfig {
            max_resource_limit: LIMIT,
            block_height: 11,
            epoch: 22,
            timestamp: 33,
        },
        tracing,
        false,
    )?;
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
    let business_type = r.register_genesis_type_definition(100, TYPE)?;
    r.register_fee_terms(FeeTerms {
        id: 1,
        gas_price: 1,
        fee_asset: 1,
    })?;
    for (id, owner) in [(90, 42), (89, 43)] {
        r.put_gas_object(GasObject {
            id,
            version: 0,
            owner,
            balance: 1_000_000_000,
            object_type_id: TYPE,
        })?;
    }
    let mut data = if counter { 42u64 } else { 1200u64 }.to_le_bytes().to_vec();
    data.extend(if counter { 0u64 } else { 7u64 }.to_le_bytes());
    r.put_genesis_object(LedgerObject {
        id: 101,
        version: 0,
        owner: OwnerIdentity::Account(42),
        object_type_id: business_type,
        data,
    })?;
    if counter && spec["authorization_inputs"] == true {
        for (id, owner, version) in [
            (102, OwnerIdentity::Contract(200), 0),
            (103, OwnerIdentity::Account(43), 1),
        ] {
            r.put_genesis_object(LedgerObject {
                id,
                version,
                owner,
                object_type_id: business_type,
                data: [43u64.to_le_bytes(), 123u64.to_le_bytes()].concat(),
            })?;
        }
    }
    install_profile(&mut r, &kernel, &[])?;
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
    let deployed = r.run_next().ok_or("deployment missing")?;
    if deployed.status != txplane_chain::abi::ReceiptStatus::Committed {
        return Err(format!("deploy: {deployed:?}").into());
    }
    let setup_ns = origin.elapsed().as_nanos() as u64;
    let initial = state(&r);
    let mut steady_start = 0u64;
    let mut steady_end = 0u64;
    let steps = spec["steps"].as_array().ok_or("steps")?;
    let measured = spec["sampling"]["steady"].as_u64().unwrap_or(8) as usize;
    let warmup = spec["sampling"]["warmup"].as_u64().unwrap_or(0) as usize;
    let success_count = 1 + warmup + measured;
    // The timed runner advances its own continuous ledger. A second,
    // independently initialized diagnostic runner records detailed states.
    // No per-transaction JSON/body capture occurs in this timed loop.
    let selected = if timed {
        &steps[..success_count]
    } else {
        steps.as_slice()
    };
    let mut rows = Vec::with_capacity(selected.len());
    for (i, step) in selected.iter().enumerate() {
        if tracing {
            probes.clear();
        }
        let before = if timed { Value::Null } else { state(&r) };
        let start = origin.elapsed().as_nanos() as u64;
        let caller = step["caller"].as_u64().ok_or("caller")?;
        let gas = if caller == 42 { 90 } else { 89 };
        let payload = if counter {
            let mut p = (step["mode"].as_u64().ok_or("mode")? as u32)
                .to_le_bytes()
                .to_vec();
            p.extend(step["delta"].as_u64().ok_or("delta")?.to_le_bytes());
            p
        } else {
            let mut p = (step["recipient"].as_u64().ok_or("recipient")? as u32)
                .to_le_bytes()
                .to_vec();
            p.extend((step["mode"].as_u64().ok_or("mode")? as u32).to_le_bytes());
            p
        };
        let mut tx = TransactionBuilder::new(2 + i as u64, 100)
            .caller(caller)
            .arguments(encode_dynamic_entry_arguments(
                if counter {
                    "app_counter"
                } else {
                    "app_transfer"
                },
                "run",
                &payload,
            ))
            .resource_limit(step["limit"].as_u64().ok_or("limit")?)
            .gas_payment(gas, 1)
            .expected_gas_version(r.gas_object(gas).ok_or("gas")?.version);
        if !counter {
            let version = step["version"]
                .as_u64()
                .unwrap_or(r.object(101).ok_or("asset")?.version);
            tx = tx.object(101, version, AccessMode::WriteDelete);
        }
        if counter {
            if let Some(id) = step["input_object"].as_u64() {
                let version = step["input_version"]
                    .as_u64()
                    .unwrap_or(r.object(id).ok_or("input object")?.version);
                tx = tx.object(id, version, AccessMode::WriteDelete);
            }
        }
        let tx = tx.encode()?;
        r.submit_transaction(&tx)?;
        let service_start = origin.elapsed().as_nanos() as u64;
        let (rc, counts) = probes::run_next(&mut r, mode, 2 + i as u64)?;
        let end = origin.elapsed().as_nanos() as u64;
        if i == 1 + warmup {
            steady_start = start;
        }
        if i == warmup + measured {
            steady_end = end;
        }
        rows.push((
            step["name"].as_str().ok_or("step name")?,
            before,
            if timed { Value::Null } else { state(&r) },
            tx,
            rc,
            probes.observation(),
            start,
            service_start,
            end,
            counts,
        ));
    }
    let sequence_end = origin.elapsed().as_nanos() as u64;
    let rows=rows.into_iter().map(|(name,before,after,tx,rc,observation,start,service_start,end,counts)|
            json!({"name":name,"before":before,"after":after,"transaction_bytes":tx,
                "receipt":receipt(&rc),"observation":observation,"start_ns":start,"service_start_ns":service_start,"end_ns":end,
                "probe_counts":counts})).collect::<Vec<_>>();
    Ok(json!({"timed":timed,"per_transaction_body_capture":!timed,
            "json_assembly_after_sequence_ns":sequence_end,"probe":mode,"observer_attached":tracing,"controller_attached":tracing,
            "initial":initial,"final":state(&r),"transactions":rows,"setup_ns":setup_ns,
            "steady_start_ns":steady_start,"steady_end_ns":steady_end,"total_ns":sequence_end,
            "deployment":{"receipt":receipt(&deployed),"transaction_bytes":tx,"kernel_sha256":sha(&kernel),"bpa_sha256":sha(&bpa),"suite":7,"input_type_binding":{"defining_contract":100,"local_type":TYPE,"deployed_type":business_type}}}))
}

#[derive(Clone, Copy)]
struct Sequences {
    timing: bool,
    diagnostics: bool,
}

impl Sequences {
    fn collect(self, mut run: impl FnMut(&str, bool) -> Result<Value>) -> Result<Value> {
        let mut output = json!({});
        if self.timing {
            output["timed_sequence"] = run("off", true)?;
        }
        if self.diagnostics {
            let mut variants = Vec::new();
            for mode in ["off", "count-only", "trace"] {
                variants.push(run(mode, false)?);
            }
            output["variants"] = json!(variants);
        }
        Ok(output)
    }
}

fn main() -> Result<()> {
    #[cfg(feature = "e06-clock-export")]
    return txplane_chain::e06_clocks::with_capture(run);
    #[cfg(not(feature = "e06-clock-export"))]
    run()
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    // Explicit roles select the continuous-ledger protocol. The service timing
    // command keeps its original positional and training interfaces.
    if !matches!(args.first().map(String::as_str), Some("--timing" | "--diagnostics")) {
        let split_merge = args.len() == 4 && !args[0].starts_with("--")
            && serde_json::from_slice::<Value>(&fs::read(&args[2])?)?["case_id"]
                == "E09-COIN-SPLIT-MERGE";
        if !split_merge {
            return service::run(&args);
        }
    }
    let compiled = cfg!(feature = "diagnostics");
    let (sequences, paths) = match args.as_slice() {
        [role, paths @ ..] if role == "--timing" && !compiled && paths.len() == 4 =>
            (Sequences { timing: true, diagnostics: false }, paths),
        [role, paths @ ..] if role == "--diagnostics" && compiled && paths.len() == 4 =>
            (Sequences { timing: false, diagnostics: true }, paths),
        paths if compiled && paths.len() == 4 =>
            (Sequences { timing: true, diagnostics: true }, paths),
        _ => return Err("usage: txplane-e09 [--timing | --diagnostics] <kernel> <bpa> <spec.json> <output>; role must match compiled features".into()),
    };
    let kernel = fs::read(&paths[0])?;
    let bpa = fs::read(&paths[1])?;
    let spec: Value = serde_json::from_slice(&fs::read(&paths[2])?)?;
    let case = match spec.get("case_id") {
        Some(id) => id.as_str().ok_or("invalid case_id")?,
        None if spec["workload"] == "W-APP-TRANSFER-v1" => "E09-TRANSFER",
        None => return Err("missing case_id".into()),
    };
    let mut value = match case {
        "E09-COIN-SPLIT-MERGE" => coin::execute(&kernel, &bpa, &spec, sequences)?,
        "E09-TRANSFER" | "E09-COUNTER" => {
            let mut row =
                sequences.collect(|mode, timed| run_variant(&kernel, &bpa, &spec, mode, timed))?;
            row["business_semantics"] = json!("specified");
            row
        }
        _ => return Err("unknown E09 application".into()),
    };
    for (key, field) in [
        ("schema_version", json!(1)),
        ("case_id", json!(case)),
        ("run_kind", json!("production-real")),
        ("fixture_kind", json!("production-deploy")),
        ("terminal_status", json!("recorded")),
        ("seed", json!(env::var("TXPLANE_SEED")?.parse::<i64>()?)),
        (
            "iteration",
            json!(env::var("TXPLANE_ITERATION")?.parse::<i64>()?),
        ),
    ] {
        value[key] = field;
    }
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&paths[3])?;
    serde_json::to_writer(&mut out, &value)?;
    out.flush()?;
    Ok(())
}
