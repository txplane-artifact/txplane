//! E08 observations only. Independent Python code decides semantic equivalence.
#[allow(dead_code)]
#[path = "../../e01-functional/adapter/src/main.rs"]
mod smoke;

use serde_json::{Value, json};
use std::{env, fs, io::Write, time::Instant};

fn main() -> smoke::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() != 4 { return Err("usage: txplane-e08 <kernel> <bpa> <E08-A|E08-C|E08-D> <output>".into()); }
    let kernel = fs::read(&args[0])?;
    let bpa = fs::read(&args[1])?;
    let mut rows = Vec::<Value>::new();
    match args[2].as_str() {
        "E08-A" => {
            // Each treatment starts from the same prefix, then replays exactly
            // the same transaction bytes and ledger post-state as a fresh engine.
            for (name, objects, domains) in [("warm", false, false),
                ("partial-hit", true, false), ("evicted", true, true)] {
                let (mut r, o, _, deployment) = smoke::build_runner(&kernel, &bpa)?;
                let prefix = smoke::invoke(&mut r, &o, 0, smoke::LIMIT, 2)?;
                let snapshot = r.snapshot();
                let builds_before = r.preparation_build_counts();
                r.evict_prepared_materials(objects, domains)?;
                let start = Instant::now();
                let actual = smoke::invoke(&mut r, &o, 0, smoke::LIMIT, 3)?;
                let elapsed_ns = start.elapsed().as_nanos() as u64;
                let builds_after = r.preparation_build_counts();
                let (mut cold, co, _, _) = smoke::build_runner(&kernel, &bpa)?;
                cold.restore(&snapshot)?;
                let reference = smoke::invoke(&mut cold, &co, 0, smoke::LIMIT, 3)?;
                rows.push(json!({"variant":name,"deployment":deployment,"prefix":prefix,
                    "actual":actual,"reference":reference,"evict_objects":objects,"evict_domains":domains,
                    "builds_before":builds_before,"builds_after":builds_after,
                    "diagnostic_elapsed_ns":elapsed_ns}));
            }
        },
        "E08-C" => {
            let (mut r, o, _, deployment) = smoke::build_runner(&kernel, &bpa)?;
            let historical = r.snapshot();
            let original = smoke::invoke(&mut r, &o, 0, smoke::LIMIT, 2)?;
            r.restore(&historical)?;
            let config = r.kernel_artifact_config().ok_or("missing governance config")?.clone();
            let rejected = r.schedule_kernel_release(None, txplane_chain::chain::ledger::GovernanceCapability { id: config.governance_capability.id + 1 },
                15, config.base_kernel_release).is_err();
            // Exercise insertion before previously planned heights. Reuse the
            // same kernel release: this is history determinism, not new KCALL semantics.
            for height in [20, 22, 15] {
                r.schedule_kernel_release(None, config.governance_capability,
                    height, config.base_kernel_release)?;
            }
            let version = r.kernel_artifact_config().unwrap().version;
            let scheduled = r.snapshot();
            for height in [14, 15, 20, 22] {
                r.restore(&scheduled)?;
                for step in [14, 15, 20, 22].into_iter().filter(|h| *h <= height) {
                    r.set_block_height(step)?;
                }
                let actual = smoke::invoke(&mut r, &o, 0, smoke::LIMIT, 2)?;
                r.restore(&scheduled)?;
                for step in [14, 15, 20, 22].into_iter().filter(|h| *h <= height) {
                    r.set_block_height(step)?;
                }
                let replay = smoke::invoke(&mut r, &o, 0, smoke::LIMIT, 2)?;
                rows.push(json!({"variant":format!("height-{height}"),"height":height,
                    "deployment":deployment,"actual":actual,"reference":replay,
                    "schedule":[20,22,15],"version_before":config.version,"version_after":version,
                    "unauthorized_rejected":rejected}));
            }
            r.restore(&historical)?;
            let replay = smoke::invoke(&mut r, &o, 0, smoke::LIMIT, 2)?;
            rows.push(json!({"variant":"historical","deployment":deployment,
                "actual":original,"reference":replay,"height":11}));
        },
        "E08-D" => {
            for (name, scenario) in [("success",0),("root-panic",1),("worker-panic",2),
                ("access",4),("nx",5),("cross-domain",6),("buffer",7),("instruction-oog",8)] {
                for mode in ["off", "count-only", "trace"] {
                    let observed = mode == "trace";
                    let (mut r, o, _, deployment) = smoke::build_runner_observed(&kernel, &bpa, observed)?;
                    let start = Instant::now();
                    let mut executions=Vec::new();
                    for (scenario,id) in [(scenario,2),(0,3)] {
                        executions.push(if observed {
                            smoke::invoke(&mut r,&o,scenario,smoke::LIMIT,id)?
                        } else {
                            let (result, counts) = if mode == "count-only" {
                                txplane_chain::workload_probe::count_transaction(id, || smoke::transact(&mut r,scenario,smoke::LIMIT,id))
                            } else { (smoke::transact(&mut r,scenario,smoke::LIMIT,id), Value::Null) };
                            let (tx,receipt,before)=result?;
                            json!({"transaction_bytes":tx,"before":before,"after":smoke::state(&r),"receipt":smoke::receipt_json(&receipt),"probe_counts":counts})
                        });
                    }
                    rows.push(json!({"variant":mode,"history":name,
                        "observer_attached":observed,"controller_attached":observed,
                        "deployment":deployment,"execution":executions[0],"recovery":executions[1],
                        "diagnostic_elapsed_ns":start.elapsed().as_nanos() as u64}));
                }
            }
        },
        _ => return Err("unsupported E08 driver case".into()),
    }
    let value = json!({"schema_version":1,"case_id":args[2],"run_kind":"production-real",
        "fixture_kind":"production-deploy","terminal_status":"recorded",
        "seed":env::var("TXPLANE_SEED")?.parse::<i64>()?,
        "iteration":env::var("TXPLANE_ITERATION")?.parse::<i64>()?,"variants":rows});
    fs::OpenOptions::new().write(true).create_new(true).open(&args[3])?
        .write_all(serde_json::to_string_pretty(&value)?.as_bytes())?;
    Ok(())
}
