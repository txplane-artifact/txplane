//! Observer-free control sequence. Both drivers use the same activation,
//! deployment and transaction builder. Each history starts with a fresh Factory.
use super::*;
pub(super) fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 3 || args[0] != "--control-sequence" {
        return Err("expected --control-sequence REQUEST OUTPUT".into());
    }
    let request: Request = serde_json::from_slice(&fs::read(&args[1])?)?;
    request.validate()?;
    let inputs = read_inputs(&request)?;
    let make = |height| {
        let mut config = RunnerConfig::from(request.runner_config);
        config.block_height = height;
        Runner::new(
            TxPlaneRv32Factory::default().with_quiet_execution()?,
            config,
        )
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })
    };
    let mut seed = make(0)?;
    let (input, deployed, _, modules) = seed_ledger(&mut seed, &request, &inputs)?;
    let snapshot = seed.snapshot();
    drop(seed);
    let mut rows = vec![
        json!({"role":"deploy","input_sha256":sha(&input),"receipt":receipt(&deployed),"modules":modules,"bpa_sha256":sha(&inputs.bpa)}),
    ];
    for vector in &request.vectors {
        let mut runner = make(request.runner_config.block_height)?;
        match vector.setup.as_str() {
            "history" | "ledger-snapshot" => runner.restore(&snapshot)?,
            "fresh-deploy" => {
                runner = make(0)?;
                let (i, r, _, _) = seed_ledger(&mut runner, &request, &inputs)?;
                rows.push(json!({"role":"deploy","input_sha256":sha(&i),"receipt":receipt(&r)}));
            }
            _ => {
                return Err(
                    "E06 production control replay requires explicit history or fresh deployment"
                        .into(),
                );
            }
        }
        for step in &vector.recipe.steps {
            if step.fault.is_some()
                || step.cache.is_some()
                || step.resubmit
                || step.terminal_stage_retry
            {
                return Err("intervention requires the original control driver".into());
            }
            let (builder, _, _) = step_builder(&runner, &request, step)?;
            let input = builder.encode()?;
            let mut ids = request
                .genesis
                .objects
                .iter()
                .map(|o| o.id)
                .collect::<BTreeSet<_>>();
            let before = txplane_experiment_driver::native_state_evidence(
                &runner,
                &ids,
                90,
                request.compact_state,
            );
            runner.submit_transaction(&input)?;
            let r = runner.run_next().ok_or("missing submitted receipt")?;
            ids.extend(r.created_objects.iter());
            rows.push(json!({"role":step.role,"input_sha256":sha(&input),"receipt":receipt(&r),
                "instructions":r.resource_usage.native_instructions,
                "before":before,"after":txplane_experiment_driver::native_state_evidence(&runner,&ids,90,request.compact_state)}));
        }
    }
    serde_json::to_writer(fs::File::create_new(&args[2])?, &rows)?;
    Ok(())
}
