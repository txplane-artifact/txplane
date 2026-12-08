//! Capture a normal contract invocation or workload sequence without a workload catalogue.
use std::{error::Error, path::PathBuf};
const USAGE: &str = "txplane-explain --output TRACE.jsonl [--tx ID] [--kernel-symbols ELF] [--detail gates|symbols] -- RUNNER_ARGS...\nRUNNER_ARGS are the ordinary txplane-contract-runner arguments, including --bpa, --module, --function and supported sequence protocols. For analysis use scripts/diagnostics/txplane-breakdown.py TRACE.jsonl.";

fn run() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let (mut output, mut symbols, mut tx, mut detail) = (None, None, None, None);
    loop {
        let Some(key) = args.next() else {
            return Err(USAGE.into());
        };
        if key == "--help" || key == "-h" {
            println!("{USAGE}");
            return Ok(());
        }
        if key == "--" {
            break;
        }
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {key}"))?;
        match key.as_str() {
            "--output" => output = Some(PathBuf::from(value)),
            "--kernel-symbols" => symbols = Some(PathBuf::from(value)),
            "--tx" => tx = Some(value.parse::<u64>()?),
            "--detail" if matches!(value.as_str(), "gates" | "symbols") => detail = Some(value),
            _ => return Err(format!("invalid option {key} {value}\n{USAGE}").into()),
        }
    }
    let output = output.ok_or("missing --output")?;
    let args: Vec<_> = args.collect();
    if args.is_empty() {
        return Err("missing runner arguments after --".into());
    }
    let fine = detail
        .as_deref()
        .map_or(symbols.is_some(), |s| s == "symbols");
    let capture = txplane_chain::transaction_breakdown::Session::start(
        &output,
        tx,
        symbols.as_deref(),
        fine,
    )?;
    let execution = txplane_chain::workloads::run_contract_args(&args);
    let captured = capture.finish();
    execution?;
    eprintln!(
        "Captured {} transactions in {}",
        captured?,
        output.display()
    );
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("txplane-explain: {error}");
        std::process::exit(1);
    }
}
