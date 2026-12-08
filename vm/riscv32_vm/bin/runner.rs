//! Standalone single-member, ordinary-value entry through the formal `CallGate`.
use riscv32_vm::core::{
    BaseVMImpl, ExecutionStrategy, MemoryBackendKind, standalone::bootstrap_standalone_u32,
};

#[derive(Default, Debug)]
struct Options {
    kernel: Option<String>,
    contract: Option<String>,
    abi: Option<String>,
    entry: Option<String>,
    argument: Option<u32>,
    max_steps: Option<u32>,
    gas: Option<u64>,
}

fn parse(args: impl IntoIterator<Item = String>) -> Result<Options, String> {
    let mut options = Options::default();
    for argument in args {
        if argument == "--txplane-gate" {
            continue;
        }
        let (key, value) = argument
            .split_once('=')
            .ok_or_else(|| format!("unsupported option {argument}; use --name=value"))?;
        if value.is_empty() {
            return Err(format!("{key} needs a value"));
        }
        match key {
            "--kernel-image" => options.kernel = Some(value.into()),
            "--contract" if options.contract.is_none() => options.contract = Some(value.into()),
            "--contract-abi" => options.abi = Some(value.into()),
            "--entry" => options.entry = Some(value.into()),
            "--arg-u32" => options.argument = Some(value.parse().map_err(|_| "invalid --arg-u32")?),
            "--max-steps" => {
                options.max_steps = Some(value.parse().map_err(|_| "invalid --max-steps")?);
            }
            "--gas" => options.gas = Some(value.parse().map_err(|_| "invalid --gas")?),
            _ => {
                return Err(format!(
                    "unsupported option {key}; standalone accepts one ELF member, no legacy modes or object imports"
                ));
            }
        }
    }
    if options.kernel.is_none()
        || options.contract.is_none()
        || options.abi.is_none()
        || options.entry.is_none()
        || options.argument.is_none()
    {
        return Err("required: --kernel-image=ELF --contract=ELF --contract-abi=package.abi --entry=NAME --arg-u32=N".into());
    }
    Ok(options)
}

fn run(options: &Options, backend: MemoryBackendKind) -> Result<(), String> {
    let mut vm = BaseVMImpl::try_new_with_memory_backend(
        "TxPlaneRV32".into(),
        env!("CARGO_PKG_VERSION").into(),
        "standalone TxPlane interpreter".into(),
        ExecutionStrategy::ComplianceFocused,
        1usize << 32,
        backend,
    )
    .map_err(|e| e.to_string())?;
    let (report, result) = bootstrap_standalone_u32(
        &mut vm,
        options.kernel.as_deref().unwrap(),
        options.contract.as_deref().unwrap(),
        options.abi.as_deref().unwrap(),
        options.entry.as_deref().unwrap(),
        options.argument.unwrap(),
        options.gas.unwrap_or(1_000_000_000),
    )?;
    let ready = vm.active_memory_backend();
    if let Err(error) = ready {
        vm.reclaim()
            .map_err(|cleanup| format!("{error}; reclaim failed: {cleanup}"))?;
        vm.release_reclaimed_session()?;
        return Err(error);
    }
    println!(
        "TxPlane ready: backend={} ready=1 contracts={} tx_input_bytes={}",
        ready.unwrap(),
        report.verified.len(),
        report.tx_input_bytes
    );
    let status = vm.run_to_exit_status(options.max_steps.unwrap_or(10_000_000));
    println!("TxPlane exit: {status}");
    // Revoke both success and failure sessions before exposing a reusable engine.
    vm.reclaim()?;
    vm.release_reclaimed_session()?;
    if !status.effects_are_committable() {
        return Err(format!(
            "Candidate effects discarded ({})",
            status.class.as_str()
        ));
    }
    println!("TxPlane result: u32={}", result.returned_u32()?);
    println!("TxPlane reclaim: complete");
    Ok(())
}

fn main() {
    if std::env::args().skip(1).any(|a| a == "--help") {
        println!(
            "Usage: runner --kernel-image=ELF --contract=ELF --contract-abi=package.abi --entry=NAME --arg-u32=N [--gas=N] [--max-steps=N]\nSingle public u32 -> u32 entry; no object/call/security bindings. TXPLANE_MEMORY_BACKEND must match this build. No chain state is committed."
        );
        return;
    }
    let backend = MemoryBackendKind::from_environment().unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(2);
    });
    let options = parse(std::env::args().skip(1)).unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(2);
    });
    if let Err(error) = run(&options, backend) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_explicit_entry_and_metadata_and_rejects_retired_inputs() {
        for args in [
            vec![],
            vec!["--pool-chain"],
            vec!["--contract=x", "--contract=y"],
            vec!["--arg-u32=-1"],
        ] {
            assert!(parse(args.into_iter().map(String::from)).is_err());
        }
        let options = parse(
            [
                "--kernel-image=k",
                "--contract=f",
                "--contract-abi=a",
                "--entry=call",
                "--arg-u32=10",
            ]
            .map(String::from),
        )
        .unwrap();
        assert_eq!(options.argument, Some(10));
    }
}
