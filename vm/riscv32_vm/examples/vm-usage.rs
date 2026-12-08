//! Run from the repository root after the README's source-build steps.
use riscv32_vm::core::{
    BaseVMImpl, ExecutionStrategy, MemoryBackendKind, standalone::bootstrap_standalone_u32,
};

fn main() -> Result<(), String> {
    let backend = MemoryBackendKind::from_environment()?;
    let mut vm = BaseVMImpl::try_new_with_memory_backend(
        "embedded".into(),
        "0.1".into(),
        "VM lifecycle example".into(),
        ExecutionStrategy::ComplianceFocused,
        1usize << 32,
        backend,
    )
    .map_err(|e| e.to_string())?;
    let (_, result) = bootstrap_standalone_u32(
        &mut vm,
        "target/vm-docs/kernel.elf",
        "contract-examples/txplane_fib_entry/modules/fib/out/fib.so",
        "contract-examples/txplane_fib_entry/modules/fib/out/package.abi",
        "fib_boot_with_params",
        10,
        1_000_000_000,
    )?;
    let readiness = vm.active_memory_backend();
    if let Err(error) = readiness {
        vm.reclaim()
            .map_err(|cleanup| format!("{error}; reclaim failed: {cleanup}"))?;
        vm.release_reclaimed_session()?;
        return Err(error);
    }
    println!("backend={} ready=1", readiness?);
    let status = vm.run_to_exit_status(10_000_000);
    // Even a failed execution must complete revocation before reuse.
    vm.reclaim()?;
    vm.release_reclaimed_session()?;
    if !status.effects_are_committable() {
        return Err(status.to_string());
    }
    let answer = result.returned_u32()?;
    if answer != 55 {
        return Err(format!("Fib(10): expected 55, got {answer}"));
    }
    println!(
        "Fib(10)={answer}; terminal={}; reclaimed=1",
        status.class.as_str()
    );
    Ok(())
}
