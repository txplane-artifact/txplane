//! End-to-end SDK contract tests through the mini-kernel / pool-chain path.
//!
//! Run only this module:
//! `cargo test --lib core::prelink::minikernel_contract_tests -- --nocapture`

use std::path::PathBuf;

use super::contract_fixtures::fib_libraries;
use super::contract_fixtures::{
    ENTRY_SYMBOL_WITH_PARAMS, FIB_BASE, RUNTIME_BASE, assert_entry_came_from_the_symbol_table,
    plan_for_u32_param,
};
use super::minikernel::{MINIKERNEL_CONTRACT_MEMORY_HI, run_minikernel_contract_planned};
use super::{
    DEFAULT_MAX_STEPS, LinkPlan, PrelinkedExecution, PrelinkedRunError, VectorMemoryImpl,
    parse_libraries,
};

fn kernel_fixture() -> Option<Vec<u8>> {
    if let Some(path) = std::env::var_os("TXPLANE_PRELINK_KERNEL_ELF") {
        return Some(std::fs::read(&path).unwrap_or_else(|e| panic!("read kernel {path:?}: {e}")));
    }
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("test_results/kernel.elf");
    std::fs::read(&path).ok()
}

fn run_pool_chain(
    plan: LinkPlan,
) -> Result<PrelinkedExecution<VectorMemoryImpl>, PrelinkedRunError> {
    let kernel = kernel_fixture().ok_or(PrelinkedRunError::Memory(
        "missing test_results/kernel.elf".into(),
    ))?;
    let libs = parse_libraries(fib_libraries()).expect("contract fixtures parse as ELF");
    run_minikernel_contract_planned(
        &kernel,
        libs,
        Vec::new(),
        DEFAULT_MAX_STEPS,
        plan,
        FIB_BASE,
        MINIKERNEL_CONTRACT_MEMORY_HI,
        None,
        None,
    )
}

#[test]
fn pool_chain_u32_params_completes() {
    if kernel_fixture().is_none() {
        eprintln!("skip: missing test_results/kernel.elf");
        return;
    }

    let n10 = run_pool_chain(plan_for_u32_param(
        ENTRY_SYMBOL_WITH_PARAMS,
        "fib",
        "fib_boot_with_params",
        10,
    ))
    .unwrap_or_else(|e| panic!("pool-chain n=10 should run: {e}"));
    let n21 = run_pool_chain(plan_for_u32_param(
        ENTRY_SYMBOL_WITH_PARAMS,
        "fib",
        "fib_boot_with_params",
        21,
    ))
    .unwrap_or_else(|e| panic!("pool-chain n=21 should run: {e}"));

    assert_eq!(n10.exit_code, 0, "parameterized entry should exit cleanly");
    assert_eq!(n21.exit_code, 0, "parameterized entry should exit cleanly");
    assert_entry_came_from_the_symbol_table(n21.entry_point, RUNTIME_BASE);
    assert!(
        n21.guest_cycles > n10.guest_cycles * 2,
        "fibonacci(21) should cost far more than fibonacci(10), got {} vs {}",
        n21.guest_cycles,
        n10.guest_cycles,
    );
}
