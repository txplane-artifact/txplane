//! Contract regression CLI; execution is shared with the ledger load generator.
#[cfg(not(feature = "riscv32-vm"))]
fn main() {
    eprintln!("txplane-contract-runner requires --features riscv32-vm");
    std::process::exit(2);
}

#[cfg(feature = "riscv32-vm")]
fn main() {
    #[cfg(feature = "e06-clock-export")]
    let result =
        txplane_chain::e06_clocks::with_capture(txplane_chain::workloads::run_contract_entry);
    #[cfg(not(feature = "e06-clock-export"))]
    let result = txplane_chain::workloads::run_contract_entry();
    if let Err(error) = result {
        eprintln!("txplane-contract-runner: {error}");
        std::process::exit(1);
    }
}
