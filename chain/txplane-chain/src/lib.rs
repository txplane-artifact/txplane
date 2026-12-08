#![recursion_limit = "256"]
//! Transaction-driven chain harness for the `TxPlane` research prototype.
//!
//! The crate deliberately excludes blocks, consensus, networking, a mempool,
//! with an opt-in pessimistic parallel transaction runner. Each transaction has an independent
//! VM session that may host multiple `TxPlane` protection domains. The VM may
//! reuse the underlying engine after transaction-private state is reclaimed.

// The model and the error type are their own crate now, so a VM backend can depend on
// them without depending on the chain. Re-exported at the original paths: everything in
// this crate reaches them as `crate::abi` and `crate::error`, and so does every test.
pub use chain_types::{abi, error};

#[cfg(feature = "e06-clock-export")]
pub mod e06_clocks;
#[cfg(test)]
#[path = "../../../vm/tests/fixtures/source.rs"]
mod test_fixtures;
pub mod bpa;
pub mod chain;
pub mod deployment_verify;
pub mod domain_template_cache;
#[cfg(feature = "vm-execution-timing")]
pub mod execution_timing;
pub mod ledger_abi;
pub mod ledger_runtime;
pub mod object_cache;
pub mod preload_batch;
pub mod sdk;
pub mod runtime_bootstrap;
mod module_admission;
#[cfg(feature = "transaction-breakdown")]
pub mod transaction_breakdown;
pub mod vm;
#[cfg(feature = "workload-measurement")]
pub mod workload_probe;
#[cfg(feature = "workload-measurement")]
mod workload_stages;
#[cfg(feature = "riscv32-vm")]
pub mod workloads;

pub use chain::runner::{RunnerConfig, TransactionRunner, bpa_artifact_ids};
pub use error::{ChainError, ErrorCode};
pub use vm::{TxPlaneRv32Factory, stub_rv32_elf};
#[cfg(feature = "riscv32-vm")]
pub use vm::{encode_prelink_call_arguments, prelink_entry_symbol};

pub use chain::parallel_runner::{ParallelRun, ParallelRunnerConfig, ParallelTransactionRunner};
