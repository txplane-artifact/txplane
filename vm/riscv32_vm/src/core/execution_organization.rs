//! G7 compile-time organization identity and the production T entry.
#[cfg(feature = "e07-execution-transaction-vm")]
use super::base_vm::{BaseVMImpl, FormalLoop};
#[cfg(feature = "e07-execution-transaction-vm")]
use super::exit_status::VmExitStatus;

#[cfg(feature = "e07-execution-boundaries")]
#[path = "execution_resources.rs"]
mod resources;
#[cfg(feature = "e07-execution-boundaries")]
pub use resources::{CompatibilityKey, ExecutionPool, ExecutionSession};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Organization {
    TransactionVm,
    FrameFresh,
    FramePool,
    HostFrames,
}

pub const ORGANIZATION: Organization = if cfg!(feature = "e07-execution-transaction-vm") {
    Organization::TransactionVm
} else if cfg!(feature = "e07-execution-frame-fresh") {
    Organization::FrameFresh
} else if cfg!(feature = "e07-execution-frame-pool") {
    Organization::FramePool
} else {
    Organization::HostFrames
};

/// T uses the production transaction VM directly, without a USER resource pool,
/// compatibility key or session. The adapter already enforces one execution.
#[cfg(feature = "e07-execution-transaction-vm")]
pub fn run_transaction(canonical: &mut BaseVMImpl, max_steps: u32) -> VmExitStatus {
    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
    crate::e07_execution_probe::execution_start(canonical.g7_resource_id());
    #[cfg(any(feature = "e07-probe-count", feature = "e07-probe-trace"))]
    let _span = crate::e07_execution_probe::span("transaction_run_ns");
    canonical.run_to_exit_status_with_loop(max_steps, FormalLoop::ReferenceQuiet)
}
