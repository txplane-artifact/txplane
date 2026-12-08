//! What the chain requires of a VM backend.
//!
//! The chain is the consumer here, so it names the seam and a backend implements it. Two
//! consequences are worth stating, because both were the point of pulling this out of the
//! chain crate:
//!
//! A backend can live in its own crate, or in another group's repository, and depend on
//! this and the model alone. It does not need the ledger, the runner, or any of the
//! chain's dependencies.
//!
//! The chain can mock a backend against the same three traits. A mock and a real
//! interpreter are then interchangeable by construction rather than by discipline.
//!
//! The opposite direction — what the interpreter requires of a ledger — is not here. That
//! seam belongs to the interpreter, which names it in `ledger_interface`, and the chain
//! implements it.

mod preload;
pub use preload::*;

use chain_types::{
    abi::{Artifact, ExecutionPackage, KernelConfigSnapshot},
    error::ChainError,
};

/// Complete, immutable input used by a VM backend to prepare the next
/// kernel-domain image. It contains no transaction-private state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeCandidate {
    pub activate_at_height: u64,
    pub config: KernelConfigSnapshot,
    pub kernel_artifact: Artifact,
    pub referenced_artifacts: Vec<Artifact>,
}

/// Measurements produced by the real candidate-image activation path.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CandidateActivation {
    pub supported: bool,
    pub background: bool,
    pub cache_hit: bool,
    pub invalidated_previous: bool,
    pub prepare_ns: u64,
    pub overlap_ns: u64,
    pub exposed_ns: u64,
    pub activation_wait_ns: u64,
    pub active_revision_digest: [u8; 32],
}

/// Package-scoped chain services exposed to the selected VM backend.
pub trait HostBackend {
    /// Answers one host call. The bytes are the frozen request and response encodings, so
    /// the seam carries no opinion about which host calls exist.
    fn dispatch(&mut self, request: &[u8]) -> Result<Vec<u8>, ChainError>;
}

/// Optional observations from the current transaction, before VM cleanup.
/// None means unavailable, never zero. These are diagnostics, not authority.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CapacityObservation {
    pub frames: Option<u32>,
    pub grants: Option<u32>,
    pub write_epochs: Option<u32>,
    pub events: Option<u32>,
    pub event_bytes: Option<u32>,
    /// Present only when all five counters reached this terminal boundary.
    pub terminal_boundary: Option<CapacityTerminalBoundary>,
    pub source: Option<CapacityObservationSource>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapacityTerminalBoundary {
    Stage,
    Abort,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapacityObservationSource {
    GuestTerminalSnapshot,
    /// Older kernels publish frame/grant history, but no complete usage stamp.
    LegacyHistorySnapshots,
}

/// One VM instance serves exactly one transaction.
pub trait VmInstance {
    /// Called only by explicit simulation; unsupported backends report unknown.
    fn capacity_observation(&self) -> CapacityObservation {
        CapacityObservation::default()
    }

    /// Whether this instance still needs the serialized package passed to
    /// [`Self::execute`].
    ///
    /// Some in-process backends freeze the already decoded [`ExecutionPackage`]
    /// at `create` time. They can skip a second full-package encode/decode cycle,
    /// while external/legacy-style backends keep the default byte-oriented path.
    fn needs_encoded_package(&self) -> bool {
        true
    }

    /// Runs the transaction and returns the encoded execution result.
    fn execute(
        &mut self,
        encoded_package: &[u8],
        host: &mut dyn HostBackend,
    ) -> Result<Vec<u8>, ChainError>;

    /// Revoke VM-private state before the instance is dropped.
    fn cleanup(&mut self) -> Result<(), ChainError>;
}

/// Creates an independent session for each transaction; engines may be reused
/// after transaction-private state has been reclaimed.
pub trait VmFactory {
    /// Consume trusted preloaded materials before USER execution. Until a backend
    /// supports preloaded execution, fail closed rather than invoke `create`.
    fn create_preloaded(
        &mut self,
        package: &ExecutionPackage,
        _materials: PreparedExecutionMaterials,
    ) -> Result<Box<dyn VmInstance>, ChainError> {
        Err(unsupported_suite(package.abi_suite_id))
    }

    /// Explicit suite routing; a new profile is never adapted to an older VM.
    fn prepare_candidate(
        &mut self,
        suite_id: u32,
        _candidate: RuntimeCandidate,
    ) -> Result<(), ChainError> {
        Err(unsupported_suite(suite_id))
    }

    fn activate_candidate(
        &mut self,
        suite_id: u32,
        _candidate: &RuntimeCandidate,
    ) -> Result<CandidateActivation, ChainError> {
        Err(unsupported_suite(suite_id))
    }

    /// Notify an execution-resource owner after the final receipt is known.
    /// Cleanup precedes result validation/commit, so successful VM termination
    /// alone must not publish provisional resources from a rejected transaction.
    /// This is a Host lifecycle hook, not guest execution or commit authority.
    #[cfg(feature = "e07-execution-resources")]
    fn finalize_transaction_resources(&mut self, _transaction_id: u64, _committed: bool) {}

    /// Revoke speculative work and immutable material caches after ledger restore.
    /// No transaction can be live at this boundary.
    fn clear_cached_materials(&mut self) {}

    fn cancel_candidate(&mut self) {}

    /// The package is the frozen configuration for this transaction; a factory reads it
    /// to decide it can run at all, and rejects rather than adapts when it cannot.
    fn create(&mut self, package: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError>;
}

fn unsupported_suite(suite_id: u32) -> ChainError {
    ChainError::new(
        chain_types::error::ErrorCode::VmBackendUnavailable,
        format!("backend does not implement ABI suite {suite_id}"),
    )
}
