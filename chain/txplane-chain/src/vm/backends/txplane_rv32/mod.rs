//! Stable ABI V1 real RV32 interpreter backend. Test fixtures cannot execute transactions.

mod adapter;
mod fixture;
#[cfg(test)]
mod hostcall;
#[cfg(feature = "riscv32-vm")]
mod interpreter;
#[cfg(feature = "riscv32-vm")]
mod ledger_bridge;
#[cfg(feature = "riscv32-vm")]
mod prelink;
#[cfg(all(test, feature = "riscv32-vm"))]
mod profile_prelink_common;
pub(crate) mod security_providers;
#[cfg(feature = "riscv32-vm")]
mod execution_profile_builder;
#[cfg(feature = "riscv32-vm")]
pub mod execution_candidate;
#[cfg(feature = "riscv32-vm")]
mod execution_code;
#[cfg(feature = "riscv32-vm")]
pub mod execution_image;

pub use adapter::TxPlaneRv32Factory;
#[cfg(feature = "foundation-e2e")]
pub use adapter::{
    TxPlaneRv32EffectStage, TxPlaneRv32GrantSnapshot, TxPlaneRv32HostEvent,
    TxPlaneRv32HostObservationKind, TxPlaneRv32ObservedEvent, TxPlaneRv32Observer,
    TxPlaneRv32TerminalStageRetry,
};
pub use fixture::stub_rv32_elf;
/// Exported so the shared port contract suite can be run against this implementation
/// from an integration test; see `tests/ledger_interface_contract.rs`.
#[cfg(feature = "riscv32-vm")]
pub use ledger_bridge::LedgerBridge;
#[cfg(feature = "riscv32-vm")]
pub use prelink::{encode_prelink_call_arguments, prelink_entry_symbol};
#[cfg(feature = "foundation-e2e")]
pub use execution_candidate::SharedImmutableRuntimeCache;
#[cfg(feature = "riscv32-vm")]
pub use execution_image::PreparedRuntimeImage;

#[cfg(all(test, feature = "riscv32-vm"))]
fn executable_kernel_bytes(
    package: &crate::abi::ExecutionPackage,
) -> Result<&[u8], crate::error::ChainError> {
    use crate::{
        abi::{ArtifactFormat, ArtifactKind},
        error::{ChainError, ErrorCode},
    };
    use txplane_abi::suite::stable_v1::artifact;

    let kernel = package.kernel_artifact.as_ref().ok_or_else(|| {
        ChainError::new(
            ErrorCode::ArtifactNotFound,
            "TxPlane package is missing its kernel artifact",
        )
    })?;
    if !crate::abi::uses_ledger_v4(package.abi_suite_id) {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "legacy TxPlane Suite is retired",
        ));
    }
    if kernel.kind != ArtifactKind::KernelImage
        || kernel.format != ArtifactFormat::TxPlaneArtifactV1
    {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "kernel configuration requires an immutable TXAR kernel release",
        ));
    }
    artifact::validate_kernel_release_artifact(&kernel.content).map_err(|error| {
        ChainError::new(
            ErrorCode::InvalidAbi,
            format!("invalid kernel release: {error:?}"),
        )
    })?;
    let header =
        artifact::ArtifactObjectHeaderV1::from_le_bytes(&kernel.content).ok_or_else(|| {
            ChainError::new(
                ErrorCode::InvalidAbi,
                "kernel release header is missing",
            )
        })?;
    let end = header
        .payload_offset
        .checked_add(header.payload_length)
        .ok_or_else(|| {
            ChainError::new(ErrorCode::InvalidAbi, "kernel payload range wraps")
        })?;
    kernel
        .content
        .get(header.payload_offset as usize..end as usize)
        .ok_or_else(|| ChainError::new(ErrorCode::InvalidAbi, "kernel payload is missing"))
}

pub(crate) use security_providers::load_builtin_exports as load_builtin_security_exports;
