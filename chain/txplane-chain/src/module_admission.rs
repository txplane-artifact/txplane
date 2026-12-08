//! Admission constraints shared by governance and runtime image derivation.

use txplane_abi::suite::stable_v1::artifact::ModuleArtifactMetadataV2;

use crate::error::{ChainError, ErrorCode};

// The current Kernel/VM module trampoline provides a fixed 1 KiB stack.
// This is an implementation limit, not a new field in the frozen ABI.
const MODULE_STACK_BYTES: u32 = 0x400;

pub(crate) fn validate_stack_budget(metadata: &ModuleArtifactMetadataV2) -> Result<(), ChainError> {
    if metadata.stack_budget == 0 || metadata.stack_budget > MODULE_STACK_BYTES {
        return Err(ChainError::new(
            ErrorCode::InvalidAbi,
            "Module stack requirement exceeds the runtime limit",
        ));
    }
    Ok(())
}
