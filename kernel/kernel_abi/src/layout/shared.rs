//! Shared layout bounds plus the Kernel-local deployment error adapter.

pub use crate::selected_suite::layout::shared::*;

/// Validates a named library slot for host deploy (kernel image uses slot `0`).
pub fn validate_library_slot(name: &str, slot_id: u32) -> Result<(), crate::pool_deploy::PoolDeployError> {
    if slot_id != 0 {
        return Err(crate::pool_deploy::PoolDeployError::InvalidSlotId);
    }
    let _ = name;
    Ok(())
}
