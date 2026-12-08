//! Frozen Pool V1 in-guest dispatch block.
//!
//! Rust type [`PoolProcessDispatch`]; wire magic [`POOL_PROCESS_DISPATCH_MAGIC`].

use crate::protocol::stable_v1::records::layout::PoolLayoutProfile;
use crate::protocol::stable_v1::records::pool::pool_layout::{
    entry_in_slot_for_profile, initial_sp_for_profile, is_valid_user_pid,
    process_slot_base_for_profile, slot_end_for_profile,
};

/// Wire magic for [`PoolProcessDispatch`]. On-guest tag `"OPD0"` (little-endian).
pub const POOL_PROCESS_DISPATCH_MAGIC: u32 = u32::from_le_bytes(*b"OPD0");
pub const POOL_PROCESS_DISPATCH_OFFSET: u32 = 0x200;

/// Guest-visible dispatch block written by host or guest deploy.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolProcessDispatch {
    pub magic: u32,
    /// User process id (`1` = main `app0`, `2` = `app1`); not the host deploy **oph** slot.
    pub slot_id: u32,
    pub app_entry: u32,
    pub app_sp: u32,
    pub app_gp: u32,
    pub app_tp: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolProcessDispatchError {
    MissingMagic,
    UnsupportedSlotId,
    AppBaseMismatch,
    AppSpMismatch,
    ZeroEntry,
}

impl PoolProcessDispatch {
    /// Creates a dispatch block for `slot_id`.
    pub const fn new_for_process(
        slot_id: u32,
        app_entry: u32,
        app_sp: u32,
        app_gp: u32,
        app_tp: u32,
    ) -> Self {
        Self {
            magic: POOL_PROCESS_DISPATCH_MAGIC,
            slot_id,
            app_entry,
            app_sp,
            app_gp,
            app_tp,
        }
    }
}

/// Nominal stack high water for `slot_id` before musl auxv setup.
#[inline]
pub const fn dispatch_app_sp_for_profile(profile: PoolLayoutProfile, slot_id: u32) -> u32 {
    initial_sp_for_profile(profile, slot_id)
}

/// Builds a guest-side dispatch block with per-slot `app_sp` (gp/tp may be filled later).
pub const fn default_dispatch_for_process_profile(
    profile: PoolLayoutProfile,
    slot_id: u32,
    app_entry: u32,
    app_gp: u32,
    app_tp: u32,
) -> PoolProcessDispatch {
    PoolProcessDispatch::new_for_process(
        slot_id,
        app_entry,
        dispatch_app_sp_for_profile(profile, slot_id),
        app_gp,
        app_tp,
    )
}

/// Returns whether `app_sp` lies in the selected active profile slot.
#[inline]
pub const fn app_sp_matches_slot_for_profile(
    profile: PoolLayoutProfile,
    slot_id: u32,
    app_sp: u32,
) -> bool {
    if app_sp == 0 {
        return true;
    }
    if !is_valid_user_pid(slot_id) {
        return false;
    }
    let slot_start = process_slot_base_for_profile(profile, slot_id);
    if app_sp >= slot_start && app_sp < slot_end_for_profile(profile, slot_id) {
        return true;
    }
    false
}

/// Returns whether `app_entry` is within the profile load window for `slot_id`.
#[inline]
pub const fn entry_matches_slot_for_profile(
    profile: PoolLayoutProfile,
    slot_id: u32,
    app_entry: u32,
) -> bool {
    entry_in_slot_for_profile(profile, slot_id, app_entry)
}

/// Validates `dispatch` for the expected `slot_id` and layout profile.
pub fn validate_process_dispatch_for_profile(
    dispatch: &PoolProcessDispatch,
    expected_slot_id: u32,
    profile: PoolLayoutProfile,
) -> Result<(), PoolProcessDispatchError> {
    if dispatch.magic != POOL_PROCESS_DISPATCH_MAGIC {
        return Err(PoolProcessDispatchError::MissingMagic);
    }
    if !is_valid_user_pid(expected_slot_id) || !is_valid_user_pid(dispatch.slot_id) {
        return Err(PoolProcessDispatchError::UnsupportedSlotId);
    }
    if dispatch.slot_id != expected_slot_id {
        return Err(PoolProcessDispatchError::UnsupportedSlotId);
    }
    if dispatch.app_entry == 0 {
        return Err(PoolProcessDispatchError::ZeroEntry);
    }
    if !entry_matches_slot_for_profile(profile, expected_slot_id, dispatch.app_entry) {
        return Err(PoolProcessDispatchError::AppBaseMismatch);
    }
    if !app_sp_matches_slot_for_profile(profile, expected_slot_id, dispatch.app_sp) {
        return Err(PoolProcessDispatchError::AppSpMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::pool::pool_layout::{
        initial_sp_for_profile, slot_image_base_for_profile,
    };

    #[test]
    fn gk_dispatch_accepts_4001_entry() {
        let dispatch = PoolProcessDispatch::new_for_process(
            1,
            slot_image_base_for_profile(PoolLayoutProfile::GkSpawn, 1),
            initial_sp_for_profile(PoolLayoutProfile::GkSpawn, 1),
            0,
            0,
        );
        assert!(
            validate_process_dispatch_for_profile(&dispatch, 1, PoolLayoutProfile::GkSpawn).is_ok()
        );
    }
}
