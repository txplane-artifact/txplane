// SPDX-License-Identifier: MPL-2.0

//! Guest runtime state: logical M/U role and a read-only snapshot of slot/view/depth.
//!
//! [`PrivilegeMode`] is **software-tracked logical privilege** (bookkeeping): the
//! role of the currently running code (GK vs user-slot contract). User entry and
//! SoftTrap return both use `HCALL_CONTEXT` (interpreter `mode=USER`).
//!
//! **CurrentSlot SSOT** is [`KernelState::current_slot_id`] (G6). USER access
//! authority remains in the interpreter MemoryView; view ids and OPRS depth
//! are only mirrored here.

/// Logical privilege role for the instruction stream TxPlane kernel is serving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PrivilegeMode {
    /// Guest kernel: SoftTrap, orch, PMP, boot, IPC copy.
    Machine = 0,
    /// User-slot contract (orch worker); interpreter mode=USER after CONTEXT.
    User = 1,
}

/// Kernel runtime observations for the single guest hart.
///
/// `current_slot_id` is written by [`set_current_slot`]. View / depth are
/// refreshed from MemoryView bring-up and OPRS — not a second slot authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelState {
    /// Logical M/U model for the code currently considered "running".
    pub privilege: PrivilegeMode,
    /// Active user slot (CurrentSlot); `0` when none.
    pub current_slot_id: u32,
    /// Active pid's User MemoryView id (`0` until per-slot bring-up).
    pub active_memory_view_id: u32,
    /// OPRS nest depth mirror (`boot::oprs::depth`).
    pub oprs_depth: u32,
}

static KERNEL_STATE: gkostd::cell::SingleHartCell<KernelState> = gkostd::cell::SingleHartCell::new(KernelState {
    privilege: PrivilegeMode::Machine,
    current_slot_id: 0,
    active_memory_view_id: 0,
    oprs_depth: 0,
});

/// Returns a copy of the current kernel state snapshot.
#[inline]
pub fn snapshot() -> KernelState {
    KERNEL_STATE.get()
}

/// CurrentSlot query: active user pid, or `0`.
#[inline]
pub fn current_slot_id() -> u32 {
    snapshot().current_slot_id
}

/// G6: switch CurrentSlot. Does not ensure a MemoryView or issue CONTEXT.
#[inline]
pub fn set_current_slot(pid: u32) {
    KERNEL_STATE.with_mut(|state| state.current_slot_id = pid);
    refresh_authorities();
}

/// Returns the logical privilege mode.
#[inline]
pub fn privilege() -> PrivilegeMode {
    snapshot().privilege
}

/// Refresh view / depth mirrors. Preserves CurrentSlot and privilege.
///
/// Safe to call from SoftTrap, CONTEXT, and activate; does not change privilege.
#[inline]
pub fn refresh_authorities() {
    let current_slot_id = current_slot_id();
    let active_memory_view_id = crate::hcall::active_user_view_id();
    let oprs_depth = crate::boot::oprs::depth();
    KERNEL_STATE.with_mut(|state| {
        state.current_slot_id = current_slot_id;
        state.active_memory_view_id = active_memory_view_id;
        state.oprs_depth = oprs_depth;
    });
}

/// Records that execution is in the guest-kernel (M) role and refreshes mirrors.
#[inline]
pub fn enter_machine() {
    set_privilege(PrivilegeMode::Machine);
    refresh_authorities();
}

/// Records that execution is handing off to / resuming a user-slot (U) role.
#[inline]
pub fn enter_user() {
    set_privilege(PrivilegeMode::User);
    refresh_authorities();
}

/// Call after a per-slot User MemoryView id is published or switched.
#[inline]
pub fn on_memory_view_changed() {
    refresh_authorities();
}

#[inline]
fn set_privilege(mode: PrivilegeMode) {
    KERNEL_STATE.with_mut(|state| state.privilege = mode);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privilege_roundtrip() {
        enter_machine();
        assert_eq!(privilege(), PrivilegeMode::Machine);
        enter_user();
        assert_eq!(privilege(), PrivilegeMode::User);
        enter_machine();
        assert_eq!(privilege(), PrivilegeMode::Machine);
    }

    #[test]
    fn snapshot_exposes_slot_view_depth_fields() {
        let s = snapshot();
        let _ = s.current_slot_id;
        let _ = s.active_memory_view_id;
        let _ = s.oprs_depth;
        assert_eq!(current_slot_id(), s.current_slot_id);
    }
}
