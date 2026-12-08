//! Rust callback reached from the gkOSTD-owned SoftTrap entry.

pub(crate) use gkostd::trap::SoftTrapUserGprs;

/// Handles one unified user trap and never returns to the entry assembly.
#[gkostd::exported_fn]
extern "C" fn guest_soft_trap_rust_impl() -> ! {
    let status = super::unified::handle_unified_trap();
    crate::hcall::resume_kcall_return(status);
}
