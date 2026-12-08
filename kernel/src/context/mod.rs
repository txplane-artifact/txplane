//! Copy-spawn callee-saved (`s0`–`s11`) snapshot types.
//!
//! User handoff is exclusively via [`crate::hcall::resume_user_child`] /
//! [`crate::hcall::resume_parent_from_slot`] / [`crate::hcall::resume_softtrap_return`]
//! (`HCALL_CONTEXT`). Legacy `jalr` / `mret` spawn helpers are gone (Phase A).

mod snapshot;

pub use snapshot::UserCalleeSaved;
