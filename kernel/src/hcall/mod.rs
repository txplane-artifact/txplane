//! Typed HCALL wrappers (kernel → interpreter / host).
//!
//! All KERNEL HCALL `ecall`s go through typed gkOSTD boundaries in this module.
//! `HCALL_MEMORY_BATCH` is live.

mod context;
pub(crate) mod current_design;
mod effect;
mod memory;
mod observe_copy;
mod state;

pub use context::{resume_boot_user, resume_parent_from_slot, resume_user_child};
pub(crate) use context::{resume_completed_kcall, resume_kcall_return, resume_verified_parent};
pub(crate) use effect::{MAX_STAGE_BYTES, abort_semantic_error, abort_user_panic, abort_user_trap, stage_root_success};
pub(crate) use memory::{
    MemoryViewError, ObjectProjectionClear, capture_and_clear_object_user_pages, capture_object_user_pages,
    captured_object_dirty_handle, clear_object_user_pages, commit_object_permissions, materialize_created_object,
    materialize_object_plan, member_envelope_region, release_slot_user_view, stage_object_dirty_capture,
    stage_object_permission, transfer_object_user_pages, try_ensure_slot_user_view_for_sealed_domain_load,
};
pub use memory::{active_user_view_id, view_id_for_pid};
pub(crate) use state::import_and_validate_or_halt;
