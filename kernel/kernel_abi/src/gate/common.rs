//! Core ABI facade; the selected shared crate owns records and permission rules.

pub use crate::{
    selected_suite::core::{
        AbiHeaderV1, FRAME_ID_NONE, FRAME_ID_ROOT, FrameID, HCALL_CONFLICT, HCALL_INVALID_ARGUMENT,
        HCALL_INVALID_HANDLE, HCALL_NOT_FOUND, HCALL_OK, HCALL_OUT_OF_BOUNDS, HCALL_PERMISSION_DENIED,
        HCALL_RESOURCE_EXHAUSTED, HCALL_VERSION_MISMATCH, HCallStatusV1, ISA_INSTRUCTION_SIZE, ISA_PROFILE_RV32IM_V1,
        IsaProfileID, MEMORY_VIEW_ID_INVALID, MemoryViewID, OPAQUE_ID_MAX, PAGE_R, PAGE_SHIFT, PAGE_SIZE,
        PAGE_SPAN_HANDLE_INVALID, PAGE_U, PAGE_W, PAGE_X, PagePermV1, PageSpanHandle, SLOT_ID_NONE, SLOT_ID_ROOT,
        SlotID, TXPLANE_ABI_V1, abi_major, abi_minor, is_assigned_frame_id, is_live_opaque_id, is_valid_page_perm,
        page_perm_reserved_clear, page_perm_wx_illegal, reserved_bytes_zero,
    },
    wire::hcall::HCALL_INVALID_STATE,
};
