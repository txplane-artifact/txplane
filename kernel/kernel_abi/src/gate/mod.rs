//! TxPlane unified call gate ABI (tech point 1) — SSOT for interpreter, kernel, host.
//!
//! Guest contracts enter the kernel via **KCALL** (`A7[31] = 0`).
//! The kernel reaches the host via fixed **HCALL** (`A7[31] = 1`).
//! Mode / `gas_left` live in interpreter-private [`VmPrivateStateV1`] and are
//! invisible to the guest kernel ELF.
//!
//! Top-level register ABI (KCALL and HCALL):
//! - `A0` = input_ptr, `A1` = input_len
//! - `A2` = output_ptr, `A3` = output_capacity
//! - `A7` = call_id
//! - return: `A0` = status, `A1` = output_len
//!
//! Encoding, global ABI version, opaque IDs, ISA profile, page perms, and
//! [`HCallStatusV1`] live in [`common`]. The interpreter classifies
//! solely on `A7` (and Mode). KCALL parameters are taken from `gpr[A0–A3]` /
//! `gpr[A7]`; typed request bodies live in the input buffer (see [`kcall`] headers).

pub mod buffer {
    pub use crate::selected_suite::buffer::*;
}
pub mod call_id {
    pub use crate::selected_suite::call_id::*;
}
pub mod common;
pub mod compute {
    pub use crate::selected_suite::compute::*;
}
pub mod context {
    pub use crate::selected_suite::context::*;
}
pub mod domain_image;
pub mod effect;
pub mod entry;
#[path = "entry_metadata_view.rs"]
pub mod entry_metadata;
pub mod envelope {
    pub use crate::selected_suite::envelope::*;
}
pub mod frame_history {
    pub use crate::selected_suite::frame_history::*;
}
pub mod gas;
pub mod hcall {
    pub use crate::selected_suite::hcall::*;

    /// Byte length required by the shared direct CONTEXT wire.
    pub const HCALL_CONTEXT_RECORD_LEN: u32 = crate::selected_suite::context::ContextRecordV1::BYTE_LEN as u32;

    /// Kernel-side register adapter for the shared direct CONTEXT wire.
    #[inline]
    pub const fn hcall_context_registers(record_ptr: u32) -> [u32; 4] {
        [record_ptr, HCALL_CONTEXT_RECORD_LEN, 0, 0]
    }
}
pub mod kcall {
    pub use crate::selected_suite::kcall::*;
}
pub mod layout;
pub mod ledger;
pub mod ledger_runtime;
pub mod member_image {
    pub use crate::selected_suite::{
        artifact::*,
        trust_group::{GroupLinkEntryV1, LinkBindingV1},
    };
}
pub mod memory_ops {
    pub use crate::selected_suite::memory::*;

    /// Kernel-private choice for an already validated slot backing. This is
    /// runtime state, not a Memory ABI wire field.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub enum MemoryBackingModeV1 {
        #[default]
        Cold,
        Restore,
        Replace,
    }
}
/// The batch wire merged into [`memory_ops`] on 2026-08-19; kept so existing
/// `gate::memory_batch::…` paths keep resolving.
pub use memory_ops as memory_batch;
pub mod private;
pub mod saved_user_context;
pub mod status;
pub mod term {
    pub use crate::selected_suite::term::*;
}
pub mod trap;
pub mod view;
pub(crate) mod wire;

pub use buffer::{
    range_fully_in, txplane_active_slot_window, txplane_buffer_region_ok, txplane_top_level_buffers_ok, valid_range,
};
pub use call_id::{CallClass, HCALL_BIT, call_class, is_hcall, is_kcall_namespace, is_valid_call_id};
pub use common::{
    AbiHeaderV1, FRAME_ID_NONE, FRAME_ID_ROOT, FrameID, HCALL_CONFLICT, HCALL_INVALID_ARGUMENT, HCALL_INVALID_HANDLE,
    HCALL_INVALID_STATE, HCALL_NOT_FOUND, HCALL_OK, HCALL_OUT_OF_BOUNDS, HCALL_PERMISSION_DENIED,
    HCALL_RESOURCE_EXHAUSTED, HCALL_VERSION_MISMATCH, HCallStatusV1, ISA_INSTRUCTION_SIZE, ISA_PROFILE_RV32IM_V1,
    IsaProfileID, MEMORY_VIEW_ID_INVALID, MemoryViewID, OPAQUE_ID_MAX, PAGE_R, PAGE_SHIFT, PAGE_SIZE,
    PAGE_SPAN_HANDLE_INVALID, PAGE_U, PAGE_W, PAGE_X, PagePermV1, PageSpanHandle, SLOT_ID_NONE, SLOT_ID_ROOT, SlotID,
    TXPLANE_ABI_V1, abi_major, abi_minor, is_assigned_frame_id, is_live_opaque_id, is_valid_page_perm,
    page_perm_reserved_clear, page_perm_wx_illegal, reserved_bytes_zero,
};
pub use compute::{
    DIGEST_V1_LEN, SIGNATURE_VERIFY_REQUEST_V1_SIZE, SIGNATURE_VERIFY_RESPONSE_V1_SIZE, SignatureVerifyRequestV1,
    SignatureVerifyResponseV1,
};
pub use context::ContextRecordV1;
pub use domain_image::{
    DOMAIN_EXPORT_ENTRY_SIZE, DOMAIN_GPR_OFFSET_UNSET, DOMAIN_IMAGE_FLAG_CLAIM_PIC, DOMAIN_IMAGE_FLAGS_KNOWN,
    DOMAIN_IMAGE_FORMAT_V1, DOMAIN_IMAGE_FORMAT_VERSION, DOMAIN_IMAGE_HANDLE_INVALID, DOMAIN_IMAGE_HEADER_SIZE,
    DOMAIN_IMAGE_MAGIC, DOMAIN_IMAGE_SECTION_ENTRY_SIZE, DOMAIN_LAYOUT_VERSION, DOMAIN_LAYOUT_VERSION_V1,
    DOMAIN_RELOC_BASE32, DOMAIN_RELOC_ENTRY_SIZE, DOMAIN_SECTION_CODE, DOMAIN_SECTION_DATA_TEMPLATE,
    DOMAIN_SECTION_EXPORT_TABLE, DOMAIN_SECTION_RELOCATION_TABLE, DOMAIN_SECTION_RODATA, DomainExportV1,
    DomainImageError, DomainImageGprOffsetsV1, DomainImageHandle, DomainImageHeaderV1, DomainImageSectionV1,
    DomainLayoutV1, DomainPicClassV1, DomainRelocV1, apply_domain_layout_to_pcb, domain_entry_va, domain_image_handle,
    domain_pic_class, find_domain_image_section, header_claims_pic, is_domain_image, parse_domain_image_header,
    read_domain_image_section, section_kind, stamp_domain_image_handle, validate_domain_image,
    validate_domain_image_header, validate_domain_image_layout_sections,
};
pub use entry::{
    ENTRY_CONFIG_PAGE_OFFSET, EntryConfigError, GATE_ABI_VERSION, GATE_CONTROL_PAGE_OFFSET, GATE_CONTROL_PAGE_SIZE,
    GATE_CONTROL_PAGE_VA, GATE_DEFAULT_ENTRY_PC, GATE_DEFAULT_ENTRY_PC_OFFSET, GATE_DEFAULT_STACK_TOP,
    GATE_DEFAULT_STACK_TOP_OFFSET, KernelEntryConfigV1,
};
pub use entry_metadata::{
    CALL_ANCESTOR_VIEW_V1_SIZE, CALL_ENTER_PAYLOAD_V1_SIZE,
    CONTRACT_HANDLE_INVALID as ENTRY_METADATA_CONTRACT_HANDLE_INVALID, CallAncestorViewV1, CallEnterPayloadV1,
    ENTRY_METADATA_BUNDLE_HEADER_V1_SIZE, ENTRY_METADATA_RECORD_V1_SIZE, ENTRY_SECURITY_BINDING_IMPORT_V1_SIZE,
    ENTRY_SECURITY_HOOK_MASK, ENTRY_VISIBILITY_CALLER_SET, ENTRY_VISIBILITY_PUBLIC, ENTRY_VISIBILITY_ROOT_ONLY,
    EntryMetadataBundleHeaderV1, EntryMetadataBundleV1, EntryMetadataError, EntryMetadataRecordV1,
    EntrySecurityBindingImportV1, FRAME_HISTORY_VIEW_V1_SIZE, FrameHistoryViewV1, GRANT_HISTORY_VIEW_V1_SIZE,
    GrantHistoryViewV1, KCALL_REQUEST_PAYLOAD_V1_SIZE, KCallRequestPayloadV1, PROPOSED_GRANT_DERIVED,
    PROPOSED_GRANT_DOMAIN_BOUND, PROPOSED_GRANT_ROOT_ARGUMENT, PROPOSED_GRANT_VIEW_V1_SIZE, ProposedGrantViewV1,
    SECURITY_DECISION_ALLOW, SECURITY_DECISION_DENY, SECURITY_EVENT_CALL_ENTER, SECURITY_EVENT_KCALL_REQUEST,
    SECURITY_EVENT_TX_EFFECT_CHECK, SECURITY_HOOK_CALL_ENTER, SECURITY_HOOK_INPUT_HEADER_V1_SIZE,
    SECURITY_HOOK_KCALL_REQUEST, SECURITY_HOOK_OUTPUT_V1_SIZE, SECURITY_HOOK_TX_EFFECT_CHECK,
    SecurityHookInputHeaderV1, SecurityHookOutputV1, TX_EFFECT_CHECK_PAYLOAD_V1_SIZE, TxEffectCheckPayloadV1,
    call_enter_projection_ranges_well_formed, effect_check_projection_ranges_well_formed, grant_history_is_well_formed,
    kcall_request_metadata_ref_is_well_formed, kcall_request_projection_ranges_well_formed,
    proposed_grant_is_well_formed, security_hook_input_is_well_formed, typed_call_enter_projection_len,
};
pub use envelope::{
    CALL_ENVELOPE_GPR_ENTRY_ID, CALL_ENVELOPE_GPR_LEN, CALL_ENVELOPE_GPR_MEMBER_INDEX, CALL_ENVELOPE_GPR_PTR,
    CallEnvelopeRegs, CallEnvelopeV1,
};
pub use frame_history::{
    FRAME_HISTORY_CAPACITY, FRAME_HISTORY_SLOT_CAP, FRAME_STATE_FAILED, FRAME_STATE_RETURNED, FRAME_STATE_UNFINISHED,
};
pub use gas::{
    GAS_BLAKE2S_BASE, GAS_BLAKE2S_BLOCK, GAS_BLS_VERIFY_BASE, GAS_BLS_VERIFY_MESSAGE_BYTE, GAS_ED25519_VERIFY_BASE,
    GAS_ED25519_VERIFY_MESSAGE_BYTE, GAS_HCALL_CONTEXT_BASE, GAS_HCALL_EFFECT_BASE, GAS_HCALL_MEMORY_BASE,
    GAS_HCALL_STATE_IMPORT_BASE, GAS_HCALL_STATE_READ_BASE, GAS_HCALL_STATE_READ_BYTE, GAS_INSTRUCTION_BASE,
    GAS_SHA256_BASE, GAS_SHA256_BLOCK, GasLinearCostV1, blake2s_cost, bls_verify_cost, ed25519_verify_cost,
    sha256_cost, state_read_cost,
};
pub use hcall::{
    EFFECT_OBSERVE_COST_BASE, EFFECT_OBSERVE_COST_KEY, EFFECT_OBSERVE_COST_PER_BITMAP_BYTE,
    EFFECT_OBSERVE_COST_PER_OBJECT, EffectObserveRegsV1, GasLeftResponseV1, HCALL_ABI_VERSION_V2,
    HCALL_COMPUTE_BLAKE2S_256, HCALL_COMPUTE_BLS12381_G2_VERIFY, HCALL_COMPUTE_ED25519_VERIFY,
    HCALL_COMPUTE_FAMILY_BEGIN, HCALL_COMPUTE_FAMILY_END, HCALL_COMPUTE_SHA256, HCALL_CONTEXT,
    HCALL_CONTEXT_FAMILY_BEGIN, HCALL_CONTEXT_FAMILY_END, HCALL_CONTEXT_GET_GAS_LEFT, HCALL_CONTEXT_RECORD_LEN,
    HCALL_EFFECT_ABORT, HCALL_EFFECT_FAMILY_BEGIN, HCALL_EFFECT_FAMILY_END, HCALL_EFFECT_OBSERVE, HCALL_EFFECT_STAGE,
    HCALL_MEMORY_ALLOC_ZERO, HCALL_MEMORY_BATCH, HCALL_MEMORY_BIND_GLOBAL, HCALL_MEMORY_CLEAR_VIEW_PERM,
    HCALL_MEMORY_CLONE_SPAN, HCALL_MEMORY_CREATE_VIEW, HCALL_MEMORY_DESTROY_VIEW, HCALL_MEMORY_DROP_SPAN,
    HCALL_MEMORY_FAMILY_BEGIN, HCALL_MEMORY_FAMILY_END, HCALL_MEMORY_SET_VIEW_PERM, HCALL_MEMORY_UNBIND_GLOBAL,
    HCALL_MEMORY_ZERO_SPAN, HCALL_STATE_FAMILY_BEGIN, HCALL_STATE_FAMILY_END, HCALL_STATE_IMPORT_TX, HcallFamily,
    hcall_context_registers, hcall_family, is_assigned_hcall, is_executable_hcall, is_fixed_hcall,
    is_non_returning_hcall,
};
pub use kcall::{
    CallRequestV1, EventRequestV1, KCALL_ALLOC, KCALL_CALL, KCALL_EVENT, KCALL_GET, KCALL_IO_INPUT_OFFSET,
    KCALL_IO_OUTPUT_OFFSET, KCALL_IO_TY_ARGS_OFFSET, KCALL_OBJECT_CREATE, KCALL_OBJECT_DELETE, KCALL_OBJECT_LOOKUP,
    KCALL_OBJECT_TRANSFER, KCALL_PANIC, KCALL_PUT, KCALL_REQ_MAGIC, KCALL_REQ_VERSION, KCALL_RETURN, KCALL_SERVICE,
    KcallAllocReqV1, KcallCallReqV1, KcallGetReqV1, KcallPutReqV1, KcallServiceReqV1, LOOKUP_BY_BOUND_STATE_KEY,
    LOOKUP_BY_OBJECT_ID, ObjectCreateRequestV1, ObjectDeleteRequestV1, ObjectLookupRequestV1, ObjectTransferRequestV1,
    POOL_KCALL_TRAP_TARGET_ID_OFFSET, PanicRequestV1, TXPLANE_EXTRA_KCALL_IDS, is_defined_kcall,
    pool_kcall_trap_target_id_address,
};
pub use layout::{
    ADDRESS_SPACE_PROFILE_V1, ADDRESS_SPACE_PROFILE_V1_SIZE, AddressSpaceProfileV1, CONTROL_PAGE_V1_SIZE, KERNEL_BASE,
    KERNEL_CONTROL_PAGE_VA, KERNEL_ENTRY_PC, KERNEL_IMAGE_LAYOUT_V1, KERNEL_IMAGE_LAYOUT_V1_SIZE, KERNEL_STACK_TOP,
    KERNEL_STATE_SIZE, KERNEL_STATE_VA, KernelImageLayoutV1, LayoutError, STACK_ALIGNMENT, TXPLANE_SLOT_IMAGE_OFFSET,
    TXPLANE_SLOT_INITIAL_SP_DELTA, derive_kernel_entry, txplane_slot_end, txplane_slot_image_base,
    txplane_slot_initial_sp,
};
pub use ledger::{
    BOUND_STATE_ACCESS_V1_SIZE, BOUND_STATE_KEY_NONE, BoundStateAccessV1, CALL_BINDING_IMPORT_V1_SIZE,
    CONTRACT_IMPORT_V1_SIZE, CallBindingImportV1, ContractImportV1, EFFECT_ABORT_A1, EFFECT_ABORT_A2, EFFECT_ABORT_A3,
    EFFECT_STAGE_A2, EFFECT_STAGE_A3, EFFECT_STAGE_REQUEST_V1_SIZE, EMPTY_EFFECT_STAGE_BYTES, ENVIRONMENT_V1_SIZE,
    EVENT_MATERIAL_V1_SIZE, EffectStageRequestHeaderV1, EnvironmentV1, EventMaterialV1, FAILURE_MATERIAL_V1_SIZE,
    FAILURE_SEMANTIC_ERROR, FAILURE_USER_PANIC, FAILURE_USER_TRAP, FailureMaterialV1, FeeSettlementV1,
    GAS_PAYMENT_V1_SIZE, GRANT_CREATED_ROOT_RIGHTS, GRANT_ID_NONE, GRANT_READ, GRANT_RIGHTS_MASK, GRANT_STATUS_ACTIVE,
    GRANT_STATUS_CONSUMED, GRANT_STATUS_PENDING, GRANT_STATUS_REVOKED, GRANT_STATUS_SUSPENDED, GRANT_WRITE,
    GasPaymentV1, HCALL_EFFECT_FEE_UNITS, HostTransactionContextV1, IMPORT_TX_A0, IMPORT_TX_A1,
    INVALID_CONTRACT_HANDLE, INVALID_FRAME_ID, ImportTxStatus, LEDGER_CREATE, LEDGER_DELETE, LEDGER_UPDATE,
    LedgerLayoutError, MAX_GRANTS, MAX_IMPORTED_OBJECTS, OBJECT_IMPORT_V1_SIZE, OBJECT_MATERIAL_V1_SIZE,
    OWNERSHIP_MATERIAL_V1_SIZE, ObjectImportV1, ObjectMaterialV1, OwnershipMaterialV1, RECIPIENT_ADDRESS,
    RECIPIENT_CONTRACT, RECIPIENT_CONTRACT_LEN, RECIPIENT_OBJECT, ROOT_ARGUMENT_ACCESS_V1_SIZE, ROOT_CALL_V1_SIZE,
    ROOT_OBJECT_PROJECTION_V1_SIZE, ROOT_RESULT_MATERIAL_V1_SIZE, RootArgumentAccessV1, RootCallV1, RootEnterPlan,
    RootObjectProjectionV1, RootResultMaterialV1, TX_EXECUTION_INPUT_CAPACITY, TX_EXECUTION_INPUT_HEADER_V1_SIZE,
    TX_EXECUTION_INPUT_OFFSET, TX_EXECUTION_INPUT_VA, TxExecutionInputHeaderV1, TxExecutionInputV1,
    WRITE_EPOCH_MATERIAL_V1_SIZE, WriteEpochMaterialV1, contract_table_from_tx_input, encode_effect_stage_into,
    encode_effect_stage_with_ownership_into, fee_lock_covers, grant_rights_ok, import_tx_host_status, max_fee,
    plan_root_enter, validate_effect_stage_request, validate_tx_execution_input,
};
pub use ledger_runtime::{
    GRANT_PARENT_CONSUME, GRANT_PARENT_KEEP, GRANT_PARENT_NONE, GRANT_PARENT_SUSPEND, GRANT_RECORD_V1_SIZE,
    GRANT_SUBJECT_DOMAIN, GRANT_SUBJECT_FRAME, GrantRecordV1, ObjectMaterializationV1, ObjectTablePlan, POLICY_ID_NONE,
    RootUserContextV1, TRACE_LEVEL_EFFECT, TRACE_LEVEL_FULL, TRACE_LEVEL_LINEAGE, effective_trace_level,
    module_trace_admitted, plan_member_user_context,
};
pub use member_image::{
    ArtifactError as MemberImageError, GroupLinkEntryV1, LinkBindingV1,
    MEMBER_EXTERNAL_ENTRY_V1_SIZE as MEMBER_ENTRY_TABLE_ENTRY_SIZE, MEMBER_GROUP_EXPORT_V1_SIZE,
    MEMBER_IMAGE_FORMAT_VERSION_V1, MEMBER_IMAGE_HEADER_V1_SIZE, MEMBER_IMAGE_MAGIC, MEMBER_IMAGE_SECTION_V1_SIZE,
    MEMBER_LAYOUT_VERSION_V1, MEMBER_RELOC_V1_SIZE, MEMBER_RUNTIME_V1_SIZE, MemberExternalEntryV1, MemberGroupExportV1,
    MemberImageHeaderV1, MemberImageSectionV1, MemberLayoutV1, MemberRelocV1, MemberRuntimeV1, validate_member_image,
};
pub use memory_ops::{
    HcallMemoryBatchReqV1, MEM_OP_ALLOC_ZERO, MEM_OP_BIND_GLOBAL, MEM_OP_CLEAR_VIEW_PERM, MEM_OP_CLONE_SPAN,
    MEM_OP_DROP_SPAN, MEM_OP_SET_VIEW_PERM, MEM_OP_UNBIND_GLOBAL, MEM_OP_ZERO_SPAN, MEM_SPAN_REF_LOCAL_BIT,
    MEM_TXN_CREATE_VIEW, MEM_TXN_DESTROY_VIEW, MEM_TXN_FAILED_BEFORE_OPS, MEM_TXN_FLAG_MASK, MEM_TXN_REPLACE_BACKING,
    MEM_TXN_RESTORE_BACKING, MEM_TXN_RETIRE_BACKING, MEM_VIEW_REF_NEW, MEMORY_FAILURE_BEFORE_OPS,
    MEMORY_LOCAL_SPAN_FLAG, MEMORY_LOCAL_VIEW_REF, MEMORY_OP_V1_SIZE, MEMORY_SINGLE_REQUEST_V1_SIZE,
    MEMORY_SINGLE_RESPONSE_V1_SIZE, MEMORY_TXN_REQUEST_V1_SIZE, MEMORY_VIEW_REQUEST_V1_SIZE, MemoryBackingModeV1,
    MemoryOpCodeV1, MemoryOpV1, MemorySingleRequestV1, MemorySingleResponseV1, MemoryTxnRequestV1, MemoryViewRequestV1,
    opcode_for_single_call,
};
pub use private::{VM_MODE_KERNEL, VM_MODE_USER, VmPrivateStateV1};
pub use saved_user_context::SavedUserContextV1;
pub use status::{
    FailureDisposition, STATUS_EFAULT, STATUS_EINVAL, STATUS_ENOENT, STATUS_ENOSPC, STATUS_EPERM, STATUS_KERNEL_FAULT,
    STATUS_OK, STATUS_OUT_OF_GAS, STATUS_SCOPE_DEPTH, STATUS_UNKNOWN_KCALL, STATUS_USER_FAULT,
    STATUS_USER_PRIVILEGED_ECALL, failure_disposition, is_terminal_user_error_status,
};
pub use term::{TERM_CAUSE_INTERNAL, TERM_CAUSE_POLICY_DENY, TERM_CAUSE_RETURN_FAIL, TERM_CAUSE_ROOT_EXIT};
pub use trap::{
    TRAP_BAD_JUMP, TRAP_ILLEGAL_INSTRUCTION, TRAP_INSTRUCTION_ACCESS, TRAP_INVALID_BUFFER, TRAP_INVALID_KCALL,
    TRAP_KCALL, TRAP_LOAD_ACCESS, TRAP_STORE_ACCESS, TRAP_USER_PRIVILEGED_ECALL, TrapCause, TrapRecordV1,
    softtrap_resume_pc,
};
pub use view::{
    PageSpanV1, VIEW_CREATE_FLAG_CLASS_KERNEL, VIEW_CREATE_FLAG_MASK, VIEW_DEFAULT_KERNEL_BIND_PERM,
    VIEW_DEFAULT_USER_BIND_PERM, VIEW_SPAN_CAPACITY, VIEW_TABLE_CAPACITY, ViewClass, is_live_view_id,
    is_transitional_view, parse_create_view_class, parse_page_perm_flags, span_byte_range, va_to_vpn, vpn_to_va,
};
