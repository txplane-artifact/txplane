//! Unchanged Stable Memory single-operation records. The old batch, view and response containers are retired.
use crate::protocol::stable_v1::records::core::{AbiHeaderV1, PagePermV1};
use crate::protocol::stable_v1::records::hcall::{
    HCALL_MEMORY_ALLOC_ZERO, HCALL_MEMORY_BIND_GLOBAL, HCALL_MEMORY_CLEAR_VIEW_PERM,
    HCALL_MEMORY_CLONE_SPAN, HCALL_MEMORY_DROP_SPAN, HCALL_MEMORY_SET_VIEW_PERM,
    HCALL_MEMORY_UNBIND_GLOBAL, HCALL_MEMORY_ZERO_SPAN,
};

pub const MEMORY_OP_V1_SIZE: usize = 28;
pub const MEMORY_SINGLE_REQUEST_V1_SIZE: usize = 36;
pub const MEMORY_SINGLE_RESPONSE_V1_SIZE: usize = 24;
const ABI_HEADER_LEN: usize = AbiHeaderV1::BYTE_LEN as usize;
/// `view_ref` value naming the view this transaction creates.
pub const MEMORY_LOCAL_VIEW_REF: u32 = 0xffff_ffff;
/// Top bit marks a transaction-local `span_ref`; the low bits are the ordinal of
/// the producing operation.
pub const MEMORY_LOCAL_SPAN_FLAG: u32 = 0x8000_0000;

pub const MEM_TXN_CREATE_VIEW: u32 = 1 << 0;
pub const MEM_TXN_DESTROY_VIEW: u32 = 1 << 1;
/// Retire the backing named by `destroy_view_id` after applying the operation
/// array. The view and every slot alias become unreachable while the host keeps
/// the private spans resident and freezes their physical-page dirty set.
pub const MEM_TXN_RETIRE_BACKING: u32 = 1 << 2;
/// The slot already has a logical backend for this `DomainLoadHandle`; the host
/// restores it instead of cold-loading from `EMPTY` (the `RESIDENT` case:
/// only frozen dirty pages come back, the baseline pages are left alone).
///
/// TxPlane kernel's root slot is exactly this: the host built its image at deploy, outside
/// any transaction, so its first `CREATE_VIEW` must not be read as a cold load.
pub const MEM_TXN_RESTORE_BACKING: u32 = 1 << 3;
/// Atomically discard the RETIRED backing in `owner_slot`, then cold-create the
/// image named by `DomainLoadHandle`. No live/old view id participates.
pub const MEM_TXN_REPLACE_BACKING: u32 = 1 << 4;
pub const MEM_TXN_FLAG_MASK: u32 = MEM_TXN_CREATE_VIEW
    | MEM_TXN_DESTROY_VIEW
    | MEM_TXN_RETIRE_BACKING
    | MEM_TXN_RESTORE_BACKING
    | MEM_TXN_REPLACE_BACKING;

/// `failed_op_index` when the failure happens before operation parsing.
pub const MEMORY_FAILURE_BEFORE_OPS: u32 = u32::MAX;

/// Short spellings the kernel and the interpreter use for the three values above.
pub const MEM_VIEW_REF_NEW: u32 = MEMORY_LOCAL_VIEW_REF;
/// Local span handle high bit. TxPlane kernel identity binds use `span_ref=0`.
pub const MEM_SPAN_REF_LOCAL_BIT: u32 = MEMORY_LOCAL_SPAN_FLAG;
pub const MEM_TXN_FAILED_BEFORE_OPS: u32 = MEMORY_FAILURE_BEFORE_OPS;

pub type MemoryOpCodeV1 = u16;

pub mod opcode {
    use super::MemoryOpCodeV1;

    pub const MEM_ALLOC_ZERO: MemoryOpCodeV1 = 1;
    pub const MEM_CLONE_SPAN: MemoryOpCodeV1 = 2;
    pub const MEM_BIND_GLOBAL: MemoryOpCodeV1 = 3;
    pub const MEM_SET_VIEW_PERM: MemoryOpCodeV1 = 4;
    pub const MEM_CLEAR_VIEW_PERM: MemoryOpCodeV1 = 5;
    pub const MEM_UNBIND_GLOBAL: MemoryOpCodeV1 = 6;
    pub const MEM_ZERO_SPAN: MemoryOpCodeV1 = 7;
    pub const MEM_DROP_SPAN: MemoryOpCodeV1 = 8;
    /// Batch-only evidence boundary. span_ref=ObjectID, span_page_offset=GrantID,
    /// flags=SourceFrameID; no span/local-reference interpretation is allowed.
    pub const MEM_CAPTURE_OBJECT_DIRTY: MemoryOpCodeV1 = 10;
}

pub use opcode::{
    MEM_CAPTURE_OBJECT_DIRTY as MEM_OP_CAPTURE_OBJECT_DIRTY,
    MEM_ALLOC_ZERO as MEM_OP_ALLOC_ZERO, MEM_BIND_GLOBAL as MEM_OP_BIND_GLOBAL,
    MEM_CLEAR_VIEW_PERM as MEM_OP_CLEAR_VIEW_PERM, MEM_CLONE_SPAN as MEM_OP_CLONE_SPAN,
    MEM_DROP_SPAN as MEM_OP_DROP_SPAN, MEM_SET_VIEW_PERM as MEM_OP_SET_VIEW_PERM,
    MEM_UNBIND_GLOBAL as MEM_OP_UNBIND_GLOBAL, MEM_ZERO_SPAN as MEM_OP_ZERO_SPAN,
};

/// The single-operation A7 that owns each opcode.
pub const fn opcode_for_single_call(call_id: u32) -> Option<MemoryOpCodeV1> {
    match call_id {
        HCALL_MEMORY_ALLOC_ZERO => Some(opcode::MEM_ALLOC_ZERO),
        HCALL_MEMORY_CLONE_SPAN => Some(opcode::MEM_CLONE_SPAN),
        HCALL_MEMORY_BIND_GLOBAL => Some(opcode::MEM_BIND_GLOBAL),
        HCALL_MEMORY_SET_VIEW_PERM => Some(opcode::MEM_SET_VIEW_PERM),
        HCALL_MEMORY_CLEAR_VIEW_PERM => Some(opcode::MEM_CLEAR_VIEW_PERM),
        HCALL_MEMORY_UNBIND_GLOBAL => Some(opcode::MEM_UNBIND_GLOBAL),
        HCALL_MEMORY_ZERO_SPAN => Some(opcode::MEM_ZERO_SPAN),
        HCALL_MEMORY_DROP_SPAN => Some(opcode::MEM_DROP_SPAN),
        _ => None,
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryOpV1 {
    pub opcode: MemoryOpCodeV1,
    pub perm: PagePermV1,
    pub view_ref: u32,
    pub va: u32,
    pub page_count: u32,
    pub span_ref: u32,
    pub span_page_offset: u32,
    /// Zero except CAPTURE_OBJECT_DIRTY, which carries SourceFrameID.
    pub flags: u32,
}

const _: () = assert!(core::mem::size_of::<MemoryOpV1>() == MEMORY_OP_V1_SIZE);
const _: () = assert!(core::mem::align_of::<MemoryOpV1>() <= 4);
const _: () = {
    use core::mem::offset_of;
    assert!(offset_of!(MemoryOpV1, opcode) == 0);
    assert!(offset_of!(MemoryOpV1, perm) == 2);
    assert!(offset_of!(MemoryOpV1, view_ref) == 4);
    assert!(offset_of!(MemoryOpV1, va) == 8);
    assert!(offset_of!(MemoryOpV1, page_count) == 12);
    assert!(offset_of!(MemoryOpV1, span_ref) == 16);
    assert!(offset_of!(MemoryOpV1, span_page_offset) == 20);
    assert!(offset_of!(MemoryOpV1, flags) == 24);
    assert!(offset_of!(MemorySingleRequestV1, header) == 0);
    assert!(offset_of!(MemorySingleRequestV1, op) == 8);
    assert!(offset_of!(MemorySingleResponseV1, header) == 0);
    assert!(offset_of!(MemorySingleResponseV1, created_view_id) == 8);
    assert!(offset_of!(MemorySingleResponseV1, created_span_handle) == 12);
    assert!(offset_of!(MemorySingleResponseV1, detail) == 16);
    assert!(offset_of!(MemorySingleResponseV1, reserved) == 20);
};

fn read_word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

impl MemoryOpV1 {
    pub const BYTE_LEN: u32 = MEMORY_OP_V1_SIZE as u32;

    pub const fn capture_object_dirty(view_ref: u32, va: u32, page_count: u32,
        object_id: u32, grant_id: u32, source_frame_id: u32) -> Self {
        Self { opcode: opcode::MEM_CAPTURE_OBJECT_DIRTY, perm: 0, view_ref, va,
            page_count, span_ref: object_id, span_page_offset: grant_id, flags: source_frame_id }
    }

    #[inline]
    pub const fn alloc_zero(page_count: u32) -> Self {
        Self {
            opcode: opcode::MEM_ALLOC_ZERO,
            perm: 0,
            view_ref: 0,
            va: 0,
            page_count,
            span_ref: 0,
            span_page_offset: 0,
            flags: 0,
        }
    }

    #[inline]
    pub const fn clone_span(span_ref: u32, span_page_offset: u32, page_count: u32) -> Self {
        Self {
            opcode: opcode::MEM_CLONE_SPAN,
            perm: 0,
            view_ref: 0,
            va: 0,
            page_count,
            span_ref,
            span_page_offset,
            flags: 0,
        }
    }

    #[inline]
    pub const fn bind_global(view_ref: u32, va: u32, page_count: u32) -> Self {
        Self {
            opcode: opcode::MEM_BIND_GLOBAL,
            perm: 0,
            view_ref,
            va,
            page_count,
            span_ref: 0,
            span_page_offset: 0,
            flags: 0,
        }
    }

    /// BIND_GLOBAL with a published or batch-local span handle (`span_ref ≠ 0`).
    #[inline]
    pub const fn bind_global_span(
        view_ref: u32,
        va: u32,
        page_count: u32,
        span_ref: u32,
        span_page_offset: u32,
    ) -> Self {
        Self {
            opcode: opcode::MEM_BIND_GLOBAL,
            perm: 0,
            view_ref,
            va,
            page_count,
            span_ref,
            span_page_offset,
            flags: 0,
        }
    }

    #[inline]
    pub const fn set_view_perm(view_ref: u32, va: u32, page_count: u32, perm: PagePermV1) -> Self {
        Self {
            opcode: opcode::MEM_SET_VIEW_PERM,
            perm,
            view_ref,
            va,
            page_count,
            span_ref: 0,
            span_page_offset: 0,
            flags: 0,
        }
    }

    #[inline]
    pub const fn clear_view_perm(view_ref: u32, va: u32, page_count: u32) -> Self {
        Self {
            opcode: opcode::MEM_CLEAR_VIEW_PERM,
            perm: 0,
            view_ref,
            va,
            page_count,
            span_ref: 0,
            span_page_offset: 0,
            flags: 0,
        }
    }

    #[inline]
    pub const fn unbind_global(va: u32, page_count: u32) -> Self {
        Self {
            opcode: opcode::MEM_UNBIND_GLOBAL,
            perm: 0,
            view_ref: 0,
            va,
            page_count,
            span_ref: 0,
            span_page_offset: 0,
            flags: 0,
        }
    }

    #[inline]
    pub const fn drop_span(span_ref: u32) -> Self {
        Self {
            opcode: opcode::MEM_DROP_SPAN,
            perm: 0,
            view_ref: 0,
            va: 0,
            page_count: 0,
            span_ref,
            span_page_offset: 0,
            flags: 0,
        }
    }

    /// G4 ZERO by span handle (`span_ref`); resolves locked identity VPN after CLEAR/UNBIND.
    #[inline]
    pub const fn zero_span(span_ref: u32, span_page_offset: u32, page_count: u32) -> Self {
        Self {
            opcode: opcode::MEM_ZERO_SPAN,
            perm: 0,
            view_ref: 0,
            va: 0,
            page_count,
            span_ref,
            span_page_offset,
            flags: 0,
        }
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < MEMORY_OP_V1_SIZE {
            return None;
        }
        Some(Self {
            opcode: u16::from_le_bytes([bytes[0], bytes[1]]),
            perm: u16::from_le_bytes([bytes[2], bytes[3]]),
            view_ref: read_word(bytes, 4),
            va: read_word(bytes, 8),
            page_count: read_word(bytes, 12),
            span_ref: read_word(bytes, 16),
            span_page_offset: read_word(bytes, 20),
            flags: read_word(bytes, 24),
        })
    }

    pub fn to_le_bytes(&self) -> [u8; MEMORY_OP_V1_SIZE] {
        let mut bytes = [0u8; MEMORY_OP_V1_SIZE];
        bytes[0..2].copy_from_slice(&self.opcode.to_le_bytes());
        bytes[2..4].copy_from_slice(&self.perm.to_le_bytes());
        for (index, value) in [
            self.view_ref,
            self.va,
            self.page_count,
            self.span_ref,
            self.span_page_offset,
            self.flags,
        ]
        .into_iter()
        .enumerate()
        {
            let offset = 4 + index * 4;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    /// A transaction-local `span_ref` refers to the n-th span produced earlier in
    /// the same batch.
    pub const fn local_span_ordinal(span_ref: u32) -> Option<u32> {
        if span_ref & MEMORY_LOCAL_SPAN_FLAG == 0 {
            return None;
        }
        Some(span_ref & !MEMORY_LOCAL_SPAN_FLAG)
    }
}

/// Frozen single-operation envelope.
/// Only published IDs are allowed; transaction-local references belong to batch.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemorySingleRequestV1 {
    pub header: AbiHeaderV1,
    pub op: MemoryOpV1,
}

const _: () =
    assert!(core::mem::size_of::<MemorySingleRequestV1>() == MEMORY_SINGLE_REQUEST_V1_SIZE);

impl MemorySingleRequestV1 {
    pub const BYTE_LEN: u32 = MEMORY_SINGLE_REQUEST_V1_SIZE as u32;

    pub const fn new(op: MemoryOpV1) -> Self {
        Self {
            header: AbiHeaderV1::v1(Self::BYTE_LEN),
            op,
        }
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < MEMORY_SINGLE_REQUEST_V1_SIZE {
            return None;
        }
        Some(Self {
            header: AbiHeaderV1::from_le_bytes(bytes)?,
            op: MemoryOpV1::from_le_bytes(&bytes[ABI_HEADER_LEN..])?,
        })
    }

    pub fn to_le_bytes(&self) -> [u8; MEMORY_SINGLE_REQUEST_V1_SIZE] {
        let mut bytes = [0u8; MEMORY_SINGLE_REQUEST_V1_SIZE];
        bytes[..ABI_HEADER_LEN].copy_from_slice(&self.header.to_le_bytes());
        bytes[ABI_HEADER_LEN..].copy_from_slice(&self.op.to_le_bytes());
        bytes
    }

    /// Validate the envelope and A7/opcode agreement. Operation-specific unused
    /// fields, handles, ranges and permissions are checked by the executor.
    pub fn validate(&self, expected_opcode: MemoryOpCodeV1) -> bool {
        self.header.accepts(Self::BYTE_LEN)
            && self.header.struct_size == Self::BYTE_LEN
            && (opcode::MEM_ALLOC_ZERO..=opcode::MEM_DROP_SPAN).contains(&expected_opcode)
            && self.op.opcode == expected_opcode
            && self.op.flags == 0
            && self.op.view_ref != MEMORY_LOCAL_VIEW_REF
            && self.op.span_ref & MEMORY_LOCAL_SPAN_FLAG == 0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemorySingleResponseV1 {
    pub header: AbiHeaderV1,
    pub created_view_id: u32,
    pub created_span_handle: u32,
    pub detail: u32,
    pub reserved: u32,
}

const _: () =
    assert!(core::mem::size_of::<MemorySingleResponseV1>() == MEMORY_SINGLE_RESPONSE_V1_SIZE);

impl MemorySingleResponseV1 {
    pub const BYTE_LEN: u32 = MEMORY_SINGLE_RESPONSE_V1_SIZE as u32;

    pub const fn new() -> Self {
        Self {
            header: AbiHeaderV1::v1(Self::BYTE_LEN),
            created_view_id: 0,
            created_span_handle: 0,
            detail: 0,
            reserved: 0,
        }
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < MEMORY_SINGLE_RESPONSE_V1_SIZE {
            return None;
        }
        Some(Self {
            header: AbiHeaderV1::from_le_bytes(bytes)?,
            created_view_id: read_word(bytes, 8),
            created_span_handle: read_word(bytes, 12),
            detail: read_word(bytes, 16),
            reserved: read_word(bytes, 20),
        })
    }

    pub fn to_le_bytes(&self) -> [u8; MEMORY_SINGLE_RESPONSE_V1_SIZE] {
        let mut bytes = [0u8; MEMORY_SINGLE_RESPONSE_V1_SIZE];
        bytes[0..ABI_HEADER_LEN].copy_from_slice(&self.header.to_le_bytes());
        for (index, value) in [
            self.created_view_id,
            self.created_span_handle,
            self.detail,
            self.reserved,
        ]
        .into_iter()
        .enumerate()
        {
            let offset = ABI_HEADER_LEN + index * 4;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }
}

impl Default for MemorySingleResponseV1 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::stable_v1::core::{PAGE_R, PAGE_U};
    use crate::suite::stable_v1::hcall::{HCALL_MEMORY_BATCH, HCALL_MEMORY_CREATE_VIEW};
    #[test]
    fn frozen_single_request_and_response_match_golden_bytes() {
        let request =
            MemorySingleRequestV1::new(MemoryOpV1::set_view_perm(7, 0x123000, 2, PAGE_U | PAGE_R));
        let words = [
            1u32,
            36,
            (u32::from(PAGE_U | PAGE_R) << 16) | 4,
            7,
            0x123000,
            2,
            0,
            0,
            0,
        ];
        let mut golden = [0u8; 36];
        for (target, word) in golden.chunks_exact_mut(4).zip(words) {
            target.copy_from_slice(&word.to_le_bytes());
        }
        assert_eq!(core::mem::size_of::<MemorySingleRequestV1>(), 36);
        assert_eq!(core::mem::offset_of!(MemorySingleRequestV1, op), 8);
        assert_eq!(request.to_le_bytes().as_slice(), golden.as_slice());
        assert_eq!(MemorySingleRequestV1::from_le_bytes(&golden), Some(request));
        assert!(MemorySingleRequestV1::from_le_bytes(&golden[..35]).is_none());
        assert!(request.validate(opcode::MEM_SET_VIEW_PERM));
        assert!(!request.validate(opcode::MEM_CLEAR_VIEW_PERM));

        let mut response = MemorySingleResponseV1::new();
        response.created_span_handle = 17;
        let mut golden = [0u8; 24];
        for (target, word) in golden.chunks_exact_mut(4).zip([1u32, 24, 0, 17, 0, 0]) {
            target.copy_from_slice(&word.to_le_bytes());
        }
        assert_eq!(response.to_le_bytes().as_slice(), golden.as_slice());
        assert_eq!(
            MemorySingleResponseV1::from_le_bytes(&golden),
            Some(response)
        );
        assert!(MemorySingleResponseV1::from_le_bytes(&golden[..23]).is_none());
    }
    #[test]
    fn single_request_rejects_bad_headers_flags_and_local_ids() {
        let valid = MemorySingleRequestV1::new(MemoryOpV1::alloc_zero(1));
        let mut cases = [valid; 6];
        cases[0].header.abi_major = 2;
        cases[1].header.struct_size = 32;
        cases[2].header.struct_size = 40;
        cases[3].op.flags = 1;
        cases[4].op.view_ref = MEMORY_LOCAL_VIEW_REF;
        cases[5].op.span_ref = MEMORY_LOCAL_SPAN_FLAG;
        for invalid in cases {
            assert!(!invalid.validate(opcode::MEM_ALLOC_ZERO), "{invalid:?}");
        }
        assert_eq!(opcode_for_single_call(0x8100_0109), None);
    }
    #[test]
    fn operation_roundtrip_is_little_endian() {
        let op = MemoryOpV1 {
            opcode: opcode::MEM_SET_VIEW_PERM,
            perm: PAGE_U | PAGE_R,
            view_ref: 7,
            va: 0x4000,
            page_count: 2,
            span_ref: 0,
            span_page_offset: 0,
            flags: 0,
        };
        let bytes = op.to_le_bytes();
        assert_eq!(&bytes[0..4], &[0x04, 0x00, 0x09, 0x00]);
        assert_eq!(&bytes[8..12], &[0x00, 0x40, 0x00, 0x00]);
        assert_eq!(MemoryOpV1::from_le_bytes(&bytes), Some(op));
    }
    #[test]
    fn every_single_operation_call_id_maps_to_one_opcode() {
        let pairs = [
            (HCALL_MEMORY_ALLOC_ZERO, opcode::MEM_ALLOC_ZERO),
            (HCALL_MEMORY_CLONE_SPAN, opcode::MEM_CLONE_SPAN),
            (HCALL_MEMORY_BIND_GLOBAL, opcode::MEM_BIND_GLOBAL),
            (HCALL_MEMORY_SET_VIEW_PERM, opcode::MEM_SET_VIEW_PERM),
            (HCALL_MEMORY_CLEAR_VIEW_PERM, opcode::MEM_CLEAR_VIEW_PERM),
            (HCALL_MEMORY_UNBIND_GLOBAL, opcode::MEM_UNBIND_GLOBAL),
            (HCALL_MEMORY_ZERO_SPAN, opcode::MEM_ZERO_SPAN),
            (HCALL_MEMORY_DROP_SPAN, opcode::MEM_DROP_SPAN),
        ];
        for (call_id, expected) in pairs {
            assert_eq!(opcode_for_single_call(call_id), Some(expected));
        }
        assert_eq!(opcode_for_single_call(HCALL_MEMORY_BATCH), None);
        assert_eq!(opcode_for_single_call(HCALL_MEMORY_CREATE_VIEW), None);
    }
    #[test]
    fn local_span_ordinals_use_the_top_bit() {
        assert_eq!(MemoryOpV1::local_span_ordinal(0), None);
        assert_eq!(MemoryOpV1::local_span_ordinal(5), None);
        assert_eq!(
            MemoryOpV1::local_span_ordinal(MEMORY_LOCAL_SPAN_FLAG),
            Some(0)
        );
        assert_eq!(
            MemoryOpV1::local_span_ordinal(MEMORY_LOCAL_SPAN_FLAG | 3),
            Some(3)
        );
    }
}
