//! Frozen TxPlane Core V1 implementation.
//!
//! Shared by interpreter mirrors, mini-kernel, and host. Structure-local versions
//! (`AddressSpaceProfileV1`, image format, …) must not substitute
//! [`TXPLANE_ABI_V1`].

/// Page size in bytes (fixed for V1).
pub const PAGE_SIZE: u32 = 4096;
/// `log2(PAGE_SIZE)`.
pub const PAGE_SHIFT: u32 = 12;

/// Global ABI version packed as `major << 16 | minor`.
pub const TXPLANE_ABI_V1: u32 = 0x0001_0000;

/// Canonical V1 ledger-owner address.
///
/// An address is a value, not an opaque handle: it is never interpreted as an
/// `ObjectID`, `ContractHandle`, guest address, or host pointer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddressV1 {
    pub bytes: [u8; 32],
}

impl AddressV1 {
    pub const BYTE_LEN: usize = 32;

    #[inline]
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    #[inline]
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.bytes
    }

    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self::new(bytes.try_into().ok()?))
    }
}

const _: () = assert!(core::mem::size_of::<AddressV1>() == AddressV1::BYTE_LEN);
const _: () = assert!(core::mem::align_of::<AddressV1>() == 1);

/// Major component of a packed ABI version word.
#[inline]
pub const fn abi_major(version: u32) -> u32 {
    version >> 16
}

/// Minor component of a packed ABI version word.
#[inline]
pub const fn abi_minor(version: u32) -> u32 {
    version & 0xffff
}

/// Fixed header for versioned HCALL request/response bodies (8 bytes).
///
/// Distinct from [`crate::protocol::stable_v1::records::abi_image::AbiHeaderV1`] (ABI image layout).
/// `struct_size` is the complete fixed header size; receivers reject when it is
/// smaller than the known minimum, and may ignore a documented trailing extension
/// only when the spec allows.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbiHeaderV1 {
    pub abi_major: u16,
    pub abi_minor: u16,
    pub struct_size: u32,
}

impl AbiHeaderV1 {
    pub const BYTE_LEN: u32 = 8;

    #[inline]
    pub const fn v1(struct_size: u32) -> Self {
        Self {
            abi_major: 1,
            abi_minor: 0,
            struct_size,
        }
    }

    /// Accept only this major version and at least `min_size` fixed bytes.
    #[inline]
    pub const fn accepts(self, min_size: u32) -> bool {
        self.abi_major == abi_major(TXPLANE_ABI_V1) as u16 && self.struct_size >= min_size
    }

    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut bytes = [0u8; 8];
        bytes[0..2].copy_from_slice(&self.abi_major.to_le_bytes());
        bytes[2..4].copy_from_slice(&self.abi_minor.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.struct_size.to_le_bytes());
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN as usize {
            return None;
        }
        Some(Self {
            abi_major: u16::from_le_bytes([bytes[0], bytes[1]]),
            abi_minor: u16::from_le_bytes([bytes[2], bytes[3]]),
            struct_size: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        })
    }
}

const _: () = assert!(core::mem::size_of::<AbiHeaderV1>() == 8);
const _: () = assert!(core::mem::align_of::<AbiHeaderV1>() <= 4);

/// Opaque memory-view handle (`0` = invalid; live ids in `[1, 0x7fff_ffff]`).
pub type MemoryViewID = u32;
/// Opaque page-span handle (`0` = invalid; live ids in `[1, 0x7fff_ffff]`).
pub type PageSpanHandle = u32;
/// Slot identifier (`0` = legal root slot; `0xffff_ffff` = no slot).
pub type SlotID = u32;
/// Call-frame identifier (`0` = root frame; `0xffff_ffff` = no frame).
///
/// Monotonic within a transaction and never reused. Logical enter identity for
/// call ancestry, grant provenance, and effect tracing — distinct from
/// reusable [`SlotID`] (see tech baseline §4 / tech point 3).
pub type FrameID = u32;

pub const MEMORY_VIEW_ID_INVALID: MemoryViewID = 0;
pub const PAGE_SPAN_HANDLE_INVALID: PageSpanHandle = 0;
pub const SLOT_ID_ROOT: SlotID = 0;
pub const SLOT_ID_NONE: SlotID = 0xffff_ffff;
/// Fixed root-frame id for the transaction entry.
pub const FRAME_ID_ROOT: FrameID = 0;
/// Sentinel: free slot binding, absent parent, or "no frame".
pub const FRAME_ID_NONE: FrameID = 0xffff_ffff;
pub const OPAQUE_ID_MAX: u32 = 0x7fff_ffff;

/// Returns whether `id` is in the live opaque-handle range for views/spans.
#[inline]
pub const fn is_live_opaque_id(id: u32) -> bool {
    id >= 1 && id <= OPAQUE_ID_MAX
}

/// Returns whether `id` names an assigned frame (including root), not [`FRAME_ID_NONE`].
#[inline]
pub const fn is_assigned_frame_id(id: FrameID) -> bool {
    id != FRAME_ID_NONE
}

/// Guest ISA profile identifier.
pub type IsaProfileID = u32;

/// Little-endian RV32I + M; no A/C/F/D. All instructions 4 bytes; jump targets 4-byte aligned.
pub const ISA_PROFILE_RV32IM_V1: IsaProfileID = 1;

/// Instruction width implied by [`ISA_PROFILE_RV32IM_V1`].
pub const ISA_INSTRUCTION_SIZE: u32 = 4;

/// Page permission bits (`PagePermV1`).
pub type PagePermV1 = u16;

pub const PAGE_R: PagePermV1 = 1 << 0;
pub const PAGE_W: PagePermV1 = 1 << 1;
pub const PAGE_X: PagePermV1 = 1 << 2;
pub const PAGE_U: PagePermV1 = 1 << 3;

/// `PAGE_W | PAGE_X` is illegal in V1.
#[inline]
pub const fn page_perm_wx_illegal(perm: PagePermV1) -> bool {
    (perm & (PAGE_W | PAGE_X)) == (PAGE_W | PAGE_X)
}

/// Reserved high 12 bits of [`PagePermV1`] must be zero in V1.
#[inline]
pub const fn page_perm_reserved_clear(perm: PagePermV1) -> bool {
    (perm & !0x000f) == 0
}

/// Both V1 permission rules at once: no unknown bits and W^X.
#[inline]
pub const fn is_valid_page_perm(perm: PagePermV1) -> bool {
    page_perm_reserved_clear(perm) && !page_perm_wx_illegal(perm)
}

/// Synchronous HCALL status (`HCallStatusV1`) — expected trusted-service failures.
pub type HCallStatusV1 = u32;

pub const HCALL_OK: HCallStatusV1 = 0;
pub const HCALL_INVALID_ARGUMENT: HCallStatusV1 = 1;
pub const HCALL_INVALID_HANDLE: HCallStatusV1 = 2;
pub const HCALL_OUT_OF_BOUNDS: HCallStatusV1 = 3;
pub const HCALL_PERMISSION_DENIED: HCallStatusV1 = 4;
pub const HCALL_RESOURCE_EXHAUSTED: HCallStatusV1 = 5;
pub const HCALL_NOT_FOUND: HCallStatusV1 = 6;
pub const HCALL_VERSION_MISMATCH: HCallStatusV1 = 7;
pub const HCALL_CONFLICT: HCallStatusV1 = 8;

/// Returns whether every byte of `reserved` is zero (send/receive rule for `reserved` fields).
#[inline]
pub fn reserved_bytes_zero(reserved: &[u8]) -> bool {
    reserved.iter().all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_version_splits() {
        assert_eq!(abi_major(TXPLANE_ABI_V1), 1);
        assert_eq!(abi_minor(TXPLANE_ABI_V1), 0);
    }

    #[test]
    fn address_v1_is_exactly_the_canonical_32_bytes() {
        let bytes = core::array::from_fn(|index| index as u8);
        let address = AddressV1::new(bytes);
        assert_eq!(core::mem::size_of_val(&address), 32);
        assert_eq!(core::mem::align_of_val(&address), 1);
        assert_eq!(address.to_bytes(), bytes);
        assert_eq!(AddressV1::from_bytes(&bytes), Some(address));
        assert!(AddressV1::from_bytes(&bytes[..31]).is_none());
    }

    #[test]
    fn page_perm_rules() {
        assert!(page_perm_wx_illegal(PAGE_W | PAGE_X));
        assert!(!page_perm_wx_illegal(PAGE_R | PAGE_X));
        assert!(page_perm_reserved_clear(PAGE_R | PAGE_U));
        assert!(!page_perm_reserved_clear(1 << 4));
    }

    #[test]
    fn opaque_id_range() {
        assert!(!is_live_opaque_id(0));
        assert!(is_live_opaque_id(1));
        assert!(is_live_opaque_id(OPAQUE_ID_MAX));
        assert!(!is_live_opaque_id(OPAQUE_ID_MAX + 1));
    }

    #[test]
    fn frame_id_root_and_none() {
        assert_eq!(FRAME_ID_ROOT, 0);
        assert_eq!(FRAME_ID_NONE, 0xffff_ffff);
        assert_ne!(FRAME_ID_ROOT, FRAME_ID_NONE);
        // Root is a legal assigned frame; 0 is invalid only for MemoryView/PageSpan.
        assert!(is_assigned_frame_id(FRAME_ID_ROOT));
        assert!(is_assigned_frame_id(1));
        assert!(!is_assigned_frame_id(FRAME_ID_NONE));
        assert!(!is_live_opaque_id(FRAME_ID_ROOT));
    }

    #[test]
    fn frame_id_distinct_from_slot_sentinels() {
        // The numeric sentinels match by design but have distinct type aliases.
        assert_eq!(FRAME_ID_ROOT, SLOT_ID_ROOT);
        assert_eq!(FRAME_ID_NONE, SLOT_ID_NONE);
    }
}
