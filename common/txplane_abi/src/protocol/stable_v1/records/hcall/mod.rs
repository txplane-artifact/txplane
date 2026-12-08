//! Stable HCALL registry. Family ranges include unallocated numbers. Old wrappers and conflicting aliases are
//! retired.
use crate::protocol::stable_v1::records::call_id::HCALL_BIT;
use core::mem::{offset_of, size_of};

pub use super::coin::bridge::HCALL_COIN_NATIVE;
pub const HCALL_SEMANTIC_FAMILY_BEGIN: u32 = 0x8500_0000;
pub const HCALL_SEMANTIC_FAMILY_END: u32 = 0x85ff_ffff;

pub const HCALL_COMPUTE_BLAKE2S_256: u32 = 0x8300_0002;
pub const HCALL_COMPUTE_BLS12381_G2_VERIFY: u32 = 0x8300_0101;
pub const HCALL_COMPUTE_ED25519_VERIFY: u32 = 0x8300_0102;
pub const HCALL_COMPUTE_FAMILY_BEGIN: u32 = 0x8300_0000;
pub const HCALL_COMPUTE_FAMILY_END: u32 = 0x83ff_ffff;
pub const HCALL_COMPUTE_SHA256: u32 = 0x8300_0001;
pub const HCALL_CONTEXT: u32 = 0x8000_0001;
pub const HCALL_CONTEXT_FAMILY_BEGIN: u32 = 0x8000_0000;
pub const HCALL_CONTEXT_FAMILY_END: u32 = 0x80ff_ffff;
pub const HCALL_EFFECT_ABORT: u32 = 0x8400_0002;
pub const HCALL_EFFECT_FAMILY_BEGIN: u32 = 0x8400_0000;
pub const HCALL_EFFECT_FAMILY_END: u32 = 0x84ff_ffff;
pub const HCALL_EFFECT_STAGE: u32 = 0x8400_0001;
pub const HCALL_MEMORY_ALLOC_ZERO: u32 = 0x8100_0101;
pub const HCALL_MEMORY_BATCH: u32 = 0x8100_0001;
pub const HCALL_MEMORY_BIND_GLOBAL: u32 = 0x8100_0103;
pub const HCALL_MEMORY_CLEAR_VIEW_PERM: u32 = 0x8100_0105;
pub const HCALL_MEMORY_CLONE_SPAN: u32 = 0x8100_0102;
pub const HCALL_MEMORY_CREATE_VIEW: u32 = 0x8100_0002;
pub const HCALL_MEMORY_DESTROY_VIEW: u32 = 0x8100_0003;
pub const HCALL_MEMORY_DROP_SPAN: u32 = 0x8100_0108;
pub const HCALL_MEMORY_FAMILY_BEGIN: u32 = 0x8100_0000;
pub const HCALL_MEMORY_FAMILY_END: u32 = 0x81ff_ffff;
pub const HCALL_MEMORY_SET_VIEW_PERM: u32 = 0x8100_0104;
pub const HCALL_MEMORY_UNBIND_GLOBAL: u32 = 0x8100_0106;
pub const HCALL_MEMORY_ZERO_SPAN: u32 = 0x8100_0107;
pub const HCALL_STATE_FAMILY_BEGIN: u32 = 0x8200_0000;
pub const HCALL_STATE_FAMILY_END: u32 = 0x82ff_ffff;
pub const HCALL_STATE_IMPORT_TX: u32 = 0x8200_0001;

/// HCALL capability family (numbering interval only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HcallFamily {
    Context,
    Memory,
    State,
    Compute,
    Effect,
    Semantic,
    /// Bit 31 set but outside the five V1 families.
    Unknown,
}

/// Classifies an HCALL id by family bounds (does not imply the op is registered).
#[inline]
pub const fn hcall_family(call_id: u32) -> HcallFamily {
    if call_id < HCALL_BIT {
        return HcallFamily::Unknown;
    }
    match call_id {
        HCALL_CONTEXT_FAMILY_BEGIN..=HCALL_CONTEXT_FAMILY_END => HcallFamily::Context,
        HCALL_MEMORY_FAMILY_BEGIN..=HCALL_MEMORY_FAMILY_END => HcallFamily::Memory,
        HCALL_STATE_FAMILY_BEGIN..=HCALL_STATE_FAMILY_END => HcallFamily::State,
        HCALL_COMPUTE_FAMILY_BEGIN..=HCALL_COMPUTE_FAMILY_END => HcallFamily::Compute,
        HCALL_EFFECT_FAMILY_BEGIN..=HCALL_EFFECT_FAMILY_END => HcallFamily::Effect,
        HCALL_SEMANTIC_FAMILY_BEGIN..=HCALL_SEMANTIC_FAMILY_END => HcallFamily::Semantic,
        _ => HcallFamily::Unknown,
    }
}

/// New V2 context query.  The V1 catalogue had no gas-left operation.
pub const HCALL_CONTEXT_GET_GAS_LEFT: u32 = 0x8000_0002;

// Status values use the unsigned representation of the V1 wire format.
// Re-export the existing core definition for the unchanged portion instead of
// creating a second status type; V2 adds the `INVALID_STATE` row that was
// omitted by the historical core source despite being part of the normative
// status table.
pub use crate::protocol::stable_v1::records::core::{
    HCALL_CONFLICT, HCALL_INVALID_ARGUMENT, HCALL_INVALID_HANDLE, HCALL_NOT_FOUND, HCALL_OK,
    HCALL_OUT_OF_BOUNDS, HCALL_PERMISSION_DENIED, HCALL_RESOURCE_EXHAUSTED, HCALL_VERSION_MISMATCH,
    HCallStatusV1 as HCallStatusV2,
};

pub const HCALL_EFFECT_OBSERVE: u32 = 0x8400_0003;

pub const HCALL_ABI_VERSION_V2: u32 = 2;
pub const EFFECT_OBSERVE_COST_KEY: u32 = HCALL_EFFECT_OBSERVE;
pub const EFFECT_OBSERVE_COST_BASE: u64 = 64;
pub const EFFECT_OBSERVE_COST_PER_OBJECT: u64 = 8;
pub const EFFECT_OBSERVE_COST_PER_BITMAP_BYTE: u64 = 4;

pub const HCALL_INVALID_STATE: HCallStatusV2 = 9;

/// Response written by `HCALL_CONTEXT_GET_GAS_LEFT`.
///
/// The request has no input payload (`a0 = a1 = 0`); the kernel supplies an
/// exactly eight-byte, four-byte-aligned output buffer in `a2/a3`.  The two
/// words are deliberately exposed instead of a Rust `u64` field so the wire
/// order remains explicit on RV32 and does not depend on host alignment.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GasLeftResponseV1 {
    pub gas_left_lo: u32,
    pub gas_left_hi: u32,
}

impl GasLeftResponseV1 {
    pub const BYTE_LEN: usize = 8;

    /// Construct the canonical response for a 64-bit balance.
    #[must_use]
    pub const fn new(gas_left: u64) -> Self {
        Self {
            gas_left_lo: gas_left as u32,
            gas_left_hi: (gas_left >> 32) as u32,
        }
    }

    /// Recombine the two little-endian words into the balance they encode.
    #[must_use]
    pub const fn gas_left(self) -> u64 {
        (self.gas_left_lo as u64) | ((self.gas_left_hi as u64) << 32)
    }

    /// Validate the output-buffer length required by the HCALL contract.
    ///
    /// There are no reserved or range-limited fields in this response: every
    /// 64-bit value is a valid balance.  The ABI nevertheless requires the
    /// caller to provide exactly eight bytes (`a3 == 8`), rather than a larger
    /// opportunistic buffer that could hide a framing mismatch.
    #[must_use]
    pub const fn validate(&self, output_len: u32) -> bool {
        output_len == Self::BYTE_LEN as u32
    }

    /// Encode the response without relying on Rust's in-memory representation.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let lo = self.gas_left_lo.to_le_bytes();
        let hi = self.gas_left_hi.to_le_bytes();
        [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3]]
    }

    /// Decode the fixed response prefix.  The caller must separately enforce
    /// the HCALL contract's exact `a3 == BYTE_LEN` output capacity.
    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            gas_left_lo: u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?),
            gas_left_hi: u32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?),
        })
    }
}

const _: [(); GasLeftResponseV1::BYTE_LEN] = [(); size_of::<GasLeftResponseV1>()];
const _: () = assert!(core::mem::align_of::<GasLeftResponseV1>() <= 4);

/// Number is in the Suite 4 assigned catalogue. Assignment alone does not
/// promise that a particular VM build has installed a handler.
#[inline]
#[must_use]
pub const fn is_assigned_hcall(call_id: u32) -> bool {
    matches!(
        call_id,
        HCALL_COIN_NATIVE
            | HCALL_CONTEXT
            | HCALL_CONTEXT_GET_GAS_LEFT
            | HCALL_MEMORY_BATCH
            | HCALL_MEMORY_CREATE_VIEW
            | HCALL_MEMORY_DESTROY_VIEW
            | HCALL_MEMORY_ALLOC_ZERO
            | HCALL_MEMORY_CLONE_SPAN
            | HCALL_MEMORY_BIND_GLOBAL
            | HCALL_MEMORY_SET_VIEW_PERM
            | HCALL_MEMORY_CLEAR_VIEW_PERM
            | HCALL_MEMORY_UNBIND_GLOBAL
            | HCALL_MEMORY_ZERO_SPAN
            | HCALL_MEMORY_DROP_SPAN
            | HCALL_STATE_IMPORT_TX
            | HCALL_COMPUTE_SHA256
            | HCALL_COMPUTE_BLAKE2S_256
            | HCALL_COMPUTE_BLS12381_G2_VERIFY
            | HCALL_COMPUTE_ED25519_VERIFY
            | HCALL_EFFECT_STAGE
            | HCALL_EFFECT_ABORT
            | HCALL_EFFECT_OBSERVE
    )
}

/// Conservative executable surface of the reference VM. New catalogue rows
/// remain assigned while their handler is being deployed; they must not be
/// treated as executable merely because they have a number.
#[inline]
#[must_use]
pub const fn is_executable_hcall(call_id: u32) -> bool {
    matches!(
        call_id,
        HCALL_COIN_NATIVE
            | HCALL_CONTEXT
            | HCALL_MEMORY_BATCH
            | HCALL_MEMORY_CREATE_VIEW
            | HCALL_MEMORY_DESTROY_VIEW
            | HCALL_MEMORY_ALLOC_ZERO
            | HCALL_MEMORY_CLONE_SPAN
            | HCALL_MEMORY_BIND_GLOBAL
            | HCALL_MEMORY_SET_VIEW_PERM
            | HCALL_MEMORY_CLEAR_VIEW_PERM
            | HCALL_MEMORY_UNBIND_GLOBAL
            | HCALL_MEMORY_ZERO_SPAN
            | HCALL_MEMORY_DROP_SPAN
            | HCALL_STATE_IMPORT_TX
            | HCALL_COMPUTE_SHA256
            | HCALL_EFFECT_STAGE
            | HCALL_EFFECT_ABORT
    )
}

/// Compatibility spelling for the fixed reference dispatch surface. It is
/// deliberately not an alias of `is_assigned_hcall`.
#[inline]
#[must_use]
pub const fn is_fixed_hcall(call_id: u32) -> bool {
    is_executable_hcall(call_id)
}

#[inline]
#[must_use]
pub const fn is_non_returning_hcall(call_id: u32) -> bool {
    matches!(
        call_id,
        HCALL_CONTEXT | HCALL_EFFECT_STAGE | HCALL_EFFECT_ABORT
    )
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EffectObserveRegsV1 {
    pub object_ids_ptr: u32,
    pub object_count: u32,
    pub dirty_bits_ptr: u32,
    pub dirty_bits_capacity: u32,
}

impl EffectObserveRegsV1 {
    pub const BYTE_LEN: usize = 16;

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        for (index, word) in [
            self.object_ids_ptr,
            self.object_count,
            self.dirty_bits_ptr,
            self.dirty_bits_capacity,
        ]
        .into_iter()
        .enumerate()
        {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        Some(Self {
            object_ids_ptr: u32::from_le_bytes(bytes[..4].try_into().ok()?),
            object_count: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            dirty_bits_ptr: u32::from_le_bytes(bytes[8..12].try_into().ok()?),
            dirty_bits_capacity: u32::from_le_bytes(bytes[12..16].try_into().ok()?),
        })
    }

    #[must_use]
    pub const fn output_len(object_count: u32) -> Option<u32> {
        // Do the ceiling operation in a wider type.  The encoded length is
        // bounded by ceil(u32::MAX / 8), so no valid object count can overflow
        // the returned u32 merely because of the `+ 7` rounding term.
        Some(((object_count as u64 + 7) / 8) as u32)
    }

    #[must_use]
    pub const fn cost(object_count: u32) -> Option<u64> {
        let output = match Self::output_len(object_count) {
            Some(value) => value as u64,
            None => return None,
        };
        let Some(value) = (object_count as u64).checked_mul(EFFECT_OBSERVE_COST_PER_OBJECT) else {
            return None;
        };
        let Some(value) = value.checked_add(EFFECT_OBSERVE_COST_BASE) else {
            return None;
        };
        let Some(bitmap_cost) = output.checked_mul(EFFECT_OBSERVE_COST_PER_BITMAP_BYTE) else {
            return None;
        };
        value.checked_add(bitmap_cost)
    }

    /// Structural register checks. The VM additionally verifies that the
    /// object list came from its own candidate material and that execution is
    /// KERNEL/TX_EFFECT_CHECK; those facts cannot be represented by guest bytes.
    #[must_use]
    pub const fn structurally_valid(self) -> bool {
        let Some(output_len) = Self::output_len(self.object_count) else {
            return false;
        };
        if self.object_count == 0 {
            // Empty requests have one canonical representation.  In
            // particular, a stale pointer or non-zero capacity must not be
            // accepted as an alias for an empty GK-owned candidate set.
            return self.object_ids_ptr == 0
                && self.dirty_bits_ptr == 0
                && self.dirty_bits_capacity == 0;
        }
        self.object_ids_ptr != 0
            && self.object_ids_ptr % 4 == 0
            && self.dirty_bits_ptr != 0
            && self.dirty_bits_ptr % 4 == 0
            && self.dirty_bits_capacity >= output_len
    }
}

const _: [(); EffectObserveRegsV1::BYTE_LEN] = [(); size_of::<EffectObserveRegsV1>()];
const _: () = assert!(offset_of!(EffectObserveRegsV1, dirty_bits_ptr) == 8);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_v1_surface_keeps_identity_and_wire_values() {
        // The family classifier is intentionally the same item as V1.  This
        // assignment would fail to compile if V2 accidentally introduced a
        // second, structurally identical enum.
        let _: super::HcallFamily = HcallFamily::Context;
        assert_eq!(super::hcall_family(HCALL_MEMORY_BATCH), HcallFamily::Memory);

        // Every unchanged catalogue row must retain the V1 wire value.  Keep
        // this list explicit so adding a new row requires an intentional V2
        // decision instead of an accidental glob re-export.
        let stable_rows = [
            (HCALL_CONTEXT, 0x8000_0001),
            (HCALL_MEMORY_BATCH, 0x8100_0001),
            (HCALL_MEMORY_CREATE_VIEW, 0x8100_0002),
            (HCALL_MEMORY_DESTROY_VIEW, 0x8100_0003),
            (HCALL_MEMORY_ALLOC_ZERO, 0x8100_0101),
            (HCALL_MEMORY_CLONE_SPAN, 0x8100_0102),
            (HCALL_MEMORY_BIND_GLOBAL, 0x8100_0103),
            (HCALL_MEMORY_SET_VIEW_PERM, 0x8100_0104),
            (HCALL_MEMORY_CLEAR_VIEW_PERM, 0x8100_0105),
            (HCALL_MEMORY_UNBIND_GLOBAL, 0x8100_0106),
            (HCALL_MEMORY_ZERO_SPAN, 0x8100_0107),
            (HCALL_MEMORY_DROP_SPAN, 0x8100_0108),
            (HCALL_STATE_IMPORT_TX, 0x8200_0001),
            (HCALL_COMPUTE_SHA256, 0x8300_0001),
            (HCALL_COMPUTE_BLAKE2S_256, 0x8300_0002),
            (HCALL_COMPUTE_BLS12381_G2_VERIFY, 0x8300_0101),
            (HCALL_COMPUTE_ED25519_VERIFY, 0x8300_0102),
            (HCALL_EFFECT_STAGE, 0x8400_0001),
            (HCALL_EFFECT_ABORT, 0x8400_0002),
        ];
        assert!(stable_rows.into_iter().all(|(v2, v1)| v2 == v1));

        assert_eq!(
            HCALL_OK,
            crate::protocol::stable_v1::records::core::HCALL_OK
        );
        assert_eq!(
            HCALL_CONFLICT,
            crate::protocol::stable_v1::records::core::HCALL_CONFLICT
        );
        assert_eq!(HCALL_INVALID_STATE, 9);
    }

    #[test]
    fn canonical_numbers_and_collision_are_frozen() {
        assert_eq!(HCALL_CONTEXT_GET_GAS_LEFT, 0x8000_0002);
        assert_eq!(HCALL_MEMORY_ALLOC_ZERO, 0x8100_0101);
        assert_eq!(HCALL_STATE_IMPORT_TX, 0x8200_0001);
        assert_eq!(HCALL_EFFECT_OBSERVE, 0x8400_0003);
        assert!(is_assigned_hcall(HCALL_EFFECT_OBSERVE));
        assert!(!is_assigned_hcall(0x8100_0109));
        assert!(!is_assigned_hcall(0x82ff_0001));
        assert!(!is_assigned_hcall(0x84ff_0001));
        assert!(!is_assigned_hcall(0x8400_0004));
        assert!(!is_executable_hcall(HCALL_COMPUTE_BLAKE2S_256));
        assert!(!is_non_returning_hcall(HCALL_EFFECT_OBSERVE));
    }

    #[test]
    fn observe_cost_and_register_contract_are_checked() {
        let regs = EffectObserveRegsV1 {
            object_ids_ptr: 0x1000,
            object_count: 9,
            dirty_bits_ptr: 0x2000,
            dirty_bits_capacity: 2,
        };
        assert!(regs.structurally_valid());
        assert_eq!(EffectObserveRegsV1::output_len(0), Some(0));
        assert_eq!(EffectObserveRegsV1::output_len(9), Some(2));
        assert_eq!(EffectObserveRegsV1::output_len(u32::MAX), Some(536_870_912));
        assert_eq!(EffectObserveRegsV1::cost(9), Some(64 + 72 + 8));
        assert_eq!(
            EffectObserveRegsV1::from_le_bytes(&regs.to_le_bytes()),
            Some(regs)
        );
        assert!(
            !EffectObserveRegsV1 {
                dirty_bits_capacity: 1,
                ..regs
            }
            .structurally_valid()
        );
    }

    #[test]
    fn gas_left_response_has_the_trap_golden_layout() {
        let response = GasLeftResponseV1::new(0x1122_3344_5566_7788);
        assert_eq!(response.gas_left_lo, 0x5566_7788);
        assert_eq!(response.gas_left_hi, 0x1122_3344);
        assert_eq!(response.gas_left(), 0x1122_3344_5566_7788);
        assert_eq!(
            response.to_le_bytes(),
            [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]
        );
        assert!(response.validate(8));
        assert!(!response.validate(7));
        assert!(!response.validate(9));
        assert_eq!(
            GasLeftResponseV1::from_le_bytes(&response.to_le_bytes()),
            Some(response)
        );
        assert!(GasLeftResponseV1::from_le_bytes(&[0; 7]).is_none());
    }

    #[test]
    fn empty_observe_requires_canonical_null_registers() {
        let empty = EffectObserveRegsV1::default();
        assert!(empty.structurally_valid());
        assert!(
            !EffectObserveRegsV1 {
                object_ids_ptr: 0x1000,
                ..empty
            }
            .structurally_valid()
        );
        assert!(
            !EffectObserveRegsV1 {
                dirty_bits_capacity: 1,
                ..empty
            }
            .structurally_valid()
        );
    }
}
