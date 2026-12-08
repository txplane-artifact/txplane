//! Memory V4 development wire.
//!
//! V4 replaces the artifact-oriented `domain_image_handle` with the
//! transaction-local `DomainLoadHandle`.  A load handle identifies the complete,
//! closed multi-member load plan.  It must never be persisted as the backing cache
//! identity; the host resolves it to a stable private `DomainLoadKey` first.

mod ops;
// Keep the Stable surface explicit.  A glob import here used to make the historical
// 32-byte response and the draft `MEM_MAP_IMAGE` operation look like members of
// the Suite 4 contract.  The unchanged operation records are re-exported below
// by identity; legacy response/image symbols remain available only as visibly
// deprecated migration shims until the VM/Kernel consumers finish their switch.
pub use self::ops::{
    MEM_OP_ALLOC_ZERO, MEM_OP_BIND_GLOBAL, MEM_OP_CLEAR_VIEW_PERM, MEM_OP_CLONE_SPAN,
    MEM_OP_CAPTURE_OBJECT_DIRTY, MEM_OP_DROP_SPAN, MEM_OP_SET_VIEW_PERM, MEM_OP_UNBIND_GLOBAL, MEM_OP_ZERO_SPAN,
    MEM_SPAN_REF_LOCAL_BIT, MEM_TXN_CREATE_VIEW, MEM_TXN_DESTROY_VIEW, MEM_TXN_FAILED_BEFORE_OPS,
    MEM_TXN_FLAG_MASK, MEM_TXN_REPLACE_BACKING, MEM_TXN_RESTORE_BACKING, MEM_TXN_RETIRE_BACKING,
    MEM_VIEW_REF_NEW, MEMORY_FAILURE_BEFORE_OPS, MEMORY_LOCAL_SPAN_FLAG, MEMORY_LOCAL_VIEW_REF,
    MEMORY_OP_V1_SIZE, MEMORY_SINGLE_REQUEST_V1_SIZE, MEMORY_SINGLE_RESPONSE_V1_SIZE,
    MemoryOpCodeV1, MemoryOpV1, MemorySingleRequestV1, MemorySingleResponseV1,
    opcode_for_single_call,
};

/// Memory operation names that are valid in the Suite 4 batch/single surface.
/// The old `MEM_MAP_IMAGE` extension is deliberately not included.
pub mod opcode {
    pub use super::ops::opcode::{
        MEM_ALLOC_ZERO, MEM_BIND_GLOBAL, MEM_CLEAR_VIEW_PERM, MEM_CLONE_SPAN, MEM_DROP_SPAN,
        MEM_SET_VIEW_PERM, MEM_UNBIND_GLOBAL, MEM_ZERO_SPAN, MEM_CAPTURE_OBJECT_DIRTY,
    };
}

/// Return whether an operation opcode belongs to the normative Suite 4 set.
/// Callers decoding a batch must apply this check to every operation before
/// staging it; retaining the legacy opcode as a deprecated symbol must not turn
/// it into an accepted wire value.
#[inline]
#[must_use]
pub const fn is_suite4_opcode(opcode: MemoryOpCodeV1) -> bool {
    matches!(
        opcode,
        opcode::MEM_ALLOC_ZERO
            | opcode::MEM_CLONE_SPAN
            | opcode::MEM_BIND_GLOBAL
            | opcode::MEM_SET_VIEW_PERM
            | opcode::MEM_CLEAR_VIEW_PERM
            | opcode::MEM_UNBIND_GLOBAL
            | opcode::MEM_ZERO_SPAN
            | opcode::MEM_DROP_SPAN
            | opcode::MEM_CAPTURE_OBJECT_DIRTY
    )
}

/// Validate a decoded operation for Suite 4.  This is intentionally separate
/// from the common V1 request validator so old Suite 2 callers can continue to
/// decode their historical extension while V4 hosts fail closed.
#[inline]
#[must_use]
pub const fn validate_suite4_opcode(op: &MemoryOpV1) -> bool {
    is_suite4_opcode(op.opcode)
}

use crate::protocol::stable_v1::records::core::{AbiHeaderV1, SLOT_ID_NONE, TXPLANE_ABI_V1};

pub const MEMORY_TXN_REQUEST_V1_SIZE: usize = 32;
pub const MEMORY_VIEW_REQUEST_V1_SIZE: usize = 20;
pub const MEMORY_TXN_RESPONSE_V3_SIZE: usize = 48;
pub const MEMBER_ENVELOPE_REGION_V1_SIZE: usize = 16;
/// Suite 4 freezes this value in `ResourceLimitsV1`; it is not guest supplied.
pub const MEMBER_ENVELOPE_CAPACITY_V1: u32 = crate::protocol::stable_v1::records::resource_ledger::MAX_CALL_DATA_BYTES + 4;
/// The inbound envelope is placed at the member heap base.  The heap base is
/// page aligned, but the ABI only relies on this weaker 16-byte contract when
/// a host returns a region to the kernel.
pub const MEMBER_ENVELOPE_ALIGNMENT_V1: u32 = 16;

const ABI_HEADER_LEN: usize = AbiHeaderV1::BYTE_LEN as usize;

fn read_word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Atomic memory transaction request using a complete domain load plan.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryTxnRequestV1 {
    pub header: AbiHeaderV1,
    pub flags: u32,
    pub owner_slot: u32,
    pub destroy_view_id: u32,
    pub op_count: u32,
    pub ops_offset: u32,
    /// Transaction-local handle for the complete `LoadMemberSet(D)`.
    pub domain_load_handle: u32,
}

const _: () = assert!(core::mem::size_of::<MemoryTxnRequestV1>() == MEMORY_TXN_REQUEST_V1_SIZE);

pub type HcallMemoryBatchReqV1 = MemoryTxnRequestV1;

impl MemoryTxnRequestV1 {
    pub const BYTE_LEN: u32 = MEMORY_TXN_REQUEST_V1_SIZE as u32;
    pub const ABI_MAJOR: u16 = (TXPLANE_ABI_V1 >> 16) as u16;
    pub const ABI_MINOR: u16 = (TXPLANE_ABI_V1 & 0xffff) as u16;
    pub const DOMAIN_LOAD_HANDLE_OFFSET: usize = 28;

    pub const fn create_view(
        owner_slot: u32,
        domain_load_handle: u32,
        op_count: u32,
        ops_offset: u32,
    ) -> Self {
        Self::create_view_over(owner_slot, domain_load_handle, op_count, ops_offset, false)
    }

    pub const fn create_view_over(
        owner_slot: u32,
        domain_load_handle: u32,
        op_count: u32,
        ops_offset: u32,
        restore_backing: bool,
    ) -> Self {
        Self {
            header: AbiHeaderV1::v1(Self::BYTE_LEN),
            flags: if restore_backing {
                MEM_TXN_CREATE_VIEW | MEM_TXN_RESTORE_BACKING
            } else {
                MEM_TXN_CREATE_VIEW
            },
            owner_slot,
            destroy_view_id: 0,
            op_count,
            ops_offset,
            domain_load_handle,
        }
    }

    pub const fn ops_only(op_count: u32, ops_offset: u32) -> Self {
        Self {
            header: AbiHeaderV1::v1(Self::BYTE_LEN),
            flags: 0,
            owner_slot: SLOT_ID_NONE,
            destroy_view_id: 0,
            op_count,
            ops_offset,
            domain_load_handle: 0,
        }
    }

    pub const fn destroy_view(destroy_view_id: u32, op_count: u32, ops_offset: u32) -> Self {
        Self {
            header: AbiHeaderV1::v1(Self::BYTE_LEN),
            flags: MEM_TXN_DESTROY_VIEW,
            owner_slot: SLOT_ID_NONE,
            destroy_view_id,
            op_count,
            ops_offset,
            domain_load_handle: 0,
        }
    }

    pub const fn retire_backing(
        owner_slot: u32,
        destroy_view_id: u32,
        op_count: u32,
        ops_offset: u32,
    ) -> Self {
        Self {
            header: AbiHeaderV1::v1(Self::BYTE_LEN),
            flags: MEM_TXN_DESTROY_VIEW | MEM_TXN_RETIRE_BACKING,
            owner_slot,
            destroy_view_id,
            op_count,
            ops_offset,
            domain_load_handle: 0,
        }
    }

    pub const fn replace_backing(
        owner_slot: u32,
        domain_load_handle: u32,
        op_count: u32,
        ops_offset: u32,
    ) -> Self {
        Self {
            header: AbiHeaderV1::v1(Self::BYTE_LEN),
            flags: MEM_TXN_CREATE_VIEW | MEM_TXN_REPLACE_BACKING,
            owner_slot,
            destroy_view_id: 0,
            op_count,
            ops_offset,
            domain_load_handle,
        }
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN as usize {
            return None;
        }
        let word = |index: usize| read_word(bytes, ABI_HEADER_LEN + index * 4);
        Some(Self {
            header: AbiHeaderV1::from_le_bytes(bytes)?,
            flags: word(0),
            owner_slot: word(1),
            destroy_view_id: word(2),
            op_count: word(3),
            ops_offset: word(4),
            domain_load_handle: word(5),
        })
    }

    pub fn to_le_bytes(&self) -> [u8; MEMORY_TXN_REQUEST_V1_SIZE] {
        let mut bytes = [0u8; MEMORY_TXN_REQUEST_V1_SIZE];
        bytes[..ABI_HEADER_LEN].copy_from_slice(&self.header.to_le_bytes());
        for (index, value) in [
            self.flags,
            self.owner_slot,
            self.destroy_view_id,
            self.op_count,
            self.ops_offset,
            self.domain_load_handle,
        ]
        .into_iter()
        .enumerate()
        {
            let offset = ABI_HEADER_LEN + index * 4;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    pub const fn creates_view(&self) -> bool {
        self.flags & MEM_TXN_CREATE_VIEW != 0
    }

    pub const fn destroys_view(&self) -> bool {
        self.flags & MEM_TXN_DESTROY_VIEW != 0
    }

    pub const fn restores_backing(&self) -> bool {
        self.flags & MEM_TXN_RESTORE_BACKING != 0
    }

    pub const fn retires_backing(&self) -> bool {
        self.flags & MEM_TXN_RETIRE_BACKING != 0
    }

    pub const fn replaces_backing(&self) -> bool {
        self.flags & MEM_TXN_REPLACE_BACKING != 0
    }

    pub fn validate(&self, input_len: u32) -> bool {
        if !self.header.accepts(Self::BYTE_LEN)
            || self.header.struct_size != Self::BYTE_LEN
            || self.flags & !MEM_TXN_FLAG_MASK != 0
            || (self.creates_view() && self.destroys_view())
            || (self.restores_backing()
                && (!self.creates_view() || self.retires_backing() || self.replaces_backing()))
            || (self.retires_backing()
                && (!self.destroys_view() || self.creates_view() || self.replaces_backing()))
            || (self.replaces_backing() && (!self.creates_view() || self.destroys_view()))
            // Every CREATE_VIEW names a real process slot; INVALID_SLOT is
            // reserved for operation-only and ordinary DESTROY requests.
            || (self.creates_view() && self.owner_slot == SLOT_ID_NONE)
            || self.creates_view() != (self.domain_load_handle != 0)
            || (!self.creates_view() && !self.retires_backing() && self.owner_slot != SLOT_ID_NONE)
            || (self.retires_backing() && self.owner_slot == SLOT_ID_NONE)
            // A destroy flag without an actual live view id is ambiguous and
            // must not reach the host state machine.
            || (self.destroys_view() && self.destroy_view_id == 0)
            || (!self.destroys_view() && self.destroy_view_id != 0)
        {
            return false;
        }
        let Some(ops_bytes) = self.op_count.checked_mul(MEMORY_OP_V1_SIZE as u32) else {
            return false;
        };
        self.ops_offset
            .checked_add(ops_bytes)
            .is_some_and(|end| end <= input_len)
    }
}

/// Suite 4 batch response.  Unlike the historical 32-byte response, this
/// carries the host-derived inbound envelope regions for every loaded member
/// and the generation that makes those regions transaction-local.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Memory family 6 adds one dirty handle per CAPTURE operation, in operation order.
/// Zero denotes a clean interval; cleanup tokens are never dirty identities.
pub struct MemoryTxnResponseV3 {
    pub header: AbiHeaderV1,
    pub created_view_id: u32,
    pub created_span_count: u32,
    pub created_spans_offset: u32,
    pub member_region_count: u32,
    pub member_regions_offset: u32,
    pub failed_op_index: u32,
    pub detail: u32,
    pub reserved: u32,
    pub dirty_handle_count: u32,
    pub dirty_handles_offset: u32,
}

const _: () = assert!(core::mem::size_of::<MemoryTxnResponseV3>() == MEMORY_TXN_RESPONSE_V3_SIZE);

pub type HcallMemoryBatchRespV3 = MemoryTxnResponseV3;

impl MemoryTxnResponseV3 {
    pub const BYTE_LEN: u32 = MEMORY_TXN_RESPONSE_V3_SIZE as u32;

    #[must_use]
    pub const fn ok(created_view_id: u32) -> Self {
        Self {
            header: AbiHeaderV1::v1(Self::BYTE_LEN),
            created_view_id,
            created_span_count: 0,
            created_spans_offset: 0,
            member_region_count: 0,
            member_regions_offset: 0,
            failed_op_index: 0,
            detail: 0,
            reserved: 0,
            dirty_handle_count: 0,
            dirty_handles_offset: 0,
        }
    }

    #[must_use]
    pub const fn with_regions(
        created_view_id: u32,
        member_region_count: u32,
        member_regions_offset: u32,
    ) -> Self {
        Self {
            member_region_count,
            member_regions_offset,
            ..Self::ok(created_view_id)
        }
    }

    #[must_use]
    pub const fn fail(failed_op_index: u32, detail: u32) -> Self {
        Self {
            header: AbiHeaderV1::v1(Self::BYTE_LEN),
            created_view_id: 0,
            created_span_count: 0,
            created_spans_offset: 0,
            member_region_count: 0,
            member_regions_offset: 0,
            failed_op_index,
            detail,
            reserved: 0,
            dirty_handle_count: 0,
            dirty_handles_offset: 0,
        }
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN as usize {
            return None;
        }
        Some(Self {
            header: AbiHeaderV1::from_le_bytes(bytes)?,
            created_view_id: read_word(bytes, ABI_HEADER_LEN),
            created_span_count: read_word(bytes, ABI_HEADER_LEN + 4),
            created_spans_offset: read_word(bytes, ABI_HEADER_LEN + 8),
            member_region_count: read_word(bytes, ABI_HEADER_LEN + 12),
            member_regions_offset: read_word(bytes, ABI_HEADER_LEN + 16),
            failed_op_index: read_word(bytes, ABI_HEADER_LEN + 20),
            detail: read_word(bytes, ABI_HEADER_LEN + 24),
            reserved: read_word(bytes, ABI_HEADER_LEN + 28),
            dirty_handle_count: read_word(bytes, ABI_HEADER_LEN + 32),
            dirty_handles_offset: read_word(bytes, ABI_HEADER_LEN + 36),
        })
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; MEMORY_TXN_RESPONSE_V3_SIZE] {
        let mut bytes = [0u8; MEMORY_TXN_RESPONSE_V3_SIZE];
        bytes[..ABI_HEADER_LEN].copy_from_slice(&self.header.to_le_bytes());
        for (index, value) in [
            self.created_view_id,
            self.created_span_count,
            self.created_spans_offset,
            self.member_region_count,
            self.member_regions_offset,
            self.failed_op_index,
            self.detail,
            self.reserved,
            self.dirty_handle_count,
            self.dirty_handles_offset,
        ]
        .into_iter()
        .enumerate()
        {
            let offset = ABI_HEADER_LEN + index * 4;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    /// Validate output-relative ranges.  Region contents are checked with
    /// [`MemberEnvelopeRegionV1::validate_set`] once the host has decoded them.
    #[must_use]
    #[inline(never)]
    pub fn validate(&self, output_len: u32) -> bool {
        if output_len < Self::BYTE_LEN || !self.header.accepts(Self::BYTE_LEN)
            || self.header.struct_size != Self::BYTE_LEN || self.reserved != 0
            || self.dirty_handle_count > super::resource_budget::ACTIVE_PROJECTIONS {
            return false;
        }
        // V3 has one canonical packed order: spans, member regions, captures.
        // Exact offsets/lengths prove disjointness without a pairwise overlap
        // scan, and also reject holes, reordered arrays and stale visible tails.
        let mut cursor = Self::BYTE_LEN;
        for (offset, count, width) in [
            (self.created_spans_offset, self.created_span_count, 4),
            (self.member_regions_offset, self.member_region_count, MEMBER_ENVELOPE_REGION_V1_SIZE as u32),
            (self.dirty_handles_offset, self.dirty_handle_count, 4),
        ] {
            if offset != if count == 0 { 0 } else { cursor } { return false; }
            let Some(end) = count.checked_mul(width).and_then(|len| cursor.checked_add(len)) else { return false; };
            cursor = end;
        }
        cursor == output_len
    }

    /// Decode and validate all host-derived member regions from an output
    /// buffer.  The returned slice is borrowed from `output`; no allocation or
    /// guest-provided region metadata is accepted.  This count-only helper
    /// intentionally cannot prove membership in a particular load plan; when
    /// that plan is available, callers must use
    /// [`Self::decode_member_regions_for_members`] to fail closed on missing or
    /// unknown members.
    pub fn decode_member_regions<'a>(
        &self,
        output: &'a [u8],
        expected_member_count: u32,
        expected_generation: u32,
    ) -> Option<MemberEnvelopeRegionIter<'a>> {
        if !self.validate(u32::try_from(output.len()).ok()?)
            || self.member_region_count != expected_member_count
            || expected_generation == 0
        {
            return None;
        }
        let start = usize::try_from(self.member_regions_offset).ok()?;
        let end = start.checked_add(
            usize::try_from(self.member_region_count)
                .ok()?
                .checked_mul(MemberEnvelopeRegionV1::BYTE_LEN)?,
        )?;
        let bytes = output.get(start..end)?;
        // Validate every row before exposing the iterator. A `filter_map` that
        // silently dropped malformed rows would turn a duplicate/missing member
        // into an apparently shorter successful response.
        let mut previous_end = None;
        let mut previous_member = None;
        for row in bytes.chunks_exact(MemberEnvelopeRegionV1::BYTE_LEN) {
            let region = MemberEnvelopeRegionV1::from_le_bytes(row)?;
            let end = region.envelope_base.checked_add(region.envelope_capacity)?;
            if !region.validate()
                || region.slot_generation != expected_generation
                || previous_member.is_some_and(|previous| region.member_index <= previous)
                || previous_end.is_some_and(|previous| region.envelope_base < previous)
            {
                return None;
            }
            previous_member = Some(region.member_index);
            previous_end = Some(end);
        }
        Some(MemberEnvelopeRegionIter { bytes, index: 0 })
    }

    /// Decode a CREATE_VIEW response against the exact frozen member set.
    ///
    /// `expected_member_indices` is supplied by the trusted load-plan
    /// resolver, never by guest memory.  It is intentionally a slice rather
    /// than a count so callers can reject a non-contiguous or filtered set
    /// before exposing any execution-local region table.
    pub fn decode_member_regions_for_members<'a>(
        &self,
        output: &'a [u8],
        expected_member_indices: &[u32],
        expected_generation: u32,
    ) -> Option<MemberEnvelopeRegionIter<'a>> {
        if self.member_region_count as usize != expected_member_indices.len()
            || expected_generation == 0
            || expected_member_indices
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || !self.validate(u32::try_from(output.len()).ok()?)
        {
            return None;
        }
        let start = usize::try_from(self.member_regions_offset).ok()?;
        let end = start.checked_add(
            expected_member_indices
                .len()
                .checked_mul(MemberEnvelopeRegionV1::BYTE_LEN)?,
        )?;
        let bytes = output.get(start..end)?;
        let mut previous_end = None;
        for (index, row) in bytes
            .chunks_exact(MemberEnvelopeRegionV1::BYTE_LEN)
            .enumerate()
        {
            let region = MemberEnvelopeRegionV1::from_le_bytes(row)?;
            let end = region.envelope_base.checked_add(region.envelope_capacity)?;
            if region.member_index != expected_member_indices[index]
                || !region.validate()
                || region.slot_generation != expected_generation
                || previous_end.is_some_and(|previous| region.envelope_base < previous)
            {
                return None;
            }
            previous_end = Some(end);
        }
        Some(MemberEnvelopeRegionIter { bytes, index: 0 })
    }
}

/// Host-derived inbound envelope region for one member.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberEnvelopeRegionV1 {
    pub member_index: u32,
    pub envelope_base: u32,
    pub envelope_capacity: u32,
    pub slot_generation: u32,
}

const _: () =
    assert!(core::mem::size_of::<MemberEnvelopeRegionV1>() == MEMBER_ENVELOPE_REGION_V1_SIZE);

impl MemberEnvelopeRegionV1 {
    pub const BYTE_LEN: usize = MEMBER_ENVELOPE_REGION_V1_SIZE;

    #[must_use]
    pub const fn new(member_index: u32, envelope_base: u32, slot_generation: u32) -> Self {
        Self {
            member_index,
            envelope_base,
            envelope_capacity: MEMBER_ENVELOPE_CAPACITY_V1,
            slot_generation,
        }
    }

    #[must_use]
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0u8; Self::BYTE_LEN];
        for (index, value) in [
            self.member_index,
            self.envelope_base,
            self.envelope_capacity,
            self.slot_generation,
        ]
        .into_iter()
        .enumerate()
        {
            bytes[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return None;
        }
        Some(Self {
            member_index: read_word(bytes, 0),
            envelope_base: read_word(bytes, 4),
            envelope_capacity: read_word(bytes, 8),
            slot_generation: read_word(bytes, 12),
        })
    }

    #[must_use]
    pub const fn validate(self) -> bool {
        self.envelope_capacity == MEMBER_ENVELOPE_CAPACITY_V1
            && self.envelope_base % MEMBER_ENVELOPE_ALIGNMENT_V1 == 0
            && self.slot_generation != 0
            && self
                .envelope_base
                .checked_add(self.envelope_capacity)
                .is_some()
    }

    #[must_use]
    pub const fn contains(self, address: u32, length: u32) -> bool {
        if !self.validate() {
            return false;
        }
        let Some(end) = address.checked_add(length) else {
            return false;
        };
        let Some(region_end) = self.envelope_base.checked_add(self.envelope_capacity) else {
            return false;
        };
        address >= self.envelope_base && end <= region_end
    }

    /// Check all rows returned for one CREATE_VIEW response.  Rows must be
    /// member-index ordered, unique, generation-matched and non-overlapping.
    /// This count-only form does not know the trusted load-plan membership;
    /// use [`Self::validate_set_for_members`] when that set is available.
    #[must_use]
    pub fn validate_set(regions: &[Self], expected_member_count: u32, generation: u32) -> bool {
        if regions.len() != expected_member_count as usize || generation == 0 {
            return false;
        }
        let mut previous_end = None;
        for (index, region) in regions.iter().copied().enumerate() {
            if !region.validate()
                || region.slot_generation != generation
                || (index > 0 && region.member_index <= regions[index - 1].member_index)
            {
                return false;
            }
            let Some(end) = region.envelope_base.checked_add(region.envelope_capacity) else {
                return false;
            };
            if previous_end.is_some_and(|previous| region.envelope_base < previous) {
                return false;
            }
            previous_end = Some(end);
        }
        true
    }

    /// Validate rows against an explicit trusted member-index set.  This is
    /// useful when the load-plan resolver has a sparse intermediate set and
    /// wants the ABI layer to fail closed without first allocating a dense
    /// vector.
    #[must_use]
    pub fn validate_set_for_members(
        regions: &[Self],
        expected_member_indices: &[u32],
        generation: u32,
    ) -> bool {
        if generation == 0
            || regions.len() != expected_member_indices.len()
            || expected_member_indices
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return false;
        }
        let mut previous_end = None;
        for (index, region) in regions.iter().copied().enumerate() {
            if region.member_index != expected_member_indices[index]
                || !region.validate()
                || region.slot_generation != generation
            {
                return false;
            }
            let Some(end) = region.envelope_base.checked_add(region.envelope_capacity) else {
                return false;
            };
            if previous_end.is_some_and(|previous| region.envelope_base < previous) {
                return false;
            }
            previous_end = Some(end);
        }
        true
    }
}

/// Borrowed iterator over a validated response region table.
#[derive(Clone, Copy, Debug)]
pub struct MemberEnvelopeRegionIter<'a> {
    bytes: &'a [u8],
    index: usize,
}

impl<'a> Iterator for MemberEnvelopeRegionIter<'a> {
    type Item = MemberEnvelopeRegionV1;

    fn next(&mut self) -> Option<Self::Item> {
        let start = self.index.checked_mul(MemberEnvelopeRegionV1::BYTE_LEN)?;
        let row = self
            .bytes
            .get(start..start + MemberEnvelopeRegionV1::BYTE_LEN)?;
        self.index += 1;
        MemberEnvelopeRegionV1::from_le_bytes(row)
    }
}

/// Dedicated view lifecycle request. V4 removes the unused trailing word.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryViewRequestV1 {
    pub header: AbiHeaderV1,
    pub owner_slot: u32,
    pub memory_view_id: u32,
    pub domain_load_handle: u32,
}

const _: () = assert!(core::mem::size_of::<MemoryViewRequestV1>() == MEMORY_VIEW_REQUEST_V1_SIZE);

impl MemoryViewRequestV1 {
    pub const BYTE_LEN: u32 = MEMORY_VIEW_REQUEST_V1_SIZE as u32;
    pub const DOMAIN_LOAD_HANDLE_OFFSET: usize = 16;

    pub const fn create(owner_slot: u32, domain_load_handle: u32) -> Self {
        Self {
            header: AbiHeaderV1::v1(Self::BYTE_LEN),
            owner_slot,
            memory_view_id: 0,
            domain_load_handle,
        }
    }

    pub const fn destroy(memory_view_id: u32) -> Self {
        Self {
            header: AbiHeaderV1::v1(Self::BYTE_LEN),
            owner_slot: SLOT_ID_NONE,
            memory_view_id,
            domain_load_handle: 0,
        }
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::BYTE_LEN as usize {
            return None;
        }
        Some(Self {
            header: AbiHeaderV1::from_le_bytes(bytes)?,
            owner_slot: read_word(bytes, ABI_HEADER_LEN),
            memory_view_id: read_word(bytes, ABI_HEADER_LEN + 4),
            domain_load_handle: read_word(bytes, ABI_HEADER_LEN + 8),
        })
    }

    pub fn to_le_bytes(&self) -> [u8; MEMORY_VIEW_REQUEST_V1_SIZE] {
        let mut bytes = [0u8; MEMORY_VIEW_REQUEST_V1_SIZE];
        bytes[..ABI_HEADER_LEN].copy_from_slice(&self.header.to_le_bytes());
        for (index, value) in [
            self.owner_slot,
            self.memory_view_id,
            self.domain_load_handle,
        ]
        .into_iter()
        .enumerate()
        {
            let offset = ABI_HEADER_LEN + index * 4;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    pub fn validate(&self) -> bool {
        if !self.header.accepts(Self::BYTE_LEN) || self.header.struct_size != Self::BYTE_LEN {
            return false;
        }
        if self.owner_slot == SLOT_ID_NONE {
            self.domain_load_handle == 0 && self.memory_view_id != 0
        } else {
            self.domain_load_handle != 0 && self.memory_view_id == 0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_capture_wire_is_batch_only_and_response_ranges_are_disjoint() {
        let op = MemoryOpV1::capture_object_dirty(2, 0x10000, 17, 3, 4, 5);
        assert!(validate_suite4_opcode(&op));
        assert_eq!(op.opcode, 10); // retired image opcode 9 stays forbidden
        assert!(!MemorySingleRequestV1::new(op).validate(op.opcode));
        let mut response = MemoryTxnResponseV3::ok(0);
        response.dirty_handle_count = 128;
        response.dirty_handles_offset = 48;
        assert!(response.validate(48 + 128 * 4));
        assert_eq!(MemoryTxnResponseV3::from_le_bytes(&response.to_le_bytes()), Some(response));
        assert!(!response.validate(48 + 128 * 4 - 1));
        response.dirty_handle_count = 129;
        assert!(!response.validate(48 + 129 * 4));
        response.dirty_handle_count = 1;
        response.created_span_count = 1;
        response.created_spans_offset = 48;
        assert!(!response.validate(56));
        response.dirty_handles_offset = 52;
        assert!(response.validate(56));
        assert!(!response.validate(60), "trailing bytes are not canonical");
        response.created_spans_offset = 52;
        response.dirty_handles_offset = 48;
        assert!(!response.validate(56), "reordering is not canonical");
        response.created_spans_offset = 48;
        response.member_region_count = 1;
        response.member_regions_offset = 52;
        response.dirty_handles_offset = 68;
        assert!(response.validate(72));
        response.dirty_handles_offset = 64;
        assert!(!response.validate(72), "overlapping ranges");
    }

    #[test]
    fn v4_memory_layout_and_golden_bytes_are_stable() {
        let request = MemoryViewRequestV1::create(3, 9);
        assert_eq!(MemoryViewRequestV1::BYTE_LEN, 20);
        assert_eq!(MemoryViewRequestV1::DOMAIN_LOAD_HANDLE_OFFSET, 16);
        assert_eq!(
            request.to_le_bytes(),
            [1, 0, 0, 0, 20, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0]
        );
        assert_eq!(
            MemoryViewRequestV1::from_le_bytes(&request.to_le_bytes()),
            Some(request)
        );

        let batch = MemoryTxnRequestV1::create_view(3, 9, 0, 32);
        assert_eq!(MemoryTxnRequestV1::DOMAIN_LOAD_HANDLE_OFFSET, 28);
        assert_eq!(
            MemoryTxnRequestV1::from_le_bytes(&batch.to_le_bytes()),
            Some(batch)
        );
    }

    #[test]
    fn v4_memory_rejects_missing_or_stray_load_handles() {
        let mut create = MemoryViewRequestV1::create(3, 9);
        create.domain_load_handle = 0;
        assert!(!create.validate());

        let mut destroy = MemoryViewRequestV1::destroy(7);
        destroy.domain_load_handle = 1;
        assert!(!destroy.validate());

        let mut batch = MemoryTxnRequestV1::ops_only(0, 32);
        batch.domain_load_handle = 1;
        assert!(!batch.validate(32));

        let mut invalid_owner = MemoryTxnRequestV1::create_view(3, 9, 0, 32);
        invalid_owner.owner_slot = SLOT_ID_NONE;
        assert!(!invalid_owner.validate(32));

        let invalid_destroy = MemoryTxnRequestV1::destroy_view(0, 0, 32);
        assert!(!invalid_destroy.validate(32));
    }

    #[test]
    fn response_v2_carries_generation_bound_member_regions() {
        let response = MemoryTxnResponseV3::with_regions(7, 2, 48);
        assert_eq!(response.to_le_bytes().len(), 48);
        let mut output = [0u8; 80];
        output[..48].copy_from_slice(&response.to_le_bytes());
        let first = MemberEnvelopeRegionV1::new(0, 0x1000, 9);
        let second = MemberEnvelopeRegionV1::new(1, 0x6000, 9);
        output[48..64].copy_from_slice(&first.to_le_bytes());
        output[64..80].copy_from_slice(&second.to_le_bytes());
        assert!(response.validate(output.len() as u32));
        let mut regions = response.decode_member_regions(&output, 2, 9).unwrap();
        assert_eq!(regions.next(), Some(first));
        assert_eq!(regions.next(), Some(second));
        assert_eq!(regions.next(), None);
        assert!(MemberEnvelopeRegionV1::validate_set(&[first, second], 2, 9));
        assert!(!MemberEnvelopeRegionV1::validate_set(
            &[first, second],
            2,
            8
        ));
        assert!(
            response
                .decode_member_regions_for_members(&output, &[0, 1], 9)
                .is_some()
        );
    }

    #[test]
    fn response_v2_rejects_legacy_shape_and_bad_region() {
        let response = MemoryTxnResponseV3::ok(1);
        assert!(response.validate(48));
        assert!(!response.validate(47));
        // A non-zero offset for an empty table is not canonical.
        let mut malformed = response;
        malformed.member_regions_offset = 48;
        assert!(!malformed.validate(48));
        let mut region = MemberEnvelopeRegionV1::new(0, u32::MAX - 1, 1);
        assert!(!region.contains(u32::MAX - 1, 4));
        assert!(!region.validate());
        region.envelope_capacity = 259;
        assert!(!region.validate());
    }

    #[test]
    fn response_generic_and_exact_member_set_validation_are_distinct() {
        let response = MemoryTxnResponseV3::with_regions(7, 2, 48);
        let mut output = [0u8; 80];
        output[..48].copy_from_slice(&response.to_le_bytes());
        output[48..64].copy_from_slice(&MemberEnvelopeRegionV1::new(0, 0x1000, 1).to_le_bytes());
        output[64..80].copy_from_slice(&MemberEnvelopeRegionV1::new(3, 0x6000, 1).to_le_bytes());
        // The generic helper only promises ordering/uniqueness and remains
        // useful for callers that have not yet resolved the frozen set.
        assert!(response.decode_member_regions(&output, 2, 1).is_some());
        assert!(
            response
                .decode_member_regions_for_members(&output, &[0, 1], 1)
                .is_none()
        );
        assert!(
            response
                .decode_member_regions_for_members(&output, &[0, 3], 1)
                .is_some()
        );
        assert!(
            response
                .decode_member_regions_for_members(&output, &[0, 0], 1)
                .is_none()
        );
        assert!(MemberEnvelopeRegionV1::validate_set(
            &[
                MemberEnvelopeRegionV1::new(0, 0x1000, 1),
                MemberEnvelopeRegionV1::new(3, 0x6000, 1),
            ],
            2,
            1
        ));
        assert!(MemberEnvelopeRegionV1::validate_set_for_members(
            &[
                MemberEnvelopeRegionV1::new(10, 0x1000, 1),
                MemberEnvelopeRegionV1::new(12, 0x6000, 1),
            ],
            &[10, 12],
            1
        ));
        assert!(!MemberEnvelopeRegionV1::validate_set_for_members(
            &[
                MemberEnvelopeRegionV1::new(10, 0x1000, 1),
                MemberEnvelopeRegionV1::new(12, 0x6000, 1),
            ],
            &[10, 10],
            1
        ));
    }

    #[test]
    fn envelope_region_requires_16_byte_alignment() {
        let mut region = MemberEnvelopeRegionV1::new(0, 0x1000, 1);
        assert!(region.validate());
        region.envelope_base += 4;
        assert!(!region.validate());
    }

    #[test]
    fn suite4_opcode_surface_excludes_the_legacy_image_extension() {
        let ordinary = MemoryOpV1::alloc_zero(1);
        assert!(is_suite4_opcode(ordinary.opcode));
        assert!(validate_suite4_opcode(&ordinary));

        #[allow(deprecated)]
        let legacy = MemoryOpV1 {
            opcode: 9, // Retired opcode: a negative vector, not a public symbol.
            ..MemoryOpV1::default()
        };
        assert!(!is_suite4_opcode(legacy.opcode));
        assert!(!validate_suite4_opcode(&legacy));
    }
}
