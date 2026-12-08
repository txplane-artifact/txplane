//! Current-design Entry ABI with independently bounded input/output positions.
//!
//! Production entry bundles use the counted EAC2 / EAP2 record revisions.
//! Native fixed-capacity records remain tooling/compatibility values, not the
//! Kernel's storage representation. The function ABI is the sole authority;
//! its access plan is a uniquely derived cache. Object values retain the
//! 24-byte REQUEST/VIEW/RETURN_REF encoding.

mod string_value;
mod struct_value;
mod vector_u32;
pub use string_value::*;
pub use struct_value::*;
pub use vector_u32::*;
pub const ENTRY_PLAN_NATIVE_STRING_FLAG: u32 = 0x8000_0000;
mod normalization;
mod value_layout;
pub use value_layout::*;
mod compact;
#[cfg(test)]
mod value_layout_tests;
pub use compact::*;
#[cfg(test)]
mod compact_tests;
mod wire_view;
pub use normalization::call_normalization_offset;
pub use wire_view::EntryAbiWireView;

use crate::protocol::stable_v1::records::contract_table::{
    CONTRACT_HANDLE_INVALID, CONTRACT_TABLE_MAX_ENTRIES, ContractTableEntryV1, ContractTableV1,
};
use crate::protocol::stable_v1::records::domain::domain_catalog::DomainCatalogV1;
use crate::protocol::stable_v1::records::layout::shared::POOL_ABI_RESERVATION_BASE;

/// Wire magic `"EAB0"` (little-endian).
pub const ENTRY_ABI_TABLE_MAGIC: u32 = u32::from_le_bytes(*b"EAB0");
pub const ENTRY_ABI_TABLE_VERSION: u32 = 4;

/// Immediately after CTT0 (16-byte aligned).
pub const ENTRY_ABI_TABLE_OFFSET: u32 = super::layout::shared::ENTRY_DIRECTORY_OFFSET;

pub const ENTRY_ABI_MAX_ENTRIES: usize = CONTRACT_TABLE_MAX_ENTRIES;
/// Maximum external functions carried by one Suite 4 entry-metadata bundle.
///
/// This is independent from [`ENTRY_ABI_MAX_ENTRIES`]: ContractTable has one
/// identity row per imported contract, while EntryMetadataBundle contains all
/// externally callable functions of those contracts.
pub const ENTRY_METADATA_MAX_ENTRIES: usize =
    super::super::resource_budget::EXTERNAL_ENTRIES as usize;
pub const ENTRY_ABI_MAX_TYPES: usize =
    super::super::resource_budget::ABI_POSITIONS_PER_DIRECTION as usize;
pub const ENTRY_ABI_MAX_OBJECTS_PER_DIRECTION: usize =
    super::super::resource_budget::OBJECT_POSITIONS_PER_DIRECTION as usize;
pub const ENTRY_ABI_MAX_OBJECT_SLOTS: usize = 2 * ENTRY_ABI_MAX_OBJECTS_PER_DIRECTION;

/// Profile caps inherited by the current suite.
pub use crate::protocol::stable_v1::records::resource_ledger::{
    MAX_CALL_DATA_BYTES, MAX_RETURN_BYTES,
};

/// Ordinary little-endian `u32` value (4 bytes).
pub const ABI_TY_U32: u32 = 1;
/// Fixed 24-byte [`ObjectValueSlotV1`] (Grant REQUEST→VIEW = T57 5c).
pub const ABI_TY_OBJECT: u32 = 2;
/// Packed `u32` handle chain: length in `0..=`[`H1_HANDLE_CHAIN_MAX_BYTES`], multiple of 4.
pub const ABI_TY_U32_CHAIN: u32 = 3;
/// Exactly 256 ordinary bytes, inline and without a length prefix.
/// May be composed with other positions within the directional payload budget.
/// It carries no object identity, Grant or memory-view authority.
pub const ABI_TY_BYTES256: u32 = 4;
/// Bounded BCS vector<u32>; input-only, final position. Unknown to older candidates.
pub const ABI_TY_VECTOR_U32: u32 = 7;
/// UTF-8 string with a canonical BCS byte-length prefix, input-only.
pub const ABI_TY_STRING: u32 = 8;

/// Ordinary source metadata types. OBJECT values use explicit slot bindings.
/// Both directions share these tags and the access-plan byte/position budgets.
pub fn ordinary_type_tag(name: &str) -> Option<u32> {
    match name {
        "u32" => Some(ABI_TY_U32),
        "vector<u32>" => Some(ABI_TY_VECTOR_U32),
        "string" => Some(ABI_TY_STRING),
        "bytes256" => Some(ABI_TY_BYTES256),
        _ => match StructValueSchema::parse(name) {
            Some(schema) => schema.shape.tag(),
            None => value_layout::declared_byte_type(name),
        },
    }
}
pub const FIXED_BYTES256_LEN: u32 = 256;
/// H1 remaining-handle blob (root 4 or 5 words; nested CALL at most 4 after the root pops one).
pub const H1_HANDLE_CHAIN_MAX_WORDS: u32 = 5;
pub const H1_HANDLE_CHAIN_MAX_BYTES: u32 = H1_HANDLE_CHAIN_MAX_WORDS * 4;

pub const OBJECT_VALUE_SLOT_BYTES: u32 = 24;
/// All-zero slot. A `DOMAIN_BOUND` position requires the sender to
/// write this and nothing else; GK overwrites it with a `VIEW`.
pub const OBJECT_VALUE_NONE: u32 = 0;
pub const OBJECT_VALUE_REQUEST: u32 = 1;
pub const OBJECT_VALUE_VIEW: u32 = 2;
/// Callee RETURN: `word0` is a transaction-local ObjectRef/GrantID and all
/// remaining words are zero. The Kernel resolves it while the child Frame is
/// still live; a callee never submits ObjectID/address/length/rights.
pub const OBJECT_VALUE_RETURN_REF: u32 = 3;

pub const INVALID_GRANT_ID: u32 = u32::MAX;
pub const INVALID_OBJECT_ID: u32 = u32::MAX;

pub const GRANT_READ: u32 = 1;
pub const GRANT_WRITE: u32 = 2;
pub const GRANT_RIGHTS_MASK: u32 = GRANT_READ | GRANT_WRITE;

/// V1 rights are non-empty; WRITE never exists without READ.
#[inline]
pub const fn rights_are_well_formed(rights: u32) -> bool {
    rights != 0
        && rights & !GRANT_RIGHTS_MASK == 0
        && (rights & GRANT_WRITE == 0 || rights & GRANT_READ != 0)
}

/// Binding-local immutable configuration reference. The offset is relative to
/// the containing `EntryMetadataBundleV1`, never a guest/host pointer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyConfigRefV1 {
    pub config_offset: u32,
    pub config_length: u32,
}

impl PolicyConfigRefV1 {
    pub const BYTE_LEN: u32 = 8;

    #[must_use]
    pub const fn none() -> Self {
        Self {
            config_offset: 0,
            config_length: 0,
        }
    }

    #[must_use]
    pub fn checked_range(
        self,
        config_region_start: u32,
        bundle_length: u32,
    ) -> Option<core::ops::Range<usize>> {
        if self == Self::none() {
            return Some(0..0);
        }
        if self.config_offset == 0
            || self.config_length == 0
            || self.config_offset & 3 != 0
            || self.config_offset < config_region_start
        {
            return None;
        }
        let end = self.config_offset.checked_add(self.config_length)?;
        if end > bundle_length {
            return None;
        }
        Some(self.config_offset as usize..end as usize)
    }

    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; Self::BYTE_LEN as usize] {
        let mut bytes = [0u8; Self::BYTE_LEN as usize];
        let offset = self.config_offset.to_le_bytes();
        let length = self.config_length.to_le_bytes();
        bytes[0] = offset[0];
        bytes[1] = offset[1];
        bytes[2] = offset[2];
        bytes[3] = offset[3];
        bytes[4] = length[0];
        bytes[5] = length[1];
        bytes[6] = length[2];
        bytes[7] = length[3];
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN as usize {
            return None;
        }
        Some(Self {
            config_offset: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            config_length: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
        })
    }
}

/// `ObjectPolicyBinding.Source` for an object supplied by the caller.
pub const OBJECT_SOURCE_SENDER_PROVIDED: u32 = 0;
/// `ObjectPolicyBinding.Source`: the callee's own bound state, named by a
/// `BoundStateKey`. See [`ObjectSlotPlanV1::source`].
pub const OBJECT_SOURCE_DOMAIN_BOUND: u32 = 1;

/// Legal `ObjectValueSlotV1.kind` a sender may present for `direction = INPUT`.
///
/// The required input kind depends on the position's `Source`:
/// a `DOMAIN_BOUND` position must carry [`OBJECT_VALUE_NONE`], and a forged
/// [`OBJECT_VALUE_REQUEST`] there has to fail deterministically.
#[inline]
pub const fn expected_input_object_kind(source: u32) -> u32 {
    match source {
        OBJECT_SOURCE_DOMAIN_BOUND => OBJECT_VALUE_NONE,
        _ => OBJECT_VALUE_REQUEST,
    }
}

/// No object policy is bound; `PolicyID` uses the common invalid sentinel.
pub const OBJECT_POLICY_NONE: u32 = u32::MAX;
/// Built-in ReadOnly: child `R`, Frame, parent Keep.
pub const OBJECT_POLICY_READ_ONLY: u32 = 1;
/// Built-in ReadWrite: child `R|W`, Frame, parent Suspend.
pub const OBJECT_POLICY_READ_WRITE: u32 = 2;
/// Built-in LinearTransfer: Domain receiver, parent Consume (T5 §8.1).
pub const OBJECT_POLICY_LINEAR_TRANSFER: u32 = 3;
/// First PolicyID an externally supplied policy may claim; 1–3 stay built-in and
/// 4..15 stay reserved.
///
/// This partitions the id space that [`EntryAbiRecordV1::object_policy_ids`] draws
/// from, so it belongs to the frozen entry-ABI surface. It used to live in
/// `kernel_module` (a T7/T8 draft), which made this module — governed by the frozen
/// entry ABI — depend on an unfrozen module and prevented gating that draft off.
/// `kernel_module` re-exports it; who defines a policy in the range is still T7's.
pub const OBJECT_POLICY_PIC_MIN: u32 = 16;

/// True for the three built-in object policies (Policy PIC starts at [`OBJECT_POLICY_PIC_MIN`]).
#[inline]
pub const fn is_builtin_object_policy(id: u32) -> bool {
    id == OBJECT_POLICY_READ_ONLY
        || id == OBJECT_POLICY_READ_WRITE
        || id == OBJECT_POLICY_LINEAR_TRANSFER
}

/// Layout-legal PolicyID: built-in 1/2/3 or PIC range (`id >= 16`). Admission is Host PolicySet.
#[inline]
pub const fn is_layout_object_policy(id: u32) -> bool {
    is_builtin_object_policy(id) || (id >= OBJECT_POLICY_PIC_MIN && id != OBJECT_POLICY_NONE)
}

/// `ObjectValueSlotV1` has six little-endian words carrying
/// [`OBJECT_VALUE_NONE`], [`OBJECT_VALUE_REQUEST`], [`OBJECT_VALUE_VIEW`] or
/// [`OBJECT_VALUE_RETURN_REF`].
///
/// A sender writes `NONE` (all zero) or `REQUEST`; GK replaces both with `VIEW`
/// once the Grant is derived, so a callee only ever observes `VIEW`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectValueSlotV1 {
    pub kind: u32,
    pub word0: u32,
    pub word1: u32,
    pub word2: u32,
    pub word3: u32,
    pub word4: u32,
}

impl ObjectValueSlotV1 {
    pub const BYTE_LEN: u32 = OBJECT_VALUE_SLOT_BYTES;

    /// Parent REQUEST: `GrantID`, requested rights and three zero reserved words.
    ///
    /// A V1 request deliberately has no byte-range fields: the complete ObjectID
    /// is the sole authorization and projection unit.
    #[inline]
    pub const fn request(grant_id: u32, rights: u32) -> Self {
        Self {
            kind: OBJECT_VALUE_REQUEST,
            word0: grant_id,
            word1: rights,
            word2: 0,
            word3: 0,
            word4: 0,
        }
    }

    /// Receiver VIEW: `GrantID`, stable `ObjectID`, data address, length and rights.
    #[inline]
    pub const fn view(
        grant_id: u32,
        object_id: u32,
        object_base: u32,
        object_len: u32,
        rights: u32,
    ) -> Self {
        Self {
            kind: OBJECT_VALUE_VIEW,
            word0: grant_id,
            word1: object_id,
            word2: object_base,
            word3: object_len,
            word4: rights,
        }
    }

    /// Callee RETURN reference. V1 reuses the current Frame's GrantID as its
    /// transaction-local ObjectRef; the Kernel resolves all other fields.
    #[inline]
    pub const fn return_ref(object_ref: u32) -> Self {
        Self {
            kind: OBJECT_VALUE_RETURN_REF,
            word0: object_ref,
            word1: 0,
            word2: 0,
            word3: 0,
            word4: 0,
        }
    }

    #[inline]
    pub const fn request_is_well_formed(self) -> bool {
        self.kind == OBJECT_VALUE_REQUEST
            && self.word0 != INVALID_GRANT_ID
            && rights_are_well_formed(self.word1)
            && self.word2 == 0
            && self.word3 == 0
            && self.word4 == 0
    }

    #[inline]
    pub const fn return_ref_is_well_formed(self) -> bool {
        self.kind == OBJECT_VALUE_RETURN_REF
            && self.word0 != INVALID_GRANT_ID
            && self.word1 == 0
            && self.word2 == 0
            && self.word3 == 0
            && self.word4 == 0
    }

    #[inline]
    pub const fn is_none(self) -> bool {
        self.kind == OBJECT_VALUE_NONE
            && self.word0 == 0
            && self.word1 == 0
            && self.word2 == 0
            && self.word3 == 0
            && self.word4 == 0
    }

    #[inline]
    pub const fn view_is_well_formed(self) -> bool {
        self.kind == OBJECT_VALUE_VIEW
            && self.word0 != INVALID_GRANT_ID
            && self.word1 != INVALID_OBJECT_ID
            && rights_are_well_formed(self.word4)
    }

    #[inline]
    pub const fn is_well_formed_request(self) -> bool {
        self.request_is_well_formed()
    }

    #[inline]
    pub const fn is_well_formed_view(self) -> bool {
        self.view_is_well_formed()
    }

    #[inline]
    pub const fn is_well_formed_return_ref(self) -> bool {
        self.return_ref_is_well_formed()
    }

    #[inline]
    pub fn to_le_bytes(self) -> [u8; OBJECT_VALUE_SLOT_BYTES as usize] {
        let mut out = [0u8; OBJECT_VALUE_SLOT_BYTES as usize];
        out[0..4].copy_from_slice(&self.kind.to_le_bytes());
        out[4..8].copy_from_slice(&self.word0.to_le_bytes());
        out[8..12].copy_from_slice(&self.word1.to_le_bytes());
        out[12..16].copy_from_slice(&self.word2.to_le_bytes());
        out[16..20].copy_from_slice(&self.word3.to_le_bytes());
        out[20..24].copy_from_slice(&self.word4.to_le_bytes());
        out
    }

    #[inline]
    pub fn from_le_bytes(bytes: &[u8; OBJECT_VALUE_SLOT_BYTES as usize]) -> Self {
        Self {
            kind: u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            word0: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            word1: u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
            word2: u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
            word3: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            word4: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
        }
    }
}

pub const OBJECT_DIR_INPUT: u32 = 1;
pub const OBJECT_DIR_RETURN: u32 = 2;

/// One export's type sequence (112 bytes) plus the per-object-slot half of
/// `ObjectPolicyBinding`.
///
/// Each object position has six fields. `Direction` and `ValuePath`
/// stay implicit — V1 objects are top-level values occupying a fixed 24-byte slot,
/// so the position in the param-then-return sequence names them. The other four are
/// the parallel arrays below, all indexed in that same order.
///
/// Grown 64 → 112 on 2026-08-19 to add `Source` / `BoundStateKey` /
/// `LayoutConstraintRef` in one step. All three were already part of the frozen ABI
/// (T3 §301-307 and T5 §429-435 carry a byte-identical definition); the record was
/// simply the last structure on the key path that could not spell `BoundStateKey`,
/// while `BoundStateAccessV1` and the domain descriptor's
/// `bound_state_key_set_ref` already could.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryAbiRecordV1 {
    pub contract_handle: u32,
    pub entry_id: u32,
    pub param_type_count: u32,
    pub return_type_count: u32,
    pub param_types: [u32; ENTRY_ABI_MAX_TYPES],
    pub return_types: [u32; ENTRY_ABI_MAX_TYPES],
    /// Policy id per OBJECT type in param-then-return order (T57 5c).
    /// Only `SENDER_PROVIDED` positions use it.
    pub object_policy_ids: [u32; ENTRY_ABI_MAX_OBJECT_SLOTS],
    /// `ObjectPolicyBinding.Source` per object slot, same order.
    pub object_sources: [u32; ENTRY_ABI_MAX_OBJECT_SLOTS],
    /// `ObjectPolicyBinding.BoundStateKey` per object slot, `0` = absent.
    ///
    /// Required on `DOMAIN_BOUND` positions, and also on `SENDER_PROVIDED` ones whose
    /// policy hands the object to the receiving domain (`ReceiverScope = Domain`).
    /// Membership in the
    /// domain's `BoundStateKeySet` is resolved against `bound_state_key_set_ref`,
    /// which only the host can dereference, so it is not checked here.
    pub object_bound_state_keys: [u32; ENTRY_ABI_MAX_OBJECT_SLOTS],
    /// `ObjectPolicyBinding.LayoutConstraintRef` per object slot, `0` = unconstrained.
    ///
    /// Deploy-time the host must confirm it agrees with the object type declared for
    /// the slot's `BoundStateKey`; that comparison needs the key set, so it is host-side.
    pub object_layout_constraint_refs: [u32; ENTRY_ABI_MAX_OBJECT_SLOTS],
    /// Binding-local config reference per object slot. Appended to the earlier
    /// 112-byte carrier so the complete `ObjectPolicyBinding` has one semantic
    /// source without changing any preceding field offset.
    pub object_policy_config_refs: [PolicyConfigRefV1; ENTRY_ABI_MAX_OBJECT_SLOTS],
}

impl EntryAbiRecordV1 {
    pub const BYTE_LEN: u32 =
        16 + 8 * ENTRY_ABI_MAX_TYPES as u32 + 24 * ENTRY_ABI_MAX_OBJECT_SLOTS as u32;

    /// Canonical little-endian wire encoding used by the transaction-scoped
    /// `EntryMetadataBundleV1`.  Do not use a native `repr(C)` byte copy here:
    /// the ABI is explicitly little-endian on every Host and guest target.
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN as usize] {
        let mut out = [0; Self::BYTE_LEN as usize];
        let mut cursor = 0;
        for word in [
            self.contract_handle,
            self.entry_id,
            self.param_type_count,
            self.return_type_count,
        ] {
            put_word(&mut out, &mut cursor, word);
        }
        for words in [
            &self.param_types[..],
            &self.return_types[..],
            &self.object_policy_ids[..],
            &self.object_sources[..],
            &self.object_bound_state_keys[..],
            &self.object_layout_constraint_refs[..],
        ] {
            for word in words {
                put_word(&mut out, &mut cursor, *word);
            }
        }
        for reference in self.object_policy_config_refs {
            for word in [reference.config_offset, reference.config_length] {
                put_word(&mut out, &mut cursor, word);
            }
        }
        out
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.get(8..12) == Some(&ENTRY_ABI_COMPACT_TAG.to_le_bytes()) {
            return EntryAbiWireView::parse(bytes).map(|view| view.to_record());
        }
        let bytes = bytes.get(..Self::BYTE_LEN as usize)?;
        let mut cursor = 0;
        let contract_handle = take_word(bytes, &mut cursor)?;
        let entry_id = take_word(bytes, &mut cursor)?;
        let param_type_count = take_word(bytes, &mut cursor)?;
        let return_type_count = take_word(bytes, &mut cursor)?;
        Some(Self {
            contract_handle,
            entry_id,
            param_type_count,
            return_type_count,
            param_types: take_words::<ENTRY_ABI_MAX_TYPES>(bytes, &mut cursor)?,
            return_types: take_words::<ENTRY_ABI_MAX_TYPES>(bytes, &mut cursor)?,
            object_policy_ids: take_words::<ENTRY_ABI_MAX_OBJECT_SLOTS>(bytes, &mut cursor)?,
            object_sources: take_words::<ENTRY_ABI_MAX_OBJECT_SLOTS>(bytes, &mut cursor)?,
            object_bound_state_keys: take_words::<ENTRY_ABI_MAX_OBJECT_SLOTS>(bytes, &mut cursor)?,
            object_layout_constraint_refs: take_words::<ENTRY_ABI_MAX_OBJECT_SLOTS>(
                bytes,
                &mut cursor,
            )?,
            object_policy_config_refs: take_policy_config_refs(bytes, &mut cursor)?,
        })
    }

    /// Demo primary export: `fn(u32) -> u32`.
    #[inline]
    pub const fn demo_u32_in_u32_out(contract_handle: u32, entry_id: u32) -> Self {
        Self {
            contract_handle,
            entry_id,
            param_type_count: 1,
            return_type_count: 1,
            param_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
                ABI_TY_U32, 0, 0, 0,
            ]),
            return_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
                ABI_TY_U32, 0, 0, 0,
            ]),
            object_policy_ids: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_sources: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_bound_state_keys: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_layout_constraint_refs: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_policy_config_refs: [PolicyConfigRefV1::none(); ENTRY_ABI_MAX_OBJECT_SLOTS],
        }
    }

    /// H1 primary export: packed handle chain in, `u32` out.
    #[inline]
    pub const fn demo_u32_chain_in_u32_out(contract_handle: u32, entry_id: u32) -> Self {
        Self {
            contract_handle,
            entry_id,
            param_type_count: 1,
            return_type_count: 1,
            param_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
                ABI_TY_U32_CHAIN,
                0,
                0,
                0,
            ]),
            return_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
                ABI_TY_U32, 0, 0, 0,
            ]),
            object_policy_ids: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_sources: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_bound_state_keys: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_layout_constraint_refs: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_policy_config_refs: [PolicyConfigRefV1::none(); ENTRY_ABI_MAX_OBJECT_SLOTS],
        }
    }

    /// Dedicated 5c callee: `fn(Object) -> u32` with a built-in policy.
    #[inline]
    pub const fn object_in_u32_out(contract_handle: u32, entry_id: u32, policy_id: u32) -> Self {
        Self {
            contract_handle,
            entry_id,
            param_type_count: 1,
            return_type_count: 1,
            param_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
                ABI_TY_OBJECT,
                0,
                0,
                0,
            ]),
            return_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
                ABI_TY_U32, 0, 0, 0,
            ]),
            object_policy_ids: crate::protocol::stable_v1::records::entry_abi::abi_words([
                policy_id, 0, 0, 0,
            ]),
            object_sources: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_bound_state_keys: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_layout_constraint_refs: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_policy_config_refs: [PolicyConfigRefV1::none(); ENTRY_ABI_MAX_OBJECT_SLOTS],
        }
    }

    /// W1-8 callee: `fn(Object) -> u32` with `DOMAIN_BOUND` + named key, no policy.
    #[inline]
    pub const fn domain_bound_object_in_u32_out(
        contract_handle: u32,
        entry_id: u32,
        bound_state_key: u32,
    ) -> Self {
        Self {
            contract_handle,
            entry_id,
            param_type_count: 1,
            return_type_count: 1,
            param_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
                ABI_TY_OBJECT,
                0,
                0,
                0,
            ]),
            return_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
                ABI_TY_U32, 0, 0, 0,
            ]),
            object_policy_ids: crate::protocol::stable_v1::records::entry_abi::abi_words([
                OBJECT_POLICY_NONE,
                0,
                0,
                0,
            ]),
            object_sources: crate::protocol::stable_v1::records::entry_abi::abi_words([
                OBJECT_SOURCE_DOMAIN_BOUND,
                0,
                0,
                0,
            ]),
            object_bound_state_keys: crate::protocol::stable_v1::records::entry_abi::abi_words([
                bound_state_key,
                0,
                0,
                0,
            ]),
            object_layout_constraint_refs: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_policy_config_refs: [PolicyConfigRefV1::none(); ENTRY_ABI_MAX_OBJECT_SLOTS],
        }
    }

    /// V5c-5: two overlapping OBJECT params (caller supplies two REQUESTs).
    #[inline]
    pub const fn two_objects_in_u32_out(
        contract_handle: u32,
        entry_id: u32,
        policy_a: u32,
        policy_b: u32,
    ) -> Self {
        Self {
            contract_handle,
            entry_id,
            param_type_count: 2,
            return_type_count: 1,
            param_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
                ABI_TY_OBJECT,
                ABI_TY_OBJECT,
                0,
                0,
            ]),
            return_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
                ABI_TY_U32, 0, 0, 0,
            ]),
            object_policy_ids: crate::protocol::stable_v1::records::entry_abi::abi_words([
                policy_a, policy_b, 0, 0,
            ]),
            object_sources: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_bound_state_keys: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_layout_constraint_refs: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_policy_config_refs: [PolicyConfigRefV1::none(); ENTRY_ABI_MAX_OBJECT_SLOTS],
        }
    }

    #[inline]
    pub const fn type_size(ty: u32) -> Option<u32> {
        match ty {
            ABI_TY_U32 => Some(4),
            ABI_TY_BYTES256 => Some(FIXED_BYTES256_LEN),
            ABI_TY_OBJECT => Some(OBJECT_VALUE_SLOT_BYTES),
            ABI_TY_U32_CHAIN => Some(H1_HANDLE_CHAIN_MAX_BYTES),
            _ if type_kind(ty) == ABI_TY_FIXED_BYTES
                && type_parameter(ty) > 0
                && type_parameter(ty) <= MAX_CALL_DATA_BYTES =>
            {
                Some(type_parameter(ty))
            }
            _ if type_kind(ty) == ABI_TY_BYTES && type_parameter(ty) <= MAX_CALL_DATA_BYTES => {
                Some(DYNAMIC_BYTES_HEADER_LEN)
            }
            _ => fixed_ordinary_size(ty),
        }
    }
}

/// Object-slot location + built-in policy derived from the stamped record.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectSlotPlanV1 {
    pub direction: u32,
    pub offset: u32,
    pub policy_id: u32,
    /// `ObjectPolicyBinding.Source`.
    pub source: u32,
    /// `ObjectPolicyBinding.BoundStateKey`, `0` = absent.
    pub bound_state_key: u32,
    /// `ObjectPolicyBinding.LayoutConstraintRef`, `0` = unconstrained.
    pub layout_constraint_ref: u32,
    pub policy_config_ref: PolicyConfigRefV1,
}

impl ObjectSlotPlanV1 {
    pub const BYTE_LEN: u32 = 32;

    fn write_le(self, out: &mut [u8], cursor: &mut usize) {
        for word in [
            self.direction,
            self.offset,
            self.policy_id,
            self.source,
            self.bound_state_key,
            self.layout_constraint_ref,
            self.policy_config_ref.config_offset,
            self.policy_config_ref.config_length,
        ] {
            put_word(out, cursor, word);
        }
    }

    fn read_le(bytes: &[u8], cursor: &mut usize) -> Option<Self> {
        Some(Self {
            direction: take_word(bytes, cursor)?,
            offset: take_word(bytes, cursor)?,
            policy_id: take_word(bytes, cursor)?,
            source: take_word(bytes, cursor)?,
            bound_state_key: take_word(bytes, cursor)?,
            layout_constraint_ref: take_word(bytes, cursor)?,
            policy_config_ref: PolicyConfigRefV1 {
                config_offset: take_word(bytes, cursor)?,
                config_length: take_word(bytes, cursor)?,
            },
        })
    }
}

/// Hot-path plan uniquely derived from [`EntryAbiRecordV1`] (not independently stamped).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryAbiAccessPlanV1 {
    /// In-memory discriminator, old fixed wire implies 0/1, EAP3 carries String=2.
    pub dynamic_kind: u32,
    pub contract_handle: u32,
    pub entry_id: u32,
    pub param_exact_len: u32,
    /// Nonzero maximum: exact=0 denotes H1; exact>0 is the minimum input size
    /// with a final dynamic value, validated according to dynamic_kind.
    pub param_max_len: u32,
    pub return_min_len: u32,
    pub return_exact_len: u32,
    pub object_slot_count: u32,
    pub object_slots: [ObjectSlotPlanV1; ENTRY_ABI_MAX_OBJECT_SLOTS],
}

impl EntryAbiAccessPlanV1 {
    pub const BYTE_LEN: u32 = 28 + ObjectSlotPlanV1::BYTE_LEN * ENTRY_ABI_MAX_OBJECT_SLOTS as u32;

    /// Canonical little-endian cache encoding.  The importer must compare the
    /// decoded value with `derive(record)`; this cache never carries authority
    /// independent from its adjacent `EntryAbiRecordV1`.
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN as usize] {
        let mut out = [0; Self::BYTE_LEN as usize];
        if self.dynamic_kind == 2 && self.object_slot_count == 0 {
            for (i, value) in [
                self.contract_handle,
                self.entry_id,
                ENTRY_PLAN_STRING_TAG,
                self.param_exact_len,
                self.param_max_len,
                self.return_min_len,
                self.return_exact_len,
                0,
                2,
            ]
            .iter()
            .enumerate()
            {
                out[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
            }
            return out;
        }
        let mut cursor = 0;
        for word in [
            self.contract_handle,
            self.entry_id,
            self.param_exact_len,
            self.param_max_len
                | if self.dynamic_kind == 2 {
                    ENTRY_PLAN_NATIVE_STRING_FLAG
                } else {
                    0
                },
            self.return_min_len,
            self.return_exact_len,
            self.object_slot_count,
        ] {
            put_word(&mut out, &mut cursor, word);
        }
        for slot in self.object_slots {
            slot.write_le(&mut out, &mut cursor);
        }
        out
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.get(8..12) == Some(&ENTRY_PLAN_STRING_TAG.to_le_bytes()) {
            let prefix = bytes.get(..COMPACT_STRING_PLAN_HEADER_BYTES)?;
            if bytes[COMPACT_STRING_PLAN_HEADER_BYTES..]
                .iter()
                .any(|byte| *byte != 0)
            {
                return None;
            }
            return EntryAbiPlanWireView::from_validated(prefix).map(|view| view.to_record());
        }
        if bytes.get(8..12) == Some(&ENTRY_PLAN_COMPACT_TAG.to_le_bytes()) {
            return EntryAbiPlanWireView::from_validated(bytes)
                .filter(|view| !view.has_value_rules())
                .map(|view| view.to_record());
        }
        let bytes = bytes.get(..Self::BYTE_LEN as usize)?;
        let mut cursor = 0;
        let contract_handle = take_word(bytes, &mut cursor)?;
        let entry_id = take_word(bytes, &mut cursor)?;
        let param_exact_len = take_word(bytes, &mut cursor)?;
        let encoded_max = take_word(bytes, &mut cursor)?;
        let string_objects = encoded_max & ENTRY_PLAN_NATIVE_STRING_FLAG != 0;
        let param_max_len = encoded_max & !ENTRY_PLAN_NATIVE_STRING_FLAG;
        let return_min_len = take_word(bytes, &mut cursor)?;
        let return_exact_len = take_word(bytes, &mut cursor)?;
        let object_slot_count = take_word(bytes, &mut cursor)?;
        let mut object_slots = [ObjectSlotPlanV1::default(); ENTRY_ABI_MAX_OBJECT_SLOTS];
        for slot in &mut object_slots {
            *slot = ObjectSlotPlanV1::read_le(bytes, &mut cursor)?;
        }
        Some(Self {
            dynamic_kind: if string_objects {
                2
            } else if param_max_len != 0 && param_exact_len != 0 {
                1
            } else {
                0
            },
            contract_handle,
            entry_id,
            param_exact_len,
            param_max_len,
            return_min_len,
            return_exact_len,
            object_slot_count,
            object_slots,
        })
    }

    /// Derive access plan from a stamped record. `None` on unknown type / overflow.
    pub fn derive(rec: &EntryAbiRecordV1) -> Option<Self> {
        if !record_padding_is_canonical(rec) {
            return None;
        }
        // This fixed-capacity compatibility value cannot carry the counted
        // dynamic/padding extension. New producers use EntryAbiWireView and
        // its compact cached plan; never silently drop those validation rules.
        if rec.param_types[..rec.param_type_count as usize]
            .iter()
            .chain(&rec.return_types[..rec.return_type_count as usize])
            .any(|word| is_parameterized_type(*word))
        {
            return None;
        }
        let chain = rec.param_type_count == 1 && rec.param_types[0] == ABI_TY_U32_CHAIN;
        let (param_exact_len, mut object_slots, mut object_slot_count) = if chain {
            (
                0,
                [ObjectSlotPlanV1::default(); ENTRY_ABI_MAX_OBJECT_SLOTS],
                0,
            )
        } else {
            accumulate_types(&rec.param_types, rec.param_type_count, OBJECT_DIR_INPUT)?
        };
        let (return_exact_len, ret_slots, ret_count) =
            accumulate_types(&rec.return_types, rec.return_type_count, OBJECT_DIR_RETURN)?;
        for i in 0..(ret_count as usize) {
            if (object_slot_count as usize) >= ENTRY_ABI_MAX_OBJECT_SLOTS {
                return None;
            }
            object_slots[object_slot_count as usize] = ret_slots[i];
            object_slot_count += 1;
        }
        let dynamic = if rec.param_type_count > 0 {
            dynamic_ordinary_size(rec.param_types[rec.param_type_count as usize - 1])
        } else {
            None
        };
        let param_max_len = if chain {
            H1_HANDLE_CHAIN_MAX_BYTES
        } else if let Some((min, max)) = dynamic {
            param_exact_len.checked_sub(min)?.checked_add(max)?
        } else {
            0
        };
        let param_cap = if param_max_len != 0 {
            param_max_len
        } else {
            param_exact_len
        };
        if param_cap > MAX_CALL_DATA_BYTES || return_exact_len > MAX_RETURN_BYTES {
            return None;
        }
        attach_object_bindings(&mut object_slots, object_slot_count, rec)?;
        let used_bindings = object_slot_count as usize;
        if rec.object_policy_ids[used_bindings..]
            .iter()
            .any(|v| *v != 0)
            || rec.object_sources[used_bindings..].iter().any(|v| *v != 0)
            || rec.object_bound_state_keys[used_bindings..]
                .iter()
                .any(|v| *v != 0)
            || rec.object_layout_constraint_refs[used_bindings..]
                .iter()
                .any(|v| *v != 0)
            || rec.object_policy_config_refs[used_bindings..]
                .iter()
                .any(|reference| *reference != PolicyConfigRefV1::none())
        {
            return None;
        }
        if validate_object_slot_layout(&object_slots, object_slot_count).is_err() {
            return None;
        }
        let dynamic_kind = if rec.param_type_count > 0 {
            ordinary_dynamic_kind(rec.param_types[rec.param_type_count as usize - 1])
        } else {
            0
        };

        Some(Self {
            dynamic_kind,
            contract_handle: rec.contract_handle,
            entry_id: rec.entry_id,
            param_exact_len,
            param_max_len,
            return_min_len: return_exact_len,
            return_exact_len,
            object_slot_count,
            object_slots,
        })
    }
}

#[inline]
fn put_word(out: &mut [u8], cursor: &mut usize, value: u32) {
    out[*cursor..*cursor + 4].copy_from_slice(&value.to_le_bytes());
    *cursor += 4;
}

#[inline]
fn take_word(bytes: &[u8], cursor: &mut usize) -> Option<u32> {
    let end = cursor.checked_add(4)?;
    let word = u32::from_le_bytes(bytes.get(*cursor..end)?.try_into().ok()?);
    *cursor = end;
    Some(word)
}

fn take_words<const N: usize>(bytes: &[u8], cursor: &mut usize) -> Option<[u32; N]> {
    let mut out = [0; N];
    for word in &mut out {
        *word = take_word(bytes, cursor)?;
    }
    Some(out)
}

fn take_policy_config_refs(
    bytes: &[u8],
    cursor: &mut usize,
) -> Option<[PolicyConfigRefV1; ENTRY_ABI_MAX_OBJECT_SLOTS]> {
    let mut out = [PolicyConfigRefV1::none(); ENTRY_ABI_MAX_OBJECT_SLOTS];
    for reference in &mut out {
        reference.config_offset = take_word(bytes, cursor)?;
        reference.config_length = take_word(bytes, cursor)?;
    }
    Some(out)
}

fn record_padding_is_canonical(rec: &EntryAbiRecordV1) -> bool {
    let param_n = rec.param_type_count as usize;
    let return_n = rec.return_type_count as usize;
    if param_n > ENTRY_ABI_MAX_TYPES || return_n > ENTRY_ABI_MAX_TYPES {
        return false;
    }
    rec.param_types[param_n..].iter().all(|v| *v == 0)
        && rec.return_types[return_n..].iter().all(|v| *v == 0)
}

fn accumulate_types(
    types: &[u32; ENTRY_ABI_MAX_TYPES],
    count: u32,
    direction: u32,
) -> Option<(u32, [ObjectSlotPlanV1; ENTRY_ABI_MAX_OBJECT_SLOTS], u32)> {
    if count as usize > ENTRY_ABI_MAX_TYPES {
        return None;
    }
    let mut offset: u32 = 0;
    let mut slots = [ObjectSlotPlanV1::default(); ENTRY_ABI_MAX_OBJECT_SLOTS];
    let mut slot_n: u32 = 0;
    for i in 0..(count as usize) {
        let ty = types[i];
        let sz = if let Some((min, _)) = dynamic_ordinary_size(ty) {
            if direction != OBJECT_DIR_INPUT
                || i + 1 != count as usize
                || types[..i]
                    .iter()
                    .any(|kind| *kind != ABI_TY_OBJECT && fixed_ordinary_size(*kind).is_none())
            {
                return None;
            }
            min
        } else {
            EntryAbiRecordV1::type_size(ty)?
        };
        if ty == ABI_TY_OBJECT {
            if offset % 4 != 0 {
                return None;
            }
            if (slot_n as usize) >= ENTRY_ABI_MAX_OBJECTS_PER_DIRECTION {
                return None;
            }
            slots[slot_n as usize] = ObjectSlotPlanV1 {
                direction,
                offset,
                policy_id: OBJECT_POLICY_NONE,
                source: OBJECT_SOURCE_SENDER_PROVIDED,
                bound_state_key: 0,
                layout_constraint_ref: 0,
                policy_config_ref: PolicyConfigRefV1::none(),
            };
            slot_n += 1;
        }
        offset = offset.checked_add(sz)?;
    }
    Some((offset, slots, slot_n))
}

/// Copy the four per-slot `ObjectPolicyBinding` arrays onto the derived slots and
/// enforce the binding rules that can be checked from the record alone.
///
/// Key-set membership and `LayoutConstraintRef`-vs-object-type agreement are *not*
/// checked: both need `bound_state_key_set_ref` dereferenced, which only the host
/// can do at deploy time.
fn attach_object_bindings(
    slots: &mut [ObjectSlotPlanV1; ENTRY_ABI_MAX_OBJECT_SLOTS],
    count: u32,
    rec: &EntryAbiRecordV1,
) -> Option<()> {
    let n = count as usize;
    for i in 0..n {
        let pid = rec.object_policy_ids[i];
        let source = rec.object_sources[i];
        let key = rec.object_bound_state_keys[i];
        let config = rec.object_policy_config_refs[i];
        let input = slots[i].direction == OBJECT_DIR_INPUT;
        match source {
            OBJECT_SOURCE_SENDER_PROVIDED => {
                if !is_layout_object_policy(pid)
                    || (config.config_offset == 0) != (config.config_length == 0)
                    || (config.config_offset != 0 && config.config_offset & 3 != 0)
                {
                    return None;
                }
            }
            // §95 INPUT only; §95 carries a key; §99 derives no grant, so no policy.
            OBJECT_SOURCE_DOMAIN_BOUND => {
                if !input
                    || key == 0
                    || pid != OBJECT_POLICY_NONE
                    || config != PolicyConfigRefV1::none()
                {
                    return None;
                }
            }
            _ => return None,
        }
        // §106: a RETURN position may not name a key — the callee does not know the
        // caller and has no right to name anything in the caller's key space.
        if !input && key != 0 {
            return None;
        }
        slots[i].policy_id = pid;
        slots[i].source = source;
        slots[i].bound_state_key = key;
        slots[i].layout_constraint_ref = rec.object_layout_constraint_refs[i];
        slots[i].policy_config_ref = config;
    }
    Some(())
}

/// Deploy-time object-slot layout: 4-byte aligned, non-overlapping per direction,
/// layout-legal policy on every OBJECT slot. `Ok` when `count == 0` (Demo).
/// Host PolicySet admission is [`crate::kernel_module`] / `DeployReject::UnadmittedPolicy`.
pub fn validate_object_slot_layout(
    slots: &[ObjectSlotPlanV1; ENTRY_ABI_MAX_OBJECT_SLOTS],
    count: u32,
) -> Result<(), EntryAbiError> {
    let n = count as usize;
    if n > ENTRY_ABI_MAX_OBJECT_SLOTS {
        return Err(EntryAbiError::ObjectBinding);
    }
    for i in 0..n {
        let a = slots[i];
        if a.offset % 4 != 0 {
            return Err(EntryAbiError::ObjectBinding);
        }
        // A DOMAIN_BOUND position derives no Grant and calls no
        // policy, so demanding a layout-legal PolicyID on *every* object slot —
        // correct while every slot was SENDER_PROVIDED — would reject the spec's
        // own shape.
        let policy_required = a.source != OBJECT_SOURCE_DOMAIN_BOUND;
        if policy_required != is_layout_object_policy(a.policy_id) {
            return Err(EntryAbiError::ObjectBinding);
        }
        let a_end = a
            .offset
            .checked_add(OBJECT_VALUE_SLOT_BYTES)
            .ok_or(EntryAbiError::ObjectBinding)?;
        for j in 0..i {
            let b = slots[j];
            if a.direction != b.direction {
                continue;
            }
            let b_end = b
                .offset
                .checked_add(OBJECT_VALUE_SLOT_BYTES)
                .ok_or(EntryAbiError::ObjectBinding)?;
            if a.offset < b_end && b.offset < a_end {
                return Err(EntryAbiError::ObjectBinding);
            }
        }
    }
    Ok(())
}

/// Guest-visible EntryAbi table written by the host before GK boot.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryAbiTableV1 {
    pub magic: u32,
    pub version: u32,
    pub entry_count: u32,
    pub _reserved: u32,
    pub entries: [EntryAbiRecordV1; ENTRY_ABI_MAX_ENTRIES],
}

impl Default for EntryAbiTableV1 {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            entry_count: 0,
            _reserved: 0,
            entries: [EntryAbiRecordV1::default(); ENTRY_ABI_MAX_ENTRIES],
        }
    }
}

impl EntryAbiTableV1 {
    pub const BYTE_LEN: u32 = 16 + EntryAbiRecordV1::BYTE_LEN * ENTRY_ABI_MAX_ENTRIES as u32;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE + ENTRY_ABI_TABLE_OFFSET
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.magic == ENTRY_ABI_TABLE_MAGIC
            && self.version == ENTRY_ABI_TABLE_VERSION
            && (self.entry_count as usize) <= ENTRY_ABI_MAX_ENTRIES
            && self.entry_count > 0
            && self._reserved == 0
    }

    pub fn from_records(entries: &[EntryAbiRecordV1]) -> Self {
        let mut out = Self::default();
        out.magic = ENTRY_ABI_TABLE_MAGIC;
        out.version = ENTRY_ABI_TABLE_VERSION;
        let n = entries.len().min(ENTRY_ABI_MAX_ENTRIES);
        out.entry_count = n as u32;
        for (i, e) in entries.iter().take(n).enumerate() {
            out.entries[i] = *e;
        }
        out
    }

    /// Demo: one `u32→u32` ABI per ContractTable / DomainCatalog row.
    pub fn demo_u32_from_catalog(catalog: &DomainCatalogV1) -> Self {
        Self::demo_u32_from_contract_table(&ContractTableV1::from_domain_catalog(catalog))
    }

    /// Demo `u32→u32` rows keyed by CTT0 handles (TxPlane import indices include 0).
    pub fn demo_u32_from_contract_table(table: &ContractTableV1) -> Self {
        Self::from_contract_table(table, EntryAbiRecordV1::demo_u32_in_u32_out)
    }

    /// H1: packed handle-chain args, `u32` return (does not change Demo `userA/B/C`).
    pub fn demo_u32_chain_from_contract_table(table: &ContractTableV1) -> Self {
        Self::from_contract_table(table, EntryAbiRecordV1::demo_u32_chain_in_u32_out)
    }

    fn from_contract_table(table: &ContractTableV1, row: fn(u32, u32) -> EntryAbiRecordV1) -> Self {
        if !table.is_valid() {
            return Self::default();
        }
        let n = (table.entry_count as usize).min(ENTRY_ABI_MAX_ENTRIES);
        let mut rows = [EntryAbiRecordV1::default(); ENTRY_ABI_MAX_ENTRIES];
        for i in 0..n {
            let e: ContractTableEntryV1 = table.entries[i];
            rows[i] = row(e.contract_handle, e.entry_id);
        }
        Self::from_records(&rows[..n])
    }

    #[inline]
    pub fn resolve(self, contract_handle: u32, entry_id: u32) -> Option<EntryAbiRecordV1> {
        if !self.is_valid() || contract_handle == CONTRACT_HANDLE_INVALID {
            return None;
        }
        let count = (self.entry_count as usize).min(ENTRY_ABI_MAX_ENTRIES);
        self.entries[..count]
            .iter()
            .copied()
            .find(|e| e.contract_handle == contract_handle && e.entry_id == entry_id)
    }

    #[inline]
    pub fn plan_for(self, contract_handle: u32, entry_id: u32) -> Option<EntryAbiAccessPlanV1> {
        if !self.is_valid() || contract_handle == CONTRACT_HANDLE_INVALID {
            return None;
        }
        let count = (self.entry_count as usize).min(ENTRY_ABI_MAX_ENTRIES);
        let mut found: Option<EntryAbiAccessPlanV1> = None;
        for rec in self.entries[..count].iter().copied() {
            if rec.contract_handle != contract_handle || rec.entry_id != entry_id {
                continue;
            }
            let plan = EntryAbiAccessPlanV1::derive(&rec)?;
            if found.is_some() {
                return None;
            }
            found = Some(plan);
        }
        found
    }
}

/// CALL-time checks: length caps, exact param layout, return capacity, object REQUEST shape.
///
/// `args_bytes` is the raw parameter area (not including CallRequest / envelope headers).
/// Object slots must present `OBJECT_VALUE_REQUEST`; GK Grant rewrite is T57 5c.
pub fn validate_call(
    plan: &impl EntryPlanAccess,
    args_len: u32,
    ret_cap: u32,
    args_bytes: Option<&[u8]>,
) -> Result<(), EntryAbiError> {
    validate_call_lengths(plan, args_len, ret_cap)?;
    let plan_fields = plan.lengths();
    if let Some(bytes) = args_bytes {
        if bytes.len() != args_len as usize {
            return Err(EntryAbiError::ParamLayout);
        }
        validate_call_input(plan, bytes)?;
    } else if plan.value_rule_count(OBJECT_DIR_INPUT) != 0 || plan.dynamic_kind() != 0 {
        return Err(EntryAbiError::ParamLayout);
    } else if (0..plan_fields.object_slot_count as usize).any(|i| {
        plan.object_slot(i)
            .is_none_or(|slot| slot.direction == OBJECT_DIR_INPUT)
    }) {
        return Err(EntryAbiError::ObjectSlotShape);
    }
    Ok(())
}

/// Check the parameter image after its length and return capacity pass
/// `validate_call_lengths`.
pub fn validate_call_input(plan: &impl EntryPlanAccess, bytes: &[u8]) -> Result<(), EntryAbiError> {
    let kind = plan.dynamic_kind();
    if kind != 0 {
        let offset = plan
            .lengths()
            .param_exact_len
            .checked_sub(1)
            .ok_or(EntryAbiError::ParamLayout)? as usize;
        let tail = bytes.get(offset..).ok_or(EntryAbiError::ParamLayout)?;
        match kind {
            1 => {
                VectorU32View::parse(tail).map_err(|_| EntryAbiError::ParamLayout)?;
            }
            2 => {
                parse_string_value(tail).map_err(|_| EntryAbiError::ParamLayout)?;
            }
            _ => return Err(EntryAbiError::ParamLayout),
        }
    }
    validate_value_layout(plan, OBJECT_DIR_INPUT, bytes)?;
    validate_input_object_slots(plan, bytes)
}

/// Size checks before reading a directional value image. Callers must also
/// validate the actual bytes and object slots before publishing execution.
pub fn validate_call_lengths(
    plan: &impl EntryPlanAccess,
    args_len: u32,
    ret_cap: u32,
) -> Result<(), EntryAbiError> {
    let fields = plan.lengths();
    let plan_fields = &fields;
    if plan_fields.object_slot_count as usize > ENTRY_ABI_MAX_OBJECT_SLOTS {
        return Err(EntryAbiError::ObjectBinding);
    }
    if args_len > MAX_CALL_DATA_BYTES {
        return Err(EntryAbiError::CallDataTooLarge);
    }
    if plan_fields.param_max_len != 0
        && (plan.value_rule_count(OBJECT_DIR_INPUT) != 0 || plan.dynamic_kind() != 0)
    {
        if args_len < plan_fields.param_exact_len || args_len > plan_fields.param_max_len {
            return Err(EntryAbiError::ParamLayout);
        }
    } else if plan_fields.param_max_len != 0 {
        if args_len > plan_fields.param_max_len || (args_len & 3) != 0 {
            return Err(EntryAbiError::ParamLayout);
        }
    } else if args_len != plan_fields.param_exact_len {
        return Err(EntryAbiError::ParamLayout);
    }
    if ret_cap > MAX_RETURN_BYTES {
        return Err(EntryAbiError::ReturnCapTooLarge);
    }
    if ret_cap < plan_fields.return_min_len {
        return Err(EntryAbiError::ReturnCapTooSmall);
    }
    Ok(())
}

/// RETURN-time check: result length matches the callee entry return encoding.
pub fn validate_return(plan: &impl EntryPlanAccess, result_len: u32) -> Result<(), EntryAbiError> {
    if result_len > MAX_RETURN_BYTES {
        return Err(EntryAbiError::ReturnPayloadTooLarge);
    }
    let fields = plan.lengths();
    if result_len < fields.return_min_len || result_len > fields.return_exact_len {
        return Err(EntryAbiError::ReturnLayout);
    }
    Ok(())
}

/// RETURN-time object validation over the complete result bytes.
///
/// Object positions come only from the derived access plan. Every such slot is
/// a `RETURN_REF`; VIEW bytes are Kernel output and are never accepted from the
/// callee. Authority resolution remains in the Kernel Grant table.
pub fn validate_return_object_slots(
    plan: &impl EntryPlanAccess,
    result_bytes: &[u8],
) -> Result<(), EntryAbiError> {
    let result_len = u32::try_from(result_bytes.len()).map_err(|_| EntryAbiError::ReturnLayout)?;
    validate_return(plan, result_len)?;
    validate_value_layout(plan, OBJECT_DIR_RETURN, result_bytes)?;
    let n = plan.lengths().object_slot_count as usize;
    if n > ENTRY_ABI_MAX_OBJECT_SLOTS {
        return Err(EntryAbiError::ObjectSlotShape);
    }
    for i in 0..n {
        let slot = plan.object_slot(i).ok_or(EntryAbiError::ObjectSlotShape)?;
        if slot.direction != OBJECT_DIR_RETURN {
            continue;
        }
        let off = slot.offset as usize;
        let end = off
            .checked_add(OBJECT_VALUE_SLOT_BYTES as usize)
            .ok_or(EntryAbiError::ObjectSlotShape)?;
        let raw: &[u8; OBJECT_VALUE_SLOT_BYTES as usize] = result_bytes
            .get(off..end)
            .ok_or(EntryAbiError::ObjectSlotShape)?
            .try_into()
            .map_err(|_| EntryAbiError::ObjectSlotShape)?;
        if !ObjectValueSlotV1::from_le_bytes(raw).return_ref_is_well_formed() {
            return Err(EntryAbiError::ObjectSlotShape);
        }
    }
    Ok(())
}

fn validate_input_object_slots(
    plan: &impl EntryPlanAccess,
    bytes: &[u8],
) -> Result<(), EntryAbiError> {
    let n = plan.lengths().object_slot_count as usize;
    if n > ENTRY_ABI_MAX_OBJECT_SLOTS {
        return Err(EntryAbiError::ObjectSlotShape);
    }
    for i in 0..n {
        let slot = plan.object_slot(i).ok_or(EntryAbiError::ObjectSlotShape)?;
        if slot.direction != OBJECT_DIR_INPUT {
            continue;
        }
        let off = slot.offset as usize;
        let end = off.checked_add(OBJECT_VALUE_SLOT_BYTES as usize);
        let Some(end) = end else {
            return Err(EntryAbiError::ObjectSlotShape);
        };
        if end > bytes.len() || off % 4 != 0 {
            return Err(EntryAbiError::ObjectSlotShape);
        }
        let raw: &[u8; OBJECT_VALUE_SLOT_BYTES as usize] = bytes[off..end]
            .try_into()
            .map_err(|_| EntryAbiError::ObjectSlotShape)?;
        let value = ObjectValueSlotV1::from_le_bytes(raw);
        if value.kind != expected_input_object_kind(slot.source) {
            return Err(EntryAbiError::ObjectSlotShape);
        }
        // A DOMAIN_BOUND position must be all zero, not merely
        // `kind = NONE`. Unreachable until the record can stamp `Source`.
        if slot.source == OBJECT_SOURCE_DOMAIN_BOUND && bytes[off..end].iter().any(|b| *b != 0) {
            return Err(EntryAbiError::ObjectSlotShape);
        }
        if slot.source == OBJECT_SOURCE_SENDER_PROVIDED && !value.request_is_well_formed() {
            return Err(EntryAbiError::ObjectSlotShape);
        }
    }
    Ok(())
}

/// Whether byte offset `off` falls inside an INPUT object slot of `plan`.
#[inline]
pub fn is_input_object_offset(plan: &EntryAbiAccessPlanV1, off: u32) -> bool {
    let n = plan.object_slot_count as usize;
    if n > ENTRY_ABI_MAX_OBJECT_SLOTS {
        return false;
    }
    for i in 0..n {
        let slot = plan.object_slots[i];
        if slot.direction != OBJECT_DIR_INPUT {
            continue;
        }
        if off >= slot.offset && off < slot.offset.saturating_add(OBJECT_VALUE_SLOT_BYTES) {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryAbiError {
    CallDataTooLarge,
    ParamLayout,
    ReturnCapTooSmall,
    ReturnCapTooLarge,
    ReturnPayloadTooLarge,
    ReturnLayout,
    ObjectSlotShape,
    MissingAbi,
    /// Bad ObjectPolicyBinding (unaligned, overlap, or unknown policy id).
    ObjectBinding,
}

/// Suite4 semantic validation layered on the Hook family's physical bundle
/// validation. The embedded access plan is only a cache: it must be byte-exact,
/// decode canonically and equal a fresh derivation from the adjacent ABI row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryMetadataAbiError {
    Layout,
    Empty,
    Record,
    Abi,
    AccessPlan,
    DerivedPlanMismatch,
    Order,
}

pub fn validate_entry_metadata_bundle_v2(
    bytes: &[u8],
) -> Result<
    crate::protocol::stable_v1::records::hook::EntryMetadataBundleHeaderV1,
    EntryMetadataAbiError,
> {
    use crate::protocol::stable_v1::records::hook::EntryMetadataRecordV1;

    let header = wire_view::validate_metadata_layout(bytes)?;
    if header.entry_record_count == 0 {
        return Err(EntryMetadataAbiError::Empty);
    }
    let mut previous = None;
    let mut compact_format = None;
    for index in 0..header.entry_record_count {
        let record_offset = header
            .entry_records_offset
            .checked_add(
                index
                    .checked_mul(EntryMetadataRecordV1::BYTE_LEN as u32)
                    .ok_or(EntryMetadataAbiError::Record)?,
            )
            .ok_or(EntryMetadataAbiError::Record)? as usize;
        let record_end = record_offset
            .checked_add(EntryMetadataRecordV1::BYTE_LEN)
            .ok_or(EntryMetadataAbiError::Record)?;
        let record = EntryMetadataRecordV1::from_le_bytes(
            bytes
                .get(record_offset..record_end)
                .ok_or(EntryMetadataAbiError::Record)?,
        )
        .ok_or(EntryMetadataAbiError::Record)?;
        if record.entry_abi_length < 16 || record.access_plan_length < 28 {
            return Err(EntryMetadataAbiError::Record);
        }
        let abi_start = record.entry_abi_offset as usize;
        let abi_end = abi_start
            .checked_add(record.entry_abi_length as usize)
            .ok_or(EntryMetadataAbiError::Abi)?;
        let abi_bytes = bytes
            .get(abi_start..abi_end)
            .ok_or(EntryMetadataAbiError::Abi)?;
        // Preserve the original identity-error precedence before semantic derivation.
        if record.entry_id != u32::from_le_bytes(abi_bytes[4..8].try_into().unwrap()) {
            return Err(EntryMetadataAbiError::Abi);
        }
        let abi =
            EntryAbiWireView::parse(abi_bytes).ok_or(EntryMetadataAbiError::DerivedPlanMismatch)?;
        if compact_format.is_some_and(|value| value != abi.is_compact()) {
            return Err(EntryMetadataAbiError::Record);
        }
        compact_format = Some(abi.is_compact());
        if !abi.is_compact()
            && (record.entry_abi_length != EntryAbiRecordV1::BYTE_LEN
                || record.access_plan_length != EntryAbiAccessPlanV1::BYTE_LEN)
        {
            return Err(EntryMetadataAbiError::Record);
        }
        let plan_start = record.access_plan_offset as usize;
        let plan_end = plan_start
            .checked_add(record.access_plan_length as usize)
            .ok_or(EntryMetadataAbiError::AccessPlan)?;
        let plan = bytes
            .get(plan_start..plan_end)
            .ok_or(EntryMetadataAbiError::AccessPlan)?;
        if record.entry_id != abi.entry_id {
            return Err(EntryMetadataAbiError::Abi);
        }
        if !abi.plan_matches(plan) {
            return Err(EntryMetadataAbiError::DerivedPlanMismatch);
        }
        let key = (abi.contract_handle, abi.entry_id);
        if previous.is_some_and(|prior| prior >= key) {
            return Err(EntryMetadataAbiError::Order);
        }
        previous = Some(key);
    }
    Ok(header)
}

const _: () =
    assert!(core::mem::size_of::<EntryAbiRecordV1>() == EntryAbiRecordV1::BYTE_LEN as usize);
const _: () = assert!(
    core::mem::size_of::<EntryAbiTableV1>()
        == 16 + EntryAbiRecordV1::BYTE_LEN as usize * ENTRY_ABI_MAX_ENTRIES
);
// The legacy tooling table reservation (263,184 bytes at 64 records) is
// distinct from the 256 KiB admission limit for actual counted metadata.
const _: () = assert!(
    ENTRY_ABI_TABLE_OFFSET + EntryAbiTableV1::BYTE_LEN
        <= super::layout::shared::POOL_ABI_RESERVATION_SIZE
);
const _: () = assert!(
    ENTRY_ABI_TABLE_OFFSET + EntryAbiTableV1::BYTE_LEN
        <= super::domain::domain_layout_table::DOMAIN_LAYOUT_TABLE_OFFSET
);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bytes256_is_exact_ordinary_input_with_no_object_authority() {
        let record = EntryAbiRecordV1 {
            param_type_count: 1,
            return_type_count: 1,
            param_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
                ABI_TY_BYTES256,
                0,
                0,
                0,
            ]),
            return_types: crate::protocol::stable_v1::records::entry_abi::abi_words([
                ABI_TY_U32, 0, 0, 0,
            ]),
            ..Default::default()
        };
        let decoded = EntryAbiRecordV1::from_le_bytes(&record.to_le_bytes()).unwrap();
        let plan = EntryAbiAccessPlanV1::derive(&decoded).unwrap();
        assert_eq!(plan.param_exact_len, 256);
        assert_eq!(plan.object_slot_count, 0);
        assert_eq!(validate_call(&plan, 256, 4, Some(&[0x42; 256])), Ok(()));
        for length in [0, 16, 255, 257] {
            assert!(validate_call(&plan, length, 4, None).is_err());
        }
        assert!(validate_call(&plan, 256, 4, Some(&[0x42; 255])).is_err());
        assert!(validate_call(&plan, 256, 3, Some(&[0x42; 256])).is_err());
        let mut invalid = record;
        invalid.param_type_count = 2;
        invalid.param_types[1] = ABI_TY_U32;
        assert_eq!(
            EntryAbiAccessPlanV1::derive(&invalid)
                .unwrap()
                .param_exact_len,
            260
        );
        invalid = record;
        invalid.return_types[0] = ABI_TY_BYTES256;
        assert_eq!(
            EntryAbiAccessPlanV1::derive(&invalid)
                .unwrap()
                .return_exact_len,
            256
        );
        invalid = record;
        invalid.param_types[0] = 0x7fff_ffff;
        assert!(EntryAbiAccessPlanV1::derive(&invalid).is_none());
    }

    use crate::protocol::stable_v1::records::{
        contract_table::ENTRY_ID_PRIMARY,
        domain::domain_catalog::{DOMAIN_CATALOG_FLAG_PRIMARY, DomainCatalogEntryV1},
    };
    use crate::support::demo::target_catalog::target_id_for_name;

    #[test]
    fn demo_u32_plan_lengths() {
        let r = EntryAbiRecordV1::demo_u32_in_u32_out(1, ENTRY_ID_PRIMARY);
        let p = EntryAbiAccessPlanV1::derive(&r).expect("plan");
        assert_eq!(p.param_exact_len, 4);
        assert_eq!(p.return_exact_len, 4);
        assert_eq!(p.object_slot_count, 0);
        assert!(validate_call(&p, 4, 4, Some(&[1, 0, 0, 0])).is_ok());
        assert_eq!(
            validate_call(&p, 8, 4, Some(&[0; 8])),
            Err(EntryAbiError::ParamLayout)
        );
        assert_eq!(
            validate_call(&p, 4, 0, Some(&[0; 4])),
            Err(EntryAbiError::ReturnCapTooSmall)
        );
        assert_eq!(
            validate_call(&p, MAX_CALL_DATA_BYTES + 1, 4, None),
            Err(EntryAbiError::CallDataTooLarge)
        );
        assert!(validate_return(&p, 4).is_ok());
        assert_eq!(validate_return(&p, 8), Err(EntryAbiError::ReturnLayout));
        let chain = EntryAbiRecordV1::demo_u32_chain_in_u32_out(1, ENTRY_ID_PRIMARY);
        let cp = EntryAbiAccessPlanV1::derive(&chain).expect("chain plan");
        assert_eq!(cp.param_exact_len, 0);
        assert_eq!(cp.param_max_len, H1_HANDLE_CHAIN_MAX_BYTES);
        assert!(validate_call(&cp, 0, 4, Some(&[])).is_ok());
        assert!(validate_call(&cp, 16, 4, Some(&[0; 16])).is_ok());
        assert!(validate_call(&cp, 20, 4, Some(&[0; 20])).is_ok());
        assert_eq!(
            validate_call(&cp, 3, 4, Some(&[0; 3])),
            Err(EntryAbiError::ParamLayout)
        );
        assert_eq!(
            validate_call(&cp, 24, 4, Some(&[0; 24])),
            Err(EntryAbiError::ParamLayout)
        );
        let root = EntryAbiRecordV1::demo_u32_in_u32_out(0, ENTRY_ID_PRIMARY);
        let table = EntryAbiTableV1::from_records(&[root]);
        assert!(table.plan_for(0, ENTRY_ID_PRIMARY).is_some());
    }

    #[test]
    fn object_value_view_golden_bytes() {
        let s = ObjectValueSlotV1::view(7, 11, 0xF800_0000, 16, 0x3);
        let b = s.to_le_bytes();
        assert_eq!(
            u32::from_le_bytes(b[0..4].try_into().unwrap()),
            OBJECT_VALUE_VIEW
        );
        assert_eq!(u32::from_le_bytes(b[4..8].try_into().unwrap()), 7);
        assert_eq!(u32::from_le_bytes(b[8..12].try_into().unwrap()), 11);
        assert_eq!(
            u32::from_le_bytes(b[12..16].try_into().unwrap()),
            0xF800_0000
        );
        assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()), 16);
        assert_eq!(u32::from_le_bytes(b[20..24].try_into().unwrap()), 0x3);
        assert_eq!(ObjectValueSlotV1::from_le_bytes(&b), s);
        assert_eq!(ObjectValueSlotV1::BYTE_LEN, 24);
    }

    #[test]
    fn object_value_request_golden_bytes() {
        let s = ObjectValueSlotV1::request(1, 0x3);
        let b = s.to_le_bytes();
        assert_eq!(
            u32::from_le_bytes(b[0..4].try_into().unwrap()),
            OBJECT_VALUE_REQUEST
        );
        assert_eq!(u32::from_le_bytes(b[4..8].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(b[8..12].try_into().unwrap()), 0x3);
        assert_eq!(u32::from_le_bytes(b[12..16].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(b[20..24].try_into().unwrap()), 0);
    }

    #[test]
    fn return_object_slots_accept_only_canonical_return_refs() {
        let mut record = EntryAbiRecordV1::demo_u32_in_u32_out(7, 9);
        record.param_type_count = 0;
        record.param_types = [0; ENTRY_ABI_MAX_TYPES];
        record.return_types =
            crate::protocol::stable_v1::records::entry_abi::abi_words([ABI_TY_OBJECT, 0, 0, 0]);
        record.object_policy_ids[0] = OBJECT_POLICY_READ_ONLY;
        let plan = EntryAbiAccessPlanV1::derive(&record).expect("object return plan");

        let canonical = ObjectValueSlotV1::return_ref(3).to_le_bytes();
        assert_eq!(validate_return_object_slots(&plan, &canonical), Ok(()));

        let view = ObjectValueSlotV1::view(3, 4, 0xf800_0000, 16, 1).to_le_bytes();
        assert_eq!(
            validate_return_object_slots(&plan, &view),
            Err(EntryAbiError::ObjectSlotShape)
        );

        let mut forged = ObjectValueSlotV1::return_ref(3);
        forged.word4 = 1;
        assert_eq!(
            validate_return_object_slots(&plan, &forged.to_le_bytes()),
            Err(EntryAbiError::ObjectSlotShape)
        );
        assert_eq!(
            validate_return_object_slots(&plan, &[0; 20]),
            Err(EntryAbiError::ReturnLayout)
        );
    }

    #[test]
    fn object_slot_shape_request_only() {
        let mut r = EntryAbiRecordV1::demo_u32_in_u32_out(1, 0);
        r.param_type_count = 2;
        r.param_types = crate::protocol::stable_v1::records::entry_abi::abi_words([
            ABI_TY_U32,
            ABI_TY_OBJECT,
            0,
            0,
        ]);
        r.object_policy_ids[0] = OBJECT_POLICY_READ_ONLY;
        let p = EntryAbiAccessPlanV1::derive(&r).expect("plan");
        assert_eq!(p.param_exact_len, 28);
        assert_eq!(p.object_slot_count, 1);
        assert_eq!(p.object_slots[0].offset, 4);
        let mut buf = [0u8; 28];
        buf[4..28].copy_from_slice(&ObjectValueSlotV1::request(1, GRANT_READ).to_le_bytes());
        assert!(validate_call(&p, 28, 4, Some(&buf)).is_ok());
        buf[4..8].copy_from_slice(&OBJECT_VALUE_VIEW.to_le_bytes());
        assert_eq!(
            validate_call(&p, 28, 4, Some(&buf)),
            Err(EntryAbiError::ObjectSlotShape)
        );
        let request = ObjectValueSlotV1::request(1, 0x3).to_le_bytes();
        buf[4..28].copy_from_slice(&request);
        assert!(validate_call(&p, 28, 4, Some(&buf)).is_ok());
        // R2.1: REQUEST has no user-controlled range.  Its three tail words
        // are frozen reserved zero and must reject before any GK candidate is
        // published.
        buf[16] = 1;
        assert_eq!(
            validate_call(&p, 28, 4, Some(&buf)),
            Err(EntryAbiError::ObjectSlotShape)
        );
        assert!(is_input_object_offset(&p, 4));
        assert!(!is_input_object_offset(&p, 0));
    }

    /// W1: CALL and RETURN consume the same plan derived from the one stamped
    /// record.  In particular, an INPUT object between scalar values must not
    /// shift the RETURN object binding into the wrong direction or offset.
    #[test]
    fn shared_plan_preserves_interleaved_value_object_offsets_for_call_and_return() {
        let mut r = EntryAbiRecordV1::demo_u32_in_u32_out(7, ENTRY_ID_PRIMARY);
        r.param_type_count = 3;
        r.param_types = crate::protocol::stable_v1::records::entry_abi::abi_words([
            ABI_TY_U32,
            ABI_TY_OBJECT,
            ABI_TY_U32,
            0,
        ]);
        r.return_type_count = 2;
        r.return_types = crate::protocol::stable_v1::records::entry_abi::abi_words([
            ABI_TY_U32,
            ABI_TY_OBJECT,
            0,
            0,
        ]);
        r.object_policy_ids[0] = OBJECT_POLICY_READ_ONLY;
        r.object_policy_ids[1] = OBJECT_POLICY_READ_WRITE;

        let plan = EntryAbiAccessPlanV1::derive(&r).expect("interleaved plan");
        assert_eq!(plan.param_exact_len, 32);
        assert_eq!(plan.return_exact_len, 28);
        assert_eq!(plan.object_slot_count, 2);
        assert_eq!(plan.object_slots[0].direction, OBJECT_DIR_INPUT);
        assert_eq!(plan.object_slots[0].offset, 4);
        assert_eq!(plan.object_slots[1].direction, OBJECT_DIR_RETURN);
        assert_eq!(plan.object_slots[1].offset, 4);

        let mut args = [0u8; 32];
        args[4..28].copy_from_slice(&ObjectValueSlotV1::request(1, GRANT_READ).to_le_bytes());
        assert!(validate_call(&plan, 32, 28, Some(&args)).is_ok());
        assert!(validate_return(&plan, 28).is_ok());
        assert_eq!(validate_return(&plan, 4), Err(EntryAbiError::ReturnLayout));
    }

    #[test]
    fn current_argument_layout_maximum_is_96_not_packet_capacity() {
        // Exhaust the current ordinary type alphabet and every legal count.
        // The 256-byte packet capacity is a defensive storage bound, not an
        // Entry ABI that a fixture may silently pretend is deployable.
        let mut maximum = 0;
        let mut accepted = 0;
        for count in 0..=4 {
            for mut encoding in 0..3usize.pow(count as u32) {
                let mut record = EntryAbiRecordV1::demo_u32_in_u32_out(1, 0);
                record.param_type_count = count as u32;
                record.param_types = [0; ENTRY_ABI_MAX_TYPES];
                record.return_type_count = 0;
                record.return_types = [0; ENTRY_ABI_MAX_TYPES];
                let mut objects = 0;
                for index in 0..count {
                    let ty = [ABI_TY_U32, ABI_TY_OBJECT, ABI_TY_U32_CHAIN][encoding % 3];
                    encoding /= 3;
                    record.param_types[index] = ty;
                    if ty == ABI_TY_OBJECT {
                        record.object_policy_ids[objects] = OBJECT_POLICY_READ_ONLY;
                        objects += 1;
                    }
                }
                if let Some(plan) = EntryAbiAccessPlanV1::derive(&record) {
                    accepted += 1;
                    let length = plan.param_exact_len.max(plan.param_max_len);
                    assert!(length <= 96);
                    maximum = maximum.max(length);
                }
            }
        }
        assert!(accepted > 0);
        assert_eq!(maximum, 96);
    }

    #[test]
    fn four_input_slots_preserve_offsets_and_reject_packet_sized_payload() {
        let mut record = EntryAbiRecordV1::object_in_u32_out(1, 0, OBJECT_POLICY_READ_ONLY);
        record.param_type_count = 4;
        record.param_types =
            crate::protocol::stable_v1::records::entry_abi::abi_words([ABI_TY_OBJECT; 4]);
        record.return_type_count = 0;
        record.return_types = crate::protocol::stable_v1::records::entry_abi::abi_words([0; 4]);
        record.object_policy_ids =
            crate::protocol::stable_v1::records::entry_abi::abi_words([OBJECT_POLICY_READ_ONLY; 4]);
        let plan = EntryAbiAccessPlanV1::derive(&record).unwrap();
        assert_eq!(plan.param_exact_len, 96);
        assert_eq!(plan.object_slot_count, 4);
        assert_eq!(
            plan.object_slots[..4]
                .iter()
                .map(|slot| slot.offset)
                .collect::<std::vec::Vec<_>>(),
            [0, 24, 48, 72]
        );
        let mut args = [0; 96];
        for index in 0..4 {
            args[index * 24..(index + 1) * 24].copy_from_slice(
                &ObjectValueSlotV1::request(index as u32 + 1, GRANT_READ).to_le_bytes(),
            );
        }
        assert!(validate_call(&plan, 96, 0, Some(&args)).is_ok());
        assert!(validate_call(&plan, 92, 0, Some(&args[..92])).is_err());
        assert!(validate_call(&plan, 256, 0, Some(&[0; 256])).is_err());
    }

    #[test]
    fn four_combined_input_return_slots_keep_direction_local_offsets() {
        let mut record = EntryAbiRecordV1::two_objects_in_u32_out(
            1,
            0,
            OBJECT_POLICY_READ_ONLY,
            OBJECT_POLICY_READ_ONLY,
        );
        record.return_type_count = 2;
        record.return_types = crate::protocol::stable_v1::records::entry_abi::abi_words([
            ABI_TY_OBJECT,
            ABI_TY_OBJECT,
            0,
            0,
        ]);
        record.object_policy_ids =
            crate::protocol::stable_v1::records::entry_abi::abi_words([OBJECT_POLICY_READ_ONLY; 4]);
        let plan = EntryAbiAccessPlanV1::derive(&record).unwrap();
        assert_eq!(plan.object_slot_count, 4);
        assert_eq!(
            plan.object_slots[..4]
                .iter()
                .map(|slot| slot.offset)
                .collect::<std::vec::Vec<_>>(),
            [0, 24, 0, 24]
        );
        assert_eq!(
            plan.object_slots[..4]
                .iter()
                .map(|slot| slot.direction)
                .collect::<std::vec::Vec<_>>(),
            [
                OBJECT_DIR_INPUT,
                OBJECT_DIR_INPUT,
                OBJECT_DIR_RETURN,
                OBJECT_DIR_RETURN
            ]
        );
        assert_eq!((plan.param_exact_len, plan.return_exact_len), (48, 48));
    }

    #[test]
    fn duplicate_entry_rows_do_not_resolve_to_a_plan() {
        let a = EntryAbiRecordV1::demo_u32_in_u32_out(1, ENTRY_ID_PRIMARY);
        let b = EntryAbiRecordV1::demo_u32_chain_in_u32_out(1, ENTRY_ID_PRIMARY);
        let table = EntryAbiTableV1::from_records(&[a, b]);
        assert!(
            table.resolve(1, ENTRY_ID_PRIMARY).is_some(),
            "legacy row lookup still returns the first row"
        );
        assert!(
            table.plan_for(1, ENTRY_ID_PRIMARY).is_none(),
            "runtime access plan must reject duplicate entry identity"
        );
    }

    #[test]
    fn record_and_table_padding_are_canonical_or_rejected() {
        let canonical = EntryAbiRecordV1::demo_u32_in_u32_out(1, ENTRY_ID_PRIMARY);
        assert!(EntryAbiAccessPlanV1::derive(&canonical).is_some());

        let mut trailing_param = canonical;
        trailing_param.param_types[1] = ABI_TY_U32;
        assert!(EntryAbiAccessPlanV1::derive(&trailing_param).is_none());

        let mut trailing_return = canonical;
        trailing_return.return_types[1] = ABI_TY_U32;
        assert!(EntryAbiAccessPlanV1::derive(&trailing_return).is_none());

        let mut trailing_binding = canonical;
        trailing_binding.object_policy_ids[3] = OBJECT_POLICY_READ_ONLY;
        assert!(EntryAbiAccessPlanV1::derive(&trailing_binding).is_none());

        let mut table = EntryAbiTableV1::from_records(&[canonical]);
        assert!(table.is_valid());
        table._reserved = 1;
        assert!(!table.is_valid());
        assert!(table.plan_for(1, ENTRY_ID_PRIMARY).is_none());
    }

    /// One INPUT OBJECT param, bound however the caller asks.
    fn one_object_param(source: u32, policy_id: u32, key: u32) -> EntryAbiRecordV1 {
        let mut r = EntryAbiRecordV1::demo_u32_in_u32_out(1, 0);
        r.param_type_count = 1;
        r.param_types =
            crate::protocol::stable_v1::records::entry_abi::abi_words([ABI_TY_OBJECT, 0, 0, 0]);
        r.object_policy_ids[0] = policy_id;
        r.object_sources[0] = source;
        r.object_bound_state_keys[0] = key;
        r
    }

    /// The legal INPUT `kind` depends on the position's `Source`.
    #[test]
    fn input_object_kind_follows_the_position_source() {
        assert_eq!(
            expected_input_object_kind(OBJECT_SOURCE_SENDER_PROVIDED),
            OBJECT_VALUE_REQUEST
        );
        assert_eq!(
            expected_input_object_kind(OBJECT_SOURCE_DOMAIN_BOUND),
            OBJECT_VALUE_NONE
        );

        let sp = one_object_param(OBJECT_SOURCE_SENDER_PROVIDED, OBJECT_POLICY_READ_ONLY, 0);
        let sp = EntryAbiAccessPlanV1::derive(&sp).expect("sender-provided plan");
        let zeroed = [0u8; 24];
        assert_eq!(
            validate_call(&sp, 24, 4, Some(&zeroed)),
            Err(EntryAbiError::ObjectSlotShape),
            "SENDER_PROVIDED must carry a REQUEST"
        );

        let db = one_object_param(OBJECT_SOURCE_DOMAIN_BOUND, OBJECT_POLICY_NONE, 0x5eed);
        let db = EntryAbiAccessPlanV1::derive(&db).expect("domain-bound plan");
        assert_eq!(db.object_slots[0].source, OBJECT_SOURCE_DOMAIN_BOUND);
        assert_eq!(db.object_slots[0].bound_state_key, 0x5eed);
        assert!(validate_call(&db, 24, 4, Some(&zeroed)).is_ok());

        // §97: a forged REQUEST in a DOMAIN_BOUND position must fail deterministically.
        let mut forged = [0u8; 24];
        forged[0..4].copy_from_slice(&OBJECT_VALUE_REQUEST.to_le_bytes());
        assert_eq!(
            validate_call(&db, 24, 4, Some(&forged)),
            Err(EntryAbiError::ObjectSlotShape)
        );

        // Section 97 requires the remaining words to be zero. Reject the correct kind with a nonzero tail.
        let mut dirty_tail = [0u8; 24];
        dirty_tail[8] = 1;
        assert_eq!(
            validate_call(&db, 24, 4, Some(&dirty_tail)),
            Err(EntryAbiError::ObjectSlotShape)
        );
    }

    /// The binding checks that deploy-time derivation can enforce from the record alone.
    #[test]
    fn object_binding_rules_reject_ill_formed_records() {
        // §95: DOMAIN_BOUND must carry a key.
        assert!(
            EntryAbiAccessPlanV1::derive(&one_object_param(
                OBJECT_SOURCE_DOMAIN_BOUND,
                OBJECT_POLICY_NONE,
                0
            ))
            .is_none(),
            "keyless DOMAIN_BOUND"
        );

        // §99: DOMAIN_BOUND derives no grant, so it binds no policy.
        assert!(
            EntryAbiAccessPlanV1::derive(&one_object_param(
                OBJECT_SOURCE_DOMAIN_BOUND,
                OBJECT_POLICY_READ_ONLY,
                0x5eed
            ))
            .is_none(),
            "DOMAIN_BOUND with a policy"
        );

        // Unknown Source value.
        assert!(
            EntryAbiAccessPlanV1::derive(&one_object_param(7, OBJECT_POLICY_NONE, 0)).is_none(),
            "unknown Source"
        );

        // §104: SENDER_PROVIDED may name a key (ReceiverScope = Domain).
        let transfer = one_object_param(
            OBJECT_SOURCE_SENDER_PROVIDED,
            OBJECT_POLICY_READ_WRITE,
            0xbeef,
        );
        let transfer = EntryAbiAccessPlanV1::derive(&transfer).expect("linear transfer plan");
        assert_eq!(transfer.object_slots[0].bound_state_key, 0xbeef);

        // §95 / §106: RETURN positions may be neither DOMAIN_BOUND nor keyed.
        let mut ret = EntryAbiRecordV1::demo_u32_in_u32_out(1, 0);
        ret.return_type_count = 1;
        ret.return_types =
            crate::protocol::stable_v1::records::entry_abi::abi_words([ABI_TY_OBJECT, 0, 0, 0]);
        let mut bound_return = ret;
        bound_return.object_sources[0] = OBJECT_SOURCE_DOMAIN_BOUND;
        bound_return.object_bound_state_keys[0] = 0x5eed;
        assert!(
            EntryAbiAccessPlanV1::derive(&bound_return).is_none(),
            "DOMAIN_BOUND on RETURN"
        );
        let mut keyed_return = ret;
        keyed_return.object_bound_state_keys[0] = 0x5eed;
        assert!(
            EntryAbiAccessPlanV1::derive(&keyed_return).is_none(),
            "RETURN naming a key in the caller's key space"
        );
    }

    #[test]
    fn record_carries_all_four_binding_arrays() {
        assert_eq!(EntryAbiRecordV1::BYTE_LEN, 4112);
        assert_eq!(core::mem::size_of::<EntryAbiRecordV1>(), 4112);
        // 48 bytes of FunctionType (4 scalars + two `[u32; 4]` type lists) plus the
        // four `[u32; 4]` ObjectPolicyBinding arrays and four 8-byte config refs.
        let binding_arrays = 4 * ENTRY_ABI_MAX_OBJECT_SLOTS * core::mem::size_of::<u32>();
        let config_refs = ENTRY_ABI_MAX_OBJECT_SLOTS * core::mem::size_of::<PolicyConfigRefV1>();
        assert_eq!(
            16 + 8 * ENTRY_ABI_MAX_TYPES + binding_arrays + config_refs,
            4112
        );
    }

    #[test]
    fn metadata_wire_codecs_roundtrip_little_endian() {
        let mut record = EntryAbiRecordV1::object_in_u32_out(7, 9, OBJECT_POLICY_READ_WRITE);
        record.object_bound_state_keys[0] = 0x0102_0304;
        record.object_layout_constraint_refs[0] = 0x0506_0708;
        let record_bytes = record.to_le_bytes();
        assert_eq!(&record_bytes[0..4], &7u32.to_le_bytes());
        assert_eq!(&record_bytes[4..8], &9u32.to_le_bytes());
        assert_eq!(EntryAbiRecordV1::from_le_bytes(&record_bytes), Some(record));

        let plan = EntryAbiAccessPlanV1::derive(&record).expect("valid record derives a plan");
        assert_eq!(EntryAbiAccessPlanV1::BYTE_LEN, 4124);
        let plan_bytes = plan.to_le_bytes();
        assert_eq!(&plan_bytes[0..4], &7u32.to_le_bytes());
        assert_eq!(EntryAbiAccessPlanV1::from_le_bytes(&plan_bytes), Some(plan));
    }

    #[test]
    fn table_from_catalog_resolves() {
        let tid = target_id_for_name(b"micro_b");
        let cat = DomainCatalogV1::from_entries(
            tid,
            &[DomainCatalogEntryV1 {
                target_id: tid,
                domain_id: 2,
                deploy_pid: 2,
                entry_rva: 0,
                flags: DOMAIN_CATALOG_FLAG_PRIMARY,
            }],
        );
        let tab = EntryAbiTableV1::demo_u32_from_catalog(&cat);
        assert!(tab.is_valid());
        let plan = tab.plan_for(tid, ENTRY_ID_PRIMARY).expect("plan");
        assert_eq!(plan.param_exact_len, 4);
    }

    /// V5c-1: deploy rejects unaligned / overlapping / unknown-policy object bindings.
    #[test]
    fn v5c1_object_binding_layout_rejected() {
        let ok = EntryAbiRecordV1::object_in_u32_out(1, 0, OBJECT_POLICY_READ_ONLY);
        let p = EntryAbiAccessPlanV1::derive(&ok).expect("ro plan");
        assert_eq!(p.object_slot_count, 1);
        assert_eq!(p.object_slots[0].offset, 0);
        assert_eq!(p.object_slots[0].policy_id, OBJECT_POLICY_READ_ONLY);
        assert!(validate_object_slot_layout(&p.object_slots, p.object_slot_count).is_ok());

        let none = EntryAbiRecordV1::object_in_u32_out(1, 0, OBJECT_POLICY_NONE);
        assert!(EntryAbiAccessPlanV1::derive(&none).is_none());

        let linear = EntryAbiRecordV1::object_in_u32_out(1, 0, OBJECT_POLICY_LINEAR_TRANSFER);
        assert!(EntryAbiAccessPlanV1::derive(&linear).is_some());

        let reserved = EntryAbiRecordV1::object_in_u32_out(1, 0, 4);
        assert!(EntryAbiAccessPlanV1::derive(&reserved).is_none());

        // Any id in the PIC range is layout-legal; which concrete PIC claims it is
        // `kernel_module`'s business, so this stays on the range boundary.
        let pic = EntryAbiRecordV1::object_in_u32_out(1, 0, OBJECT_POLICY_PIC_MIN);
        let pic_plan = EntryAbiAccessPlanV1::derive(&pic).expect("PIC layout");
        assert_eq!(pic_plan.object_slots[0].policy_id, OBJECT_POLICY_PIC_MIN);

        let overlap = EntryAbiRecordV1::two_objects_in_u32_out(
            1,
            0,
            OBJECT_POLICY_READ_ONLY,
            OBJECT_POLICY_READ_WRITE,
        );
        let mut slots = [ObjectSlotPlanV1::default(); ENTRY_ABI_MAX_OBJECT_SLOTS];
        slots[0] = ObjectSlotPlanV1 {
            direction: OBJECT_DIR_INPUT,
            offset: 0,
            policy_id: OBJECT_POLICY_READ_ONLY,
            source: OBJECT_SOURCE_SENDER_PROVIDED,
            bound_state_key: 0,
            layout_constraint_ref: 0,
            policy_config_ref: PolicyConfigRefV1::none(),
        };
        slots[1] = ObjectSlotPlanV1 {
            direction: OBJECT_DIR_INPUT,
            offset: 8,
            policy_id: OBJECT_POLICY_READ_WRITE,
            source: OBJECT_SOURCE_SENDER_PROVIDED,
            bound_state_key: 0,
            layout_constraint_ref: 0,
            policy_config_ref: PolicyConfigRefV1::none(),
        };
        assert_eq!(
            validate_object_slot_layout(&slots, 2),
            Err(EntryAbiError::ObjectBinding)
        );
        let derived = EntryAbiAccessPlanV1::derive(&overlap).expect("adjacent 24+24");
        assert_eq!(derived.param_exact_len, 48);
        assert_eq!(derived.object_slots[1].offset, 24);

        slots[1].offset = 24;
        assert!(validate_object_slot_layout(&slots, 2).is_ok());

        slots[0].offset = 1;
        assert_eq!(
            validate_object_slot_layout(&slots, 2),
            Err(EntryAbiError::ObjectBinding)
        );
        let _ = overlap;
    }
    #[test]
    fn policy_config_ref_is_relative_bounded_and_exact() {
        let reference = PolicyConfigRefV1 {
            config_offset: 64,
            config_length: 8,
        };
        assert_eq!(reference.to_le_bytes(), [64, 0, 0, 0, 8, 0, 0, 0]);
        assert_eq!(
            PolicyConfigRefV1::from_le_bytes(&reference.to_le_bytes()),
            Some(reference)
        );
        assert_eq!(reference.checked_range(64, 72), Some(64..72));
        assert_eq!(reference.checked_range(68, 72), None);
        assert_eq!(
            PolicyConfigRefV1 {
                config_offset: 65,
                config_length: 4,
            }
            .checked_range(64, 80),
            None
        );
    }
}

const _: () = assert!(core::mem::size_of::<PolicyConfigRefV1>() == 8);

#[cfg(test)]
mod policy_prescan_tests;

/// Zero-pad a short declaration into the selected ABI capacity.
pub const fn abi_words<const N: usize, const M: usize>(source: [u32; M]) -> [u32; N] {
    assert!(M <= N);
    let mut out = [0; N];
    let mut i = 0;
    while i < M {
        out[i] = source[i];
        i += 1;
    }
    out
}
impl Default for EntryAbiRecordV1 {
    fn default() -> Self {
        Self {
            contract_handle: 0,
            entry_id: 0,
            param_type_count: 0,
            return_type_count: 0,
            param_types: [0; ENTRY_ABI_MAX_TYPES],
            return_types: [0; ENTRY_ABI_MAX_TYPES],
            object_policy_ids: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_sources: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_bound_state_keys: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_layout_constraint_refs: [0; ENTRY_ABI_MAX_OBJECT_SLOTS],
            object_policy_config_refs: [PolicyConfigRefV1::none(); ENTRY_ABI_MAX_OBJECT_SLOTS],
        }
    }
}
impl Default for EntryAbiAccessPlanV1 {
    fn default() -> Self {
        Self {
            dynamic_kind: 0,
            contract_handle: 0,
            entry_id: 0,
            param_exact_len: 0,
            param_max_len: 0,
            return_min_len: 0,
            return_exact_len: 0,
            object_slot_count: 0,
            object_slots: [ObjectSlotPlanV1::default(); ENTRY_ABI_MAX_OBJECT_SLOTS],
        }
    }
}

#[cfg(test)]
mod opt009_tests {
    use super::*;

    fn objects(input: usize, output: usize) -> EntryAbiRecordV1 {
        let mut record = EntryAbiRecordV1 {
            contract_handle: 1,
            entry_id: 9,
            param_type_count: input as u32,
            return_type_count: output as u32,
            ..EntryAbiRecordV1::default()
        };
        record.param_types[..input].fill(ABI_TY_OBJECT);
        record.return_types[..output].fill(ABI_TY_OBJECT);
        record.object_policy_ids[..input + output].fill(OBJECT_POLICY_READ_ONLY);
        record
    }

    #[test]
    fn sixty_four_inputs_and_returns_are_independent_and_wire_round_trip() {
        for (input, output) in [(64, 0), (0, 64), (64, 64)] {
            let record = objects(input, output);
            let plan = EntryAbiAccessPlanV1::derive(&record).unwrap();
            assert_eq!(plan.param_exact_len, input as u32 * 24);
            assert_eq!(plan.return_exact_len, output as u32 * 24);
            let bytes = record.to_le_bytes();
            assert_eq!(
                &bytes[..16],
                &[
                    1,
                    0,
                    0,
                    0,
                    9,
                    0,
                    0,
                    0,
                    input as u8,
                    0,
                    0,
                    0,
                    output as u8,
                    0,
                    0,
                    0
                ]
            );
            assert_eq!(EntryAbiRecordV1::from_le_bytes(&bytes), Some(record));
            assert_eq!(
                EntryAbiAccessPlanV1::from_le_bytes(&plan.to_le_bytes()),
                Some(plan)
            );
            let mut args = std::vec![0; input * 24];
            for (index, slot) in args.chunks_exact_mut(24).enumerate() {
                slot.copy_from_slice(
                    &ObjectValueSlotV1::request(index as u32, GRANT_READ).to_le_bytes(),
                );
            }
            assert!(
                validate_call(&plan, args.len() as u32, output as u32 * 24, Some(&args)).is_ok()
            );
            let mut returns = std::vec![0; output * 24];
            for (index, slot) in returns.chunks_exact_mut(24).enumerate() {
                slot.copy_from_slice(&ObjectValueSlotV1::return_ref(index as u32).to_le_bytes());
            }
            assert!(validate_return_object_slots(&plan, &returns).is_ok());
            if output != 0 {
                returns[output * 24 - 1] = 1;
                assert!(validate_return_object_slots(&plan, &returns).is_err());
            }
        }
        assert!(EntryAbiAccessPlanV1::derive(&objects(65, 0)).is_none());
        assert!(EntryAbiAccessPlanV1::derive(&objects(0, 65)).is_none());
    }

    #[test]
    fn old_byte_boundary_and_new_capacity_use_real_entry_plans() {
        for count in [63, 64, 65, 128] {
            let mut record = EntryAbiRecordV1::default();
            record.param_type_count = count;
            record.param_types[..count as usize].fill(ABI_TY_U32);
            let plan = EntryAbiAccessPlanV1::derive(&record).unwrap();
            assert_eq!(validate_call(&plan, count * 4, 0, None), Ok(()));
        }
        let mut record = EntryAbiRecordV1::default();
        record.param_type_count = 64;
        record.param_types[..64].fill(ABI_TY_BYTES256);
        let plan = EntryAbiAccessPlanV1::derive(&record).unwrap();
        assert_eq!(validate_call(&plan, 16384, 0, None), Ok(()));
        let mut returns = EntryAbiRecordV1::default();
        returns.return_type_count = 64;
        returns.return_types[..64].fill(ABI_TY_BYTES256);
        let return_plan = EntryAbiAccessPlanV1::derive(&returns).unwrap();
        assert_eq!(validate_return(&return_plan, 16384), Ok(()));
        assert_eq!(
            validate_return(&return_plan, 16385),
            Err(EntryAbiError::ReturnPayloadTooLarge)
        );
        returns.return_type_count = 65;
        returns.return_types[64] = ABI_TY_U32;
        assert!(EntryAbiAccessPlanV1::derive(&returns).is_none());

        assert_eq!(
            validate_call(&plan, 16385, 0, None),
            Err(EntryAbiError::CallDataTooLarge)
        );
        record.param_type_count = 65;
        record.param_types[64] = ABI_TY_U32;
        assert!(EntryAbiAccessPlanV1::derive(&record).is_none());
        record = EntryAbiRecordV1::default();
        record.param_type_count = 128;
        record.return_type_count = 128;
        record.param_types.fill(ABI_TY_U32);
        record.return_types.fill(ABI_TY_U32);
        let full = EntryAbiAccessPlanV1::derive(&record).unwrap();
        assert_eq!(validate_return(&full, 512), Ok(()));
        record.return_type_count = 129;
        assert!(EntryAbiAccessPlanV1::derive(&record).is_none());
        record.return_type_count = 128;
        record.param_type_count = 129;
        assert!(EntryAbiAccessPlanV1::derive(&record).is_none());
        record.param_type_count = u32::MAX;
        assert!(EntryAbiAccessPlanV1::derive(&record).is_none());
    }

    #[test]
    fn old_record_and_table_versions_and_overflowing_offsets_are_rejected() {
        assert!(EntryAbiRecordV1::from_le_bytes(&[0; 144]).is_none());
        let record = objects(1, 0);
        let mut table = EntryAbiTableV1::from_records(&[record]);
        for version in [1, 2, 3] {
            table.version = version;
            assert!(!table.is_valid());
        }
        assert!(table.plan_for(1, 9).is_none());
        let plan = EntryAbiAccessPlanV1::derive(&record).unwrap();
        for offset in [1, u32::MAX - 3, 16384] {
            let mut slots = plan.object_slots;
            slots[0].offset = offset;
            if offset != 16384 {
                assert!(validate_object_slot_layout(&slots, 1).is_err());
            }
            let malformed = EntryAbiAccessPlanV1 {
                object_slots: slots,
                ..plan
            };
            assert!(validate_call(&malformed, 24, 0, Some(&[0; 24])).is_err());
        }
    }
}
