//! Unchanged fixed Stable Ledger records and the authoritative host query contract. Excludes old transaction
//! inputs, effect encodings, Grant numbers and test artifacts.

use crate::protocol::stable_v1::records::{
    core::{FRAME_ID_NONE, HCALL_CONFLICT, HCALL_OK, HCALL_OUT_OF_BOUNDS},
    layout::{POOL_ABI_RESERVATION_BASE, gate::KERNEL_METADATA_PAGE_VA},
};

pub const BOUND_STATE_KEY_NONE: u32 = 0;

/// `HCALL_STATE_IMPORT_TX` — claim `TxExecutionInputV1` once (KERNEL boot).
pub const HCALL_STATE_IMPORT_TX: u32 = 0x8200_0001;
/// `HCALL_EFFECT_STAGE` — success materials; does not return on success.
pub const HCALL_EFFECT_STAGE: u32 = 0x8400_0001;
/// `HCALL_EFFECT_ABORT` — failure materials; does not return on success.
pub const HCALL_EFFECT_ABORT: u32 = 0x8400_0002;

/// IMPORT_TX top-level: `a0=0`, `a1=0`, `a2`/`a3` = frozen ABI window below.
pub const IMPORT_TX_A0: u32 = 0;
pub const IMPORT_TX_A1: u32 = 0;

/// Offset of the `TxExecutionInputV1` window from [`POOL_ABI_RESERVATION_BASE`].
///
/// After the control page (`+0x1_0000`) so PCB (`+0x1000`), DCT0, and TrapRecord
/// cannot alias the import buffer.
pub const TX_EXECUTION_INPUT_OFFSET: u32 =
    crate::protocol::stable_v1::records::layout::shared::EXECUTION_INPUT_OFFSET;
/// Frozen input budget; only actual bytes are imported and materialized.
pub const TX_EXECUTION_INPUT_CAPACITY: u32 =
    crate::suite::stable_v1::resource_budget::EXECUTION_INPUT_BYTES;
/// Absolute KERNEL-only VA for `HCALL_STATE_IMPORT_TX` `a2`.
pub const TX_EXECUTION_INPUT_VA: u32 = POOL_ABI_RESERVATION_BASE + TX_EXECUTION_INPUT_OFFSET;

pub const EFFECT_ABORT_A1: u32 = 32;
pub const EFFECT_STAGE_A2: u32 = 0;
pub const EFFECT_STAGE_A3: u32 = 0;
pub const EFFECT_ABORT_A2: u32 = 0;
pub const EFFECT_ABORT_A3: u32 = 0;
pub const HCALL_EFFECT_FEE_UNITS: u64 = 1;

pub const GRANT_STATUS_PENDING: u32 = 0;
pub const GRANT_STATUS_ACTIVE: u32 = 1;
pub const GRANT_STATUS_SUSPENDED: u32 = 2;
pub const GRANT_STATUS_CONSUMED: u32 = 3;
pub const GRANT_STATUS_REVOKED: u32 = 4;

pub const GRANT_SUBJECT_DOMAIN: u32 = 1;
pub const GRANT_SUBJECT_FRAME: u32 = 2;

/// Kernel-private Grant row observation layout (not a control-page magic). T57 5a.
pub const GRANT_RECORD_V1_SIZE: usize = 32;
/// Demo / ExecutionProfile cap (imported×2 + created, with headroom).
pub const MAX_GRANTS: usize = crate::suite::stable_v1::resource_budget::GRANT_HISTORY_ROWS as usize;

/// Capacity of the Kernel's transaction-local call-binding table.
pub const MAX_CALL_BINDINGS: usize =
    crate::suite::stable_v1::resource_budget::CALL_BINDINGS as usize;

pub const ROOT_CALL_V1_SIZE: usize = 16;
pub const OBJECT_IMPORT_V1_SIZE: usize = 20;
pub const BOUND_STATE_ACCESS_V1_SIZE: usize = 16;
pub const ROOT_ARGUMENT_ACCESS_V1_SIZE: usize = 12;
pub const ENVIRONMENT_V1_SIZE: usize = 48;
pub const GAS_PAYMENT_V1_SIZE: usize = 16;

pub const INVALID_CONTRACT_HANDLE: u32 = u32::MAX;
pub const INVALID_FRAME_ID: u32 = FRAME_ID_NONE;

#[inline]
fn load_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset + 4)?
        .try_into()
        .ok()
        .map(u32::from_le_bytes)
}

#[inline]
fn store_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn read_words<const N: usize>(bytes: &[u8]) -> Option<[u32; N]> {
    if bytes.len() < N * 4 {
        return None;
    }
    let mut words = [0u32; N];
    for (index, word) in words.iter_mut().enumerate() {
        *word = load_u32(bytes, index * 4)?;
    }
    Some(words)
}

fn write_words(words: &[u32], out: &mut [u8]) {
    for (index, word) in words.iter().enumerate() {
        store_u32(out, index * 4, *word);
    }
}

/// Layout / structural failure for a ledger buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerLayoutError {
    Truncated,
    Header,
    Alignment,
    EmptyArrayRule,
    Range,
    OverlapOrOrder,
    Padding,
    Trailing,
    Reserved,
    Index,
    Sort,
    Rights,
    Kind,
    Conflict,
}

// --- Host-side gas (not mapped into the guest) --------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GasPaymentV1 {
    pub host_gas_object_handle: u32,
    pub fee_terms_handle: u32,
    pub gas_limit_lo: u32,
    pub gas_limit_hi: u32,
}

impl GasPaymentV1 {
    pub const BYTE_LEN: usize = GAS_PAYMENT_V1_SIZE;

    #[inline]
    pub const fn gas_limit(self) -> u64 {
        self.gas_limit_lo as u64 | ((self.gas_limit_hi as u64) << 32)
    }

    pub fn to_le_bytes(self) -> [u8; GAS_PAYMENT_V1_SIZE] {
        let mut bytes = [0u8; GAS_PAYMENT_V1_SIZE];
        write_words(
            &[
                self.host_gas_object_handle,
                self.fee_terms_handle,
                self.gas_limit_lo,
                self.gas_limit_hi,
            ],
            &mut bytes,
        );
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let w = read_words::<4>(bytes)?;
        Some(Self {
            host_gas_object_handle: w[0],
            fee_terms_handle: w[1],
            gas_limit_lo: w[2],
            gas_limit_hi: w[3],
        })
    }
}

/// Host-only pairing. Not mapped into the guest; Gas stays off
/// `ObjectImports` / ObjectTable / Grant / USER views.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostTransactionContextV1<'a> {
    pub input: &'a [u8],
    pub gas: GasPaymentV1,
}

/// Demo CTT0 indices: root `userA` = 0, `userB` = 1, `userC` = 2.

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RootCallV1 {
    pub root_contract_handle: u32,
    pub entry_id: u32,
    pub args_offset: u32,
    pub args_length: u32,
}

impl RootCallV1 {
    pub const BYTE_LEN: usize = ROOT_CALL_V1_SIZE;

    pub fn to_le_bytes(self) -> [u8; ROOT_CALL_V1_SIZE] {
        let mut bytes = [0u8; ROOT_CALL_V1_SIZE];
        write_words(
            &[
                self.root_contract_handle,
                self.entry_id,
                self.args_offset,
                self.args_length,
            ],
            &mut bytes,
        );
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let w = read_words::<4>(bytes)?;
        Some(Self {
            root_contract_handle: w[0],
            entry_id: w[1],
            args_offset: w[2],
            args_length: w[3],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectImportV1 {
    pub host_object_handle: u32,
    pub page_span_handle: u32,
    /// Entry in the frozen object-type catalogue. Delete, transfer, named-slot type
    /// matching and effect projection all resolve through it.
    pub object_type_id: u32,
    pub object_layout_ref: u32,
    pub logical_length: u32,
}

impl ObjectImportV1 {
    pub const BYTE_LEN: usize = OBJECT_IMPORT_V1_SIZE;

    pub fn to_le_bytes(self) -> [u8; OBJECT_IMPORT_V1_SIZE] {
        let mut bytes = [0u8; OBJECT_IMPORT_V1_SIZE];
        write_words(
            &[
                self.host_object_handle,
                self.page_span_handle,
                self.object_type_id,
                self.object_layout_ref,
                self.logical_length,
            ],
            &mut bytes,
        );
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let w = read_words::<5>(bytes)?;
        Some(Self {
            host_object_handle: w[0],
            page_span_handle: w[1],
            object_type_id: w[2],
            object_layout_ref: w[3],
            logical_length: w[4],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BoundStateAccessV1 {
    pub object_import_ref: u32,
    pub contract_handle: u32,
    /// Named slot the owning domain declared at deploy time. Must be non-zero, belong to
    /// the domain's `BoundStateKeySet`, and agree with the object's type.
    pub bound_state_key: u32,
    pub rights: u32,
}

impl BoundStateAccessV1 {
    pub const BYTE_LEN: usize = BOUND_STATE_ACCESS_V1_SIZE;

    pub fn to_le_bytes(self) -> [u8; BOUND_STATE_ACCESS_V1_SIZE] {
        let mut bytes = [0u8; BOUND_STATE_ACCESS_V1_SIZE];
        write_words(
            &[
                self.object_import_ref,
                self.contract_handle,
                self.bound_state_key,
                self.rights,
            ],
            &mut bytes,
        );
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let w = read_words::<4>(bytes)?;
        Some(Self {
            object_import_ref: w[0],
            contract_handle: w[1],
            bound_state_key: w[2],
            rights: w[3],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RootArgumentAccessV1 {
    pub object_import_ref: u32,
    pub value_path_id: u32,
    pub rights: u32,
}

impl RootArgumentAccessV1 {
    pub const BYTE_LEN: usize = ROOT_ARGUMENT_ACCESS_V1_SIZE;

    pub fn to_le_bytes(self) -> [u8; ROOT_ARGUMENT_ACCESS_V1_SIZE] {
        let mut bytes = [0u8; ROOT_ARGUMENT_ACCESS_V1_SIZE];
        write_words(
            &[self.object_import_ref, self.value_path_id, self.rights],
            &mut bytes,
        );
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let w = read_words::<3>(bytes)?;
        Some(Self {
            object_import_ref: w[0],
            value_path_id: w[1],
            rights: w[2],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnvironmentV1 {
    pub block_height_lo: u32,
    pub block_height_hi: u32,
    pub epoch_lo: u32,
    pub epoch_hi: u32,
    pub timestamp_lo: u32,
    pub timestamp_hi: u32,
    pub sender_offset: u32,
    pub sender_length: u32,
    pub tx_identity_offset: u32,
    pub tx_identity_length: u32,
    pub flags: u32,
    pub reserved: u32,
}

impl EnvironmentV1 {
    pub const BYTE_LEN: usize = ENVIRONMENT_V1_SIZE;

    pub const fn block_height(&self) -> u64 {
        (self.block_height_lo as u64) | ((self.block_height_hi as u64) << 32)
    }

    pub const fn epoch(&self) -> u64 {
        (self.epoch_lo as u64) | ((self.epoch_hi as u64) << 32)
    }

    pub const fn timestamp(&self) -> u64 {
        (self.timestamp_lo as u64) | ((self.timestamp_hi as u64) << 32)
    }

    pub fn to_le_bytes(self) -> [u8; ENVIRONMENT_V1_SIZE] {
        let mut bytes = [0u8; ENVIRONMENT_V1_SIZE];
        write_words(
            &[
                self.block_height_lo,
                self.block_height_hi,
                self.epoch_lo,
                self.epoch_hi,
                self.timestamp_lo,
                self.timestamp_hi,
                self.sender_offset,
                self.sender_length,
                self.tx_identity_offset,
                self.tx_identity_length,
                self.flags,
                self.reserved,
            ],
            &mut bytes,
        );
        bytes
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        let w = read_words::<12>(bytes)?;
        Some(Self {
            block_height_lo: w[0],
            block_height_hi: w[1],
            epoch_lo: w[2],
            epoch_hi: w[3],
            timestamp_lo: w[4],
            timestamp_hi: w[5],
            sender_offset: w[6],
            sender_length: w[7],
            tx_identity_offset: w[8],
            tx_identity_length: w[9],
            flags: w[10],
            reserved: w[11],
        })
    }
}

/// Paper `MaxFee(GasLimit, FeeTerms)` for Demo V1: `gas_limit * unit_price`.
///
/// `None` is overflow (adapter must fail before root). `gas_limit == 0` → `0`
/// (unmetered Demo still “covers” any non-negative fake balance).
#[inline]
pub const fn max_fee(gas_limit: u64, unit_price: u64) -> Option<u64> {
    gas_limit.checked_mul(unit_price)
}

/// Host-side fee lock: `AvailableBalance >= MaxFee`.
#[inline]
pub const fn fee_lock_covers(available_balance: u64, max_fee: u64) -> bool {
    available_balance >= max_fee
}

/// Host import-once protocol (no VM): capacity and claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportTxStatus {
    Ok { written: u32 },
    OutOfBounds { required: u32 },
    Conflict,
}

pub fn import_tx_host_status(claimed: bool, required: u32, capacity: u32) -> ImportTxStatus {
    if claimed {
        return ImportTxStatus::Conflict;
    }
    if capacity < required {
        return ImportTxStatus::OutOfBounds { required };
    }
    ImportTxStatus::Ok { written: required }
}

/// Host-only fee snapshot (not guest-visible; not part of the effect materials).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeeSettlementV1 {
    pub gas_limit: u64,
    pub gas_left: u64,
    pub gas_used: u64,
}

impl FeeSettlementV1 {
    #[inline]
    pub fn from_meter(gas_limit: u64, gas_left: u64) -> Self {
        Self {
            gas_limit,
            gas_left,
            gas_used: gas_limit.saturating_sub(gas_left),
        }
    }

    #[inline]
    pub fn out_of_gas(gas_limit: u64) -> Self {
        Self {
            gas_limit,
            gas_left: 0,
            gas_used: gas_limit,
        }
    }
}

impl ImportTxStatus {
    pub fn hcall_pair(self) -> (u32, u32) {
        match self {
            Self::Ok { written } => (HCALL_OK, written),
            Self::OutOfBounds { required } => (HCALL_OUT_OF_BOUNDS, required),
            Self::Conflict => (HCALL_CONFLICT, 0),
        }
    }
}

/// Observation copy of a Grant table row. The table is kernel-private.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantRecordV1 {
    pub parent_grant_id: u32,
    pub object_id: u32,
    pub subject_kind: u32,
    pub subject_id: u32,
    pub range_offset: u32,
    pub range_length: u32,
    pub rights: u32,
    pub status: u32,
}

impl GrantRecordV1 {
    pub const EMPTY: Self = Self {
        // Unused snapshot rows retain their canonical zero bytes. Live root
        // rows set the explicit GRANT_ID_NONE sentinel when issued.
        parent_grant_id: 0,
        object_id: 0,
        subject_kind: 0,
        subject_id: 0,
        range_offset: 0,
        range_length: 0,
        rights: 0,
        status: GRANT_STATUS_PENDING,
    };
}

pub const GRANT_AUTHORITY_SNAPSHOT_MAGIC: u32 = u32::from_le_bytes(*b"GRAT");
pub const GRANT_AUTHORITY_SNAPSHOT_VERSION: u32 = 4;
pub const GRANT_AUTHORITY_SNAPSHOT_PAGE_OFFSET: u32 = 0x1000;
pub const DIRTY_SET_AUTHORITY_SNAPSHOT_MAGIC: u32 = u32::from_le_bytes(*b"DRTY");
pub const DIRTY_SET_AUTHORITY_SNAPSHOT_PAGE_OFFSET: u32 = 0x6000;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirtySetAuthorityRecordV1 {
    pub dirty_set_handle: u32,
    pub object_id: u32,
    pub grant_id: u32,
    pub source_frame_id: u32,
}

/// Read-only host observation of a valid FrameHistory record, outside the wire ABI. Used before effect material
/// submission for
/// contextual validation
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameAuthorityV1 {
    pub contract_handle: u32,
    pub domain_id: u32,
    pub valid: bool,
}

/// The VM memory backend gives the authoritative interpretation of the dirty-set handle. The handle stays out of
/// the final chain result.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirtySetAuthorityV1 {
    pub object_id: u32,
    pub grant_id: u32,
    pub source_frame_id: u32,
}

/// Implemented by the owner of GrantTable, FrameHistory and the memory backend tables. The shared ABI defines the
/// query contract without copying the runtime tables.
pub trait EffectAuthorityContextV1 {
    fn grant(&self, grant_id: u32) -> Option<GrantRecordV1>;
    fn frame(&self, frame_id: u32) -> Option<FrameAuthorityV1>;
    fn dirty_set(&self, dirty_set_handle: u32) -> Option<DirtySetAuthorityV1>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectContextError {
    Grant,
    GrantState,
    Frame,
    DirtySet,
    Rights,
    Object,
    Recipient,
    Emitter,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantAuthoritySnapshotV4 {
    pub magic: u32,
    pub version: u32,
    pub grant_count: u32,
    pub byte_len: u32,
    pub records: [GrantRecordV1; MAX_GRANTS],
}

impl GrantAuthoritySnapshotV4 {
    pub const BYTE_LEN: usize = core::mem::size_of::<Self>();
    pub const HEADER_LEN: usize = 16;

    pub const fn encoded_len(count: u32) -> Option<u32> {
        if count > MAX_GRANTS as u32 {
            return None;
        }
        Some(Self::HEADER_LEN as u32 + count * GRANT_RECORD_V1_SIZE as u32)
    }

    pub fn header_count(bytes: &[u8]) -> Option<u32> {
        let word = |i: usize| {
            Some(u32::from_le_bytes(
                bytes.get(i * 4..i * 4 + 4)?.try_into().ok()?,
            ))
        };
        let count = word(2)?;
        (word(0)? == GRANT_AUTHORITY_SNAPSHOT_MAGIC
            && word(1)? == GRANT_AUTHORITY_SNAPSHOT_VERSION
            && word(3)? == Self::encoded_len(count)?)
        .then_some(count)
    }

    pub const fn empty() -> Self {
        Self {
            magic: GRANT_AUTHORITY_SNAPSHOT_MAGIC,
            version: GRANT_AUTHORITY_SNAPSHOT_VERSION,
            grant_count: 0,
            byte_len: Self::HEADER_LEN as u32,
            records: [GrantRecordV1::EMPTY; MAX_GRANTS],
        }
    }

    pub const fn metadata_page_address() -> u32 {
        KERNEL_METADATA_PAGE_VA.wrapping_add(GRANT_AUTHORITY_SNAPSHOT_PAGE_OFFSET)
    }

    pub const fn control_page_address() -> u32 {
        Self::metadata_page_address()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{GRANT_READ, GRANT_WRITE, grant_rights_ok};
    use super::*;

    #[test]
    fn fixed_ledger_records_preserve_every_offset_and_little_endian_word() {
        macro_rules! record {
            ($type:ty, $($field:ident),+ $(,)?) => {{
                let mut value = <$type>::default();
                let mut expected = std::vec::Vec::new();
                $(
                    assert_eq!(core::mem::offset_of!($type, $field), expected.len());
                    value.$field = 0x1020_3040 + expected.len() as u32;
                    expected.extend_from_slice(&value.$field.to_le_bytes());
                )+
                assert_eq!(core::mem::size_of::<$type>(), expected.len());
                assert_eq!(core::mem::align_of::<$type>(), 4);
                assert_eq!(value.to_le_bytes().as_slice(), expected.as_slice());
                assert_eq!(<$type>::from_le_bytes(&expected), Some(value));
                assert!(<$type>::from_le_bytes(&expected[..expected.len()-1]).is_none());
            }};
        }
        record!(
            GasPaymentV1,
            host_gas_object_handle,
            fee_terms_handle,
            gas_limit_lo,
            gas_limit_hi
        );
        record!(
            RootCallV1,
            root_contract_handle,
            entry_id,
            args_offset,
            args_length
        );
        record!(
            ObjectImportV1,
            host_object_handle,
            page_span_handle,
            object_type_id,
            object_layout_ref,
            logical_length
        );
        record!(
            BoundStateAccessV1,
            object_import_ref,
            contract_handle,
            bound_state_key,
            rights
        );
        record!(
            RootArgumentAccessV1,
            object_import_ref,
            value_path_id,
            rights
        );
        record!(
            EnvironmentV1,
            block_height_lo,
            block_height_hi,
            epoch_lo,
            epoch_hi,
            timestamp_lo,
            timestamp_hi,
            sender_offset,
            sender_length,
            tx_identity_offset,
            tx_identity_length,
            flags,
            reserved
        );
        assert_eq!(core::mem::size_of::<GrantRecordV1>(), 32);
        assert_eq!(core::mem::align_of::<GrantRecordV1>(), 4);
        assert_eq!(
            [
                core::mem::offset_of!(GrantRecordV1, parent_grant_id),
                core::mem::offset_of!(GrantRecordV1, object_id),
                core::mem::offset_of!(GrantRecordV1, subject_kind),
                core::mem::offset_of!(GrantRecordV1, subject_id),
                core::mem::offset_of!(GrantRecordV1, range_offset),
                core::mem::offset_of!(GrantRecordV1, range_length),
                core::mem::offset_of!(GrantRecordV1, rights),
                core::mem::offset_of!(GrantRecordV1, status),
            ],
            [0, 4, 8, 12, 16, 20, 24, 28]
        );
        assert_eq!(core::mem::offset_of!(GrantAuthoritySnapshotV4, records), 16);
        assert_eq!(GrantAuthoritySnapshotV4::BYTE_LEN, 16 + 256 * 32);
    }
    #[test]
    fn gas_limit_recombines_and_handle_bytes_are_local() {
        let pay = GasPaymentV1 {
            host_gas_object_handle: 9,
            fee_terms_handle: 8,
            gas_limit_lo: 0x1111_2222,
            gas_limit_hi: 0x3333_4444,
        };
        assert_eq!(pay.gas_limit(), 0x3333_4444_1111_2222);
        let mut other = pay;
        other.host_gas_object_handle = 99;
        assert_eq!(&pay.to_le_bytes()[8..], &other.to_le_bytes()[8..]);
        assert_ne!(pay.to_le_bytes()[0..4], other.to_le_bytes()[0..4]);
    }

    #[test]
    fn import_tx_capacity_and_conflict() {
        assert_eq!(
            import_tx_host_status(false, 200, 128).hcall_pair(),
            (HCALL_OUT_OF_BOUNDS, 200)
        );
        assert_eq!(
            import_tx_host_status(false, 200, 200).hcall_pair(),
            (HCALL_OK, 200)
        );
        assert_eq!(
            import_tx_host_status(true, 200, 200).hcall_pair(),
            (HCALL_CONFLICT, 0)
        );
    }

    #[test]
    fn max_fee_lock_formula() {
        assert_eq!(max_fee(0, 7), Some(0));
        assert_eq!(max_fee(100, 2), Some(200));
        assert!(fee_lock_covers(200, 200));
        assert!(!fee_lock_covers(199, 200));
        assert_eq!(max_fee(u64::MAX, 2), None);
        assert!(grant_rights_ok(GRANT_READ | GRANT_WRITE));
        assert!(!grant_rights_ok(GRANT_WRITE));
        assert!(!grant_rights_ok(1 << 8));
    }
}
