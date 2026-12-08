//! Suite 4 typed security-hook ABI.
//!
//! T7 keeps the frozen event records byte-for-byte compatible with Suite 3;
//! this module re-exports that complete typed surface and adds the helper
//! table contract selected by the Suite 4 ruling.

pub use super::typed::*;

use core::mem::size_of;

use crate::protocol::stable_v1::records::core::FRAME_ID_NONE;

/// Dedicated Kernel-only evidence page, beyond IMPORT_TX and the directory /
/// active-profile pages. The historical metadata page aliases IMPORT_TX and
/// cannot hold observations while that input remains live.
pub const SECURITY_EXECUTION_EVIDENCE_PAGE_VA: u32 =
    crate::protocol::stable_v1::records::layout::POOL_ABI_RESERVATION_BASE + 0x0002_8000;
pub const SECURITY_EXECUTION_EVIDENCE_PAGE_SIZE: u32 =
    crate::protocol::stable_v1::records::core::PAGE_SIZE;
/// Offset of the fixed record within its dedicated page.
pub const SECURITY_EXECUTION_EVIDENCE_PAGE_OFFSET: u32 = 0x130;
pub const SECURITY_EXECUTION_EVIDENCE_MAGIC: u32 = u32::from_le_bytes(*b"SEV1");
pub const SECURITY_EXECUTION_EVIDENCE_VERSION: u32 = 1;
pub const SECURITY_EXECUTION_EVIDENCE_V1_SIZE: usize = 80;

pub const SECURITY_EVIDENCE_CALL_ENTER_ALLOW: u32 = 1 << 0;
pub const SECURITY_EVIDENCE_CALL_ENTER_DENY: u32 = 1 << 1;
pub const SECURITY_EVIDENCE_KCALL_ALLOW: u32 = 1 << 2;
pub const SECURITY_EVIDENCE_KCALL_DENY: u32 = 1 << 3;
pub const SECURITY_EVIDENCE_EFFECT_ALLOW: u32 = 1 << 4;
pub const SECURITY_EVIDENCE_EFFECT_DENY: u32 = 1 << 5;

/// Fixed-size, Kernel-single-writer execution evidence.
///
/// This is a diagnostic metadata-page record. Host may read it after execution,
/// but it is deliberately absent from transaction effects and consensus state.
/// Ordinals are the latest occurrence, counts are cumulative, and flags record
/// observed outcomes. This is not a per-event trace or a cryptographic proof.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityExecutionEvidenceV1 {
    pub magic: u32,
    pub version: u32,
    pub byte_len: u32,
    pub flags: u32,
    pub clock: u32,
    pub call_enter_ordinal: u32,
    pub memory_view_publish_ordinal: u32,
    pub kcall_request_ordinal: u32,
    pub handler_enter_ordinal: u32,
    pub tx_effect_check_ordinal: u32,
    pub effect_stage_ordinal: u32,
    pub call_enter_count: u32,
    pub kcall_request_count: u32,
    pub tx_effect_check_count: u32,
    pub deny_count: u32,
    pub last_kcall_id: u32,
    pub last_frame_id: u32,
    pub last_contract_handle: u32,
    pub last_entry_id: u32,
    /// Deterministic fold of the trusted fields observed at the latest hook.
    pub context_digest: u32,
}

impl SecurityExecutionEvidenceV1 {
    pub const BYTE_LEN: usize = SECURITY_EXECUTION_EVIDENCE_V1_SIZE;

    pub const fn empty() -> Self {
        Self {
            magic: SECURITY_EXECUTION_EVIDENCE_MAGIC,
            version: SECURITY_EXECUTION_EVIDENCE_VERSION,
            byte_len: Self::BYTE_LEN as u32,
            flags: 0,
            clock: 0,
            call_enter_ordinal: 0,
            memory_view_publish_ordinal: 0,
            kcall_request_ordinal: 0,
            handler_enter_ordinal: 0,
            tx_effect_check_ordinal: 0,
            effect_stage_ordinal: 0,
            call_enter_count: 0,
            kcall_request_count: 0,
            tx_effect_check_count: 0,
            deny_count: 0,
            last_kcall_id: 0,
            last_frame_id: FRAME_ID_NONE,
            last_contract_handle: u32::MAX,
            last_entry_id: u32::MAX,
            context_digest: 0,
        }
    }

    pub const fn metadata_page_address() -> u32 {
        SECURITY_EXECUTION_EVIDENCE_PAGE_VA + SECURITY_EXECUTION_EVIDENCE_PAGE_OFFSET
    }

    /// Compatibility spelling for existing Host readers.
    pub const fn control_page_address() -> u32 {
        Self::metadata_page_address()
    }

    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let words = [
            self.magic,
            self.version,
            self.byte_len,
            self.flags,
            self.clock,
            self.call_enter_ordinal,
            self.memory_view_publish_ordinal,
            self.kcall_request_ordinal,
            self.handler_enter_ordinal,
            self.tx_effect_check_ordinal,
            self.effect_stage_ordinal,
            self.call_enter_count,
            self.kcall_request_count,
            self.tx_effect_check_count,
            self.deny_count,
            self.last_kcall_id,
            self.last_frame_id,
            self.last_contract_handle,
            self.last_entry_id,
            self.context_digest,
        ];
        let mut out = [0u8; Self::BYTE_LEN];
        for (index, word) in words.into_iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN {
            return None;
        }
        let mut words = [0u32; 20];
        for (index, word) in words.iter_mut().enumerate() {
            *word = u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().ok()?);
        }
        let value = Self {
            magic: words[0],
            version: words[1],
            byte_len: words[2],
            flags: words[3],
            clock: words[4],
            call_enter_ordinal: words[5],
            memory_view_publish_ordinal: words[6],
            kcall_request_ordinal: words[7],
            handler_enter_ordinal: words[8],
            tx_effect_check_ordinal: words[9],
            effect_stage_ordinal: words[10],
            call_enter_count: words[11],
            kcall_request_count: words[12],
            tx_effect_check_count: words[13],
            deny_count: words[14],
            last_kcall_id: words[15],
            last_frame_id: words[16],
            last_contract_handle: words[17],
            last_entry_id: words[18],
            context_digest: words[19],
        };
        value.well_formed().then_some(value)
    }

    pub const fn well_formed(&self) -> bool {
        self.magic == SECURITY_EXECUTION_EVIDENCE_MAGIC
            && self.version == SECURITY_EXECUTION_EVIDENCE_VERSION
            && self.byte_len == Self::BYTE_LEN as u32
    }
}

const _: () = assert!(core::mem::size_of::<SecurityExecutionEvidenceV1>() == 80);
const _: () = assert!(SECURITY_EXECUTION_EVIDENCE_PAGE_OFFSET == 0x130);
const _: () = assert!(SECURITY_EXECUTION_EVIDENCE_PAGE_OFFSET + 80 == 0x180);
const _: () =
    assert!(SECURITY_EXECUTION_EVIDENCE_PAGE_VA % SECURITY_EXECUTION_EVIDENCE_PAGE_SIZE == 0);
const _: () =
    assert!(SECURITY_EXECUTION_EVIDENCE_PAGE_OFFSET + 80 <= SECURITY_EXECUTION_EVIDENCE_PAGE_SIZE);
const _: () = assert!(
    SECURITY_EXECUTION_EVIDENCE_PAGE_VA + SECURITY_EXECUTION_EVIDENCE_PAGE_SIZE
        <= crate::protocol::stable_v1::records::ledger::TX_EXECUTION_INPUT_VA
);
const _: () = assert!(
    SECURITY_EXECUTION_EVIDENCE_PAGE_VA + SECURITY_EXECUTION_EVIDENCE_PAGE_SIZE
        <= crate::protocol::stable_v1::records::layout::KERNEL_STATE_VA
);

#[cfg(test)]
mod evidence_tests {
    use super::*;

    #[test]
    fn security_execution_evidence_has_frozen_layout_and_golden_bytes() {
        let mut value = SecurityExecutionEvidenceV1::empty();
        value.flags = 0x15;
        value.clock = 6;
        value.call_enter_ordinal = 1;
        value.memory_view_publish_ordinal = 2;
        value.kcall_request_ordinal = 3;
        value.handler_enter_ordinal = 4;
        value.tx_effect_check_ordinal = 5;
        value.effect_stage_ordinal = 6;
        value.call_enter_count = 1;
        value.kcall_request_count = 1;
        value.tx_effect_check_count = 1;
        value.last_kcall_id = 0x100;
        value.last_frame_id = 7;
        value.last_contract_handle = 8;
        value.last_entry_id = 9;
        value.context_digest = 0xaabb_ccdd;

        let bytes = value.to_le_bytes();
        assert_eq!(bytes.len(), 80);
        macro_rules! offsets {
            ($($field:ident),+ $(,)?) => {
                let offsets = [$(core::mem::offset_of!(SecurityExecutionEvidenceV1, $field)),+];
                for (index, offset) in offsets.into_iter().enumerate() {
                    assert_eq!(offset, index * 4);
                }
            };
        }
        offsets!(
            magic,
            version,
            byte_len,
            flags,
            clock,
            call_enter_ordinal,
            memory_view_publish_ordinal,
            kcall_request_ordinal,
            handler_enter_ordinal,
            tx_effect_check_ordinal,
            effect_stage_ordinal,
            call_enter_count,
            kcall_request_count,
            tx_effect_check_count,
            deny_count,
            last_kcall_id,
            last_frame_id,
            last_contract_handle,
            last_entry_id,
            context_digest
        );
        let golden_words = [
            0x3156_4553u32,
            1,
            80,
            0x15,
            6,
            1,
            2,
            3,
            4,
            5,
            6,
            1,
            1,
            1,
            0,
            0x100,
            7,
            8,
            9,
            0xaabb_ccdd,
        ];
        for (index, word) in golden_words.into_iter().enumerate() {
            assert_eq!(&bytes[index * 4..index * 4 + 4], &word.to_le_bytes());
        }
        assert_eq!(&bytes[..16], b"SEV1\x01\0\0\0P\0\0\0\x15\0\0\0");
        assert_eq!(
            SecurityExecutionEvidenceV1::from_le_bytes(&bytes),
            Some(value)
        );
        assert_eq!(
            SecurityExecutionEvidenceV1::metadata_page_address(),
            0xfd02_8130
        );
        assert!(value.call_enter_ordinal < value.memory_view_publish_ordinal);
        assert!(value.kcall_request_ordinal < value.handler_enter_ordinal);
        assert!(value.tx_effect_check_ordinal < value.effect_stage_ordinal);
    }

    #[test]
    fn security_execution_evidence_rejects_wrong_header_or_size() {
        let bytes = SecurityExecutionEvidenceV1::empty().to_le_bytes();
        for offset in [0, 4, 8] {
            let mut invalid = bytes;
            invalid[offset] ^= 1;
            assert_eq!(SecurityExecutionEvidenceV1::from_le_bytes(&invalid), None);
        }
        assert_eq!(SecurityExecutionEvidenceV1::from_le_bytes(&[0; 84]), None);
        assert_eq!(
            SecurityExecutionEvidenceV1::from_le_bytes(&bytes[..76]),
            None
        );
    }
}

pub const SECURITY_HOOK_ABI_V2: u32 = 2;
pub const SECURITY_MODULE_HELPER_MAGIC: u32 = u32::from_le_bytes(*b"HHP2");
pub const SECURITY_MODULE_HELPER_TABLE_V2_SIZE: usize = 32;
pub const SECURITY_MODULE_HELPER_TABLE_V2_MAGIC: u32 = SECURITY_MODULE_HELPER_MAGIC;
pub const SECURITY_MODULE_HELPER_ABI_VERSION_V2: u32 = SECURITY_HOOK_ABI_V2;
/// Frozen Suite 4 helper trampoline offsets relative to the active Kernel base.
/// A movable layout requires a new helper ABI version instead of changing V2.
pub const SECURITY_HELPER_REF_LEN_OFFSET_V2: u32 = 0x0004_0000;
pub const SECURITY_HELPER_REF_READ_OFFSET_V2: u32 = 0x0004_0040;
pub const SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2: u32 = 0x0004_0080;
pub const SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2: u32 = 0x0004_00C0;
pub const SECURITY_HELPER_TRAMPOLINE_SLOT_SIZE_V2: u32 = 0x40;
pub const SECURITY_HELPER_TRAMPOLINE_END_OFFSET_V2: u32 = 0x0004_0100;
pub const SECURITY_HELPER_OFFSETS_V2: [u32; 4] = [
    SECURITY_HELPER_REF_LEN_OFFSET_V2,
    SECURITY_HELPER_REF_READ_OFFSET_V2,
    SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2,
    SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2,
];
pub const SECURITY_HELPER_STATUS_OK_V2: u32 = 0;
pub const SECURITY_HELPER_STATUS_BAD_REFERENCE_V2: u32 = 45;

/// Invocation-local capability for Kernel-owned variable-length hook state.
/// This is wire data, never a virtual address, and becomes invalid when the
/// `(tx_generation, invocation_generation)` pair changes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityOpaqueRefV1 {
    pub kind: u32,
    pub tx_generation: u32,
    pub invocation_generation: u32,
    pub row_count: u32,
    pub opaque_id: u32,
}

impl SecurityOpaqueRefV1 {
    pub const BYTE_LEN: u32 = 20;
    pub const KIND_ANCESTORS: u32 = 1;
    pub const KIND_EFFECTS: u32 = 2;
    pub const KIND_AUTHORITY: u32 = 3;
    pub const KIND_INPUT_VIEW: u32 = 4;
    pub const KIND_OUTPUT_VIEW: u32 = 5;

    pub const fn new(
        kind: u32,
        tx_generation: u32,
        invocation_generation: u32,
        row_count: u32,
        opaque_id: u32,
    ) -> Self {
        Self {
            kind,
            tx_generation,
            invocation_generation,
            row_count,
            opaque_id,
        }
    }

    #[must_use]
    pub const fn is_known_kind(kind: u32) -> bool {
        matches!(
            kind,
            Self::KIND_ANCESTORS
                | Self::KIND_EFFECTS
                | Self::KIND_AUTHORITY
                | Self::KIND_INPUT_VIEW
                | Self::KIND_OUTPUT_VIEW
        )
    }

    #[must_use]
    pub const fn permits(
        self,
        expected_kind: u32,
        tx_generation: u32,
        invocation_generation: u32,
        row_index: u32,
    ) -> bool {
        self.opaque_id != 0
            && Self::is_known_kind(self.kind)
            && self.kind == expected_kind
            && self.tx_generation == tx_generation
            && self.invocation_generation == invocation_generation
            && row_index < self.row_count
    }
}

const _: [(); SecurityOpaqueRefV1::BYTE_LEN as usize] = [(); size_of::<SecurityOpaqueRefV1>()];

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityModuleHelperTableV2 {
    pub magic: u32,
    pub version: u32,
    pub byte_len: u32,
    pub flags: u32,
    pub ref_len_offset: u32,
    pub ref_read_offset: u32,
    pub authority_lookup_offset: u32,
    pub observe_effect_writes_offset: u32,
}

const _: [(); SECURITY_MODULE_HELPER_TABLE_V2_SIZE] =
    [(); size_of::<SecurityModuleHelperTableV2>()];

impl SecurityModuleHelperTableV2 {
    pub const BYTE_LEN: usize = SECURITY_MODULE_HELPER_TABLE_V2_SIZE;

    pub const fn empty() -> Self {
        Self {
            magic: SECURITY_MODULE_HELPER_MAGIC,
            version: SECURITY_HOOK_ABI_V2,
            byte_len: SECURITY_MODULE_HELPER_TABLE_V2_SIZE as u32,
            flags: 0,
            ref_len_offset: 0,
            ref_read_offset: 0,
            authority_lookup_offset: 0,
            observe_effect_writes_offset: 0,
        }
    }

    /// Canonical directory for the frozen Suite 4 Helper ABI V2.
    pub const fn canonical() -> Self {
        Self {
            magic: SECURITY_MODULE_HELPER_MAGIC,
            version: SECURITY_HOOK_ABI_V2,
            byte_len: SECURITY_MODULE_HELPER_TABLE_V2_SIZE as u32,
            flags: 0,
            ref_len_offset: SECURITY_HELPER_REF_LEN_OFFSET_V2,
            ref_read_offset: SECURITY_HELPER_REF_READ_OFFSET_V2,
            authority_lookup_offset: SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2,
            observe_effect_writes_offset: SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2,
        }
    }

    #[must_use]
    pub const fn has_canonical_offsets(self) -> bool {
        self.ref_len_offset == SECURITY_HELPER_REF_LEN_OFFSET_V2
            && self.ref_read_offset == SECURITY_HELPER_REF_READ_OFFSET_V2
            && self.authority_lookup_offset == SECURITY_HELPER_AUTHORITY_LOOKUP_OFFSET_V2
            && self.observe_effect_writes_offset == SECURITY_HELPER_OBSERVE_EFFECT_WRITES_OFFSET_V2
    }

    pub fn to_le_bytes(self) -> [u8; SECURITY_MODULE_HELPER_TABLE_V2_SIZE] {
        let mut out = [0u8; SECURITY_MODULE_HELPER_TABLE_V2_SIZE];
        let words = [
            self.magic,
            self.version,
            self.byte_len,
            self.flags,
            self.ref_len_offset,
            self.ref_read_offset,
            self.authority_lookup_offset,
            self.observe_effect_writes_offset,
        ];
        for (index, word) in words.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN {
            return None;
        }
        let mut words = [0u32; 8];
        for (index, word) in words.iter_mut().enumerate() {
            *word = u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().ok()?);
        }
        Some(Self {
            magic: words[0],
            version: words[1],
            byte_len: words[2],
            flags: words[3],
            ref_len_offset: words[4],
            ref_read_offset: words[5],
            authority_lookup_offset: words[6],
            observe_effect_writes_offset: words[7],
        })
    }

    pub fn well_formed(self, kernel_image_len: u32) -> bool {
        self.magic == SECURITY_MODULE_HELPER_MAGIC
            && self.version == SECURITY_HOOK_ABI_V2
            && self.byte_len == Self::BYTE_LEN as u32
            && self.flags == 0
            && self.has_canonical_offsets()
            && [
                self.ref_len_offset,
                self.ref_read_offset,
                self.authority_lookup_offset,
                self.observe_effect_writes_offset,
            ]
            .into_iter()
            .all(|offset| {
                offset != 0
                    && offset % 4 == 0
                    && offset
                        .checked_add(4)
                        .is_some_and(|end| end <= kernel_image_len)
            })
    }

    pub fn well_formed_in_rx(self, rx_start: u32, rx_len: u32) -> bool {
        let Some(rx_end) = rx_start.checked_add(rx_len) else {
            return false;
        };
        self.well_formed(rx_end)
            && [
                self.ref_len_offset,
                self.ref_read_offset,
                self.authority_lookup_offset,
                self.observe_effect_writes_offset,
            ]
            .into_iter()
            .all(|offset| {
                offset >= rx_start && offset.checked_add(4).is_some_and(|end| end <= rx_end)
            })
    }
}

#[inline]
#[must_use]
pub fn validate_security_module_helper_table_v2(
    table: SecurityModuleHelperTableV2,
    kernel_image_len: u32,
) -> bool {
    table.well_formed(kernel_image_len)
}

/// V4 validation fixes the root-frame and metadata-arena semantics of the V3
/// helper while retaining its public error type.
pub fn validate_security_hook_input(
    header: SecurityHookInputHeaderV1,
) -> Result<(), SecurityHookInvocationError> {
    if header.total_length < SecurityHookInputHeaderV1::BYTE_LEN as u32 {
        return Err(SecurityHookInvocationError::InvalidTotalLength);
    }
    if header.reserved != 0 {
        return Err(SecurityHookInvocationError::NonZeroReserved);
    }
    if !security_event_kind_is_valid(header.event_kind) {
        return Err(SecurityHookInvocationError::InvalidEventKind);
    }
    if header.binding_id == INVALID_BINDING_ID {
        return Err(SecurityHookInvocationError::InvalidBinding);
    }
    // CALL_ENTER reserves a candidate frame before dispatch and has no active
    // effect scope. KCALL likewise has no scope; TX_EFFECT_CHECK must carry one.
    if header.current_frame_id == FRAME_ID_NONE {
        return Err(SecurityHookInvocationError::InvalidFrameScope);
    }
    if matches!(
        header.event_kind,
        SECURITY_EVENT_CALL_ENTER | SECURITY_EVENT_KCALL_REQUEST
    ) && header.scope_root_frame_id != FRAME_ID_NONE
    {
        return Err(SecurityHookInvocationError::InvalidFrameScope);
    }
    // `TX_EFFECT_CHECK` is emitted first for the system binding and then for
    // active effect policies.  The former has no scope while the latter sets
    // `scope_root_frame_id`; the binding/profile lookup (not this structural
    // header validator) distinguishes those two cases.
    let payload_end = header.payload_offset.checked_add(header.payload_length);
    if header.payload_length == 0
        || header.payload_offset < SecurityHookInputHeaderV1::BYTE_LEN as u32
        || header.payload_offset % 4 != 0
        || !payload_end.is_some_and(|end| end <= header.total_length)
    {
        return Err(SecurityHookInvocationError::InvalidPayload);
    }
    // metadata_base is an absolute kernel metadata VA, not an envelope offset.
    // Every non-empty metadata reference is relative to this base; one ABI
    // version must not reinterpret config_ref as an absolute pointer.
    if header.metadata_base == 0 || header.metadata_base % 4 != 0 {
        return Err(SecurityHookInvocationError::InvalidMetadata);
    }
    if header.config_length != 0 {
        if header.config_ref == 0
            || header.config_ref % 4 != 0
            || header
                .metadata_base
                .checked_add(header.config_ref)
                .and_then(|start| start.checked_add(header.config_length))
                .is_none()
        {
            return Err(SecurityHookInvocationError::InvalidConfig);
        }
    } else if header.config_ref != 0 {
        return Err(SecurityHookInvocationError::InvalidConfig);
    }
    Ok(())
}

#[must_use]
pub const fn validate_security_hook_output(decision: SecurityDecisionV1, error_code: u32) -> bool {
    match decision {
        SECURITY_DECISION_ALLOW => error_code == 0,
        SECURITY_DECISION_DENY => error_code != 0,
        _ => false,
    }
}

pub const SECURITY_EVENT_CALL_ENTER_V4: SecurityEventKindV1 = SECURITY_EVENT_CALL_ENTER;
pub const SECURITY_DECISION_ALLOW_V4: SecurityDecisionV1 = SECURITY_DECISION_ALLOW;
pub const SECURITY_DECISION_DENY_V4: SecurityDecisionV1 = SECURITY_DECISION_DENY;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::stable_v1::records::core::FRAME_ID_ROOT;

    #[test]
    fn helper_table_is_hhp2_32_bytes_and_round_trips() {
        let table = SecurityModuleHelperTableV2::canonical();
        assert_eq!(table.to_le_bytes().len(), 32);
        assert_eq!(
            SecurityModuleHelperTableV2::from_le_bytes(&table.to_le_bytes()),
            Some(table)
        );
        assert!(table.well_formed(SECURITY_HELPER_TRAMPOLINE_END_OFFSET_V2));
        assert!(table.well_formed_in_rx(
            SECURITY_HELPER_REF_LEN_OFFSET_V2,
            SECURITY_HELPER_TRAMPOLINE_END_OFFSET_V2 - SECURITY_HELPER_REF_LEN_OFFSET_V2,
        ));
        assert!(
            !SecurityModuleHelperTableV2 {
                ref_read_offset: SECURITY_HELPER_REF_READ_OFFSET_V2 + 4,
                ..table
            }
            .well_formed(SECURITY_HELPER_TRAMPOLINE_END_OFFSET_V2)
        );
    }

    #[test]
    fn root_call_enter_accepts_the_zero_frame_id() {
        let header = SecurityHookInputHeaderV1 {
            event_kind: SECURITY_EVENT_CALL_ENTER,
            binding_id: 1,
            current_frame_id: FRAME_ID_ROOT,
            scope_root_frame_id: FRAME_ID_NONE,
            payload_offset: 44,
            payload_length: 4,
            total_length: 48,
            metadata_base: 0x1000,
            ..SecurityHookInputHeaderV1::default()
        };
        assert!(validate_security_hook_input(header).is_ok());
        assert!(validate_security_hook_output(SECURITY_DECISION_ALLOW, 0));
        assert!(!validate_security_hook_output(SECURITY_DECISION_ALLOW, 1));
    }

    #[test]
    fn system_effect_check_may_have_no_scope() {
        let header = SecurityHookInputHeaderV1 {
            event_kind: SECURITY_EVENT_TX_EFFECT_CHECK,
            binding_id: 7,
            current_frame_id: FRAME_ID_ROOT,
            scope_root_frame_id: FRAME_ID_NONE,
            payload_offset: 44,
            payload_length: 4,
            total_length: 48,
            metadata_base: 0x1000,
            ..SecurityHookInputHeaderV1::default()
        };
        assert!(validate_security_hook_input(header).is_ok());
    }

    #[test]
    fn non_empty_config_cannot_use_zero_sentinel() {
        let header = SecurityHookInputHeaderV1 {
            event_kind: SECURITY_EVENT_CALL_ENTER,
            binding_id: 1,
            current_frame_id: 1,
            scope_root_frame_id: FRAME_ID_NONE,
            payload_offset: 44,
            payload_length: 4,
            total_length: 48,
            metadata_base: 0x1000,
            config_length: 4,
            ..SecurityHookInputHeaderV1::default()
        };
        assert_eq!(
            validate_security_hook_input(header),
            Err(SecurityHookInvocationError::InvalidConfig)
        );

        let overflow = SecurityHookInputHeaderV1 {
            config_ref: u32::MAX - 3,
            config_length: 8,
            ..header
        };
        assert_eq!(
            validate_security_hook_input(overflow),
            Err(SecurityHookInvocationError::InvalidConfig)
        );

        let absolute_overflow = SecurityHookInputHeaderV1 {
            metadata_base: u32::MAX - 3,
            config_ref: 4,
            config_length: 4,
            ..header
        };
        assert_eq!(
            validate_security_hook_input(absolute_overflow),
            Err(SecurityHookInvocationError::InvalidConfig)
        );
    }
}
