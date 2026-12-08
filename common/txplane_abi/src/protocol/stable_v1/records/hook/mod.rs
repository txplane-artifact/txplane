//! Stable V1 security hooks accept Security ABI V3 with Helper ABI V2. The shared parser validates the 64-byte
//! CALL_ENTER and typed candidate Grant rows without falling back based on length.

pub mod borrowed;
pub mod provider;
mod helpers;
mod typed;
pub use helpers::*;

/// SECURITY module invocation ABI, independent of the unchanged helper ABI.
pub const SECURITY_HOOK_ABI_V3: u32 = 3;
pub const CALL_ENTER_TYPE_PROJECTION_VERSION: u32 = 1;
pub const MAX_TYPED_CANDIDATE_GRANTS: usize =
    crate::protocol::stable_v1::records::resource_budget::TYPED_CANDIDATE_GRANTS as usize;

/// The old identity/rights row is preserved verbatim, followed by actual type.
/// Kernel derives type from the object table, never guest arguments or config.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProposedGrantViewV2 {
    pub grant: ProposedGrantViewV1,
    pub object_type_id: u32,
}

impl ProposedGrantViewV2 {
    pub const BYTE_LEN: usize = 36;
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0; Self::BYTE_LEN];
        bytes[..32].copy_from_slice(&self.grant.to_le_bytes());
        bytes[32..].copy_from_slice(&self.object_type_id.to_le_bytes());
        bytes
    }
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN {
            return None;
        }
        let object_type_id = word(bytes, 32)?;
        if object_type_id == 0 {
            return None;
        }
        Some(Self {
            grant: ProposedGrantViewV1::from_le_bytes(&bytes[..32])?,
            object_type_id,
        })
    }
}

/// V2 uses the existing logical fields, but proposed_grants_offset points to
/// 36-byte V2 rows. Version and stride make accidental V1 interpretation fail.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallEnterPayloadV2 {
    pub call: CallEnterPayloadV1,
    pub type_projection_version: u32,
    pub proposed_grant_stride: u32,
}

impl CallEnterPayloadV2 {
    pub const BYTE_LEN: usize = 64;
    pub fn new(call: CallEnterPayloadV1) -> Self {
        Self {
            call,
            type_projection_version: CALL_ENTER_TYPE_PROJECTION_VERSION,
            proposed_grant_stride: ProposedGrantViewV2::BYTE_LEN as u32,
        }
    }
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0; Self::BYTE_LEN];
        bytes[..56].copy_from_slice(&self.call.to_le_bytes());
        bytes[56..60].copy_from_slice(&self.type_projection_version.to_le_bytes());
        bytes[60..64].copy_from_slice(&self.proposed_grant_stride.to_le_bytes());
        bytes
    }
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN {
            return None;
        }
        let value = Self {
            call: CallEnterPayloadV1::from_le_bytes(&bytes[..56])?,
            type_projection_version: word(bytes, 56)?,
            proposed_grant_stride: word(bytes, 60)?,
        };
        (value.type_projection_version == CALL_ENTER_TYPE_PROJECTION_VERSION
            && value.proposed_grant_stride == ProposedGrantViewV2::BYTE_LEN as u32
            && value.call.proposed_grant_count <= MAX_TYPED_CANDIDATE_GRANTS as u32)
            .then_some(value)
    }
}

/// Checked view of a Kernel-owned V3 invocation. Authenticity/lifetime is the
/// producer's obligation; safe decoding alone does not confer authority.
pub struct TypedCallEnterView<'a> {
    bytes: &'a [u8],
    pub payload: CallEnterPayloadV2,
}

impl<'a> TypedCallEnterView<'a> {
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let header = SecurityHookInputHeaderV1::from_le_bytes(bytes.get(..44)?)?;
        validate_security_hook_input(header).ok()?;
        if header.event_kind != SECURITY_EVENT_CALL_ENTER
            || header.total_length as usize != bytes.len()
            || header.payload_length != CallEnterPayloadV2::BYTE_LEN as u32
        {
            return None;
        }
        let start = header.payload_offset as usize;
        let end = start.checked_add(CallEnterPayloadV2::BYTE_LEN)?;
        let payload = CallEnterPayloadV2::from_le_bytes(bytes.get(start..end)?)?;
        // Require ordered, disjoint variable regions after the fixed payload.
        let mut cursor = end;
        for (offset, count, stride) in [
            (
                payload.call.argument_offset,
                payload.call.argument_length,
                1usize,
            ),
            (
                payload.call.ancestors_offset,
                payload.call.ancestor_count,
                CallAncestorViewV1::BYTE_LEN,
            ),
            (
                payload.call.proposed_grants_offset,
                payload.call.proposed_grant_count,
                ProposedGrantViewV2::BYTE_LEN,
            ),
        ] {
            if count == 0 {
                if offset != 0 {
                    return None;
                }
                continue;
            }
            let offset = offset as usize;
            if offset % 4 != 0 || offset < cursor {
                return None;
            }
            cursor = offset.checked_add((count as usize).checked_mul(stride)?)?;
            if cursor > bytes.len() {
                return None;
            }
        }
        // Unaccounted trailing bytes must not conceal another projection.
        if cursor != bytes.len() {
            return None;
        }
        let view = Self { bytes, payload };
        for index in 0..payload.call.proposed_grant_count {
            view.grant(index)?;
        }
        Some(view)
    }
    pub fn grant(&self, index: u32) -> Option<ProposedGrantViewV2> {
        if index >= self.payload.call.proposed_grant_count {
            return None;
        }
        let start = (self.payload.call.proposed_grants_offset as usize)
            .checked_add((index as usize).checked_mul(ProposedGrantViewV2::BYTE_LEN)?)?;
        ProposedGrantViewV2::from_le_bytes(self.bytes.get(start..start.checked_add(36)?)?)
    }
}

fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

const _: () = assert!(core::mem::size_of::<ProposedGrantViewV2>() == 36);
const _: () = assert!(core::mem::size_of::<CallEnterPayloadV2>() == 64);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stable_v1_has_an_independent_identity_and_rejects_security_v2() {
        use crate::suite::stable_v1;
        assert_eq!(stable_v1::DESCRIPTOR.suite_id, 7);
        assert_eq!(stable_v1::DESCRIPTOR.hook, 8);
        assert_eq!(stable_v1::DESCRIPTOR.ledger, 11);
        assert_eq!(stable_v1::DESCRIPTOR.execution_profile, 10);
        assert!(stable_v1::DEVELOPMENT);
        assert!(!stable_v1::REVIEWED && !stable_v1::FROZEN && !stable_v1::E2E_READY);
        assert!(stable_v1::accepts_security_module(3, 2));
        assert!(!stable_v1::accepts_security_module(2, 2));
        assert!(!stable_v1::accepts_security_module(3, 1));
        for suite in 0..=6 {
            assert!(!stable_v1::accepts_suite(suite));
        }
        assert!(stable_v1::accepts_suite(7));
        assert_eq!(SECURITY_HOOK_ABI_V3, 3);
    }
    fn fixture() -> [u8; 144] {
        let mut bytes = [0; 144];
        let header = SecurityHookInputHeaderV1 {
            event_kind: SECURITY_EVENT_CALL_ENTER,
            current_frame_id: 2,
            scope_root_frame_id: u32::MAX,
            payload_offset: 44,
            payload_length: 64,
            metadata_base: 0x1000,
            total_length: 144,
            ..Default::default()
        };
        bytes[..44].copy_from_slice(&header.to_le_bytes());
        let payload = CallEnterPayloadV2::new(CallEnterPayloadV1 {
            proposed_grants_offset: 108,
            proposed_grant_count: 1,
            ..Default::default()
        });
        bytes[44..108].copy_from_slice(&payload.to_le_bytes());
        let row = ProposedGrantViewV2 {
            grant: ProposedGrantViewV1 {
                object_id: 5,
                rights: 3,
                ..Default::default()
            },
            object_type_id: 59013,
        };
        bytes[108..].copy_from_slice(&row.to_le_bytes());
        bytes
    }
    #[test]
    fn typed_candidate_layout_and_actual_type() {
        assert_eq!(ProposedGrantViewV1::BYTE_LEN, 32);
        assert_eq!(CallEnterPayloadV1::BYTE_LEN, 56);
        let bytes = fixture();
        let view = TypedCallEnterView::decode(&bytes).unwrap();
        assert_eq!(view.grant(0).unwrap().object_type_id, 59013);
        assert_eq!(view.grant(0).unwrap().grant.object_id, 5);
        assert_eq!(&bytes[140..], &[0x85, 0xe6, 0, 0]);
        assert!(view.grant(1).is_none());
        assert!(view.grant(u32::MAX).is_none());
        assert_eq!(
            SecurityModuleHelperTableV2::canonical().version,
            SECURITY_HOOK_ABI_V2
        );
    }
    #[test]
    fn typed_candidate_rejects_malformed_or_legacy_rows() {
        let bytes = fixture();
        for n in 0..bytes.len() {
            assert!(TypedCallEnterView::decode(&bytes[..n]).is_none());
        }
        for (at, value) in [
            (20, 56u32),
            (100, 0),
            (100, 2),
            (104, 32),
            (96, 33),
            (92, 104),
            (92, u32::MAX),
            (140, 0),
            (36, 143),
        ] {
            let mut bad = bytes;
            bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
            assert!(TypedCallEnterView::decode(&bad).is_none(), "offset {at}");
        }
    }
}
