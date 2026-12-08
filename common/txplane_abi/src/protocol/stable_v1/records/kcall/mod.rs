//! KCALL V4 development wire for pre-resolved external calls and Entry ABI V2.
//!
//! All unchanged requests are re-exported from V2. CALL is replaced as one
//! complete request: user code submits only its caller-local CallImportID and
//! cannot inject a transaction ContractHandle or EntryID. Object CREATE and
//! LOOKUP retain their request layouts but return the complete 24-byte Entry
//! ABI V2 object value slot.

mod rows;
pub use rows::*;

use crate::protocol::stable_v1::records::entry_abi::OBJECT_VALUE_SLOT_BYTES;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CallRequestV1 {
    pub call_import_id: u32,
}

impl CallRequestV1 {
    pub const BYTE_LEN: u32 = 4;

    #[inline]
    pub const fn new(call_import_id: u32) -> Self {
        Self { call_import_id }
    }

    #[inline]
    #[deprecated(
        note = "use checked_input_len to detect overflow"
    )]
    pub const fn input_len(args_len: u32) -> u32 {
        Self::BYTE_LEN.saturating_add(args_len)
    }

    /// Checked wire length used by validators.  The legacy `input_len` helper
    /// is retained only for source compatibility and saturates on overflow;
    /// Suite 4 consumers must reject `None` rather than use a saturated value.
    #[inline]
    pub const fn checked_input_len(args_len: u32) -> Option<u32> {
        match args_len.checked_add(Self::BYTE_LEN) {
            Some(length) => Some(length),
            None => None,
        }
    }

    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; 4] {
        self.call_import_id.to_le_bytes()
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            call_import_id: u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?),
        })
    }
}

pub type KcallCallReqV1 = CallRequestV1;

const _: () = assert!(core::mem::size_of::<CallRequestV1>() == 4);

/// Built-in KCALL IDs fixed by the current Suite 4 kernel API.
pub const BUILTIN_KCALL_IDS: [u32; 8] = [
    KCALL_CALL,
    KCALL_RETURN,
    KCALL_PANIC,
    KCALL_EVENT,
    KCALL_OBJECT_CREATE,
    KCALL_OBJECT_DELETE,
    KCALL_OBJECT_TRANSFER,
    KCALL_OBJECT_LOOKUP,
];
pub const BUILTIN_KCALL_COUNT: u32 = BUILTIN_KCALL_IDS.len() as u32;

/// Built-in calls handled by the generic kernel rather than a function module.
#[must_use]
pub const fn is_builtin_kcall(kcall_id: u32) -> bool {
    matches!(
        kcall_id,
        KCALL_CALL
            | KCALL_RETURN
            | KCALL_PANIC
            | KCALL_EVENT
            | KCALL_OBJECT_CREATE
            | KCALL_OBJECT_DELETE
            | KCALL_OBJECT_TRANSFER
            | KCALL_OBJECT_LOOKUP
    )
}

/// `KCALL_OBJECT_CREATE`: type and length only, paired with a 24-byte VIEW.
/// The Kernel allocates the transaction-local ObjectID; CREATE cannot bind a
/// named state key. Entry/deployment state bindings are a separate protocol.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectCreateRequestV1 {
    pub object_type_id: u32,
    pub logical_length: u32,
}

impl ObjectCreateRequestV1 {
    pub const BYTE_LEN: u32 = 8;
    pub const OUTPUT_LEN: u32 = OBJECT_VALUE_SLOT_BYTES;

    #[must_use]
    pub const fn new(object_type_id: u32, logical_length: u32) -> Self {
        Self {
            object_type_id,
            logical_length,
        }
    }

    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; Self::BYTE_LEN as usize] {
        let mut bytes = [0u8; Self::BYTE_LEN as usize];
        put_word(&mut bytes, 0, self.object_type_id);
        put_word(&mut bytes, 4, self.logical_length);
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN as usize {
            return None;
        }
        Some(Self {
            object_type_id: read_word(bytes, 0)?,
            logical_length: read_word(bytes, 4)?,
        })
    }
}

/// Which key an [`ObjectLookupRequestV1`] carries.
pub type LookupSelectorV1 = u32;
pub const LOOKUP_BY_BOUND_STATE_KEY: LookupSelectorV1 = 1;
pub const LOOKUP_BY_OBJECT_ID: LookupSelectorV1 = 2;

/// `KCALL_OBJECT_LOOKUP` request paired with a 24-byte Entry ABI V2 output.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectLookupRequestV1 {
    pub selector: u32,
    pub value: u32,
}

impl ObjectLookupRequestV1 {
    pub const BYTE_LEN: u32 = 8;
    pub const OUTPUT_LEN: u32 = OBJECT_VALUE_SLOT_BYTES;

    #[must_use]
    pub const fn by_bound_state_key(key: u32) -> Self {
        Self {
            selector: LOOKUP_BY_BOUND_STATE_KEY,
            value: key,
        }
    }

    #[must_use]
    pub const fn by_object_id(object_id: u32) -> Self {
        Self {
            selector: LOOKUP_BY_OBJECT_ID,
            value: object_id,
        }
    }

    #[must_use]
    pub const fn selector_is_well_formed(self) -> bool {
        matches!(
            self.selector,
            LOOKUP_BY_BOUND_STATE_KEY | LOOKUP_BY_OBJECT_ID
        )
    }

    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; Self::BYTE_LEN as usize] {
        let mut bytes = [0u8; Self::BYTE_LEN as usize];
        put_word(&mut bytes, 0, self.selector);
        put_word(&mut bytes, 4, self.value);
        bytes
    }

    #[must_use]
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN as usize {
            return None;
        }
        Some(Self {
            selector: read_word(bytes, 0)?,
            value: read_word(bytes, 4)?,
        })
    }
}

const fn put_word<const N: usize>(bytes: &mut [u8; N], offset: usize, value: u32) {
    let word = value.to_le_bytes();
    bytes[offset] = word[0];
    bytes[offset + 1] = word[1];
    bytes[offset + 2] = word[2];
    bytes[offset + 3] = word[3];
}

fn read_word(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

const _: () = assert!(core::mem::size_of::<ObjectCreateRequestV1>() == 8);
const _: () = assert!(core::mem::align_of::<ObjectCreateRequestV1>() == 4);
const _: () = assert!(core::mem::size_of::<ObjectLookupRequestV1>() == 8);
const _: () = assert!(core::mem::align_of::<ObjectLookupRequestV1>() == 4);

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;

    #[test]
    fn call_request_contains_only_the_local_import_id() {
        let request = CallRequestV1::new(7);
        assert_eq!(request.to_le_bytes(), 7u32.to_le_bytes());
        assert_eq!(
            CallRequestV1::from_le_bytes(&request.to_le_bytes()),
            Some(request)
        );
        #[allow(deprecated)]
        let saturated = CallRequestV1::input_len(u32::MAX);
        assert_eq!(saturated, u32::MAX);
        assert_eq!(CallRequestV1::checked_input_len(u32::MAX), None);
        assert_eq!(CallRequestV1::checked_input_len(8), Some(12));
    }

    #[test]
    fn object_requests_bind_the_24_byte_output_contract() {
        assert_eq!(ObjectCreateRequestV1::OUTPUT_LEN, 24);
        assert_eq!(ObjectLookupRequestV1::OUTPUT_LEN, 24);
        assert_eq!(size_of::<ObjectCreateRequestV1>(), 8);
        assert_eq!(align_of::<ObjectCreateRequestV1>(), 4);
        assert_eq!(offset_of!(ObjectCreateRequestV1, object_type_id), 0);
        assert_eq!(offset_of!(ObjectCreateRequestV1, logical_length), 4);
        assert_eq!(size_of::<ObjectLookupRequestV1>(), 8);
        assert_eq!(offset_of!(ObjectLookupRequestV1, selector), 0);
        assert_eq!(offset_of!(ObjectLookupRequestV1, value), 4);
    }

    #[test]
    fn request_codecs_are_exact_and_fail_closed() {
        let create = ObjectCreateRequestV1::new(0x0102_0304, 0x1112_1314);
        let create_golden = [4, 3, 2, 1, 0x14, 0x13, 0x12, 0x11];
        assert_eq!(create.to_le_bytes(), create_golden);
        assert_eq!(
            ObjectCreateRequestV1::from_le_bytes(&create_golden),
            Some(create)
        );
        assert_eq!(
            ObjectCreateRequestV1::from_le_bytes(&create_golden[..7]),
            None
        );
        // No legacy 12-byte CREATE, even if its removed key word is zero.
        for key in [0u32, 0x2122_2324] {
            let mut legacy = [0; 12];
            legacy[..8].copy_from_slice(&create_golden);
            legacy[8..].copy_from_slice(&key.to_le_bytes());
            assert_eq!(ObjectCreateRequestV1::from_le_bytes(&legacy), None);
        }

        let lookup = ObjectLookupRequestV1::by_object_id(0x1122_3344);
        assert_eq!(lookup.to_le_bytes(), [2, 0, 0, 0, 0x44, 0x33, 0x22, 0x11]);
        assert!(lookup.selector_is_well_formed());
        assert!(
            !ObjectLookupRequestV1 {
                selector: 3,
                value: 0,
            }
            .selector_is_well_formed()
        );
    }
}
