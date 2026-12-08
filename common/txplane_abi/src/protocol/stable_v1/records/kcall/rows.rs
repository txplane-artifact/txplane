//! Unchanged KCALL numbers and subrecords. Direct CALL and the old object output protocol are excluded.
use super::{CallRequestV1, ObjectCreateRequestV1, ObjectLookupRequestV1};
use crate::protocol::stable_v1::records::pool::pool_layout::POOL_ABI_RESERVATION_BASE;

/// Host + guest scratch: last U-mode CALL `target_id` (SoftTrap assist).
pub const POOL_KCALL_TRAP_TARGET_ID_OFFSET: u32 = 0x2FC;

/// Fixed VA for [`POOL_KCALL_TRAP_TARGET_ID_OFFSET`] in the pool ABI reservation.
#[inline]
pub const fn pool_kcall_trap_target_id_address() -> u32 {
    POOL_ABI_RESERVATION_BASE.wrapping_add(POOL_KCALL_TRAP_TARGET_ID_OFFSET)
}

/// Slot I/O plane: input staging offset (relative to slot I/O base).
pub const KCALL_IO_INPUT_OFFSET: u32 = 0;
/// Slot I/O plane: output staging offset.
pub const KCALL_IO_OUTPUT_OFFSET: u32 = 4;
/// Slot I/O plane: type-argument staging offset.
pub const KCALL_IO_TY_ARGS_OFFSET: u32 = 8;

/// Shared request magic for micro-demo KCALL headers (`KKR1` LE).
///
/// Used by GET/PUT/SERVICE (not by paper CALL/RETURN/PANIC fixed heads).
pub const KCALL_REQ_MAGIC: u32 = 0x3152_4B4B;
/// Request header ABI version (GET/PUT/SERVICE).
pub const KCALL_REQ_VERSION: u32 = 1;

/// Formal CALL ([`CallRequestV1`]) by `<ContractHandle, EntryID>`.
///
/// Kernel classifies CrossDomain vs SameDomain (P-B: SameDomain fails); contracts do not choose.
pub const KCALL_CALL: u32 = 0x0000_0001;
/// Formal RETURN: restore parent or end root (no fixed header; see [`handle_return`] docs).
pub const KCALL_RETURN: u32 = 0x0000_0002;
/// Formal PANIC: whole-tx fail, no parent resume ([`PanicRequestV1`]).
pub const KCALL_PANIC: u32 = 0x0000_0003;
/// Paper EVENT: copy topics+payload into the kernel EventArena ([`EventRequestV1`]).
pub const KCALL_EVENT: u32 = 0x0000_0004;
/// Paper OBJECT CREATE: allocate a tx-private object ([`ObjectCreateRequestV1`]).
pub const KCALL_OBJECT_CREATE: u32 = 0x0000_0005;
/// Paper OBJECT DELETE: mark an object deleted ([`ObjectDeleteRequestV1`]).
pub const KCALL_OBJECT_DELETE: u32 = 0x0000_0006;
/// Paper OBJECT TRANSFER: hand ownership to a recipient ([`ObjectTransferRequestV1`]).
pub const KCALL_OBJECT_TRANSFER: u32 = 0x0000_0007;
/// Paper OBJECT LOOKUP: address an object this domain already holds
/// ([`ObjectLookupRequestV1`]).
pub const KCALL_OBJECT_LOOKUP: u32 = 0x0000_0008;

/// Micro-demo profile: read bytes from slot I/O plane into caller buffer.
pub const KCALL_GET: u32 = 0x0000_0101;
/// Micro-demo profile: write bytes from caller buffer into slot I/O plane.
pub const KCALL_PUT: u32 = 0x0000_0102;
/// Reserved for a **future** profile that offers bump-alloc in the worker image.
///
/// **Current TxPlane kernel production and formal tables do not register this id.**
/// A user `A7=KCALL_ALLOC` is
/// [`STATUS_UNKNOWN_KCALL`](crate::protocol::stable_v1::records::status::STATUS_UNKNOWN_KCALL)
/// (terminal). Keep the constant so a later profile / TP8 catalog can reuse the number.
pub const KCALL_ALLOC: u32 = 0x0000_0103;
/// Micro-demo profile: generic service dispatch (`ServiceID` in request header).
pub const KCALL_SERVICE: u32 = 0x0000_0104;

/// `KCALL_GET` input header (`A0`/`A1`); output is the caller buffer (`A2`/`A3`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KcallGetReqV1 {
    pub magic: u32,
    pub version: u32,
    pub io_offset: u32,
    pub remote_slot: u32,
    pub flags: u32,
}

impl KcallGetReqV1 {
    pub const BYTE_LEN: u32 = 20;

    #[inline]
    pub const fn new(io_offset: u32) -> Self {
        Self {
            magic: KCALL_REQ_MAGIC,
            version: KCALL_REQ_VERSION,
            io_offset,
            remote_slot: 0,
            flags: 0,
        }
    }
}

/// `KCALL_PUT` input = this header followed by `payload_len` bytes at offset [`Self::BYTE_LEN`].
/// Output buffer is unused (`A2`/`A3` = 0).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KcallPutReqV1 {
    pub magic: u32,
    pub version: u32,
    pub io_offset: u32,
    pub payload_len: u32,
}

impl KcallPutReqV1 {
    pub const BYTE_LEN: u32 = 16;

    #[inline]
    pub const fn new(io_offset: u32, payload_len: u32) -> Self {
        Self {
            magic: KCALL_REQ_MAGIC,
            version: KCALL_REQ_VERSION,
            io_offset,
            payload_len,
        }
    }
}

/// `KCALL_ALLOC` input header (ABI-defined; not registered in TxPlane kernel micro-demo).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KcallAllocReqV1 {
    pub magic: u32,
    pub version: u32,
    pub size: u32,
}

impl KcallAllocReqV1 {
    pub const BYTE_LEN: u32 = 12;
}

/// `KCALL_SERVICE` input header (`ServiceID` switch; TxPlane kernel formal-min ships an echo stub).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KcallServiceReqV1 {
    pub magic: u32,
    pub version: u32,
    pub service_id: u32,
}

impl KcallServiceReqV1 {
    pub const BYTE_LEN: u32 = 12;
    /// Demo echo: copy remaining input / whole buffer into `A2`/`A3`.
    pub const SERVICE_ECHO: u32 = 1;
    /// Outbound COMPUTE family (`HCALL_COMPUTE_*`; success primitive still Wave E).
    pub const SERVICE_COMPUTE: u32 = 2;
    /// Outbound ledger `HCALL_STATE_READ`.
    pub const SERVICE_STATE_READ: u32 = 3;

    #[inline]
    pub const fn new(service_id: u32) -> Self {
        Self {
            magic: KCALL_REQ_MAGIC,
            version: KCALL_REQ_VERSION,
            service_id,
        }
    }
}

/// Paper `PanicRequestV1` — formal `KCALL_PANIC` fixed head (4 B).
///
/// Registers: `a0` = buffer, `a1` = `4 + message_len`, `a2`/`a3` = 0, `a7` = 3.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanicRequestV1 {
    pub error_code: u32,
}

impl PanicRequestV1 {
    pub const BYTE_LEN: u32 = 4;

    #[inline]
    pub const fn new(error_code: u32) -> Self {
        Self { error_code }
    }

    #[inline]
    pub const fn input_len(message_len: u32) -> u32 {
        Self::BYTE_LEN.wrapping_add(message_len)
    }
}

/// Paper `EventRequestV1` — formal `KCALL_EVENT` fixed head (12 B).
///
/// Registers: `a0` = buffer, `a1` = `12 + topics_len + payload_len`, `a2`/`a3` = 0, `a7` = 4.
/// Topics follow the header; payload follows topics. Source is taken from the current frame.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventRequestV1 {
    pub event_type: u32,
    pub topics_len: u32,
    pub payload_len: u32,
}

impl EventRequestV1 {
    pub const BYTE_LEN: u32 = 12;

    #[inline]
    pub const fn new(event_type: u32, topics_len: u32, payload_len: u32) -> Self {
        Self {
            event_type,
            topics_len,
            payload_len,
        }
    }

    /// Total input length for `a1` given trailing topic and payload bytes.
    #[inline]
    pub const fn input_len(topics_len: u32, payload_len: u32) -> u32 {
        Self::BYTE_LEN
            .wrapping_add(topics_len)
            .wrapping_add(payload_len)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectDeleteRequestV1 {
    pub grant_id: u32,
}

impl ObjectDeleteRequestV1 {
    pub const BYTE_LEN: u32 = 4;

    #[inline]
    pub const fn new(grant_id: u32) -> Self {
        Self { grant_id }
    }
}

/// Paper `ObjectTransferRequestV1` — formal `KCALL_OBJECT_TRANSFER` (12 B + recipient).
///
/// Registers: `a0` = buffer, `a1` = 12 + `recipient_length`, `a2`/`a3` = 0, `a7` = 7.
/// The recipient bytes follow the fixed head directly.
///
/// The request takes no receiving key on purpose: named slots belong to the owner's state
/// layout, so a sender that could pick one would be reshaping a domain that has not run
/// yet.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectTransferRequestV1 {
    pub grant_id: u32,
    /// One of the `RECIPIENT_*` forms in [`crate::protocol::stable_v1::records::effect`].
    pub recipient_form: u32,
    pub recipient_length: u32,
}

impl ObjectTransferRequestV1 {
    pub const BYTE_LEN: u32 = 12;

    #[inline]
    pub const fn new(grant_id: u32, recipient_form: u32, recipient_length: u32) -> Self {
        Self {
            grant_id,
            recipient_form,
            recipient_length,
        }
    }

    /// Total `a1` for this request: fixed head plus the recipient bytes behind it.
    #[inline]
    pub const fn input_len(recipient_length: u32) -> u32 {
        Self::BYTE_LEN.wrapping_add(recipient_length)
    }
}

/// Which key an [`ObjectLookupRequestV1`] carries.
/// `value` is a `BoundStateKey`.
/// `value` is an in-transaction `ObjectID`.

/// Paper `ObjectLookupRequestV1` — formal `KCALL_OBJECT_LOOKUP` (8 B).
///
/// Registers: `a0` = buffer, `a1` = 8, `a2`/`a3` = 20-byte `OBJECT_VALUE_VIEW` out, `a7` = 8.
/// Lookup derives no Grant; whether it hits depends only on what the kernel already
/// records as this domain's authoritative state.
const _: () = assert!(core::mem::size_of::<KcallGetReqV1>() == KcallGetReqV1::BYTE_LEN as usize);
const _: () = assert!(core::mem::size_of::<KcallPutReqV1>() == KcallPutReqV1::BYTE_LEN as usize);
const _: () =
    assert!(core::mem::size_of::<KcallAllocReqV1>() == KcallAllocReqV1::BYTE_LEN as usize);
const _: () =
    assert!(core::mem::size_of::<KcallServiceReqV1>() == KcallServiceReqV1::BYTE_LEN as usize);
const _: () = assert!(core::mem::size_of::<CallRequestV1>() == CallRequestV1::BYTE_LEN as usize);
const _: () = assert!(core::mem::size_of::<PanicRequestV1>() == PanicRequestV1::BYTE_LEN as usize);
const _: () = assert!(core::mem::size_of::<EventRequestV1>() == EventRequestV1::BYTE_LEN as usize);
const _: () = assert!(
    core::mem::size_of::<ObjectCreateRequestV1>() == ObjectCreateRequestV1::BYTE_LEN as usize
);
const _: () = assert!(
    core::mem::size_of::<ObjectDeleteRequestV1>() == ObjectDeleteRequestV1::BYTE_LEN as usize
);
const _: () = assert!(
    core::mem::size_of::<ObjectTransferRequestV1>() == ObjectTransferRequestV1::BYTE_LEN as usize
);
const _: () = assert!(
    core::mem::size_of::<ObjectLookupRequestV1>() == ObjectLookupRequestV1::BYTE_LEN as usize
);
const _: () = assert!(core::mem::offset_of!(ObjectTransferRequestV1, grant_id) == 0);
const _: () = assert!(core::mem::offset_of!(ObjectTransferRequestV1, recipient_form) == 4);
const _: () = assert!(core::mem::offset_of!(ObjectTransferRequestV1, recipient_length) == 8);
const _: () = assert!(core::mem::offset_of!(ObjectLookupRequestV1, selector) == 0);
const _: () = assert!(core::mem::offset_of!(ObjectLookupRequestV1, value) == 4);
const _: () = assert!(core::mem::offset_of!(EventRequestV1, event_type) == 0);
const _: () = assert!(core::mem::offset_of!(EventRequestV1, topics_len) == 4);
const _: () = assert!(core::mem::offset_of!(EventRequestV1, payload_len) == 8);
const _: () = assert!(core::mem::offset_of!(ObjectCreateRequestV1, object_type_id) == 0);
const _: () = assert!(core::mem::offset_of!(ObjectCreateRequestV1, logical_length) == 4);
const _: () = assert!(core::mem::offset_of!(ObjectDeleteRequestV1, grant_id) == 0);

/// KCALL ids in the legacy micro-demo catalog.
///
/// Explicitly **omits** EVENT / OBJECT_CREATE / OBJECT_DELETE, ALLOC and SERVICE.
pub const MICRO_DEMO_KCALL_IDS: &[u32] =
    &[KCALL_CALL, KCALL_RETURN, KCALL_PANIC, KCALL_GET, KCALL_PUT];

/// Extra KCALL ids registered by TxPlane kernel `profile-formal-min` (on top of micro-demo).
///
/// Micro-demo explicitly omits these (and [`KCALL_ALLOC`]).
pub const FORMAL_MIN_EXTRA_KCALL_IDS: &[u32] = &[KCALL_SERVICE];

/// TxPlane catalog additions relative to the micro-demo catalog.
///
/// The Kernel owns production table selection; callers must not infer it from a
/// retired build-feature name.
pub const TXPLANE_EXTRA_KCALL_IDS: &[u32] = &[
    KCALL_EVENT,
    KCALL_OBJECT_CREATE,
    KCALL_OBJECT_DELETE,
    KCALL_OBJECT_TRANSFER,
    KCALL_OBJECT_LOOKUP,
];

/// Returns whether `call_id` is a compile-time known formal or micro-demo KCALL.
///
/// The interpreter must still treat any non-zero KCALL-namespace id as a trap to
/// the kernel; unknown ids become `STATUS_UNKNOWN_KCALL` inside the kernel table.
#[inline]
pub const fn is_defined_kcall(call_id: u32) -> bool {
    matches!(
        call_id,
        KCALL_CALL
            | KCALL_RETURN
            | KCALL_PANIC
            | KCALL_EVENT
            | KCALL_OBJECT_CREATE
            | KCALL_OBJECT_DELETE
            | KCALL_OBJECT_TRANSFER
            | KCALL_OBJECT_LOOKUP
            | KCALL_GET
            | KCALL_PUT
            | KCALL_ALLOC
            | KCALL_SERVICE
    )
}

#[cfg(test)]
mod row_tests {
    use super::super::{
        CallRequestV1, LOOKUP_BY_BOUND_STATE_KEY, LOOKUP_BY_OBJECT_ID, ObjectCreateRequestV1,
        ObjectLookupRequestV1,
    };
    use super::*;
    use crate::protocol::stable_v1::records::call_id::{CallClass, call_class};

    #[test]
    fn defined_kcalls_are_kcall_namespace() {
        for id in [
            KCALL_CALL,
            KCALL_RETURN,
            KCALL_PANIC,
            KCALL_EVENT,
            KCALL_OBJECT_CREATE,
            KCALL_OBJECT_DELETE,
            KCALL_OBJECT_TRANSFER,
            KCALL_OBJECT_LOOKUP,
            KCALL_GET,
            KCALL_PUT,
            KCALL_ALLOC,
            KCALL_SERVICE,
        ] {
            assert!(is_defined_kcall(id));
            assert_eq!(call_class(id), CallClass::Kcall);
        }
        assert_eq!(KCALL_CALL, 1);
        assert_eq!(KCALL_RETURN, 2);
        assert_eq!(KCALL_PANIC, 3);
        assert_eq!(KCALL_EVENT, 4);
        assert_eq!(KCALL_OBJECT_CREATE, 5);
        assert_eq!(KCALL_OBJECT_DELETE, 6);
        assert_eq!(KCALL_OBJECT_TRANSFER, 7);
        assert_eq!(KCALL_OBJECT_LOOKUP, 8);
        assert_ne!(KCALL_GET, KCALL_CALL);
    }

    #[test]
    fn call_req_paper_layout() {
        let r = CallRequestV1::new(42);
        assert_eq!(r.call_import_id, 42);
        assert_eq!(CallRequestV1::BYTE_LEN, 4);
        assert_eq!(CallRequestV1::checked_input_len(4), Some(8));
    }

    #[test]
    fn panic_req_layout() {
        let r = PanicRequestV1::new(0x51F1);
        assert_eq!(r.error_code, 0x51F1);
        assert_eq!(PanicRequestV1::BYTE_LEN, 4);
        assert_eq!(PanicRequestV1::input_len(0), 4);
    }

    #[test]
    fn txplane_profile_contract_call_model_ids() {
        assert_eq!(KCALL_CALL, 1);
        assert_eq!(KCALL_RETURN, 2);
        assert_eq!(KCALL_PANIC, 3);
        assert!(MICRO_DEMO_KCALL_IDS.contains(&KCALL_CALL));
        assert!(MICRO_DEMO_KCALL_IDS.contains(&KCALL_RETURN));
        assert!(MICRO_DEMO_KCALL_IDS.contains(&KCALL_PANIC));
        assert!(FORMAL_MIN_EXTRA_KCALL_IDS.contains(&KCALL_SERVICE));
        assert!(!MICRO_DEMO_KCALL_IDS.contains(&KCALL_SERVICE));
        assert!(!MICRO_DEMO_KCALL_IDS.contains(&KCALL_ALLOC));
        assert!(!FORMAL_MIN_EXTRA_KCALL_IDS.contains(&KCALL_ALLOC));
        for id in TXPLANE_EXTRA_KCALL_IDS {
            assert!(!MICRO_DEMO_KCALL_IDS.contains(id));
            assert!(!FORMAL_MIN_EXTRA_KCALL_IDS.contains(id));
        }
        assert!(TXPLANE_EXTRA_KCALL_IDS.contains(&KCALL_EVENT));
        assert!(TXPLANE_EXTRA_KCALL_IDS.contains(&KCALL_OBJECT_CREATE));
        assert!(TXPLANE_EXTRA_KCALL_IDS.contains(&KCALL_OBJECT_DELETE));
        assert!(TXPLANE_EXTRA_KCALL_IDS.contains(&KCALL_OBJECT_TRANSFER));
        assert!(TXPLANE_EXTRA_KCALL_IDS.contains(&KCALL_OBJECT_LOOKUP));
    }

    #[test]
    fn event_req_paper_layout_and_golden() {
        let r = EventRequestV1::new(0x11, 4, 8);
        assert_eq!(core::mem::offset_of!(EventRequestV1, event_type), 0);
        assert_eq!(core::mem::offset_of!(EventRequestV1, topics_len), 4);
        assert_eq!(core::mem::offset_of!(EventRequestV1, payload_len), 8);
        assert_eq!(EventRequestV1::BYTE_LEN, 12);
        assert_eq!(EventRequestV1::input_len(4, 8), 24);
        let mut bytes = [0u8; 12];
        bytes[0..4].copy_from_slice(&r.event_type.to_le_bytes());
        bytes[4..8].copy_from_slice(&r.topics_len.to_le_bytes());
        bytes[8..12].copy_from_slice(&r.payload_len.to_le_bytes());
        assert_eq!(bytes, [0x11, 0, 0, 0, 0x04, 0, 0, 0, 0x08, 0, 0, 0]);
        assert_eq!(EventRequestV1::input_len(0, 0), 12);
    }

    #[test]
    fn object_create_req_paper_layout_and_golden() {
        let r = ObjectCreateRequestV1::new(7, 0x40);
        assert_eq!(
            core::mem::offset_of!(ObjectCreateRequestV1, object_type_id),
            0
        );
        assert_eq!(
            core::mem::offset_of!(ObjectCreateRequestV1, logical_length),
            4
        );
        assert_eq!(ObjectCreateRequestV1::BYTE_LEN, 8);
        assert_eq!(ObjectCreateRequestV1::OUTPUT_LEN, 24);
        let mut bytes = [0u8; 8];
        bytes[0..4].copy_from_slice(&r.object_type_id.to_le_bytes());
        bytes[4..8].copy_from_slice(&r.logical_length.to_le_bytes());
        assert_eq!(bytes, [0x07, 0, 0, 0, 0x40, 0, 0, 0]);
    }

    #[test]
    fn object_transfer_and_lookup_req_paper_layout() {
        assert_eq!(KCALL_OBJECT_TRANSFER, 7);
        assert_eq!(KCALL_OBJECT_LOOKUP, 8);

        let t = ObjectTransferRequestV1::new(3, 2, 4);
        assert_eq!(ObjectTransferRequestV1::BYTE_LEN, 12);
        assert_eq!(ObjectTransferRequestV1::input_len(t.recipient_length), 16);

        let by_key = ObjectLookupRequestV1::by_bound_state_key(5);
        assert_eq!(ObjectLookupRequestV1::BYTE_LEN, 8);
        assert_eq!(by_key.selector, LOOKUP_BY_BOUND_STATE_KEY);
        assert_eq!(
            ObjectLookupRequestV1::by_object_id(5).selector,
            LOOKUP_BY_OBJECT_ID
        );
    }

    #[test]
    fn object_delete_req_paper_layout_and_golden() {
        let r = ObjectDeleteRequestV1::new(0x0000_00AB);
        assert_eq!(core::mem::offset_of!(ObjectDeleteRequestV1, grant_id), 0);
        assert_eq!(ObjectDeleteRequestV1::BYTE_LEN, 4);
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(&r.grant_id.to_le_bytes());
        assert_eq!(bytes, [0xAB, 0, 0, 0]);
    }
}
