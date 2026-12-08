use crate::call::{self, KcallError, KcallResult};

/// A transaction-local handle for an object VIEW produced by the TxPlane
/// object KCALLs.
///
/// The demo chain does not serialize an arbitrary Rust struct into a ledger
/// object automatically.  Creation therefore returns the authoritative
/// Grant/address/length/rights tuple. Contracts may write through the handle
/// only when the Kernel grants WRITE. Keeping the GrantID in
/// the handle is intentional: DELETE and TRANSFER are Grant-authorized
/// operations on this chain, not operations on a guessed `ObjectID`.
///
/// The transfer accepts address and contract recipients, not data-object recipients.
/// The high-level SDK deliberately has no `transfer_to_object` method.
/// This handle is valid only in the active transaction. It deliberately has
/// no storage or BCS traits: serialized addresses and rights cannot establish
/// a Kernel VIEW. Persist business identifiers and look up a fresh VIEW instead.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ObjectHandle {
    grant_id: u32,
    object_id: u32,
    address: u32,
    length: u32,
    rights: u32,
}

impl crate::CopyAbility for ObjectHandle {}
impl crate::DropAbility for ObjectHandle {}

/// Observable LOOKUP outcome. A miss is distinct from a resumable KCALL error.
/// Error codes preserve the Kernel's i32 bit pattern as a u32 ABI value.
/// Terminal errors abort the transaction before this value can be returned.
pub enum ObjectLookup {
    Found { view: ObjectHandle },
    Missing,
    Failed { code: u32 },
}

impl crate::DropAbility for ObjectLookup {}

impl ObjectHandle {
    #[inline]
    pub(crate) fn from_view(view: call::ObjectValueSlotV1) -> KcallResult<Self> {
        if !view.is_well_formed_view() || view.word2 == 0 {
            return Err(KcallError {
                status: call::STATUS_EFAULT,
            });
        }
        Ok(Self {
            grant_id: view.word0,
            object_id: view.word1,
            address: view.word2,
            length: view.word3,
            rights: view.word4,
        })
    }

    /// The active GrantID authorizing this VIEW.
    #[inline]
    pub fn grant_id(&self) -> u32 {
        self.grant_id
    }

    /// Dense transaction-local ObjectID used by object lookup requests.
    #[inline]
    pub fn object_id(&self) -> u32 {
        self.object_id
    }

    /// Guest address of the object's logical byte range.
    #[inline]
    pub fn address(&self) -> u32 {
        self.address
    }

    /// Logical byte length (not the page-rounded backing span).
    #[inline]
    pub fn length(&self) -> u32 {
        self.length
    }

    /// Rights returned when this VIEW was obtained. This is a snapshot, not a
    /// liveness check: transfer, delete, or a nested call can revoke the Grant.
    #[inline]
    pub fn rights(&self) -> u32 {
        self.rights
    }

    /// Write the object's logical bytes through its writable VIEW.
    ///
    /// Object bytes are deliberately explicit in V1; this method does not
    /// pretend that Rust layout or BCS metadata is the ledger representation.
    #[inline]
    pub fn write(&self, bytes: &[u8]) {
        self.write_at(0, bytes);
    }

    /// Read object bytes through a readable VIEW.
    #[inline]
    pub fn read_at(&self, offset: u32, output: &mut [u8]) {
        if self.rights & call::GRANT_READ == 0 {
            crate::runtime::unsupported::abort_status(
                b"object handle is not readable",
                call::STATUS_EPERM,
            );
        }
        if offset
            .checked_add(output.len() as u32)
            .is_none_or(|end| end > self.length)
        {
            crate::runtime::unsupported::abort_status(
                b"object read exceeds logical length",
                call::STATUS_EINVAL,
            );
        }
        for (index, byte) in output.iter_mut().enumerate() {
            // SAFETY: the Kernel created this readable VIEW and the checked
            // range stays within its logical object bounds.
            unsafe {
                *byte = core::ptr::read_volatile(
                    self.address.wrapping_add(offset + index as u32) as *const u8
                );
            }
        }
    }

    /// Write object bytes at a checked logical offset.
    #[inline]
    pub fn write_at(&self, offset: u32, bytes: &[u8]) {
        if self.rights & call::GRANT_WRITE == 0 {
            crate::runtime::unsupported::abort_status(
                b"object handle is not writable",
                call::STATUS_EPERM,
            );
        }
        if offset
            .checked_add(bytes.len() as u32)
            .is_none_or(|end| end > self.length)
        {
            crate::runtime::unsupported::abort_status(
                b"object write exceeds logical length",
                call::STATUS_EINVAL,
            );
        }
        // Keep this byte loop explicit. With RV32 opt-level="z", an iterator
        // can leave an out-of-line next() call on every volatile write.
        let mut index = 0;
        while index < bytes.len() {
            let byte = bytes[index];
            // SAFETY: the Kernel created this address/length VIEW and granted
            // WRITE; the bounds check above keeps every byte in the logical
            // object range.
            unsafe {
                core::ptr::write_volatile(
                    self.address.wrapping_add(offset + index as u32) as *mut u8,
                    byte,
                );
            }
            index += 1;
        }
    }

    /// Write exactly one complete logical object payload.
    ///
    /// Lifecycle helpers use this variant so a newly created object cannot be
    /// accidentally committed with a partially initialized payload.
    #[inline]
    pub fn write_exact(&self, bytes: &[u8]) {
        if bytes.len() != self.length as usize {
            crate::runtime::unsupported::abort_status(
                b"object payload length does not match logical length",
                call::STATUS_EINVAL,
            );
        }
        self.write(bytes);
    }

    /// Transfer to a numeric demo account represented as a canonical AddressV1.
    ///
    /// The object ABI has no eight-byte recipient form. The compatibility-sized input
    /// is little-endian in the first eight bytes and zero-extended to 32 bytes.
    #[inline]
    pub fn transfer_to_account(self, account: u64) {
        self.transfer_to_address(&account_address(account))
    }

    /// Transfer to a canonical `AddressV1`.
    #[inline]
    pub fn transfer_to_address(self, address: &[u8; 32]) {
        self.transfer_encoded(address)
    }

    /// Transfer to another contract handle in the current package.
    #[inline]
    pub fn transfer_to_contract(self, contract_handle: u32) {
        let result = call::object_transfer(
            self.grant_id,
            call::RECIPIENT_CONTRACT,
            &contract_handle.to_le_bytes(),
        );
        if let Err(error) = result {
            crate::runtime::unsupported::abort_status(b"object transfer to contract", error.status);
        }
    }

    /// Transfer to a canonical Suite4 address recipient.
    #[inline]
    pub fn transfer_encoded(self, recipient: &[u8]) {
        if recipient.len() != call::RECIPIENT_ADDRESS_LEN as usize {
            crate::runtime::unsupported::abort_status(
                b"object recipient has invalid length",
                call::STATUS_EINVAL,
            );
        }
        if let Err(error) = call::object_transfer(self.grant_id, call::RECIPIENT_ADDRESS, recipient)
        {
            crate::runtime::unsupported::abort_status(b"object transfer", error.status);
        }
    }

    /// Delete through the active full-object Delete Grant.
    #[inline]
    pub fn delete(self) {
        if let Err(error) = call::object_delete(self.grant_id) {
            crate::runtime::unsupported::abort_status(b"object delete", error.status);
        }
    }
}

fn account_address(account: u64) -> [u8; 32] {
    let mut address = [0; 32];
    address[..8].copy_from_slice(&account.to_le_bytes());
    address
}

/// Create without an initialization write and return the Kernel's VIEW.
/// Restricted types may grant only READ; this function never widens the rights.
#[inline]
pub fn create(object_type_id: u32, logical_length: u32) -> ObjectHandle {
    match call::object_create(object_type_id, logical_length)
        .and_then(ObjectHandle::from_view)
    {
        Ok(object) => object,
        Err(error) => crate::runtime::unsupported::abort_status(b"object create", error.status),
    }
}

fn optional_view(view: call::ObjectValueSlotV1) -> KcallResult<Option<ObjectHandle>> {
    if view.is_none() {
        Ok(None)
    } else {
        ObjectHandle::from_view(view).map(Some)
    }
}

fn lookup_result(result: KcallResult<call::ObjectValueSlotV1>) -> ObjectLookup {
    match result.and_then(optional_view) {
        Ok(Some(view)) => ObjectLookup::Found { view },
        Ok(None) => ObjectLookup::Missing,
        Err(error) => ObjectLookup::Failed {
            code: error.status as u32,
        },
    }
}

/// Query the current domain's bound Grant. A canonical `OBJECT_VALUE_NONE`
/// means no accessible Grant and is `Missing`, not a malformed VIEW (`EFAULT`).
/// This does not distinguish an absent object from an object owned by others.
#[inline]
pub fn find_by_bound_state_key(key: u32) -> ObjectLookup {
    lookup_result(call::object_lookup_by_bound_state_key(key))
}

/// Query by transaction-local ObjectID, preserving LOOKUP miss versus error.
/// ObjectIDs and GrantIDs must not be reused as persistent ledger identities.
/// Terminal Kernel rejection cannot be caught as `Failed` by contract code.
#[inline]
pub fn find_by_object_id(object_id: u32) -> ObjectLookup {
    lookup_result(call::object_lookup_by_object_id(object_id))
}

/// Create a keyless chain object and initialize its complete payload.
///
/// Identity is allocated by the Kernel. Keep the returned handle or use its
/// transaction-local ObjectID for lookup; possession of an ID grants no rights.
#[inline]
pub fn create_with_bytes(object_type_id: u32, bytes: &[u8]) -> ObjectHandle {
    if bytes.is_empty() || bytes.len() > u32::MAX as usize {
        crate::runtime::unsupported::abort_status(
            b"object payload has invalid length",
            call::STATUS_EINVAL,
        );
    }
    let object = create(object_type_id, bytes.len() as u32);
    object.write_exact(bytes);
    object
}

/// Look up the current domain's object bound to a named state key.
#[inline]
pub fn lookup_by_bound_state_key(key: u32) -> ObjectHandle {
    match call::object_lookup_by_bound_state_key(key).and_then(ObjectHandle::from_view) {
        Ok(object) => object,
        Err(error) => {
            crate::runtime::unsupported::abort_status(b"object lookup by bound key", error.status)
        }
    }
}

/// Look up a transaction object by its Kernel-local object ID.
#[inline]
pub fn lookup_by_object_id(object_id: u32) -> ObjectHandle {
    match call::object_lookup_by_object_id(object_id).and_then(ObjectHandle::from_view) {
        Ok(object) => object,
        Err(error) => {
            crate::runtime::unsupported::abort_status(b"object lookup by object id", error.status)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_none_is_distinct_from_malformed_output() {
        assert!(matches!(
            optional_view(call::ObjectValueSlotV1::default()),
            Ok(None)
        ));
        let mut malformed = call::ObjectValueSlotV1::default();
        malformed.word4 = call::GRANT_READ;
        assert_eq!(
            optional_view(malformed).err().unwrap().status,
            call::STATUS_EFAULT
        );
    }

    #[test]
    fn lookup_outcome_preserves_missing_view_and_resumable_error() {
        assert!(matches!(
            lookup_result(Ok(call::ObjectValueSlotV1::default())),
            ObjectLookup::Missing
        ));
        assert!(
            matches!(lookup_result(Err(KcallError { status: call::STATUS_EINVAL })),
            ObjectLookup::Failed { code } if code == call::STATUS_EINVAL as u32)
        );
        let raw = call::ObjectValueSlotV1::view(0, 0, 0xf800_0000, 4, call::GRANT_READ);
        assert!(
            matches!(lookup_result(Ok(raw)), ObjectLookup::Found { view }
            if view.rights() == call::GRANT_READ)
        );
    }

    #[test]
    fn restricted_view_rights_are_preserved_without_implicit_write() {
        let view = call::ObjectValueSlotV1::view(0, 0, 0xf800_0000, 4, call::GRANT_READ);
        let handle = optional_view(view).ok().flatten().unwrap();
        assert_eq!(handle.rights(), call::GRANT_READ);
        assert_eq!(handle.object_id(), 0);
        // Validation must not dereference this guest-only address on the host.
    }

    #[test]
    fn zero_logical_length_still_has_a_valid_kernel_backing_view() {
        let view = call::ObjectValueSlotV1::view(0, 0, 0xf800_0000, 0, call::GRANT_READ);
        assert_eq!(ObjectHandle::from_view(view).ok().unwrap().length(), 0);
    }

    #[test]
    fn accepts_zero_as_the_first_valid_grant_and_object_id() {
        let handle = ObjectHandle::from_view(call::ObjectValueSlotV1::view(
            0,
            0,
            0xf800_0000,
            4,
            call::GRANT_READ | call::GRANT_WRITE,
        ))
        .expect("zero is a valid dense GrantID/ObjectID");

        assert_eq!(handle.grant_id(), 0);
        assert_eq!(handle.address(), 0xf800_0000);
        assert_eq!(handle.length(), 4);
        assert_eq!(handle.rights(), call::GRANT_READ | call::GRANT_WRITE);
    }

    #[test]
    fn numeric_account_is_encoded_as_one_suite4_address() {
        let address = account_address(0x1122_3344_5566_7788);
        assert_eq!(&address[..8], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(&address[8..], &[0; 24]);
    }
}
