//! Legacy identity compatibility. Addresses never substitute for Kernel Grants.
use crate::{
    abilities,
    address::{self, Address},
    bcs::{self, BcsSerializable},
    tx_context::TxContext,
    vector,
};
#[derive(Copy, PartialEq, Eq)]
#[abilities(copy, store, drop)]
pub struct ID {
    bytes: Address,
}

#[derive(PartialEq, Eq)]
#[abilities(store)]
pub struct UID {
    id: ID,
}

/// Unsupported UID registration: always aborts with code `0x5458_0001`.
/// A caller-supplied address does not establish Kernel object authority.
#[deprecated(note = "Unsupported: always aborts; use object::create for Grant-backed objects")]
pub fn record_new_uid(id: Address) {
    let _ = id;
    crate::runtime::unsupported::abort(b"object::record_new_uid")
}

/// Unsupported address-based deletion: always aborts with code `0x5458_0001`.
/// Use [`super::ObjectHandle::delete`] with an admitted Delete Grant.
#[deprecated(note = "Unsupported: always aborts; use ObjectHandle::delete with a Delete Grant")]
pub fn delete_impl(id: Address) {
    let _ = id;
    // Formal deletion is grant-based. An Address cannot be translated into a
    // grant without weakening the object authority model.
    crate::runtime::unsupported::abort(b"object::delete_impl; use call::object_delete")
}

////////////////////////////////////////////////////////////////////////////////
// Move-like API implemented in Rust
////////////////////////////////////////////////////////////////////////////////

impl ID {
    pub fn to_bytes(&self) -> vector::Vec<u8> {
        bcs::to_bytes(&self.bytes)
    }

    pub fn to_address(&self) -> Address {
        self.bytes
    }

    pub fn from_bytes(bytes: [u8; address::length() as usize]) -> Self {
        ID::from_address(address::from_bytes(bytes))
    }

    pub fn from_address(a: Address) -> Self {
        ID { bytes: a }
    }
}

impl UID {
    pub fn as_inner(&self) -> &ID {
        &self.id
    }

    pub fn to_inner(&self) -> ID {
        self.id
    }

    pub fn to_address(&self) -> Address {
        self.id.bytes
    }

    pub fn to_bytes(&self) -> vector::Vec<u8> {
        bcs::to_bytes(&self.id.bytes)
    }

    /// Unsupported UID deletion: always aborts with code `0x5458_0001`.
    /// No object is deleted and no deletion event is emitted. A UID is not a
    /// Delete Grant; use [`super::ObjectHandle::delete`] for formal objects.
    #[deprecated(note = "Unsupported: always aborts; use ObjectHandle::delete with a Delete Grant")]
    #[allow(deprecated)] // Deliberate delegation to the fail-closed legacy stub.
    pub fn delete(self) {
        let id = self.destruct();
        let address = id.destruct();
        delete_impl(address);
    }
}

/// Allocate a compatibility identity through the transaction context.
/// This does not create a Kernel object or acquire a Grant. Formal object
/// creation uses [`super::create`]; the native Coin SDK retains this UID path.
pub fn new(ctx: &mut TxContext) -> UID {
    UID {
        id: ID {
            bytes: ctx.fresh_object_address(),
        },
    }
}

/// Unsupported UID creation from a hash: always aborts with code `0x5458_0001`.
#[deprecated(note = "Unsupported: always aborts; use object::create for Grant-backed objects")]
#[allow(deprecated)] // Deliberate delegation to unsupported UID registration.
pub fn new_uid_from_hash(hash_addr: Address) -> UID {
    record_new_uid(hash_addr);
    UID {
        id: ID { bytes: hash_addr },
    }
}

/// Read the first serialized field rather than relying on Rust field layout.
pub fn id<T: crate::KeyAbility + BcsSerializable>(obj: &T) -> ID {
    let bytes = obj.to_bcs_bytes();
    let raw: [u8; 32] = bytes
        .get(..32)
        .expect("key object missing UID")
        .try_into()
        .unwrap();
    ID::from_bytes(raw)
}
