//! Unsupported compatibility facade for address-keyed u64 fields.
//!
//! All entrypoints reach an unimplemented service and abort. A parent object
//! does not supply the missing backend. Use an application-owned object layout
//! with explicit reads/writes if those semantics fit the application.
use crate::{address::Address, object::ObjectHandle};
fn uid(parent: &ObjectHandle) -> [u8; 32] {
    let mut uid = [0; 32];
    parent.read_at(0, &mut uid);
    uid
}
/// Compatibility API: Unsupported: dynamic-field service is not implemented; calls abort
#[deprecated(note = "Unsupported: dynamic-field service is not implemented; calls abort")]
pub fn add(parent: &mut ObjectHandle, key: Address, value: u64) {
    crate::coin_service::field(36, uid(parent), key.0, value);
}
/// Compatibility API: Unsupported: dynamic-field service is not implemented; calls abort
#[deprecated(note = "Unsupported: dynamic-field service is not implemented; calls abort")]
pub fn borrow(parent: &ObjectHandle, key: Address) -> u64 {
    crate::coin_service::field(37, uid(parent), key.0, 0)
}
/// Compatibility API: Unsupported: dynamic-field service is not implemented; calls abort
#[deprecated(note = "Unsupported: dynamic-field service is not implemented; calls abort")]
pub fn set(parent: &mut ObjectHandle, key: Address, value: u64) {
    crate::coin_service::field(38, uid(parent), key.0, value);
}
/// Compatibility API: Unsupported: dynamic-field service is not implemented; calls abort
#[deprecated(note = "Unsupported: dynamic-field service is not implemented; calls abort")]
pub fn remove(parent: &mut ObjectHandle, key: Address) -> u64 {
    crate::coin_service::field(39, uid(parent), key.0, 0)
}
/// Compatibility API: Unsupported: dynamic-field service is not implemented; calls abort
#[deprecated(note = "Unsupported: dynamic-field service is not implemented; calls abort")]
pub fn exists(parent: &ObjectHandle, key: Address) -> bool {
    crate::coin_service::field(40, uid(parent), key.0, 0) != 0
}
