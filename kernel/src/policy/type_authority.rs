//! Built-in type encapsulation policy. The deployment-frozen CreateTypeSet is
//! also the domain's direct-write qualification; there is no second writer ACL.
//! Callers supply an admitted logical grant. Lookup/restore use its saved M.

use kernel_abi::gate::{GRANT_READ, GRANT_WRITE};

#[inline]
pub(crate) fn user_mapping(domain: u32, object_type: u32, logical: u32) -> u32 {
    // A read grant cannot gain W, even in the defining domain. Avoid a directory
    // lookup altogether when the logical authority already excludes writes.
    if logical & GRANT_WRITE == 0 || crate::domain_table::allows_create(domain, object_type) {
        logical
    } else {
        logical & GRANT_READ
    }
}

/// All admitted Kernel semantic modules share one type namespace. An object
/// must already have an admitted Profile type rule (CREATE checks that rule;
/// RESOLVE receives an existing typed object). No per-module/Coin writer ACL.
/// The numeric Demo directory reserves this namespace at deployment; it is not
/// a test of a user-provided type name and does not confer concrete-object L.
#[inline]
pub(crate) const fn kernel_type(object_type: u32) -> bool {
    use kernel_abi::domain_table::{SYSTEM_OBJECT_TYPE_PREFIX, SYSTEM_OBJECT_TYPE_PREFIX_MASK};
    object_type & SYSTEM_OBJECT_TYPE_PREFIX_MASK == SYSTEM_OBJECT_TYPE_PREFIX
}
