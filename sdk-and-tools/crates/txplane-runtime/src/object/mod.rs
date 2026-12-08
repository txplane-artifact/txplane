//! Object model, ownership, and shared objects.

pub mod object;
mod type_binding;

pub use object::{
    create, create_with_bytes, find_by_bound_state_key,
    find_by_object_id, lookup_by_bound_state_key, lookup_by_object_id, ObjectHandle, ObjectLookup,
};

mod legacy;
#[allow(deprecated)] // Preserve legacy import paths, with warnings at call sites.
pub use legacy::{delete_impl, new_uid_from_hash, record_new_uid};
pub use legacy::{id, new, ID, UID};
