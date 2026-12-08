use crate::{
    codec::{BcsDeserializable, BcsSerializable},
    object::{ObjectHandle, ObjectLookup},
    StoreAbility,
};

#[test]
fn returned_view_decodes_without_lookup_and_encodes_only_its_return_reference() {
    let view = crate::call::ObjectValueSlotV1::view(9, 3, 0x4000, 16, 3);
    let handle = ObjectHandle::from_returned_view(view).unwrap();
    assert_eq!(handle.grant_id(), 9);
    assert_eq!(handle.object_id(), 3);
    assert_eq!(handle.return_ref(), crate::call::ObjectValueSlotV1::return_ref(9));
    assert!(ObjectHandle::from_returned_view(handle.return_ref()).is_err());
}

// Compilation must fail if a transaction-local VIEW becomes persistable or
// constructible from untrusted serialized fields again. No pointer is accessed.
#[test]
fn transaction_views_cannot_be_serialized_or_restored_from_bytes() {
    macro_rules! assert_not_impl {
        ($ty:ty, $bound:path) => {{
            trait Unambiguous<A> {
                fn check() {}
            }
            impl<T: ?Sized> Unambiguous<()> for T {}
            struct ImplementsForbiddenTrait;
            impl<T: ?Sized + $bound> Unambiguous<ImplementsForbiddenTrait> for T {}
            let _ = <$ty as Unambiguous<_>>::check;
        }};
    }
    assert_not_impl!(ObjectHandle, BcsDeserializable);
    assert_not_impl!(ObjectHandle, BcsSerializable);
    assert_not_impl!(ObjectHandle, StoreAbility);
    assert_not_impl!(ObjectLookup, BcsDeserializable);
    assert_not_impl!(ObjectLookup, BcsSerializable);
    assert_not_impl!(ObjectLookup, StoreAbility);
}
