//! Deployment-bound type references. No namespace lookup occurs in the guest.

/// Declare a local type-reference cell and its getter once in a logical member.
/// The chain binds the four-byte cell before hashing/publishing the MemberImage.
/// Use the getter in CREATE; a raw local number is not a deployed TypeID.
///
/// ```ignore
/// txplane_runtime::declare_object_type!(asset_type, 7);
/// let asset = txplane_runtime::object::create_with_bytes(asset_type(), &bytes);
/// ```
#[macro_export]
macro_rules! declare_object_type {
    ($getter:ident, $local:literal) => {
        #[inline]
        fn $getter() -> u32 {
            #[used]
            #[export_name = concat!("__txplane_object_type_", stringify!($local))]
            #[link_section = ".rodata.txplane_object_types"]
            static BINDING: u32 = $local;
            // Volatile prevents LLVM from folding the pre-deployment local ID.
            // This is one load, not a runtime registry lookup or authority check.
            unsafe { ::core::ptr::read_volatile(::core::ptr::addr_of!(BINDING)) }
        }
    };
}
