//! Private helper for frozen Effect V1 fixed wire records.
//!
//! Fixed V1 ABI records use a sequence of
//! little-endian `u32` words, 4-byte aligned, no padding inside a record. That is
//! mechanical enough to be generated, and generating it is what keeps a producer and a
//! consumer from disagreeing about a field order — the failure mode this ABI exists to
//! prevent.
//!
//! The macro also asserts the struct's size at compile time, so a field added to the
//! Rust definition without updating the declared length cannot compile.

/// Give a `#[repr(C)]` struct of `u32` fields its wire encoding.
///
/// Fields must be listed in wire order, which for every V1 record is also declaration
/// order.
macro_rules! wire_struct {
    ($name:ident, $len:expr, [$($field:ident),+ $(,)?]) => {
        impl $name {
            pub const BYTE_LEN: usize = $len;

            pub fn to_le_bytes(&self) -> [u8; $len] {
                let mut bytes = [0u8; $len];
                let mut offset = 0;
                $(
                    bytes[offset..offset + 4].copy_from_slice(&self.$field.to_le_bytes());
                    offset += 4;
                )+
                let _ = offset;
                bytes
            }

            pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
                if bytes.len() < $len {
                    return None;
                }
                let mut offset = 0;
                $(
                    let $field = u32::from_le_bytes([
                        bytes[offset],
                        bytes[offset + 1],
                        bytes[offset + 2],
                        bytes[offset + 3],
                    ]);
                    offset += 4;
                )+
                let _ = offset;
                Some(Self { $($field),+ })
            }
        }

        const _: () = assert!(core::mem::size_of::<$name>() == $len);
    };
}

pub(crate) use wire_struct;
