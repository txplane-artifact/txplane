//! Stable base types.

pub mod address;
pub mod hash;
pub mod type_name;
pub mod u16;
pub mod u32;
pub mod u64;
pub mod u8;
pub mod url;

/// Kernel-local object identity used by the demo chain lookup KCALL.
pub type ObjectId = u32;
