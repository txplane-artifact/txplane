//! Version 2 group C ABI: (packet_ptr, packet_len) -> u32. The bounded packet
//! binds its logical parameter/return schema; it is never selected by length.
pub const GROUP_PACKET_MAGIC: [u8; 4] = *b"GCP2";
pub const GROUP_PACKET_HEADER_BYTES: usize = 40;
pub const GROUP_PACKET_MAX_BYTES: usize = super::super::resource_budget::CALL_BYTES as usize;
