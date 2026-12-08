//! Bounded same-domain group packet codec. Caller buffers stay caller-owned;
//! each callee decodes owned values using its own member allocator.
use crate::{codec, vector::Vec};
use txplane_abi::suite::stable_v1::trust_group::{
    GROUP_PACKET_HEADER_BYTES, GROUP_PACKET_MAGIC, GROUP_PACKET_MAX_BYTES,
};

/// # Safety
/// Encoding must match the bounded ordinary-value schema and declared length.
pub unsafe trait GroupArgument {
    fn group_schema() -> &'static str;
    fn group_len(&self) -> Option<usize>;
    fn append_group(&self, out: &mut Vec<u8>) -> bool;
}
pub fn append_ordinary<T: codec::BcsSerializable>(value: &T, out: &mut Vec<u8>) -> bool {
    let Ok(size) = codec::encoded_len(value) else {
        return false;
    };
    if out
        .len()
        .checked_add(size)
        .is_none_or(|n| n > GROUP_PACKET_MAX_BYTES)
    {
        return false;
    }
    out.reserve_exact(size);
    codec::encode_into(value, out).is_ok()
}
unsafe impl GroupArgument for u32 {
    fn group_schema() -> &'static str {
        "u32"
    }
    fn group_len(&self) -> Option<usize> {
        Some(4)
    }
    fn append_group(&self, out: &mut Vec<u8>) -> bool {
        append_ordinary(self, out)
    }
}
unsafe impl GroupArgument for Vec<u32> {
    fn group_schema() -> &'static str {
        "vector<u32>"
    }
    fn group_len(&self) -> Option<usize> {
        txplane_abi::suite::stable_v1::entry_abi::vector_u32_encoded_len(self.len()).ok()
    }
    fn append_group(&self, out: &mut Vec<u8>) -> bool {
        self.len() <= txplane_abi::suite::stable_v1::entry_abi::VECTOR_U32_MAX_ELEMENTS
            && append_ordinary(self, out)
    }
}
pub fn argument_size<T: GroupArgument>(value: &T, expected: &str, total: usize) -> usize {
    let size = value
        .group_len()
        .filter(|_| T::group_schema() == expected)
        .and_then(|n| n.checked_add(total))
        .filter(|n| *n <= GROUP_PACKET_MAX_BYTES - GROUP_PACKET_HEADER_BYTES);
    size.unwrap_or_else(|| crate::fail(0xF101, b"group parameter type or budget"))
}
pub fn packet(signature: [u8; 32]) -> Vec<u8> {
    packet_with_capacity(signature, 0)
}
pub fn packet_with_capacity(signature: [u8; 32], size: usize) -> Vec<u8> {
    if size > GROUP_PACKET_MAX_BYTES - GROUP_PACKET_HEADER_BYTES {
        crate::fail(0xF101, b"group packet budget");
    }
    let mut bytes = Vec::with_capacity(GROUP_PACKET_HEADER_BYTES + size);
    bytes.extend_from_slice(&GROUP_PACKET_MAGIC);
    bytes.extend_from_slice(&signature);
    bytes.extend_from_slice(&[0; 4]);
    bytes
}
pub fn append<T: GroupArgument>(bytes: &mut Vec<u8>, value: &T, expected: &str) {
    if T::group_schema() != expected || !value.append_group(bytes) {
        crate::fail(0xF101, b"group parameter type or budget");
    }
}
/// # Safety
/// Packet values must be encoded by valid GroupArgument implementations.
pub unsafe fn invoke(import: u32, mut bytes: Vec<u8>) -> u32 {
    let size = bytes.len().checked_sub(GROUP_PACKET_HEADER_BYTES).unwrap();
    bytes[36..40].copy_from_slice(&(size as u32).to_le_bytes());
    crate::call::invoke_group_words(import, [bytes.as_ptr() as u32, bytes.len() as u32, 0, 0])
        as u32
}
/// # Safety
/// Pointer must denote the active synchronous same-domain caller's live packet.
/// An invalid pointer faults the transaction.
pub unsafe fn arguments<'a>(ptr: u32, len: u32, signature: [u8; 32]) -> &'a [u8] {
    if ptr == 0 || !(GROUP_PACKET_HEADER_BYTES..=GROUP_PACKET_MAX_BYTES).contains(&(len as usize)) {
        crate::fail(0xF102, b"group packet length");
    }
    let bytes = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    checked_arguments(bytes, signature)
        .unwrap_or_else(|| crate::fail(0xF103, b"group packet version or schema"))
}
fn checked_arguments(bytes: &[u8], signature: [u8; 32]) -> Option<&[u8]> {
    if !(GROUP_PACKET_HEADER_BYTES..=GROUP_PACKET_MAX_BYTES).contains(&bytes.len())
        || bytes[..4] != GROUP_PACKET_MAGIC
        || bytes[4..36] != signature
    {
        return None;
    }
    let len = u32::from_le_bytes(bytes[36..40].try_into().ok()?) as usize;
    if len != bytes.len() - GROUP_PACKET_HEADER_BYTES {
        return None;
    }
    Some(&bytes[GROUP_PACKET_HEADER_BYTES..])
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packet_header_is_explicit_and_bounded() {
        let mut p = packet([7; 32]);
        append(&mut p, &9u32, "u32");
        p[36..40].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(
            checked_arguments(&p, [7; 32]),
            Some(&9u32.to_le_bytes()[..])
        );
        assert!(checked_arguments(&p, [8; 32]).is_none());
        p[0] = 0;
        assert!(checked_arguments(&p, [7; 32]).is_none());
    }
    #[test]
    fn vector_encoding_checks_budget_before_append() {
        let mut bytes = Vec::new();
        let v: Vec<u32> = (0..1025).collect();
        assert!(!v.append_group(&mut bytes));
        assert!(bytes.is_empty());
        let v: Vec<u32> = (0..1024).collect();
        assert!(v.append_group(&mut bytes));
        assert_eq!(bytes.len(), 4098);
    }
}

unsafe impl GroupArgument for crate::string::String {
    fn group_schema() -> &'static str {
        "string"
    }
    fn group_len(&self) -> Option<usize> {
        if self.as_bytes().len() > txplane_abi::suite::stable_v1::entry_abi::STRING_MAX_BYTES {
            None
        } else {
            codec::encoded_len(self).ok()
        }
    }
    fn append_group(&self, out: &mut Vec<u8>) -> bool {
        self.group_len().is_some() && append_ordinary(self, out)
    }
}
