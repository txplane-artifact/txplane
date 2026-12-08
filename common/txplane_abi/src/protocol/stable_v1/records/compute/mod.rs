//! Frozen Compute V1 `HCALL_COMPUTE_*` wire structures.
//!
//! Digest operations need no request structure: they use `a0..a3` directly.
//! Signature verification shares one request/response pair whose offsets are all
//! relative to the validated top-level input buffer, so no guest raw pointers are
//! nested inside the payload.

use crate::protocol::stable_v1::records::core::AbiHeaderV1;

/// Digest length produced by SHA-256 and BLAKE2s-256.
pub const DIGEST_V1_LEN: u32 = 32;

pub const SIGNATURE_VERIFY_REQUEST_V1_SIZE: usize = 40;
pub const SIGNATURE_VERIFY_RESPONSE_V1_SIZE: usize = 16;

const ABI_HEADER_LEN: usize = AbiHeaderV1::BYTE_LEN as usize;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureVerifyRequestV1 {
    pub header: AbiHeaderV1,
    pub public_key_offset: u32,
    pub public_key_len: u32,
    pub message_offset: u32,
    pub message_len: u32,
    pub signature_offset: u32,
    pub signature_len: u32,
    /// V1 must be zero: algorithm variants get their own A7.
    pub flags: u32,
    pub reserved: u32,
}

const _: () =
    assert!(core::mem::size_of::<SignatureVerifyRequestV1>() == SIGNATURE_VERIFY_REQUEST_V1_SIZE);

impl SignatureVerifyRequestV1 {
    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < SIGNATURE_VERIFY_REQUEST_V1_SIZE {
            return None;
        }
        let header = AbiHeaderV1::from_le_bytes(bytes)?;
        let word = |index: usize| {
            let offset = ABI_HEADER_LEN + index * 4;
            u32::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ])
        };
        Some(Self {
            header,
            public_key_offset: word(0),
            public_key_len: word(1),
            message_offset: word(2),
            message_len: word(3),
            signature_offset: word(4),
            signature_len: word(5),
            flags: word(6),
            reserved: word(7),
        })
    }

    /// Structural validity: version, zeroed reserved fields, and three sub-ranges
    /// that fit inside the already validated request buffer.
    pub fn validate(&self, request_len: u32) -> bool {
        if !self.header.accepts(SIGNATURE_VERIFY_REQUEST_V1_SIZE as u32)
            || self.header.struct_size != SIGNATURE_VERIFY_REQUEST_V1_SIZE as u32
            || self.flags != 0
            || self.reserved != 0
        {
            return false;
        }
        [
            (self.public_key_offset, self.public_key_len),
            (self.message_offset, self.message_len),
            (self.signature_offset, self.signature_len),
        ]
        .into_iter()
        .all(|(offset, len)| match offset.checked_add(len) {
            Some(end) => end <= request_len,
            None => false,
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureVerifyResponseV1 {
    pub header: AbiHeaderV1,
    /// Exactly 0 or 1. A structurally valid request with a bad signature still
    /// returns `HCALL_OK` with `valid = 0`.
    pub valid: u32,
    pub reserved: u32,
}

const _: () =
    assert!(core::mem::size_of::<SignatureVerifyResponseV1>() == SIGNATURE_VERIFY_RESPONSE_V1_SIZE);

impl SignatureVerifyResponseV1 {
    pub const fn new(valid: bool) -> Self {
        Self {
            header: AbiHeaderV1::v1(SIGNATURE_VERIFY_RESPONSE_V1_SIZE as u32),
            valid: valid as u32,
            reserved: 0,
        }
    }

    pub fn to_le_bytes(&self) -> [u8; SIGNATURE_VERIFY_RESPONSE_V1_SIZE] {
        let mut bytes = [0u8; SIGNATURE_VERIFY_RESPONSE_V1_SIZE];
        bytes[0..ABI_HEADER_LEN].copy_from_slice(&self.header.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.valid.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.reserved.to_le_bytes());
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_bytes(fields: [u32; 8]) -> [u8; SIGNATURE_VERIFY_REQUEST_V1_SIZE] {
        let mut bytes = [0u8; SIGNATURE_VERIFY_REQUEST_V1_SIZE];
        bytes[0..ABI_HEADER_LEN].copy_from_slice(
            &AbiHeaderV1::v1(SIGNATURE_VERIFY_REQUEST_V1_SIZE as u32).to_le_bytes(),
        );
        for (index, value) in fields.into_iter().enumerate() {
            let offset = ABI_HEADER_LEN + index * 4;
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn request_field_offsets() {
        let request = SignatureVerifyRequestV1::from_le_bytes(&request_bytes([0; 8])).unwrap();
        let base = &request as *const SignatureVerifyRequestV1 as usize;
        let offset = |field: usize| field - base;
        assert_eq!(offset(&request.header as *const AbiHeaderV1 as usize), 0);
        assert_eq!(offset(&request.public_key_offset as *const u32 as usize), 8);
        assert_eq!(offset(&request.message_offset as *const u32 as usize), 16);
        assert_eq!(offset(&request.signature_offset as *const u32 as usize), 24);
        assert_eq!(offset(&request.flags as *const u32 as usize), 32);
        assert_eq!(offset(&request.reserved as *const u32 as usize), 36);
    }

    #[test]
    fn request_validation_covers_offsets_and_reserved_fields() {
        let valid =
            SignatureVerifyRequestV1::from_le_bytes(&request_bytes([40, 32, 72, 11, 83, 64, 0, 0]))
                .unwrap();
        assert!(valid.validate(147));
        assert!(!valid.validate(146), "range must fit inside the buffer");

        let nonzero_flags =
            SignatureVerifyRequestV1::from_le_bytes(&request_bytes([40, 32, 72, 11, 83, 64, 1, 0]))
                .unwrap();
        assert!(!nonzero_flags.validate(147));

        let wrapping = SignatureVerifyRequestV1::from_le_bytes(&request_bytes([
            0xffff_ffff,
            8,
            0,
            0,
            0,
            0,
            0,
            0,
        ]))
        .unwrap();
        assert!(!wrapping.validate(u32::MAX));
    }

    #[test]
    fn response_golden_bytes() {
        assert_eq!(
            SignatureVerifyResponseV1::new(true).to_le_bytes(),
            [
                0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ]
        );
        assert_eq!(SignatureVerifyResponseV1::new(false).to_le_bytes()[8], 0);
    }
}
