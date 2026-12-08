//! OPT-007 candidate user contracts for ten separate Coin services.
//!
//! The KCALL number selects the operation; there is no in-band Operation word.
//! These IDs are bound to a provider by the current Profile V3. Profile V2
//! and the legacy coin dispatcher are not supported by the new runtime.
//! Every decoder requires the exact length, including registration metadata.

use super::{MAX_METADATA_BYTES, valid_metadata_body};

pub type Uid = [u8; 32];
pub const USER_ABI_VERSION: u32 = 1;
pub const COIN_RECORD_BYTES: usize = 40;
pub const MAX_RESULT_BYTES: usize = 80;
pub const SERVICE_COUNT: usize = 10;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Bind = 0x434f_0101,
    Register = 0x434f_0102,
    Mint = 0x434f_0103,
    Split = 0x434f_0104,
    Join = 0x434f_0105,
    Burn = 0x434f_0106,
    Transfer = 0x434f_0107,
    DestroyZero = 0x434f_0108,
    Zero = 0x434f_0109,
    Amount = 0x434f_010a,
}

pub const SERVICES: [Service; SERVICE_COUNT] = [
    Service::Bind,
    Service::Register,
    Service::Mint,
    Service::Split,
    Service::Join,
    Service::Burn,
    Service::Transfer,
    Service::DestroyZero,
    Service::Zero,
    Service::Amount,
];

impl Service {
    pub fn from_kcall(id: u32) -> Option<Self> {
        SERVICES
            .iter()
            .copied()
            .find(|service| *service as u32 == id)
    }

    pub const fn max_request_bytes(self) -> usize {
        match self {
            Self::Bind | Self::Amount => 36,
            Self::Register => 4 + MAX_METADATA_BYTES,
            Self::Mint | Self::Split => 40,
            Self::Join | Self::Burn | Self::Transfer => 64,
            Self::DestroyZero => 32,
            Self::Zero => 0,
        }
    }

    pub const fn result_bytes(self) -> usize {
        match self {
            Self::Bind => 24,
            Self::Register => 64,
            Self::Mint | Self::Split => 80,
            Self::Join | Self::Zero => 40,
            Self::Burn => 16,
            Self::Transfer | Self::DestroyZero => 0,
            Self::Amount => 8,
        }
    }
}

/// Owned scalar fields and a borrowed registration body. This is a decoded
/// view, never a repr(C) wire or a claim of object authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request<'a> {
    Bind { uid: Uid, object_type: u32 },
    Register { metadata: &'a [u8] },
    Mint { treasury: Uid, amount: u64 },
    Split { coin: Uid, amount: u64 },
    Join { target: Uid, source: Uid },
    Burn { treasury: Uid, coin: Uid },
    Transfer { coin: Uid, recipient: [u8; 32] },
    DestroyZero { coin: Uid },
    Zero,
    Amount { uid: Uid, object_type: u32 },
}

impl<'a> Request<'a> {
    pub const fn service(self) -> Service {
        match self {
            Self::Bind { .. } => Service::Bind,
            Self::Register { .. } => Service::Register,
            Self::Mint { .. } => Service::Mint,
            Self::Split { .. } => Service::Split,
            Self::Join { .. } => Service::Join,
            Self::Burn { .. } => Service::Burn,
            Self::Transfer { .. } => Service::Transfer,
            Self::DestroyZero { .. } => Service::DestroyZero,
            Self::Zero => Service::Zero,
            Self::Amount { .. } => Service::Amount,
        }
    }

    pub const fn byte_len(self) -> usize {
        match self {
            Self::Bind { .. } | Self::Amount { .. } => 36,
            Self::Register { metadata } => 4 + metadata.len(),
            Self::Mint { .. } | Self::Split { .. } => 40,
            Self::Join { .. } | Self::Burn { .. } | Self::Transfer { .. } => 64,
            Self::DestroyZero { .. } => 32,
            Self::Zero => 0,
        }
    }

    #[inline(always)]
    pub fn decode(kcall: u32, bytes: &'a [u8]) -> Option<Self> {
        let service = Service::from_kcall(kcall)?;
        let uid = |offset| bytes.get(offset..offset + 32)?.try_into().ok();
        let request = match service {
            Service::Bind => Self::Bind {
                uid: uid(0)?,
                object_type: word(bytes, 32)?,
            },
            Service::Register => {
                let length = usize::try_from(word(bytes, 0)?).ok()?;
                if length > MAX_METADATA_BYTES || bytes.len() != 4 + length {
                    return None;
                }
                let metadata = &bytes[4..];
                if !valid_metadata_body(metadata) {
                    return None;
                }
                Self::Register { metadata }
            }
            Service::Mint => Self::Mint {
                treasury: uid(0)?,
                amount: amount(bytes)?,
            },
            Service::Split => Self::Split {
                coin: uid(0)?,
                amount: amount(bytes)?,
            },
            Service::Join => Self::Join {
                target: uid(0)?,
                source: uid(32)?,
            },
            Service::Burn => Self::Burn {
                treasury: uid(0)?,
                coin: uid(32)?,
            },
            Service::Transfer => Self::Transfer {
                coin: uid(0)?,
                recipient: uid(32)?,
            },
            Service::DestroyZero => Self::DestroyZero { coin: uid(0)? },
            Service::Zero => Self::Zero,
            Service::Amount => Self::Amount {
                uid: uid(0)?,
                object_type: word(bytes, 32)?,
            },
        };
        (request.byte_len() == bytes.len()).then_some(request)
    }

    /// Returns None without touching output if its size or metadata is invalid.
    pub fn encode(self, output: &mut [u8]) -> Option<usize> {
        let len = self.byte_len();
        if output.len() < len {
            return None;
        }
        if let Self::Register { metadata } = self {
            if metadata.len() > MAX_METADATA_BYTES || !valid_metadata_body(metadata) {
                return None;
            }
        }
        match self {
            Self::Bind { uid, object_type } | Self::Amount { uid, object_type } => {
                output[..32].copy_from_slice(&uid);
                output[32..36].copy_from_slice(&object_type.to_le_bytes());
            }
            Self::Register { metadata } => {
                output[..4].copy_from_slice(&(metadata.len() as u32).to_le_bytes());
                output[4..len].copy_from_slice(metadata);
            }
            Self::Mint {
                treasury: coin,
                amount,
            }
            | Self::Split { coin, amount } => {
                output[..32].copy_from_slice(&coin);
                output[32..40].copy_from_slice(&amount.to_le_bytes());
            }
            Self::Join {
                target: first,
                source: second,
            }
            | Self::Burn {
                treasury: first,
                coin: second,
            }
            | Self::Transfer {
                coin: first,
                recipient: second,
            } => {
                output[..32].copy_from_slice(&first);
                output[32..64].copy_from_slice(&second);
            }
            Self::DestroyZero { coin } => output[..32].copy_from_slice(&coin),
            Self::Zero => {}
        }
        Some(len)
    }
}

fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}
fn amount(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(32..40)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_ids_do_not_reinterpret_legacy_calls() {
        for (index, service) in SERVICES.iter().enumerate() {
            assert!(SERVICES[..index].iter().all(|other| other != service));
            assert!(!crate::suite::stable_v1::kcall::is_builtin_kcall(
                *service as u32
            ));
        }
        assert_eq!(
            Service::from_kcall(super::super::COIN_SERVICE_KCALL_ID),
            None
        );
        assert_eq!(Service::from_kcall(0), None);
    }

    #[test]
    fn split_golden_has_no_operation_discriminator() {
        let mut wire = [0u8; 40];
        let request = Request::Split {
            coin: [0x12; 32],
            amount: 0x0102_0304_0506_0708,
        };
        assert_eq!(request.encode(&mut wire), Some(40));
        assert_eq!(&wire[..32], &[0x12; 32]);
        assert_eq!(&wire[32..], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(Request::decode(Service::Split as u32, &wire), Some(request));
    }

    #[test]
    fn all_fixed_requests_require_exact_lengths() {
        let requests = [
            Request::Bind {
                uid: [1; 32],
                object_type: 7,
            },
            Request::Mint {
                treasury: [2; 32],
                amount: u64::MAX,
            },
            Request::Split {
                coin: [3; 32],
                amount: 0,
            },
            Request::Join {
                target: [4; 32],
                source: [5; 32],
            },
            Request::Burn {
                treasury: [6; 32],
                coin: [7; 32],
            },
            Request::Transfer {
                coin: [8; 32],
                recipient: [9; 32],
            },
            Request::DestroyZero { coin: [10; 32] },
            Request::Zero,
            Request::Amount {
                uid: [11; 32],
                object_type: 8,
            },
        ];
        for request in requests {
            let mut bytes = [0; 128];
            let n = request.encode(&mut bytes).unwrap();
            assert_eq!(
                Request::decode(request.service() as u32, &bytes[..n]),
                Some(request)
            );
            assert_eq!(
                Request::decode(request.service() as u32, &bytes[..n + 1]),
                None
            );
            if n > 0 {
                assert_eq!(
                    Request::decode(request.service() as u32, &bytes[..n - 1]),
                    None
                );
                let mut short = [0xcc; 128];
                assert_eq!(request.encode(&mut short[..n - 1]), None);
                assert!(short.iter().all(|byte| *byte == 0xcc));
            }
        }
    }
}
