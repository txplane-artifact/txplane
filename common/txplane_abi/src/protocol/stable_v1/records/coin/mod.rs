//! Basic Coin types and transaction records; user services live in `basic`.
//! The retired multiplexed Coin request and ACK protocol have no decoder.
//! All authority is resolved by the Kernel; serialized UIDs carry no Grant rights.
pub const COIN_SERVICE_KCALL_ID: u32 = 0x434f_494e;
pub const MAX_METADATA_BYTES: usize = 1024;
use super::domain_table::SYSTEM_OBJECT_TYPE_PREFIX;
pub const TX_COIN_TYPE: u32 = SYSTEM_OBJECT_TYPE_PREFIX | 1;
pub const TREASURY_TYPE: u32 = SYSTEM_OBJECT_TYPE_PREFIX | 2;
pub const METADATA_TYPE: u32 = SYSTEM_OBJECT_TYPE_PREFIX | 3;
pub const CURRENCY_REGISTRY_TYPE: u32 = SYSTEM_OBJECT_TYPE_PREFIX | 8;
pub const DYNAMIC_FIELD_TYPE: u32 = SYSTEM_OBJECT_TYPE_PREFIX | 9;
pub const MAX_DYNAMIC_FIELDS: usize = 16;
pub const NATIVE_REGISTRY_LEN: usize = 178;
pub const NATIVE_FEE_POOL_OFFSET: usize = 162;
pub const NATIVE_BANK_MAGIC: &[u8; 8] = b"TXBANK01";
pub const COIN_ERROR_INVALID: u32 = 0x434f_1001;
pub const COIN_ERROR_AUTHORITY: u32 = 0x434f_1002;
pub const COIN_ERROR_CAPACITY: u32 = 0x434f_1003;
pub const COIN_ERROR_SUPPLY: u32 = 0x434f_1004;
pub const COIN_ERROR_REGISTERED: u32 = 0x434f_1006;

/// Kernel-frozen transaction environment. Timestamp uses the chain's existing units.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoinEnvironmentV1 {
    pub sender: [u8; 32],
    pub epoch: u64,
    pub timestamp: u64,
    pub transaction_identity: u64,
    pub ids_created: u64,
}
impl CoinEnvironmentV1 {
    pub const BYTE_LEN: usize = 64;
    pub fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0; Self::BYTE_LEN];
        out[..32].copy_from_slice(&self.sender);
        for (index, value) in [
            self.epoch,
            self.timestamp,
            self.transaction_identity,
            self.ids_created,
        ]
        .iter()
        .enumerate()
        {
            let offset = 32 + index * 8;
            out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        out
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN {
            return None;
        }
        let value = |off: usize| -> Option<u64> {
            Some(u64::from_le_bytes(
                bytes.get(off..off + 8)?.try_into().ok()?,
            ))
        };
        Some(Self {
            sender: bytes[..32].try_into().ok()?,
            epoch: value(32)?,
            timestamp: value(40)?,
            transaction_identity: value(48)?,
            ids_created: value(56)?,
        })
    }
}

/// Injective UID encoding for the demo chain's u64 transaction identity namespace.
/// Ordinals are allocated by the Kernel across every frame, never by a caller.
pub fn transaction_uid(transaction: u64, ordinal: u64) -> [u8; 32] {
    let mut id = [0; 32];
    id[..16].copy_from_slice(b"TxPlane/TXUID/v1");
    id[16..24].copy_from_slice(&transaction.to_le_bytes());
    id[24..].copy_from_slice(&ordinal.to_le_bytes());
    id
}
pub const fn is_coin_type(object_type: u32) -> bool {
    matches!(object_type, TX_COIN_TYPE | TREASURY_TYPE | METADATA_TYPE | CURRENCY_REGISTRY_TYPE | DYNAMIC_FIELD_TYPE)
}

/// Retired reserved IDs are never reassigned to ordinary user object types.
pub const fn is_retired_coin_type(object_type: u32) -> bool {
    matches!(object_type, 0x434f_0004..=0x434f_0007)
}

/// Ordinary registry layouts keep reserved bytes zero. Reject old regulated
/// registries rather than silently discarding their restrictions.
pub fn is_basic_registry(bytes: &[u8]) -> bool {
    matches!(bytes.len(), 162 | NATIVE_REGISTRY_LEN)
        && bytes[96..161].iter().all(|byte| *byte == 0)
        && bytes[161] <= 1
}

#[cfg(test)]
mod retired_extension_tests {
    use super::*;
    #[test]
    fn retired_ids_are_not_basic_coin_roles() {
        for id in 0x434f_0004..=0x434f_0007 {
            assert!(is_retired_coin_type(id));
            assert!(!is_coin_type(id));
        }
        for id in [TX_COIN_TYPE, TREASURY_TYPE, METADATA_TYPE, CURRENCY_REGISTRY_TYPE, DYNAMIC_FIELD_TYPE] {
            assert!(is_coin_type(id));
            assert!(!is_retired_coin_type(id));
        }
    }
    #[test]
    fn registry_rejects_retired_references_without_changing_basic_layout() {
        for len in [162, NATIVE_REGISTRY_LEN] {
            let mut bytes = alloc::vec![0; len];
            assert!(is_basic_registry(&bytes));
            bytes[161] = 1;
            assert!(is_basic_registry(&bytes));
            for index in 96..161 {
                bytes[index] = 1;
                assert!(!is_basic_registry(&bytes));
                bytes[index] = 0;
            }
        }
        assert!(!is_basic_registry(&[]));
        assert!(!is_basic_registry(&[0; 161]));
    }
}

/// Existing objects keep their 40-byte layout. A managed Balance/Supply uses
/// the same admitted role with a trailing kind byte, avoiding extra directory
/// slots. Kind 2 is a permanent, non-mintable supply receipt.
pub fn amount_record(bytes: &[u8]) -> Option<(u64, u8)> {
    let kind = match bytes.len() {
        40 => 0,
        41 if matches!(bytes[40], 1 | 2) => bytes[40],
        _ => return None,
    };
    Some((u64::from_le_bytes(bytes[32..40].try_into().ok()?), kind))
}
pub fn native_fee_pool(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != NATIVE_REGISTRY_LEN || &bytes[170..178] != NATIVE_BANK_MAGIC {
        return None;
    }
    Some(u64::from_le_bytes(bytes[162..170].try_into().ok()?))
}

/// Versioned trusted context carried in the ledger's opaque transaction identity
/// region. The fixed ledger V1 records and existing 8-byte identities stay valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactionContextV1 {
    pub transaction_id: u64,
    pub digest: [u8; 32],
    pub epoch_start_ms: u64,
    pub sponsor: Option<[u8; 32]>,
    pub epoch_system: bool,
}
impl TransactionContextV1 {
    pub const BYTE_LEN: usize = 96;
    pub fn encode(self) -> [u8; Self::BYTE_LEN] {
        let mut bytes = [0; Self::BYTE_LEN];
        bytes[..8].copy_from_slice(b"TXCTX001");
        bytes[8..16].copy_from_slice(&self.transaction_id.to_le_bytes());
        bytes[16..48].copy_from_slice(&self.digest);
        bytes[48..56].copy_from_slice(&self.epoch_start_ms.to_le_bytes());
        if let Some(sponsor) = self.sponsor {
            bytes[56] = 1;
            bytes[57..89].copy_from_slice(&sponsor);
        }
        bytes[89] = self.epoch_system as u8;
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN
            || &bytes[..8] != b"TXCTX001"
            || bytes[56] > 1
            || bytes[89] > 1
            || bytes[90..].iter().any(|byte| *byte != 0)
            || (bytes[56] == 0 && bytes[57..89].iter().any(|byte| *byte != 0))
        {
            return None;
        }
        Some(Self {
            transaction_id: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            digest: bytes[16..48].try_into().ok()?,
            epoch_start_ms: u64::from_le_bytes(bytes[48..56].try_into().ok()?),
            sponsor: if bytes[56] == 1 {
                Some(bytes[57..89].try_into().ok()?)
            } else {
                None
            },
            epoch_system: bytes[89] != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trusted_context_rejects_noncanonical_sponsor_and_resource_tags() {
        let context = TransactionContextV1 {
            transaction_id: 9,
            digest: [7; 32],
            epoch_start_ms: 123,
            sponsor: None,
            epoch_system: false,
        };
        let mut bytes = context.encode();
        assert_eq!(TransactionContextV1::decode(&bytes), Some(context));
        bytes[57] = 1;
        assert!(TransactionContextV1::decode(&bytes).is_none());
        bytes[56] = 1;
        assert_eq!(
            TransactionContextV1::decode(&bytes)
                .unwrap()
                .sponsor
                .unwrap()[0],
            1
        );
        bytes[95] = 1;
        assert!(TransactionContextV1::decode(&bytes).is_none());
        let mut balance = [0; 41];
        balance[40] = 1;
        assert_eq!(amount_record(&balance), Some((0, 1)));
        balance[40] = 3;
        assert!(amount_record(&balance).is_none());
    }
    #[test]
    fn owner_facts_preserve_read_only_scope_and_context_purpose() {
        let fact = ObjectOwnerFactV1 {
            object_import_ref: 1,
            kind: 4,
            rights: 1,
            initial_version: 0,
        };
        assert_eq!(ObjectOwnerFactV1::decode(&fact.encode()), Some(fact));
        let mut invalid = fact.encode();
        invalid[8] = 2;
        assert!(ObjectOwnerFactV1::decode(&invalid).is_none());
        let context = TransactionContextV1 {
            transaction_id: 2,
            digest: [0; 32],
            epoch_start_ms: 1,
            sponsor: None,
            epoch_system: true,
        };
        assert!(
            TransactionContextV1::decode(&context.encode())
                .unwrap()
                .epoch_system
        );
    }
    #[test]
    fn strict_request_rejects_truncation_extra_bytes_unknown_operations_and_reserved_fields() {
        let mut retired = [0; 128];
        retired[..4].copy_from_slice(b"TCX1");
        retired[4..8].copy_from_slice(&1u32.to_le_bytes());
        for service in basic::SERVICES {
            assert!(basic::Request::decode(service as u32, &retired).is_none());
        }
        assert!(basic::Service::from_kcall(COIN_SERVICE_KCALL_ID).is_none());
    }
    #[test]
    fn bounded_payload_and_environment_have_canonical_encoding() {
        let env = CoinEnvironmentV1 {
            sender: [7; 32],
            epoch: u64::MAX,
            timestamp: 3,
            transaction_identity: 9,
            ids_created: 5,
        };
        assert_eq!(CoinEnvironmentV1::decode(&env.to_le_bytes()), Some(env));
        let mut extra = env.to_le_bytes().to_vec();
        extra.push(0);
        assert!(CoinEnvironmentV1::decode(&extra).is_none());
        assert!(CoinEnvironmentV1::decode(&extra[..63]).is_none());
    }
    #[test]
    fn uid_does_not_alias_transactions_or_ordinals_or_native_account_encoding() {
        assert_ne!(transaction_uid(1, 2), transaction_uid(2, 1));
        assert_ne!(transaction_uid(1, 0), transaction_uid(1, 1));
        assert_ne!(transaction_uid(0, 0), [0; 32]);
    }
}

/// Validate the concrete CoinMetadata body after UID without allocating.
/// Canonical BCS: decimals, UTF-8 name, ASCII symbol, UTF-8 description, Option<ASCII URL>.
pub fn valid_metadata_body(bytes: &[u8]) -> bool {
    fn string<'a>(bytes: &'a [u8], offset: &mut usize) -> Option<&'a [u8]> {
        let mut length = 0usize;
        let mut shift = 0;
        loop {
            let byte = *bytes.get(*offset)?;
            *offset += 1;
            if shift >= 32 || (shift > 0 && byte == 0) {
                return None;
            }
            length |= ((byte & 127) as usize).checked_shl(shift)?;
            if byte & 128 == 0 {
                break;
            }
            shift += 7;
        }
        let end = offset.checked_add(length)?;
        let text = bytes.get(*offset..end)?;
        *offset = end;
        Some(text)
    }
    if bytes.is_empty() || bytes.len() > MAX_METADATA_BYTES {
        return false;
    }
    let mut cursor = 1;
    for ascii in [false, true, false] {
        let Some(text) = string(bytes, &mut cursor) else {
            return false;
        };
        if if ascii {
            !text.is_ascii()
        } else {
            core::str::from_utf8(text).is_err()
        } {
            return false;
        }
    }
    match bytes.get(cursor) {
        Some(0) => cursor += 1,
        Some(1) => {
            cursor += 1;
            let Some(url) = string(bytes, &mut cursor) else {
                return false;
            };
            if !url.is_ascii() {
                return false;
            }
        }
        _ => return false,
    }
    cursor == bytes.len()
}

/// Host-authenticated imported-object owner facts in the opaque context tail.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectOwnerFactV1 {
    pub object_import_ref: u32,
    pub kind: u32,
    pub rights: u32,
    pub initial_version: u64,
}
impl ObjectOwnerFactV1 {
    pub const BYTE_LEN: usize = 20;
    pub fn encode(self) -> [u8; 20] {
        let mut out = [0; 20];
        out[..4].copy_from_slice(&self.object_import_ref.to_le_bytes());
        out[4..8].copy_from_slice(&self.kind.to_le_bytes());
        out[8..12].copy_from_slice(&self.rights.to_le_bytes());
        out[12..].copy_from_slice(&self.initial_version.to_le_bytes());
        out
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 20 {
            return None;
        }
        let fact = Self {
            object_import_ref: u32::from_le_bytes(bytes[..4].try_into().ok()?),
            kind: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            rights: u32::from_le_bytes(bytes[8..12].try_into().ok()?),
            initial_version: u64::from_le_bytes(bytes[12..20].try_into().ok()?),
        };
        if !matches!(fact.kind, 4 | 5 | 6 | 7 | 8 | 9)
            || !matches!(fact.rights, 1 | 3)
            || (fact.kind == 5 && (fact.rights != 1 || fact.initial_version != 0))
            || (matches!(fact.kind, 6 | 9) && fact.initial_version > u32::MAX as u64)
            || (matches!(fact.kind, 7 | 8) && fact.initial_version != 0)
        {
            return None;
        }
        Some(fact)
    }
}
/// OPT-007 basic-service candidate. Separate from the legacy Operation wire;
/// adding this module does not activate a provider in an existing Profile.
pub mod basic;

pub mod bridge;
