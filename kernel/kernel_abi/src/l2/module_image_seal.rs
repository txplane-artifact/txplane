//! Kernel-private Host→GK image binding, not a public Suite/family wire.
//!
//! One publication per fresh VM. Generation 1 belongs to that VM's boot;
//! republishing requires a new VM, never a guest-writable counter. The Host
//! publishes READY last, after checking final image bytes and sealing RX.
//! Both consumers compile this file, so the placement format has one source.

use txplane_abi::suite::stable_v1::{
    execution_profile::{
        EXECUTION_PROFILE_HEADER_SIZE_U32, EXECUTION_PROFILE_MAX_BYTES_U32, EXECUTION_PROFILE_V5_MAGIC,
        EXECUTION_PROFILE_V5_VERSION, ExecutionProfileV5,
    },
    layout::shared::POOL_ABI_RESERVATION_BASE,
};

pub const ADDRESS: u32 = POOL_ABI_RESERVATION_BASE + 0x0002_7000;
pub const PAGE_SIZE: u32 = 4096;
pub const MAGIC: u32 = u32::from_le_bytes(*b"KMS3");
pub const VERSION: u32 = 3;
pub const GENERATION: u32 = 1;
pub const READY_OFFSET: usize = 24;
pub const HEADER_LEN: usize = 80;
pub const LOADED_ROW_LEN: usize = 40;
pub const ROW_LEN: usize = LOADED_ROW_LEN + 32;
pub const MAX_ENTRIES: usize = 8;
pub const BYTE_LEN: usize = HEADER_LEN + MAX_ENTRIES * ROW_LEN;

const _: () = assert!(BYTE_LEN <= PAGE_SIZE as usize);
const _: () = assert!(ADDRESS + PAGE_SIZE <= POOL_ABI_RESERVATION_BASE + 0x0003_0000);

/// Header: magic/version/size/count, table/seal generation, ready, Profile
/// length, full revision digest, configuration version, then eight zero bytes.
pub fn header(profile: ExecutionProfileV5) -> [u8; HEADER_LEN] {
    header_v2(
        profile.module_descriptor_table.count,
        profile.total_size,
        profile.profile_seal_digest,
        u64::from(profile.config_version_lo) | (u64::from(profile.config_version_hi) << 32),
    )
}

/// Profile V2 binds the complete seal, not the version-independent revision.
/// KMS3 cannot be accepted as a KMS1 publication, even with the same modules.
pub fn header_v2(count: u32, total_size: u32, digest: [u8; 32], config_version: u64) -> [u8; HEADER_LEN] {
    encode_header(MAGIC, VERSION, count, total_size, digest, config_version)
}

fn encode_header(
    magic: u32,
    version: u32,
    count: u32,
    total_size: u32,
    digest: [u8; 32],
    config_version: u64,
) -> [u8; HEADER_LEN] {
    let mut bytes = [0; HEADER_LEN];
    for (index, word) in [
        magic,
        version,
        BYTE_LEN as u32,
        count,
        GENERATION,
        GENERATION,
        1,
        total_size,
    ]
    .into_iter()
    .enumerate()
    {
        bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    bytes[32..64].copy_from_slice(&digest);
    bytes[64..72].copy_from_slice(&config_version.to_le_bytes());
    bytes
}

/// Exact table snapshot plus full digests. No image bytes or non-crypto hash
/// are consulted here. The page is Host-published and immutable to the guest.
#[cfg(test)]
pub fn matches_table(seal: &[u8], profile: ExecutionProfileV5, table: &[u8]) -> bool {
    matches_table_header(seal, &header(profile), table)
}

/// The expected header comes from an already validated, explicitly selected Profile.
pub fn matches_table_header(seal: &[u8], expected: &[u8; HEADER_LEN], table: &[u8]) -> bool {
    let count = u32::from_le_bytes(expected[12..16].try_into().unwrap()) as usize;
    if seal.len() != BYTE_LEN
        || count > MAX_ENTRIES
        || table.len() != 16 + MAX_ENTRIES * LOADED_ROW_LEN
        || table[..8] != *b"KMD0\x03\0\0\0"
        || seal[..HEADER_LEN] != *expected
        || table[8..12] != (count as u32).to_le_bytes()
        || table[12..16] != [0; 4]
    {
        return false;
    }
    for index in 0..count {
        let row = HEADER_LEN + index * ROW_LEN;
        let loaded = 16 + index * LOADED_ROW_LEN;
        if seal[row..row + LOADED_ROW_LEN] != table[loaded..loaded + LOADED_ROW_LEN]
            || seal[row + LOADED_ROW_LEN..row + ROW_LEN] == [0; 32]
        {
            return false;
        }
    }
    // The RV32 interpreter executes every byte-loop instruction. Check the
    // same immutable tails in word groups; keep Host code unchanged.
    #[cfg(target_arch = "riscv32")]
    {
        all_zero_words(&seal[HEADER_LEN + count * ROW_LEN..]) && all_zero_words(&table[16 + count * LOADED_ROW_LEN..])
    }
    #[cfg(not(target_arch = "riscv32"))]
    {
        seal[HEADER_LEN + count * ROW_LEN..].iter().all(|byte| *byte == 0)
            && table[16 + count * LOADED_ROW_LEN..].iter().all(|byte| *byte == 0)
    }
}

#[cfg(any(target_arch = "riscv32", test))]
#[inline]
// Native VM builds include this private RV32 helper only for its tests.
fn all_zero_words(bytes: &[u8]) -> bool {
    let (prefix, words, suffix) = gkostd::bytes::word_parts(bytes);
    // Four in-bounds loads share one zero test and loop update in RV32.
    // Keep every remainder word and byte covered, including short slices.
    let mut groups = words.chunks_exact(4);
    prefix.iter().all(|byte| *byte == 0)
        && groups
            .by_ref()
            .all(|group| (group[0] | group[1] | group[2] | group[3]) == 0)
        && groups.remainder().iter().all(|word| *word == 0)
        && suffix.iter().all(|byte| *byte == 0)
}

pub fn code_digest(seal: &[u8], index: usize) -> Option<[u8; 32]> {
    if index >= MAX_ENTRIES {
        return None;
    }
    let start = HEADER_LEN + index * ROW_LEN + LOADED_ROW_LEN;
    seal.get(start..start + 32)?.try_into().ok()
}

/// Bind a fixed header to the Host's already verified, pinned publication.
/// This is NOT a validator for raw caller-owned Profile bytes: full structure
/// and both digests must have been checked before the Host seals the Profile
/// and KMS3 mappings and publishes READY. The remaining Kernel admission still
/// checks its implementation-specific limits and module/table bindings.
// The VM also imports this Kernel-owned carrier, but uses full Profile validation.
#[cfg_attr(not(target_arch = "riscv32"), allow(dead_code))]
pub fn profile_from_verified_publication(header_bytes: &[u8], seal: &[u8]) -> Option<ExecutionProfileV5> {
    let profile = ExecutionProfileV5::from_le_bytes(header_bytes)?;
    if !((profile.magic == EXECUTION_PROFILE_V5_MAGIC && profile.version == EXECUTION_PROFILE_V5_VERSION)
        || profile.has_security_providers())
        || profile.header_size != EXECUTION_PROFILE_HEADER_SIZE_U32
        || !(EXECUTION_PROFILE_HEADER_SIZE_U32..=EXECUTION_PROFILE_MAX_BYTES_U32).contains(&profile.total_size)
        || profile.total_size & 3 != 0
        || profile.module_descriptor_table.count as usize > MAX_ENTRIES
        || profile_digest_is_zero(&profile.profile_seal_digest)
        || seal.len() != BYTE_LEN
        || seal[..HEADER_LEN] != header(profile)
    {
        return None;
    }
    Some(profile)
}

// Successful admission must charge the same work for every nonzero seal,
// including seals with leading zero bytes after an inactive governance update.
// Keep the full reduction intact under LTO; this is not a timing guarantee.
#[inline(never)]
fn profile_digest_is_zero(digest: &[u8; 32]) -> bool {
    digest.iter().fold(0u8, |bits, byte| bits | byte) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_profile_publication_requires_matching_explicit_version() {
        use txplane_abi::suite::stable_v1::execution_profile::{
            EXECUTION_PROFILE_V6_MAGIC, EXECUTION_PROFILE_V6_VERSION,
        };
        let profile = ExecutionProfileV5 {
            magic: EXECUTION_PROFILE_V6_MAGIC,
            version: EXECUTION_PROFILE_V6_VERSION,
            profile_seal_digest: [0x31; 32],
            ..ExecutionProfileV5::empty(300)
        };
        let mut seal = [0; BYTE_LEN];
        seal[..HEADER_LEN].copy_from_slice(&header(profile));
        assert_eq!(
            profile_from_verified_publication(&profile.to_le_bytes(), &seal),
            Some(profile)
        );
        for bad in [
            ExecutionProfileV5 {
                magic: EXECUTION_PROFILE_V5_MAGIC,
                ..profile
            },
            ExecutionProfileV5 {
                version: EXECUTION_PROFILE_V5_VERSION,
                ..profile
            },
        ] {
            assert!(profile_from_verified_publication(&bad.to_le_bytes(), &seal).is_none());
        }
    }

    #[test]
    fn verified_publication_header_rejects_stale_identity_and_every_seal_header_change() {
        let mut profile = ExecutionProfileV5::empty(300);
        profile.profile_seal_digest = [0xa5; 32];
        profile.active_revision_digest = [0x71; 32];
        profile.config_version_lo = 7;
        let mut seal = [0; BYTE_LEN];
        seal[..HEADER_LEN].copy_from_slice(&header(profile));
        assert_eq!(
            profile_from_verified_publication(&profile.to_le_bytes(), &seal),
            Some(profile)
        );
        // Every nonzero bit is admissible, even after 31 leading zero bytes.
        for offset in 0..32 {
            for bit in 0..8 {
                let mut sparse = profile;
                sparse.profile_seal_digest = [0; 32];
                sparse.profile_seal_digest[offset] = 1 << bit;
                let mut sparse_seal = seal;
                sparse_seal[..HEADER_LEN].copy_from_slice(&header(sparse));
                assert_eq!(
                    profile_from_verified_publication(&sparse.to_le_bytes(), &sparse_seal),
                    Some(sparse),
                );
            }
        }
        for offset in 0..HEADER_LEN {
            let mut bad = seal;
            bad[offset] ^= 1;
            assert!(
                profile_from_verified_publication(&profile.to_le_bytes(), &bad).is_none(),
                "offset {offset}"
            );
        }
        for changed in [
            ExecutionProfileV5 {
                config_version_lo: 8,
                ..profile
            },
            ExecutionProfileV5 {
                config_version_hi: 1,
                ..profile
            },
            ExecutionProfileV5 {
                profile_seal_digest: [0x55; 32],
                ..profile
            },
            ExecutionProfileV5 {
                module_descriptor_table: txplane_abi::suite::stable_v1::execution_profile::ProfileTableRefV1::new(
                    300, 1, 28,
                ),
                ..profile
            },
        ] {
            assert!(profile_from_verified_publication(&changed.to_le_bytes(), &seal).is_none());
        }
        assert!(profile_from_verified_publication(&profile.to_le_bytes()[..299], &seal).is_none());
        assert!(profile_from_verified_publication(&profile.to_le_bytes(), &seal[..BYTE_LEN - 1]).is_none());
    }

    #[test]
    fn verified_publication_accepts_a_nonzero_byte_at_every_seal_position() {
        for index in 0..32 {
            let mut profile = ExecutionProfileV5::empty(300);
            profile.profile_seal_digest[index] = 1;
            let mut seal = [0; BYTE_LEN];
            seal[..HEADER_LEN].copy_from_slice(&header(profile));
            assert_eq!(
                profile_from_verified_publication(&profile.to_le_bytes(), &seal),
                Some(profile),
                "nonzero seal byte at {index}"
            );
        }
    }

    #[test]
    fn self_consistent_but_invalid_header_is_not_admitted() {
        let good = ExecutionProfileV5 {
            profile_seal_digest: [0xa5; 32],
            ..ExecutionProfileV5::empty(300)
        };
        for profile in [
            ExecutionProfileV5 { magic: 0, ..good },
            ExecutionProfileV5 { version: 99, ..good },
            ExecutionProfileV5 { header_size: 0, ..good },
            ExecutionProfileV5 {
                total_size: 296,
                ..good
            },
            ExecutionProfileV5 {
                total_size: 301,
                ..good
            },
            ExecutionProfileV5 {
                total_size: txplane_abi::suite::stable_v1::resource_budget::PROFILE_BYTES + 4,
                ..good
            },
            ExecutionProfileV5 {
                profile_seal_digest: [0; 32],
                ..good
            },
            ExecutionProfileV5 {
                module_descriptor_table: txplane_abi::suite::stable_v1::execution_profile::ProfileTableRefV1::new(
                    300, 9, 28,
                ),
                ..good
            },
        ] {
            let mut seal = [0; BYTE_LEN];
            seal[..HEADER_LEN].copy_from_slice(&header(profile));
            assert!(profile_from_verified_publication(&profile.to_le_bytes(), &seal).is_none());
        }
    }

    #[test]
    fn seal_golden_and_every_binding_field_fail_closed() {
        let mut profile = ExecutionProfileV5::empty(256);
        profile.active_revision_digest = [0xa5; 32];
        profile.config_version_lo = 7;
        profile.module_descriptor_table.count = 1;
        let mut table = [0u8; 16 + MAX_ENTRIES * LOADED_ROW_LEN];
        table[..8].copy_from_slice(b"KMD0\x03\0\0\0");
        table[8..12].copy_from_slice(&1u32.to_le_bytes());
        table[16..16 + LOADED_ROW_LEN].fill(0x5a);
        let mut seal = [0u8; BYTE_LEN];
        seal[..HEADER_LEN].copy_from_slice(&header(profile));
        seal[HEADER_LEN..HEADER_LEN + LOADED_ROW_LEN].copy_from_slice(&table[16..16 + LOADED_ROW_LEN]);
        seal[HEADER_LEN + LOADED_ROW_LEN..HEADER_LEN + ROW_LEN].fill(0xa7);
        assert_eq!(&seal[..12], b"KMS3\x03\0\0\0\x90\x02\0\0");
        assert_eq!(code_digest(&seal, 0), Some([0xa7; 32]));
        assert!(matches_table(&seal, profile, &table));
        for offset in (0..HEADER_LEN)
            .chain(HEADER_LEN..HEADER_LEN + LOADED_ROW_LEN)
            .chain(HEADER_LEN + ROW_LEN..BYTE_LEN)
        {
            let mut corrupt = seal;
            corrupt[offset] ^= 1;
            assert!(!matches_table(&corrupt, profile, &table), "offset {offset}");
        }
        for offset in 0..table.len() {
            let mut corrupt = table;
            corrupt[offset] ^= 1;
            assert!(!matches_table(&seal, profile, &corrupt), "table offset {offset}");
        }
        assert!(!matches_table(&seal[..BYTE_LEN - 1], profile, &table));

        // Every module count still checks the complete unused tails, including
        // the largest count-zero ranges and the empty count-eight ranges.
        for count in 0..=MAX_ENTRIES {
            profile.module_descriptor_table.count = count as u32;
            table.fill(0);
            table[..8].copy_from_slice(b"KMD0\x03\0\0\0");
            table[8..12].copy_from_slice(&(count as u32).to_le_bytes());
            seal.fill(0);
            seal[..HEADER_LEN].copy_from_slice(&header(profile));
            for index in 0..count {
                let loaded = 16 + index * LOADED_ROW_LEN;
                let sealed = HEADER_LEN + index * ROW_LEN;
                table[loaded..loaded + LOADED_ROW_LEN].fill(0x5a ^ index as u8);
                seal[sealed..sealed + LOADED_ROW_LEN].copy_from_slice(&table[loaded..loaded + LOADED_ROW_LEN]);
                seal[sealed + LOADED_ROW_LEN..sealed + ROW_LEN].fill(0xa7);
            }
            assert!(matches_table(&seal, profile, &table));
            let seal_tail = HEADER_LEN + count * ROW_LEN;
            let table_tail = 16 + count * LOADED_ROW_LEN;
            assert!(all_zero_words(&seal[seal_tail..]));
            assert!(all_zero_words(&table[table_tail..]));
            for offset in seal_tail..seal.len() {
                seal[offset] = 1 << (offset % 8);
                assert!(!matches_table(&seal, profile, &table));
                assert!(!all_zero_words(&seal[seal_tail..]));
                seal[offset] = 0;
            }
            for offset in table_tail..table.len() {
                table[offset] = 1 << (offset % 8);
                assert!(!matches_table(&seal, profile, &table));
                assert!(!all_zero_words(&table[table_tail..]));
                table[offset] = 0;
            }
            for shift in 0..4 {
                let mut seal_storage = [0xa5; BYTE_LEN + 3];
                let mut table_storage = [0xa5; 16 + MAX_ENTRIES * LOADED_ROW_LEN + 3];
                seal_storage[shift..shift + seal.len()].copy_from_slice(&seal);
                table_storage[shift..shift + table.len()].copy_from_slice(&table);
                let unaligned_seal = &seal_storage[shift..shift + seal.len()];
                let unaligned_table = &table_storage[shift..shift + table.len()];
                assert!(matches_table(unaligned_seal, profile, unaligned_table));
                assert!(all_zero_words(&unaligned_seal[seal_tail..]));
                assert!(all_zero_words(&unaligned_table[table_tail..]));
            }
            for len in [0, HEADER_LEN - 1, HEADER_LEN, BYTE_LEN - 1] {
                assert!(!matches_table(&seal[..len], profile, &table));
            }
            for len in [0, 15, 16, table.len() - 1] {
                assert!(!matches_table(&seal, profile, &table[..len]));
            }
        }

        // Exercise the RV32 helper directly on native test hosts. Sentinels
        // outside each slice ensure no rounded-up read becomes authority.
        for offset in 0..8 {
            for len in (0..=80).chain([383, 384, 385, 639, 640, 641]) {
                let mut storage = [0xa5; 648];
                let bytes = &mut storage[offset..offset + len];
                bytes.fill(0);
                assert!(all_zero_words(bytes), "offset={offset}, len={len}");
                for position in 0..len {
                    bytes[position] = 1 << (position % 8);
                    assert_eq!(all_zero_words(bytes), bytes.iter().all(|byte| *byte == 0));
                    bytes[position] = 0;
                }
            }
        }
    }
}
