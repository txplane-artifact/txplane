//! DomainCatalog V1 canonical encoding support.
//!
//! Adding an encoder does not change the protocol wire and therefore does not
//! consume a Domain family version.

use crate::suite::stable_v1::domain::domain_catalog::*;

/// Encode a V1 catalog using the canonical little-endian wire representation.
#[must_use]
pub fn domain_catalog_to_le_bytes(
    catalog: DomainCatalogV1,
) -> [u8; DomainCatalogV1::BYTE_LEN as usize] {
    let mut bytes = [0u8; DomainCatalogV1::BYTE_LEN as usize];
    for (index, word) in [
        catalog.magic,
        catalog.version,
        catalog.entry_count,
        catalog.root_target_id,
    ]
    .into_iter()
    .enumerate()
    {
        let offset = index * 4;
        bytes[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    for (index, row) in catalog.entries.iter().enumerate() {
        let offset = 16 + index * DomainCatalogEntryV1::BYTE_LEN as usize;
        for (word_index, word) in [
            row.target_id,
            row.domain_id,
            row.deploy_pid,
            row.entry_rva,
            row.flags,
        ]
        .into_iter()
        .enumerate()
        {
            let word_offset = offset + word_index * 4;
            bytes[word_offset..word_offset + 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_canonical_little_endian_bytes() {
        let catalog = DomainCatalogV1::from_entries(
            7,
            &[DomainCatalogEntryV1 {
                target_id: 7,
                domain_id: 0,
                deploy_pid: 1,
                entry_rva: 4,
                flags: DOMAIN_CATALOG_FLAG_PRIMARY,
            }],
        );
        let bytes = domain_catalog_to_le_bytes(catalog);
        assert_eq!(&bytes[0..4], &DOMAIN_CATALOG_MAGIC.to_le_bytes());
        assert_eq!(&bytes[12..16], &7u32.to_le_bytes());
        assert_eq!(&bytes[20..24], &0u32.to_le_bytes());
    }
}
