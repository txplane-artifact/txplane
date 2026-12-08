//! Host-stamped protection-domain membership and CREATE authority table (`DMT5`).
//!
//! This host-to-kernel wire has its own negotiation and lifecycle.  It therefore
//! lives in the `domain_table` family instead of being bundled into Domain V2.
//!
//! `ContractImportV1.create_type_set_ref` is only a handle.  Before Kernel
//! entry the trusted host must also publish the referenced type sets so the
//! guest can decide `KCALL_OBJECT_CREATE` without trusting user bytes.

use crate::protocol::stable_v1::records::{
    domain::domain_catalog::{
        DOMAIN_CATALOG_FLAG_PRIMARY, DOMAIN_CATALOG_MAX_ENTRIES, DomainCatalogEntryV1,
        DomainCatalogV1,
    },
    layout::shared::POOL_ABI_RESERVATION_BASE,
    pool::pool_resident_manifest::fnv1a_bytes,
};

/// Wire magic `DMT5` (little-endian).
pub const DOMAIN_TABLE_MAGIC: u32 = u32::from_le_bytes(*b"DMT5");
pub const DOMAIN_TABLE_VERSION: u32 = 5;
pub const DOMAIN_TABLE_HEADER_BYTES: u32 = 20;
/// Reserved after the execution-profile block and before module images.
pub const DOMAIN_TABLE_OFFSET: u32 =
    crate::protocol::stable_v1::records::layout::shared::DOMAIN_DIRECTORY_OFFSET;
pub const DOMAIN_TABLE_MAX_DOMAINS: usize =
    crate::suite::stable_v1::resource_budget::LOADED_DOMAINS as usize;
pub const DOMAIN_TABLE_MAX_MEMBERS: usize =
    crate::suite::stable_v1::resource_budget::LOADED_MEMBERS as usize;
pub const CREATE_TYPE_SET_MAX: usize = DOMAIN_TABLE_MAX_DOMAINS;
pub const CREATE_TYPE_SET_CAP: usize = super::resource_budget::CREATE_TYPES_PER_DOMAIN as usize;
pub const TYPE_DICTIONARY_CAP: usize = super::resource_budget::OBJECT_TYPES as usize;
pub const TYPE_DICTIONARY_OFFSET: u32 = DOMAIN_TABLE_HEADER_BYTES
    + DOMAIN_TABLE_MAX_DOMAINS as u32 * 24 + DOMAIN_TABLE_MAX_MEMBERS as u32 * 16;
pub const TYPE_MASKS_OFFSET: u32 = TYPE_DICTIONARY_OFFSET + TYPE_DICTIONARY_CAP as u32 * 4;
pub const CREATE_OBJECT_TYPE_BYTES: u32 = 1;

/// Reserved Kernel object namespace in the Demo's numeric type directory.
/// This includes future system types, not just the currently known Coin roles.
/// User-defined names (including `Coin`) do not confer this namespace.
pub const SYSTEM_OBJECT_TYPE_PREFIX: u32 = 0x434f_0000;
pub const SYSTEM_OBJECT_TYPE_PREFIX_MASK: u32 = 0xffff_0000;

/// Admission rule for USER-domain CreateTypeSets. Apply when registering or
/// building the immutable directory, never as a second per-CREATE blacklist.
pub const fn is_user_creatable_type(type_id: u32) -> bool {
    type_id != 0 && type_id & SYSTEM_OBJECT_TYPE_PREFIX_MASK != SYSTEM_OBJECT_TYPE_PREFIX
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainRecordV1 {
    pub domain_id: u32,
    pub create_type_set_ref: u32,
    /// Reserved in DomainTable V1 and required to be zero. The historical field
    /// name is retained so the wire layout and existing source initializers stay stable.
    /// Suite 3 assigns an opt-in meaning to this word through DomainTable V3.
    pub publisher_auth: u32,
    pub member_begin: u32,
    pub member_count: u32,
    /// Reserved in DomainTable V1 and required to be zero.
    pub reserved: u32,
}

impl DomainRecordV1 {
    pub const BYTE_LEN: u32 = 24;
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DomainMemberV1 {
    pub target_id: u32,
    pub domain_id: u32,
    pub contract_handle: u32,
    pub code_digest: u32,
}

impl DomainMemberV1 {
    pub const BYTE_LEN: u32 = 16;
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateTypeSetV1 {
    pub type_count: u32,
    pub type_ids: [u32; CREATE_TYPE_SET_CAP],
}

impl Default for CreateTypeSetV1 {
    fn default() -> Self { Self { type_count: 0, type_ids: [0; CREATE_TYPE_SET_CAP] } }
}

impl CreateTypeSetV1 {
    /// Host builder carrier only; DMT5 publishes an eight-byte mask per set.
    pub const BYTE_LEN: u32 = 4 + CREATE_TYPE_SET_CAP as u32 * 4;

    #[must_use]
    pub fn from_types(types: &[u32]) -> Option<Self> {
        if types.len() > CREATE_TYPE_SET_CAP
            || types.iter().any(|&value| !is_user_creatable_type(value))
            || types.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return None;
        }
        let mut out = Self::default();
        out.type_count = types.len() as u32;
        out.type_ids[..types.len()].copy_from_slice(types);
        Some(out)
    }

    #[inline]
    pub const fn demo_bytes() -> Self {
        let mut ids = [0; CREATE_TYPE_SET_CAP];
        ids[0] = CREATE_OBJECT_TYPE_BYTES;
        Self { type_count: 1, type_ids: ids }
    }

    #[inline]
    pub fn contains(&self, object_type_id: u32) -> bool {
        let count = (self.type_count as usize).min(CREATE_TYPE_SET_CAP);
        object_type_id != 0 && self.type_ids[..count].contains(&object_type_id)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CreateTypeMaskV1 {
    pub words: [u32; 2],
}
impl CreateTypeMaskV1 {
    pub const BYTE_LEN: u32 = 8;
    pub fn contains_index(self, index: usize) -> bool {
        index < TYPE_DICTIONARY_CAP && self.words[index / 32] & (1 << (index % 32)) != 0
    }
    pub fn count(self) -> u32 { self.words[0].count_ones() + self.words[1].count_ones() }
}

struct TypeDictionary {
    ids: [u32; TYPE_DICTIONARY_CAP],
    count: usize,
}

impl core::ops::Deref for TypeDictionary {
    type Target = [u32];
    fn deref(&self) -> &[u32] { &self.ids[..self.count] }
}

fn type_dictionary(sets: &[CreateTypeSetV1], domain_limit: usize) -> Option<TypeDictionary> {
    if domain_limit > CREATE_TYPE_SET_CAP { return None; }
    let mut dictionary = TypeDictionary { ids: [0; TYPE_DICTIONARY_CAP], count: 0 };
    for set in sets {
        let count = set.type_count as usize;
        if count > domain_limit || set.type_ids[..count].iter().any(|&id| !is_user_creatable_type(id))
            || set.type_ids[..count].windows(2).any(|p| p[0] >= p[1])
            || set.type_ids[count..].iter().any(|&id| id != 0) { return None; }
        for &id in &set.type_ids[..count] {
            if let Err(index) = dictionary.binary_search(&id) {
                if dictionary.len() == TYPE_DICTIONARY_CAP { return None; }
                let count = dictionary.count;
                dictionary.ids.copy_within(index..count, index + 1);
                dictionary.ids[index] = id;
                dictionary.count += 1;
            }
        }
    }
    Some(dictionary)
}

fn type_mask(dictionary: &[u32], set: &CreateTypeSetV1) -> CreateTypeMaskV1 {
    let mut mask = CreateTypeMaskV1::default();
    for id in &set.type_ids[..set.type_count as usize] {
        let index = dictionary.binary_search(id).expect("validated type dictionary");
        mask.words[index / 32] |= 1 << (index % 32);
    }
    mask
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainTableV1 {
    pub magic: u32,
    pub version: u32,
    pub domain_count: u32,
    pub member_count: u32,
    pub type_count: u32,
    pub domains: [DomainRecordV1; DOMAIN_TABLE_MAX_DOMAINS],
    pub members: [DomainMemberV1; DOMAIN_TABLE_MAX_MEMBERS],
    pub type_dictionary: [u32; TYPE_DICTIONARY_CAP],
    pub type_sets: [CreateTypeMaskV1; CREATE_TYPE_SET_MAX],
}

impl Default for DomainTableV1 {
    fn default() -> Self {
        Self {
            magic: 0,
            version: 0,
            domain_count: 0,
            member_count: 0,
            type_count: 0,
            domains: [DomainRecordV1::default(); DOMAIN_TABLE_MAX_DOMAINS],
            members: [DomainMemberV1::default(); DOMAIN_TABLE_MAX_MEMBERS],
            type_dictionary: [0; TYPE_DICTIONARY_CAP],
            type_sets: [CreateTypeMaskV1::default(); CREATE_TYPE_SET_MAX],
        }
    }
}

impl DomainTableV1 {
    /// Encode borrowed records at the fixed wire offsets without a maximum
    /// table temporary. Invalid `from_records` inputs return `false` before
    /// any write. Missing type-set tail rows retain the constructor's zero
    /// values; the caller must provide a zeroed, unpublished reservation.
    pub fn try_encode_records<E>(
        domains: &[DomainRecordV1],
        members: &[DomainMemberV1],
        type_sets: &[CreateTypeSetV1],
        mut write: impl FnMut(u32, &[u8]) -> Result<(), E>,
    ) -> Result<bool, E> {
        if domains.is_empty()
            || members.is_empty()
            || domains.len() > DOMAIN_TABLE_MAX_DOMAINS
            || members.len() > DOMAIN_TABLE_MAX_MEMBERS
            || type_sets.len() > CREATE_TYPE_SET_MAX
            || domains
                .iter()
                .any(|row| row.reserved & !DOMAIN_FLAG_PRIVATE_MODULES != 0
                    || row.create_type_set_ref as usize > type_sets.len())
        {
            return Ok(false);
        }
        let Some(dictionary) = type_dictionary(type_sets, CREATE_TYPE_SET_CAP) else { return Ok(false); };
        let mut header = [0u8; DOMAIN_TABLE_HEADER_BYTES as usize];
        let mut cursor = 0;
        for word in [
            DOMAIN_TABLE_MAGIC,
            DOMAIN_TABLE_VERSION,
            domains.len() as u32,
            members.len() as u32,
            dictionary.len() as u32,
        ] {
            put_word(&mut header, &mut cursor, word);
        }
        write(0, &header)?;
        let mut type_count = 0u32;
        for (index, row) in domains.iter().enumerate() {
            let mut encoded = [0u8; DomainRecordV1::BYTE_LEN as usize];
            let mut cursor = 0;
            for word in [
                row.domain_id,
                row.create_type_set_ref,
                row.publisher_auth,
                row.member_begin,
                row.member_count,
                row.reserved,
            ] {
                put_word(&mut encoded, &mut cursor, word);
            }
            write(DOMAIN_TABLE_HEADER_BYTES + index as u32 * DomainRecordV1::BYTE_LEN, &encoded)?;
            type_count = type_count.max(row.create_type_set_ref);
        }
        let member_base = DOMAIN_TABLE_HEADER_BYTES + DOMAIN_TABLE_MAX_DOMAINS as u32 * DomainRecordV1::BYTE_LEN;
        for (index, row) in members.iter().enumerate() {
            let mut encoded = [0u8; DomainMemberV1::BYTE_LEN as usize];
            let mut cursor = 0;
            for word in [
                row.target_id,
                row.domain_id,
                row.contract_handle,
                row.code_digest,
            ] {
                put_word(&mut encoded, &mut cursor, word);
            }
            write(
                member_base + index as u32 * DomainMemberV1::BYTE_LEN,
                &encoded,
            )?;
        }
        for (index, id) in dictionary.iter().enumerate() {
            write(TYPE_DICTIONARY_OFFSET + index as u32 * 4, &id.to_le_bytes())?;
        }
        for index in 0..(type_count as usize).min(CREATE_TYPE_SET_MAX) {
            let zero = CreateTypeSetV1::default();
            let set = type_sets.get(index).unwrap_or(&zero);
            let mut encoded = [0u8; CreateTypeMaskV1::BYTE_LEN as usize];
            let mut cursor = 0;
            for word in type_mask(&dictionary, set).words {
                put_word(&mut encoded, &mut cursor, word);
            }
            write(
                TYPE_MASKS_OFFSET + index as u32 * CreateTypeMaskV1::BYTE_LEN,
                &encoded,
            )?;
        }
        Ok(true)
    }
    pub const BYTE_LEN: u32 = TYPE_MASKS_OFFSET + CreateTypeMaskV1::BYTE_LEN * CREATE_TYPE_SET_MAX as u32;

    #[inline]
    pub const fn reservation_address() -> u32 {
        POOL_ABI_RESERVATION_BASE + DOMAIN_TABLE_OFFSET
    }

    #[inline]
    pub fn is_valid(&self) -> bool {
        if self.magic != DOMAIN_TABLE_MAGIC
            || self.version != DOMAIN_TABLE_VERSION
            || self.domain_count == 0
            || self.member_count == 0
            || (self.domain_count as usize) > DOMAIN_TABLE_MAX_DOMAINS
            || (self.member_count as usize) > DOMAIN_TABLE_MAX_MEMBERS
            || (self.type_count as usize) > TYPE_DICTIONARY_CAP
        {
            return false;
        }
        let count = self.type_count as usize;
        if self.type_dictionary[..count].iter().any(|&id| !is_user_creatable_type(id))
            || self.type_dictionary[..count].windows(2).any(|p| p[0] >= p[1])
            || self.type_dictionary[count..].iter().any(|&id| id != 0)
            || self.type_sets.iter().any(|mask|
                (count..TYPE_DICTIONARY_CAP).any(|index| mask.contains_index(index)))
        { return false; }
        let mut index = 0usize;
        while index < self.domain_count as usize {
            if self.domains[index].reserved & !DOMAIN_FLAG_PRIVATE_MODULES != 0
                || self.domains[index].create_type_set_ref as usize > CREATE_TYPE_SET_MAX {
                return false;
            }
            index += 1;
        }
        true
    }

    #[must_use]
    pub fn from_records(
        domains: &[DomainRecordV1],
        members: &[DomainMemberV1],
        type_sets: &[CreateTypeSetV1],
    ) -> Option<Self> {
        if domains.is_empty()
            || members.is_empty()
            || domains.len() > DOMAIN_TABLE_MAX_DOMAINS
            || members.len() > DOMAIN_TABLE_MAX_MEMBERS
            || type_sets.len() > CREATE_TYPE_SET_MAX
            || domains
                .iter()
                .any(|record| record.reserved & !DOMAIN_FLAG_PRIVATE_MODULES != 0
                    || record.create_type_set_ref as usize > type_sets.len())
        {
            return None;
        }
        let dictionary = type_dictionary(type_sets, CREATE_TYPE_SET_CAP)?;
        let mut out = Self {
            magic: DOMAIN_TABLE_MAGIC,
            version: DOMAIN_TABLE_VERSION,
            domain_count: domains.len() as u32,
            member_count: members.len() as u32,
            type_count: dictionary.len() as u32,
            ..Self::default()
        };
        out.domains[..domains.len()].copy_from_slice(domains);
        out.members[..members.len()].copy_from_slice(members);
        out.type_dictionary[..dictionary.len()].copy_from_slice(&dictionary);
        for (i, set) in type_sets.iter().enumerate() {
            out.type_sets[i] = type_mask(&dictionary, set);
        }
        Some(out)
    }

    /// Derive one member per primary catalog row and one row per distinct domain.
    #[must_use]
    pub fn from_domain_catalog(catalog: &DomainCatalogV1) -> Self {
        if !catalog.is_valid() {
            return Self::default();
        }
        let count = (catalog.entry_count as usize).min(DOMAIN_CATALOG_MAX_ENTRIES);
        let mut members = [DomainMemberV1::default(); DOMAIN_TABLE_MAX_MEMBERS];
        let mut member_count = 0usize;
        for index in 0..count {
            let row: DomainCatalogEntryV1 = catalog.entries[index];
            if row.flags & DOMAIN_CATALOG_FLAG_PRIMARY == 0
                || row.target_id == 0
                || members[..member_count]
                    .iter()
                    .any(|member| member.target_id == row.target_id)
            {
                continue;
            }
            members[member_count] = DomainMemberV1 {
                target_id: row.target_id,
                domain_id: row.domain_id,
                contract_handle: row.target_id,
                code_digest: 0,
            };
            member_count += 1;
        }

        let mut domains = [DomainRecordV1::default(); DOMAIN_TABLE_MAX_DOMAINS];
        let mut domain_count = 0usize;
        for member in &members[..member_count] {
            if domains[..domain_count]
                .iter()
                .any(|domain| domain.domain_id == member.domain_id)
            {
                continue;
            }
            let domain_members = members[..member_count]
                .iter()
                .filter(|candidate| candidate.domain_id == member.domain_id)
                .count() as u32;
            domains[domain_count] = DomainRecordV1 {
                domain_id: member.domain_id,
                create_type_set_ref: 1,
                publisher_auth: 0,
                member_begin: members[..member_count]
                    .iter()
                    .position(|candidate| candidate.domain_id == member.domain_id)
                    .unwrap_or(0) as u32,
                member_count: domain_members,
                reserved: 0,
            };
            domain_count += 1;
        }
        Self::from_records(
            &domains[..domain_count],
            &members[..member_count],
            &[CreateTypeSetV1::demo_bytes()],
        )
        .unwrap_or_default()
    }

    #[inline]
    pub fn record_for_domain(&self, domain_id: u32) -> Option<DomainRecordV1> {
        if !self.is_valid() {
            return None;
        }
        let count = (self.domain_count as usize).min(DOMAIN_TABLE_MAX_DOMAINS);
        self.domains[..count]
            .iter()
            .copied()
            .find(|record| record.domain_id == domain_id)
    }

    #[inline]
    pub fn allows_create(&self, domain_id: u32, object_type_id: u32) -> bool {
        let Some(record) = self.record_for_domain(domain_id) else {
            return false;
        };
        let Some(index) = record.create_type_set_ref.checked_sub(1) else {
            return false;
        };
        let Ok(type_index) = self.type_dictionary[..self.type_count as usize].binary_search(&object_type_id) else {
            return false;
        };
        self.type_sets
            .get(index as usize)
            .is_some_and(|set| set.contains_index(type_index))
    }

    #[inline]
    pub fn member_for_target(&self, target_id: u32) -> Option<DomainMemberV1> {
        if !self.is_valid() || target_id == 0 {
            return None;
        }
        self.members[..self.member_count as usize]
            .iter()
            .copied()
            .find(|member| member.target_id == target_id)
    }

    #[inline]
    pub fn domain_id_for_target(&self, target_id: u32) -> Option<u32> {
        self.member_for_target(target_id)
            .map(|member| member.domain_id)
    }

    /// Emit only validated live rows at the existing fixed wire offsets.
    /// Publication requires an already zeroed reservation; on reuse the caller
    /// must clear/revoke the old used rows before installing this table.
    pub fn try_for_each_encoded_slice<E>(
        &self,
        mut write: impl FnMut(u32, &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut header = [0u8; DOMAIN_TABLE_HEADER_BYTES as usize];
        let mut cursor = 0;
        for word in [
            self.magic,
            self.version,
            self.domain_count,
            self.member_count,
            self.type_count,
        ] {
            put_word(&mut header, &mut cursor, word);
        }
        write(0, &header)?;
        let mut type_count = 0u32;
        for (index, row) in self.domains[..self.domain_count as usize]
            .iter()
            .enumerate()
        {
            let mut encoded = [0u8; DomainRecordV1::BYTE_LEN as usize];
            let mut cursor = 0;
            for word in [
                row.domain_id,
                row.create_type_set_ref,
                row.publisher_auth,
                row.member_begin,
                row.member_count,
                row.reserved,
            ] {
                put_word(&mut encoded, &mut cursor, word);
            }
            write(DOMAIN_TABLE_HEADER_BYTES + index as u32 * DomainRecordV1::BYTE_LEN, &encoded)?;
            type_count = type_count.max(row.create_type_set_ref);
        }
        let member_base = DOMAIN_TABLE_HEADER_BYTES + DOMAIN_TABLE_MAX_DOMAINS as u32 * DomainRecordV1::BYTE_LEN;
        for (index, row) in self.members[..self.member_count as usize]
            .iter()
            .enumerate()
        {
            let mut encoded = [0u8; DomainMemberV1::BYTE_LEN as usize];
            let mut cursor = 0;
            for word in [
                row.target_id,
                row.domain_id,
                row.contract_handle,
                row.code_digest,
            ] {
                put_word(&mut encoded, &mut cursor, word);
            }
            write(
                member_base + index as u32 * DomainMemberV1::BYTE_LEN,
                &encoded,
            )?;
        }
        for (index, id) in self.type_dictionary[..self.type_count as usize].iter().enumerate() {
            write(TYPE_DICTIONARY_OFFSET + index as u32 * 4, &id.to_le_bytes())?;
        }
        for (index, set) in self.type_sets[..(type_count as usize).min(CREATE_TYPE_SET_MAX)]
            .iter()
            .enumerate()
        {
            let mut encoded = [0u8; CreateTypeMaskV1::BYTE_LEN as usize];
            let mut cursor = 0;
            for word in set.words {
                put_word(&mut encoded, &mut cursor, word);
            }
            write(
                TYPE_MASKS_OFFSET + index as u32 * CreateTypeMaskV1::BYTE_LEN,
                &encoded,
            )?;
        }
        Ok(())
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN as usize] {
        let mut out = [0u8; Self::BYTE_LEN as usize];
        let mut cursor = 0usize;
        for word in [
            self.magic,
            self.version,
            self.domain_count,
            self.member_count,
            self.type_count,
        ] {
            put_word(&mut out, &mut cursor, word);
        }
        for record in self.domains {
            for word in [
                record.domain_id,
                record.create_type_set_ref,
                record.publisher_auth,
                record.member_begin,
                record.member_count,
                record.reserved,
            ] {
                put_word(&mut out, &mut cursor, word);
            }
        }
        for member in self.members {
            for word in [
                member.target_id,
                member.domain_id,
                member.contract_handle,
                member.code_digest,
            ] {
                put_word(&mut out, &mut cursor, word);
            }
        }
        for id in self.type_dictionary {
            put_word(&mut out, &mut cursor, id);
        }
        for set in self.type_sets {
            for value in set.words {
                put_word(&mut out, &mut cursor, value);
            }
        }
        out
    }
}

#[inline]
pub const fn member_code_digest(image: &[u8]) -> u32 {
    fnv1a_bytes(image)
}

fn put_word(output: &mut [u8], cursor: &mut usize, word: u32) {
    output[*cursor..*cursor + 4].copy_from_slice(&word.to_le_bytes());
    *cursor += 4;
}

const _: () = assert!(core::mem::size_of::<DomainRecordV1>() == 24);
const _: () = assert!(core::mem::size_of::<DomainMemberV1>() == 16);
const _: () = assert!(core::mem::size_of::<CreateTypeMaskV1>() == 8);
const _: () = assert!(DomainTableV1::BYTE_LEN == 3348);
const _: () = assert!(core::mem::size_of::<DomainTableV1>() == DomainTableV1::BYTE_LEN as usize);
const _: () = assert!(
    DOMAIN_TABLE_OFFSET + DomainTableV1::BYTE_LEN
        <= crate::protocol::stable_v1::records::layout::shared::SERVICE_CAP_DIRECTORY_OFFSET
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_create_sets_cannot_claim_any_kernel_namespace_type() {
        let domains = [DomainRecordV1 { domain_id: 7, create_type_set_ref: 1,
            member_count: 1, ..Default::default() }];
        let members = [DomainMemberV1 { target_id: 1, domain_id: 7, ..Default::default() }];
        for id in [SYSTEM_OBJECT_TYPE_PREFIX, super::super::coin::TX_COIN_TYPE,
            SYSTEM_OBJECT_TYPE_PREFIX | 4, SYSTEM_OBJECT_TYPE_PREFIX | 99,
            SYSTEM_OBJECT_TYPE_PREFIX | 0xffff] {
            assert!(CreateTypeSetV1::from_types(&[id]).is_none());
            let mut forged = CreateTypeSetV1::default();
            forged.type_count = 1;
            forged.type_ids[0] = id;
            assert!(DomainTableV1::from_records(&domains, &members, &[forged]).is_none());
            let mut writes = 0;
            assert!(!DomainTableV1::try_encode_records(&domains, &members, &[forged], |_, _| {
                writes += 1;
                Ok::<(), ()>(())
            }).unwrap());
            assert_eq!(writes, 0);
            let mut table = DomainTableV1::from_records(&domains, &members,
                &[CreateTypeSetV1::demo_bytes()]).unwrap();
            table.type_dictionary[0] = id;
            assert!(!table.is_valid(), "raw table must not bypass the namespace rule");
        }
        // A user type with its own numeric identity is not rejected by name
        // or by sharing the low local-type number with a system Coin.
        for id in [1, 0x434e_0001, 0x4350_0001, 0x8a12_0001] {
            let set = CreateTypeSetV1::from_types(&[id]).unwrap();
            let table = DomainTableV1::from_records(&domains, &members, &[set]).unwrap();
            assert!(table.allows_create(7, id));
            assert!(!table.allows_create(8, id));
        }
    }

    #[test]
    fn shared_dictionary_64_uses_positions_and_preserves_domain_isolation() {
        let ids: alloc::vec::Vec<u32> = (0..64).map(|i| 1009 + i * 31).collect();
        let domains = [
            DomainRecordV1 { domain_id: 7, create_type_set_ref: 1, member_count: 1, ..Default::default() },
            DomainRecordV1 { domain_id: 8, create_type_set_ref: 2, member_begin: 1, member_count: 1, ..Default::default() },
        ];
        let members = [
            DomainMemberV1 { target_id: 1, domain_id: 7, ..Default::default() },
            DomainMemberV1 { target_id: 2, domain_id: 8, contract_handle: 1, ..Default::default() },
        ];
        let sets = [CreateTypeSetV1::from_types(&ids).unwrap(), CreateTypeSetV1::from_types(&[ids[63]]).unwrap()];
        let table = DomainTableV1::from_records(&domains, &members, &sets).unwrap();
        assert_eq!(table.type_count, 64);
        assert_eq!(DomainTableV1::BYTE_LEN, 3348);
        for &id in &ids { assert!(table.allows_create(7, id)); }
        for &id in &ids[..63] { assert!(!table.allows_create(8, id)); }
        assert!(table.allows_create(8, ids[63]));
        assert!(!table.allows_create(7, 63), "bit position is not a TypeID");
        assert!(!table.allows_create(99, ids[0]));
        let mut encoded = [0; DomainTableV1::BYTE_LEN as usize];
        assert!(DomainTableV1::try_encode_records(&domains, &members, &sets, |offset, bytes| {
            encoded[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
            Ok::<_, ()>(())
        }).unwrap());
        assert_eq!(encoded, table.to_le_bytes());
        let mut extra = sets.to_vec();
        extra.push(CreateTypeSetV1::from_types(&[9000]).unwrap());
        assert!(DomainTableV1::from_records(&domains, &members, &extra).is_none());
        assert!(!DomainTableV1::try_encode_records::<()>(&domains, &members, &extra,
            |_, _| panic!("65-type rejection must precede writes")).unwrap());
        let mut invalid = table;
        invalid.type_count = 63;
        invalid.type_dictionary[63] = 0;
        assert!(!invalid.is_valid(), "bit 63 cannot reference an absent dictionary row");
        let mut dangling = domains;
        dangling[0].create_type_set_ref = 3;
        assert!(!DomainTableV1::try_encode_records::<()>(&dangling, &members, &sets,
            |_, _| panic!("dangling set must precede writes")).unwrap());
    }

    #[test]
    fn domain_32_limit_is_independent_of_global_64_dictionary() {
        let ids: alloc::vec::Vec<u32> = (1..=64).collect();
        let a = CreateTypeSetV1::from_types(&ids[..32]).unwrap();
        let b = CreateTypeSetV1::from_types(&ids[32..]).unwrap();
        assert_eq!(type_dictionary(&[a, b], 32).unwrap().len(), 64);
        let too_many = CreateTypeSetV1::from_types(&ids[..33]).unwrap();
        assert!(type_dictionary(&[too_many], 32).is_none());
        assert_eq!(type_dictionary(&[too_many], 64).unwrap().len(), 33);
    }

    #[test]
    fn zero_based_domain_and_create_set_round_trip() {
        for count in [1usize, 31, 32, 33, DOMAIN_TABLE_MAX_DOMAINS] {
            let domains: alloc::vec::Vec<_> = (0..count)
                .map(|index| DomainRecordV1 {
                    domain_id: index as u32,
                    create_type_set_ref: 1,
                    member_begin: index as u32,
                    member_count: 1,
                    ..DomainRecordV1::default()
                })
                .collect();
            let members: alloc::vec::Vec<_> = (0..count)
                .map(|index| DomainMemberV1 {
                    target_id: index as u32 + 1,
                    domain_id: index as u32,
                    contract_handle: index as u32,
                    code_digest: 22,
                })
                .collect();
            let table = DomainTableV1::from_records(
                &domains,
                &members,
                &[CreateTypeSetV1::from_types(&[7]).unwrap()],
            )
            .unwrap();
            assert!(table.allows_create(count as u32 - 1, 7));
            let mut encoded = [0u8; DomainTableV1::BYTE_LEN as usize];
            let mut written = 0;
            table
                .try_for_each_encoded_slice(|offset, bytes| {
                    encoded[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
                    written += bytes.len();
                    Ok::<_, ()>(())
                })
                .unwrap();
            assert_eq!(encoded, table.to_le_bytes());
            let mut borrowed = [0u8; DomainTableV1::BYTE_LEN as usize];
            assert!(
                DomainTableV1::try_encode_records(
                    &domains,
                    &members,
                    &[CreateTypeSetV1::from_types(&[7]).unwrap()],
                    |offset, bytes| {
                        borrowed[offset as usize..offset as usize + bytes.len()]
                            .copy_from_slice(bytes);
                        Ok::<_, ()>(())
                    }
                )
                .unwrap()
            );
            assert_eq!(borrowed, encoded);

            assert_eq!(written, 20 + count * (24 + 16) + 4 + 8);
        }
        assert!(
            DomainTableV1::from_records(
                &[DomainRecordV1::default(); DOMAIN_TABLE_MAX_DOMAINS + 1],
                &[DomainMemberV1::default()],
                &[]
            )
            .is_none()
        );
        assert!(
            DomainTableV1::from_records(
                &[DomainRecordV1::default()],
                &[DomainMemberV1::default(); DOMAIN_TABLE_MAX_MEMBERS + 1],
                &[]
            )
            .is_none()
        );
        for (domains, members) in [
            (alloc::vec![], alloc::vec![DomainMemberV1::default()]),
            (
                alloc::vec![DomainRecordV1::default(); DOMAIN_TABLE_MAX_DOMAINS + 1],
                alloc::vec![DomainMemberV1::default()],
            ),
            (
                alloc::vec![DomainRecordV1::default()],
                alloc::vec![DomainMemberV1::default(); DOMAIN_TABLE_MAX_MEMBERS + 1],
            ),
            (
                alloc::vec![DomainRecordV1 {
                    reserved: u32::MAX,
                    ..Default::default()
                }],
                alloc::vec![DomainMemberV1::default()],
            ),
        ] {
            assert!(
                !DomainTableV1::try_encode_records::<()>(&domains, &members, &[], |_, _| panic!(
                    "invalid DMT wrote bytes"
                ))
                .unwrap()
            );
        }
        let set = CreateTypeSetV1::from_types(&[7, 9]).expect("sorted type set");
        let table = DomainTableV1::from_records(
            &[DomainRecordV1 {
                domain_id: 0,
                create_type_set_ref: 1,
                member_count: 1,
                ..DomainRecordV1::default()
            }],
            &[DomainMemberV1 {
                target_id: 11,
                domain_id: 0,
                contract_handle: 0,
                code_digest: 22,
            }],
            &[set],
        )
        .expect("table");
        assert!(table.is_valid());
        assert!(table.allows_create(0, 7));
        assert!(!table.allows_create(0, 8));
        assert_eq!(table.to_le_bytes().len(), DomainTableV1::BYTE_LEN as usize);
    }

    #[test]
    fn stable_domain_table_rejects_unknown_flags() {
        let member = DomainMemberV1 {
            target_id: 11,
            domain_id: 0,
            contract_handle: 0,
            code_digest: 22,
        };
        let set = CreateTypeSetV1::demo_bytes();
        for record in [
            DomainRecordV1 {
                domain_id: 0,
                create_type_set_ref: 1,
                publisher_auth: 1,
                reserved: 2,
                member_count: 1,
                ..DomainRecordV1::default()
            },
            DomainRecordV1 {
                domain_id: 0,
                create_type_set_ref: 1,
                member_count: 1,
                reserved: u32::MAX,
                ..DomainRecordV1::default()
            },
        ] {
            assert!(DomainTableV1::from_records(&[record], &[member], &[set]).is_none());
        }
    }
}

/// `DomainRecordV1::reserved`: restrict kernel-module rows by `publisher_auth`.
pub const DOMAIN_FLAG_PRIVATE_MODULES: u32 = 1 << 0;

/// Validate the common DMT0 header and the V3 assignment of the former reserved words.
#[inline]
#[must_use]
pub fn is_valid(table: DomainTableV1) -> bool {
    table.is_valid()
}

/// Apply the Suite 3 module-row policy to an already decoded DMT0 table.
///
/// Absence of a usable table or domain preserves the shared global module table.
/// Once the private flag is set, only the selected first 32 rows are admitted.
#[inline]
#[must_use]
pub fn admits_module_row(table: DomainTableV1, domain_id: u32, row_index: usize) -> bool {
    if !is_valid(table) {
        return true;
    }
    let Some(record) = table.domains[..table.domain_count as usize]
        .iter()
        .copied()
        .find(|record| record.domain_id == domain_id)
    else {
        return true;
    };
    if record.reserved & DOMAIN_FLAG_PRIVATE_MODULES == 0 {
        return true;
    }
    row_index < 32 && record.publisher_auth & (1u32 << row_index) != 0
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn stable_private_module_policy_admits_only_selected_rows() {
        let mut table = DomainTableV1::from_records(
            &[DomainRecordV1 {
                domain_id: 7,
                create_type_set_ref: 1,
                member_count: 1,
                ..DomainRecordV1::default()
            }],
            &[DomainMemberV1 {
                target_id: 11,
                domain_id: 7,
                contract_handle: 11,
                code_digest: 22,
            }],
            &[CreateTypeSetV1::demo_bytes()],
        )
        .expect("base table");
        table.domains[0].reserved = DOMAIN_FLAG_PRIVATE_MODULES;
        table.domains[0].publisher_auth = 1 << 3;

        assert!(admits_module_row(table, 7, 3));
        assert!(!admits_module_row(table, 7, 2));
        assert!(admits_module_row(table, 8, 2));
    }
}
