// SPDX-License-Identifier: MPL-2.0

//! Guest read of host-stamped [`DomainTableV1`] (6c) and CreateTypeSet (6d).
//!
//! SoftTrap-safe: CREATE / PIC lookup never copy the full table onto the trap stack; read only the required rows.

pub use kernel_abi::domain_table::DomainTableV1;
#[cfg(test)]
use kernel_abi::domain_table::allows_create as table_allows_create;
use kernel_abi::domain_table::{
    CREATE_TYPE_SET_MAX, DOMAIN_FLAG_PRIVATE_MODULES, DOMAIN_TABLE_HEADER_BYTES, DOMAIN_TABLE_MAGIC,
    DOMAIN_TABLE_MAX_DOMAINS, DOMAIN_TABLE_MAX_MEMBERS, DOMAIN_TABLE_VERSION, TYPE_DICTIONARY_CAP,
    TYPE_DICTIONARY_OFFSET, TYPE_MASKS_OFFSET,
};

const HEADER: u32 = DOMAIN_TABLE_HEADER_BYTES;
const DOMAIN_ROW: u32 = 24;
const MEMBER_ROW: u32 = 16;
const TYPE_SET_ROW: u32 = 8;

#[cfg(test)]
static TEST_TABLE: gkostd::cell::SingleHartCell<Option<DomainTableV1>> = gkostd::cell::SingleHartCell::new(None);

#[cfg(test)]
pub fn set_test_table(table: Option<DomainTableV1>) {
    TEST_TABLE.set(table);
}

fn read_u32(addr: u32) -> u32 {
    gkostd::mm::guest::read_u32(addr)
}

fn table_base() -> u32 {
    DomainTableV1::reservation_address()
}

fn type_sets_off() -> u32 {
    TYPE_MASKS_OFFSET
}

fn header_ok() -> bool {
    let base = table_base();
    if read_u32(base) != DOMAIN_TABLE_MAGIC {
        return false;
    }
    if read_u32(base.wrapping_add(4)) != DOMAIN_TABLE_VERSION {
        return false;
    }
    let domains = read_u32(base.wrapping_add(8));
    let members = read_u32(base.wrapping_add(12));
    domains > 0
        && members > 0
        && (domains as usize) <= DOMAIN_TABLE_MAX_DOMAINS
        && (members as usize) <= DOMAIN_TABLE_MAX_MEMBERS
        && read_u32(base + 16) as usize <= TYPE_DICTIONARY_CAP
}

/// DomainID for a catalog / image `target_id` when DMT0 is present.
#[inline]
pub fn domain_id_for_target(target_id: u32) -> Option<u32> {
    if target_id == 0 || !header_ok() {
        return None;
    }
    let base = table_base();
    let n = read_u32(base.wrapping_add(12)).min(DOMAIN_TABLE_MAX_MEMBERS as u32);
    let members = base
        .wrapping_add(HEADER)
        .wrapping_add(DOMAIN_ROW.wrapping_mul(DOMAIN_TABLE_MAX_DOMAINS as u32));
    let mut i = 0u32;
    while i < n {
        let row = members.wrapping_add(i.wrapping_mul(MEMBER_ROW));
        if read_u32(row) == target_id {
            return Some(read_u32(row.wrapping_add(4)));
        }
        i = i.saturating_add(1);
    }
    None
}

fn find_domain_row(domain_id: u32) -> Option<u32> {
    if !header_ok() {
        return None;
    }
    let base = table_base();
    let n = read_u32(base.wrapping_add(8)).min(DOMAIN_TABLE_MAX_DOMAINS as u32);
    let mut i = 0u32;
    while i < n {
        let row = base.wrapping_add(HEADER).wrapping_add(i.wrapping_mul(DOMAIN_ROW));
        if read_u32(row) == domain_id {
            return Some(row);
        }
        i = i.saturating_add(1);
    }
    None
}

/// CREATE admit for the caller's DomainID (`CreateTypeSetRef`).
#[inline]
pub fn allows_create(domain_id: u32, object_type_id: u32) -> bool {
    #[cfg(test)]
    {
        if let Some(t) = TEST_TABLE.get() {
            return table_allows_create(t, domain_id, object_type_id);
        }
        return object_type_id == kernel_abi::domain_table::CREATE_OBJECT_TYPE_BYTES;
    }
    #[cfg(not(test))]
    {
        allows_create_stamped(domain_id, object_type_id)
    }
}

fn allows_create_stamped(domain_id: u32, object_type_id: u32) -> bool {
    if object_type_id == 0 {
        return false;
    }
    let Some(row) = find_domain_row(domain_id) else {
        return false;
    };
    let set_ref = read_u32(row.wrapping_add(4));
    if set_ref == 0 {
        return false;
    }
    let idx = set_ref.wrapping_sub(1);
    if (idx as usize) >= CREATE_TYPE_SET_MAX {
        return false;
    }
    let set = table_base()
        .wrapping_add(type_sets_off())
        .wrapping_add(idx.wrapping_mul(TYPE_SET_ROW));
    let mut lo = 0u32;
    let mut hi = read_u32(table_base() + 16);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let id = read_u32(table_base() + TYPE_DICTIONARY_OFFSET + mid * 4);
        if id == object_type_id {
            return read_u32(set + (mid / 32) * 4) & (1 << (mid % 32)) != 0;
        }
        if id < object_type_id {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    false
}

/// PIC row filter. No DMT0 / unknown DomainID → shared global table.
/// `DOMAIN_FLAG_PRIVATE_MODULES` unset → all rows; set → `publisher_auth` mask.
#[inline]
pub fn admits_module_row(domain_id: u32, row_index: usize) -> bool {
    if !header_ok() {
        return true;
    }
    let Some(row) = find_domain_row(domain_id) else {
        return true;
    };
    let flags = read_u32(row.wrapping_add(20));
    if flags & DOMAIN_FLAG_PRIVATE_MODULES == 0 {
        return true;
    }
    if row_index >= 32 {
        return false;
    }
    let mask = read_u32(row.wrapping_add(8));
    mask & (1u32 << row_index) != 0
}
