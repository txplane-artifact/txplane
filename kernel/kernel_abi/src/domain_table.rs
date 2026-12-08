//! Suite-selected DomainTable facade.
//!
//! Host/VM and Kernel consume the exact same shared Rust wire type. This module
//! intentionally defines no `repr(C)` record and no duplicate magic, offset or
//! capacity constants.

pub use crate::selected_suite::domain_table::*;

/// Kernel admission validator layered on the selected shared wire type.
///
/// Stronger release-local consistency checks live in this facade rather than
/// changing the bytes or validity rules of the selected shared protocol family.
#[must_use]
pub fn is_canonical(table: DomainTableV1) -> bool {
    if !is_valid(table) {
        return false;
    }
    let domain_count = table.domain_count as usize;
    let member_count = table.member_count as usize;
    let dictionary_count = table.type_count as usize;
    if table.type_dictionary[..dictionary_count].contains(&0)
        || table.type_dictionary[..dictionary_count]
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        || table.type_dictionary[dictionary_count..].iter().any(|&id| id != 0)
    {
        return false;
    }
    let mut expected_member_begin = 0usize;
    for (domain_index, domain) in table.domains[..domain_count].iter().copied().enumerate() {
        if expected_member_begin > member_count
            || domain.member_count == 0
            || domain.member_begin as usize != expected_member_begin
            || domain.member_count as usize > member_count - expected_member_begin
            || domain.create_type_set_ref as usize > CREATE_TYPE_SET_MAX
            || table.domains[..domain_index]
                .iter()
                .any(|prior| prior.domain_id == domain.domain_id)
        {
            return false;
        }
        if domain.create_type_set_ref != 0 {
            let set = table.type_sets[domain.create_type_set_ref as usize - 1];
            let type_count = set.count() as usize;
            if type_count == 0
                || type_count > CREATE_TYPE_SET_CAP
                || (dictionary_count..TYPE_DICTIONARY_CAP).any(|i| set.contains_index(i))
            {
                return false;
            }
        }
        let member_end = expected_member_begin + domain.member_count as usize;
        for member_index in expected_member_begin..member_end {
            let member = table.members[member_index];
            if member.target_id == 0
                || member.domain_id != domain.domain_id
                || table.members[..member_index]
                    .iter()
                    .any(|prior| prior.target_id == member.target_id || prior.contract_handle == member.contract_handle)
            {
                return false;
            }
        }
        expected_member_begin = member_end;
    }
    expected_member_begin == member_count
        && table.domains[domain_count..]
            .iter()
            .all(|record| *record == DomainRecordV1::default())
        && table.members[member_count..]
            .iter()
            .all(|member| *member == DomainMemberV1::default())
}

#[must_use]
pub fn record_for_domain(table: DomainTableV1, domain_id: u32) -> Option<DomainRecordV1> {
    is_canonical(table).then_some(())?;
    table.domains[..table.domain_count as usize]
        .iter()
        .copied()
        .find(|record| record.domain_id == domain_id)
}

#[must_use]
pub fn allows_create(table: DomainTableV1, domain_id: u32, object_type_id: u32) -> bool {
    let Some(record) = record_for_domain(table, domain_id) else {
        return false;
    };
    let Some(index) = record.create_type_set_ref.checked_sub(1) else {
        return false;
    };
    table.type_sets.get(index as usize).is_some_and(|set| {
        table.type_dictionary[..table.type_count as usize]
            .binary_search(&object_type_id)
            .is_ok_and(|index| set.contains_index(index))
    })
}

#[must_use]
pub fn member_for_target(table: DomainTableV1, target_id: u32) -> Option<DomainMemberV1> {
    if target_id == 0 || !is_canonical(table) {
        return None;
    }
    table.members[..table.member_count as usize]
        .iter()
        .copied()
        .find(|member| member.target_id == target_id)
}

#[must_use]
pub fn domain_id_for_target(table: DomainTableV1, target_id: u32) -> Option<u32> {
    member_for_target(table, target_id).map(|member| member.domain_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_adapter_rejects_noncanonical_ranges_duplicates_and_type_sets() {
        let mut table = DomainTableV1::from_records(
            &[DomainRecordV1 {
                domain_id: 7,
                create_type_set_ref: 1,
                member_count: 2,
                ..DomainRecordV1::default()
            }],
            &[
                DomainMemberV1 {
                    target_id: 11,
                    domain_id: 7,
                    contract_handle: 101,
                    code_digest: 1,
                },
                DomainMemberV1 {
                    target_id: 12,
                    domain_id: 7,
                    contract_handle: 102,
                    code_digest: 2,
                },
            ],
            &[CreateTypeSetV1::from_types(&[1, 2]).expect("type set")],
        )
        .expect("base table");
        assert!(is_canonical(table));
        assert!(allows_create(table, 7, 2));
        assert_eq!(domain_id_for_target(table, 12), Some(7));

        table.domains[0].member_begin = 1;
        assert!(!is_canonical(table));
        table.domains[0].member_begin = 0;
        table.members[1].contract_handle = 101;
        assert!(!is_canonical(table));
        table.members[1].contract_handle = 102;
        table.type_dictionary[..2].copy_from_slice(&[2, 1]);
        assert!(!is_canonical(table));
    }
}
