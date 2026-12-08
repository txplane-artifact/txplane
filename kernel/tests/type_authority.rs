//! Tests the same frozen set consumed by CREATE and default M, not a writer ACL.
use kernel_abi::domain_table::{CreateTypeSetV1, DomainMemberV1, DomainRecordV1, DomainTableV1};

use super::*;

fn types() {
    let table = DomainTableV1::from_records(
        &[
            DomainRecordV1 {
                domain_id: 0,
                create_type_set_ref: 1,
                member_count: 1,
                ..Default::default()
            },
            DomainRecordV1 {
                domain_id: 9,
                create_type_set_ref: 0,
                member_begin: 1,
                member_count: 1,
                ..Default::default()
            },
            DomainRecordV1 {
                domain_id: 15,
                create_type_set_ref: 1,
                member_begin: 2,
                member_count: 2,
                ..Default::default()
            },
        ],
        &[
            DomainMemberV1 {
                target_id: 1,
                contract_handle: 1,
                domain_id: 0,
                code_digest: 0,
            },
            DomainMemberV1 {
                target_id: 2,
                contract_handle: 2,
                domain_id: 9,
                code_digest: 0,
            },
            DomainMemberV1 {
                target_id: 3,
                contract_handle: 3,
                domain_id: 15,
                code_digest: 0,
            },
            DomainMemberV1 {
                target_id: 4,
                contract_handle: 4,
                domain_id: 15,
                code_digest: 0,
            },
        ],
        &[CreateTypeSetV1::from_types(&[1, 7]).unwrap()],
    )
    .unwrap();
    crate::domain_table::set_test_table(Some(table));
}

#[test]
fn mapping_is_logical_intersect_shared_create_qualification() {
    object_table::reset_for_test();
    types();
    let map = crate::policy::type_authority::user_mapping;
    for t in [1, 7] {
        assert_eq!(map(0, t, 3), 3); // zero is a valid domain
        assert_eq!(map(9, t, 3), 1); // relay retains logical W, not physical W
        assert_eq!(map(15, t, 3), 3); // every member shares this domain's set
        assert_eq!(map(15, t, 1), 1); // qualification cannot amplify logical R
        assert!(crate::domain_table::allows_create(15, t));
        assert!(!crate::domain_table::allows_create(9, t));
    }
    assert_eq!(map(15, 99, 3), 1); // unknown type never falls back to Direct
    assert_eq!(map(1234, 7, 3), 1); // no missing-domain writable fallback
}

#[test]
fn root_argument_uses_explicit_domain_before_frame_publication() {
    object_table::reset_for_test();
    let object = object_table::seed_imported_rw_for_test(16);
    types();
    crate::frame_table::reset_for_test();
    let relay = mint_root_argument_in_domain(object, 3, 9).unwrap();
    let writer = mint_root_argument_in_domain(object, 3, 15).unwrap();
    assert_eq!(read_grant(relay).unwrap().rec.rights, 3);
    assert_eq!(read_grant(relay).unwrap().mapping_rights, 1);
    assert_eq!(read_grant(writer).unwrap().mapping_rights, 3);
}

#[test]
fn bound_state_and_keyless_transfer_use_receiver_domain_not_owner_status() {
    object_table::reset_for_test();
    let object = object_table::seed_imported_rw_for_test(16);
    let old = first_active_grant(object).unwrap();
    types();
    crate::contract_table::set_test_contracts(&[
        crate::contract_table::ContractTableEntryV1 {
            contract_handle: 1,
            domain_id: 0,
            target_id: 1,
            ..Default::default()
        },
        crate::contract_table::ContractTableEntryV1 {
            contract_handle: 27,
            domain_id: 9,
            target_id: 2,
            ..Default::default()
        },
    ]);
    publish_grant_projection(old).unwrap();
    transfer_object(old, RECIPIENT_CONTRACT, &27u32.to_le_bytes()).unwrap();
    let next = lookup_by_object_id(9, object).unwrap();
    let row = read_grant(next).unwrap();
    assert_eq!(row.rec.rights, 3);
    assert_eq!(row.mapping_rights, 1);
    assert!(carries_ownership(next));
    let bound = mint_bound_state_root(object, 3, 9, BOUND_STATE_KEY_NONE).unwrap();
    assert_eq!(read_grant(bound).unwrap().mapping_rights, 1);
}

#[test]
fn kernel_namespace_is_shared_but_never_claimable_by_user_sets() {
    use crate::policy::type_authority::{kernel_type, user_mapping};
    object_table::reset_for_test();
    types();
    // New admitted system types need no Coin-role branch in the policy.
    for ty in [0x434f_0001, 0x434f_0002, 0x434f_0030] {
        assert!(kernel_type(ty));
        assert!(CreateTypeSetV1::from_types(&[ty]).is_none());
        assert_eq!(user_mapping(15, ty, 3), 1);
    }
    for ty in [0, 1, 7, 0x8a12_0001] {
        assert!(!kernel_type(ty));
    }
}
