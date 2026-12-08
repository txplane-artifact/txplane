#![cfg(feature = "stable-v1")]

use core::mem::{align_of, offset_of, size_of};
use txplane_abi::suite::stable_v1 as abi;

#[test]
fn capacity_snapshot_contract_rejects_old_versions_and_unbounded_lengths() {
    use abi::{execution_profile::*, frame_history::*, ledger::*};
    assert_eq!(
        (PROFILE_MAX_FRAME_COUNT, PROFILE_MAX_GRANT_COUNT),
        (65, 256)
    );
    assert_eq!((FRAME_HISTORY_CAPACITY, MAX_GRANTS), (65, 256));
    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|word| word.to_le_bytes()).collect()
    }
    for count in [0, 1, 16, 17, 64, 65] {
        let len = FrameHistoryV2::encoded_len(count).unwrap();
        let header = words(&[
            FRAME_HISTORY_MAGIC,
            FRAME_HISTORY_VERSION,
            count,
            count,
            0,
            len,
        ]);
        assert_eq!(FrameHistoryV2::header_count(&header), Some(count));
        for (index, value) in [
            (1, 1),
            (1, 2),
            (2, 66),
            (3, count + 1),
            (4, 1),
            (5, len + 4),
        ] {
            let mut bad = header.clone();
            bad[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
            assert!(FrameHistoryV2::header_count(&bad).is_none());
        }
        for end in 0..24 {
            assert!(FrameHistoryV2::header_count(&header[..end]).is_none());
        }
    }
    assert_eq!(FrameHistoryV2::encoded_len(66), None);
    assert_eq!(FrameHistoryV2::encoded_len(u32::MAX), None);
    for count in [0, 1, 48, 49, 65, 255, 256] {
        let len = GrantAuthoritySnapshotV4::encoded_len(count).unwrap();
        let header = words(&[GRANT_AUTHORITY_SNAPSHOT_MAGIC, 4, count, len]);
        assert_eq!(GrantAuthoritySnapshotV4::header_count(&header), Some(count));
        for (index, value) in [(1, 1), (1, 2), (1, 3), (2, 257), (2, 511), (2, 512), (2, 513), (3, len + 4)] {
            let mut bad = header.clone();
            bad[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
            assert!(GrantAuthoritySnapshotV4::header_count(&bad).is_none());
        }
        for end in 0..16 {
            assert!(GrantAuthoritySnapshotV4::header_count(&header[..end]).is_none());
        }
    }
    for count in [257, 511, 512, 513] {
        assert_eq!(GrantAuthoritySnapshotV4::encoded_len(count), None);
    }
    assert_eq!(GrantAuthoritySnapshotV4::encoded_len(u32::MAX), None);
    assert!(
        FRAME_HISTORY_PAGE_OFFSET as usize + FrameHistoryV2::BYTE_LEN
            <= GRANT_AUTHORITY_SNAPSHOT_PAGE_OFFSET as usize
    );
    assert!(
        GRANT_AUTHORITY_SNAPSHOT_PAGE_OFFSET as usize + GrantAuthoritySnapshotV4::BYTE_LEN
            <= DIRTY_SET_AUTHORITY_SNAPSHOT_PAGE_OFFSET as usize
    );
    assert!(
        DIRTY_SET_AUTHORITY_SNAPSHOT_PAGE_OFFSET as usize + DirtySetAuthoritySnapshotV5::BYTE_LEN
            <= abi::layout::KERNEL_METADATA_PAGE_SIZE as usize
    );
}

#[test]
fn root_by_value_ownership_requires_host_verified_input_and_exact_root_authority() {
    use abi::ledger::*;
    #[derive(Clone)]
    struct Context {
        grant: GrantRecordV1,
        frame: FrameAuthorityV1,
        root: Option<RootOwnershipAuthority>,
    }
    impl EffectAuthorityContextV1 for Context {
        fn grant(&self, id: u32) -> Option<GrantRecordV1> {
            (id == 2).then_some(self.grant)
        }
        fn frame(&self, id: u32) -> Option<FrameAuthorityV1> {
            (id == 0).then_some(self.frame)
        }
        fn dirty_set(&self, _: u32) -> Option<DirtySetAuthorityV1> {
            None
        }
    }
    impl EffectAuthorityContextV4 for Context {
        fn contract_domain(&self, id: u32) -> Option<u32> {
            (id == 0).then_some(9)
        }
        fn root_ownership(&self, id: u32) -> Option<RootOwnershipAuthority> {
            if id == 1 { self.root } else { None }
        }
    }
    let context = Context {
        grant: GrantRecordV1 {
            parent_grant_id: GRANT_ID_NONE,
            object_id: 1,
            subject_kind: GRANT_SUBJECT_DOMAIN,
            subject_id: 9,
            range_offset: 0,
            range_length: 16,
            rights: GRANT_READ | GRANT_WRITE,
            status: GRANT_STATUS_ACTIVE,
        },
        frame: FrameAuthorityV1 {
            contract_handle: 0,
            domain_id: 9,
            valid: true,
        },
        root: Some(RootOwnershipAuthority {
            contract_handle: 0,
            bound_state_key: 7,
            rights: GRANT_READ | GRANT_WRITE,
            logical_length: 16,
        }),
    };
    let owner = OwnershipMaterialV1 {
        source_grant_id: 2,
        source_frame_id: 0,
        bound_state_key: 7,
        recipient_form: RECIPIENT_CONTRACT,
        recipient_offset: 0,
        recipient_length: 4,
    };
    let validate = |context: &Context, owner, recipient: u32| {
        let object = ObjectMaterialV1 {
            object_id: 1,
            operation: LEDGER_UPDATE,
            object_type_id: 1,
            materialization_ref: 1,
            logical_length: 16,
            write_epoch_first: 0,
            write_epoch_count: 0,
            ownership_ref: 1,
            lifecycle_grant_id: INVALID_GRANT_ID,
            lifecycle_frame_id: INVALID_FRAME_ID,
        };
        let mut bytes = [0; 256];
        let n = encode_effect_stage_with_ownership_into(
            &mut bytes,
            &[object],
            &[],
            &[owner],
            &[&recipient.to_le_bytes()],
            &[],
            RootResultMaterialV1::default(),
            &[],
        )
        .unwrap();
        let request = validate_effect_stage_request(&bytes[..n as usize]).unwrap();
        validate_effect_stage_context(&request, context)
    };
    assert_eq!(validate(&context, owner, 0), Ok(()));
    let mutations: &[fn(&mut Context)] = &[
        |c| c.root = None, // borrowed/domain-bound inputs are not root acquisitions
        |c| c.grant.parent_grant_id = 1,
        |c| c.grant.object_id = 2,
        |c| c.grant.subject_kind = GRANT_SUBJECT_FRAME,
        |c| c.grant.subject_id = 10,
        |c| c.grant.range_offset = 1,
        |c| c.grant.range_length = 15,
        |c| c.grant.rights = GRANT_READ,
        |c| c.grant.status = GRANT_STATUS_SUSPENDED,
        |c| c.grant.status = GRANT_STATUS_REVOKED,
        |c| c.frame.valid = false,
        |c| c.frame.contract_handle = 1,
        |c| c.frame.domain_id = 10,
        |c| c.root.as_mut().unwrap().rights = 0,
    ];
    for (i, mutate) in mutations.iter().enumerate() {
        let mut bad = context.clone();
        mutate(&mut bad);
        assert!(
            validate(&bad, owner, 0).is_err(),
            "accepted root mutation {i}"
        );
    }
    assert!(validate(&context, owner, 1).is_err());
    assert!(
        validate(
            &context,
            OwnershipMaterialV1 {
                bound_state_key: 8,
                ..owner
            },
            0
        )
        .is_err()
    );
    assert!(
        validate(
            &context,
            OwnershipMaterialV1 {
                source_frame_id: 1,
                ..owner
            },
            0
        )
        .is_err()
    );
    let mut consumed = context;
    consumed.root = None;
    consumed.grant.status = GRANT_STATUS_CONSUMED;
    assert_eq!(validate(&consumed, owner, 1), Ok(()));
}

#[test]
fn stable_identity_is_not_an_old_suite_or_a_publication_claim() {
    assert_eq!(abi::SUITE_ID, 7);
    assert_eq!(abi::DESCRIPTOR.suite_id, 7);
    assert_eq!(abi::RELEASE_NAME, "TxPlane Stable ABI V1");
    assert!(abi::DEVELOPMENT);
    assert!(!abi::REVIEWED && !abi::FROZEN && !abi::E2E_READY);
    for id in [0, 1, 2, 3, 4, 5, 6, 8, u32::MAX] {
        assert!(!abi::accepts_suite(id));
    }
    assert!(abi::accepts_suite(7));
}

#[test]
fn stable_profile_keeps_the_two_digest_wire_format() {
    use abi::execution_profile::*;
    assert_eq!(size_of::<ExecutionProfileV5>(), 300);
    assert_eq!(align_of::<ExecutionProfileV5>(), 4);
    assert_eq!(offset_of!(ExecutionProfileV5, profile_seal_digest), 268);
    assert_eq!(EXECUTION_PROFILE_VERSION, 5);
    assert_eq!(EXECUTION_PROFILE_MAGIC.to_le_bytes(), *b"TFP5");
    assert_eq!(abi::DESCRIPTOR.execution_profile, 10);
}

#[test]
fn g5_master_layout_supports_64_calls_plus_root_without_overlap() {
    use abi::frame_history::*;
    use abi::ledger::*;
    use abi::resource_ledger::*;
    assert_eq!(FRAME_HISTORY_CAPACITY, 65);
    assert_eq!(MAX_FRAMES, 65);
    assert_eq!(FRAME_HISTORY_VERSION, 3);
    assert_eq!(GRANT_AUTHORITY_SNAPSHOT_VERSION, 4);
    assert_eq!(DIRTY_SET_AUTHORITY_SNAPSHOT_VERSION, 5);
    assert_eq!(FrameHistoryV2::BYTE_LEN, 1192);
    assert_eq!(core::mem::offset_of!(FrameHistoryV2, slot_frame), 24);
    assert!(
        FRAME_HISTORY_PAGE_OFFSET as usize + FrameHistoryV2::BYTE_LEN
            <= GRANT_AUTHORITY_SNAPSHOT_PAGE_OFFSET as usize
    );
    assert_eq!(GRANT_AUTHORITY_SNAPSHOT_PAGE_OFFSET, 0x1000);
    assert!(
        GRANT_AUTHORITY_SNAPSHOT_PAGE_OFFSET as usize + GrantAuthoritySnapshotV4::BYTE_LEN
            <= DIRTY_SET_AUTHORITY_SNAPSHOT_PAGE_OFFSET as usize
    );
    assert_eq!(DIRTY_SET_AUTHORITY_SNAPSHOT_PAGE_OFFSET, 0x6000);
    assert!(
        DIRTY_SET_AUTHORITY_SNAPSHOT_PAGE_OFFSET as usize + DirtySetAuthoritySnapshotV5::BYTE_LEN
            <= abi::layout::gate::KERNEL_METADATA_PAGE_SIZE as usize
    );
    let mut ledger = ResourceLedgerV1::empty();
    assert_eq!(RESOURCE_LEDGER_VERSION, 4);
    assert_eq!(ledger.version, 4);
    assert!(ledger.is_valid());
    for version in [1, 2, 3, 5] {
        assert!(!ResourceLedgerV1 { version, ..ledger }.is_valid());
    }
    ledger.frames_allocated = 64;
    assert!(check_call_limits(&ledger, 0, 0, true).is_ok());
    ledger.frames_allocated = 65;
    assert!(check_call_limits(&ledger, 0, 0, true).is_err());
}

#[test]
fn stable_ledger_preserves_t10_capacity_and_layout() {
    use abi::ledger::*;
    assert_eq!(MAX_IMPORTED_OBJECTS, 64);
    assert_eq!(DIRTY_SET_AUTHORITY_SNAPSHOT_CAPACITY, 256);
    assert_eq!(size_of::<DirtySetAuthoritySnapshotV5>(), 4112);
    let snapshot = DirtySetAuthoritySnapshotV5::empty();
    let bytes = snapshot.to_le_bytes();
    assert_eq!(&bytes[4..8], &5u32.to_le_bytes());
    assert_eq!(
        DirtySetAuthoritySnapshotV5::from_le_bytes(&bytes[..16]),
        Some(snapshot)
    );
    assert_eq!(CONTRACT_IMPORT_V1_SIZE, 40);
}

#[test]
fn stable_security_uses_typed_rows_without_renumbering_helper_v2() {
    use abi::hook::*;
    assert_eq!(size_of::<CallEnterPayloadV2>(), 64);
    assert_eq!(offset_of!(CallEnterPayloadV2, proposed_grant_stride), 60);
    assert_eq!(size_of::<ProposedGrantViewV2>(), 36);
    assert_eq!(offset_of!(ProposedGrantViewV2, object_type_id), 32);
    assert!(abi::accepts_security_module(3, 2));
    for (module, helper) in [(2, 2), (1, 2), (3, 1), (3, 3), (0, 0)] {
        assert!(!abi::accepts_security_module(module, helper));
    }
    let row = ProposedGrantViewV2 {
        grant: ProposedGrantViewV1::default(),
        object_type_id: 0x0102_0304,
    };
    let mut bytes = row.to_le_bytes();
    assert_eq!(&bytes[32..], &[4, 3, 2, 1]);
    assert_eq!(ProposedGrantViewV2::from_le_bytes(&bytes), Some(row));
    bytes[32..].fill(0);
    assert!(ProposedGrantViewV2::from_le_bytes(&bytes).is_none());
    assert!(ProposedGrantViewV2::from_le_bytes(&bytes[..32]).is_none());
}

#[test]
fn stable_selected_families_share_one_type_identity() {
    fn effect_record(value: abi::effect::ObjectMaterialV1) -> abi::ledger::ObjectMaterialV1 {
        value
    }
    let _ = effect_record;
    assert_eq!(abi::DESCRIPTOR.memory, 6);
    assert_eq!(abi::DESCRIPTOR.entry_abi, 5);
    assert_eq!(abi::DESCRIPTOR.policy_hook, 0);
}

#[test]
fn stable_module_requirements_bind_the_exact_composition() {
    let requirement = abi::MODULE_REQUIREMENT;
    assert!(abi::accepts_module_requirement(requirement, true));
    assert_eq!(requirement.txplane_abi, (1 << 16) | 7);
    assert_eq!(requirement.hook_abi, (1 << 16) | 8);
    for old_suite in 1..=6 {
        assert!(!abi::accepts_module_requirement(
            abi::artifact::ModuleAbiRequirementV1 {
                txplane_abi: (1 << 16) | old_suite,
                ..requirement
            },
            false
        ));
    }
    let no_hook = abi::artifact::ModuleAbiRequirementV1 {
        hook_abi: 0,
        ..requirement
    };
    assert!(abi::accepts_module_requirement(no_hook, false));
    assert!(!abi::accepts_module_requirement(no_hook, true));
    for old_hook in 1..u32::from(abi::HOOK_VERSION) {
        assert!(!abi::accepts_module_requirement(
            abi::artifact::ModuleAbiRequirementV1 {
                hook_abi: (1 << 16) | old_hook,
                ..requirement
            },
            true
        ));
    }
    // Generic release-minor compatibility is deliberately broader than the
    // selected Suite's exact admission. It must not admit an old effect parser.
    let old_effect_parser = abi::artifact::ModuleAbiRequirementV1 {
        hook_abi: (1 << 16) | 6,
        ..requirement
    };
    assert!(old_effect_parser.is_compatible_with(requirement));
    assert!(!abi::accepts_module_requirement(old_effect_parser, true));
    // Borrowed SECURITY ABI4 explicitly selects Hook9; it is not a
    // general relaxation of the default Hook8 composition.
    let borrowed_security = abi::artifact::ModuleAbiRequirementV1 {
        hook_abi: (1 << 16) | 9,
        ..requirement
    };
    assert!(abi::accepts_module_requirement(borrowed_security, true));
    assert!(!abi::accepts_module_requirement(borrowed_security, false));
    for unsupported_hook in [(1 << 16) | 10, (2 << 16) | 9, u32::MAX] {
        for security in [false, true] {
            assert!(!abi::accepts_module_requirement(
                abi::artifact::ModuleAbiRequirementV1 {
                    hook_abi: unsupported_hook,
                    ..requirement
                },
                security
            ));
        }
    }
}

#[test]
fn stable_manifest_matches_the_complete_composition() {
    let mut manifest = std::collections::BTreeMap::new();
    for line in include_str!("../releases/stable-v1/wire-manifest.txt").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').expect("manifest key=value");
        assert!(manifest.insert(key, value).is_none(), "duplicate key {key}");
    }
    for (family, selected) in [
        ("abi_image", abi::DESCRIPTOR.abi_image),
        ("artifact", abi::DESCRIPTOR.artifact),
        ("buffer", abi::DESCRIPTOR.buffer),
        ("call_id", abi::DESCRIPTOR.call_id),
        ("core", abi::DESCRIPTOR.core),
        ("compute", abi::DESCRIPTOR.compute),
        ("context", abi::DESCRIPTOR.context),
        ("contract_table", abi::DESCRIPTOR.contract_table),
        ("domain", abi::DESCRIPTOR.domain),
        ("domain_table", abi::DESCRIPTOR.domain_table),
        ("domain_image", abi::DESCRIPTOR.domain_image),
        ("effect", abi::DESCRIPTOR.effect),
        ("entry", abi::DESCRIPTOR.entry),
        ("entry_abi", abi::DESCRIPTOR.entry_abi),
        ("envelope", abi::DESCRIPTOR.envelope),
        ("execution_profile", abi::DESCRIPTOR.execution_profile),
        ("frame_history", abi::DESCRIPTOR.frame_history),
        ("hcall", abi::DESCRIPTOR.hcall),
        ("hrac", abi::DESCRIPTOR.hrac),
        ("hook", abi::DESCRIPTOR.hook),
        ("kcall", abi::DESCRIPTOR.kcall),
        ("kernel_config", abi::DESCRIPTOR.kernel_config),
        ("kernel_module", abi::DESCRIPTOR.kernel_module),
        ("layout", abi::DESCRIPTOR.layout),
        ("ledger", abi::DESCRIPTOR.ledger),
        ("memory", abi::DESCRIPTOR.memory),
        ("policy_hook", abi::DESCRIPTOR.policy_hook),
        ("pool", abi::DESCRIPTOR.pool),
        ("resource_ledger", abi::DESCRIPTOR.resource_ledger),
        ("saved_context", abi::DESCRIPTOR.saved_context),
        ("service_cap", abi::DESCRIPTOR.service_cap),
        ("settle", abi::DESCRIPTOR.settle),
        ("slot", abi::DESCRIPTOR.slot),
        ("slot_user_views", abi::DESCRIPTOR.slot_user_views),
        ("status", abi::DESCRIPTOR.status),
        ("term", abi::DESCRIPTOR.term),
        ("trap", abi::DESCRIPTOR.trap),
        ("trust_group", abi::DESCRIPTOR.trust_group),
        ("view", abi::DESCRIPTOR.view),
    ] {
        assert_eq!(
            manifest[format!("{family}.family").as_str()],
            selected.to_string()
        );
    }
    assert_eq!(manifest["suite.id"], abi::SUITE_ID.to_string());
    assert_eq!(manifest["suite.name"], abi::RELEASE_NAME);
    for (key, tag) in [
        (
            "entry_abi.compact_tag",
            abi::entry_abi::ENTRY_ABI_COMPACT_TAG,
        ),
        (
            "entry_abi.access_plan_compact_tag",
            abi::entry_abi::ENTRY_PLAN_COMPACT_TAG,
        ),
    ] {
        assert_eq!(manifest[key].as_bytes(), tag.to_le_bytes());
    }
    for (key, size) in [
        (
            "entry_abi.record_size",
            abi::entry_abi::EntryAbiRecordV1::BYTE_LEN as usize,
        ),
        (
            "entry_abi.access_plan_size",
            abi::entry_abi::EntryAbiAccessPlanV1::BYTE_LEN as usize,
        ),
        (
            "entry_abi.compact_header_size",
            abi::entry_abi::COMPACT_ABI_HEADER_BYTES,
        ),
        (
            "entry_abi.access_plan_compact_header_size",
            abi::entry_abi::COMPACT_PLAN_HEADER_BYTES,
        ),
        (
            "entry_abi.access_plan_compact_slot_size",
            abi::entry_abi::COMPACT_PLAN_SLOT_BYTES,
        ),
    ] {
        assert_eq!(manifest[key], size.to_string());
    }
    assert_eq!(
        manifest["execution_profile.header_size"],
        abi::execution_profile::ExecutionProfileV5::BYTE_LEN.to_string()
    );
    assert_eq!(
        manifest["ledger.contract_import_size"],
        abi::ledger::CONTRACT_IMPORT_V1_SIZE.to_string()
    );
    assert_eq!(
        manifest["proposed_grant.size"],
        size_of::<abi::hook::ProposedGrantViewV2>().to_string()
    );
    assert_eq!(
        manifest["call_enter.payload_size"],
        size_of::<abi::hook::CallEnterPayloadV2>().to_string()
    );
}
