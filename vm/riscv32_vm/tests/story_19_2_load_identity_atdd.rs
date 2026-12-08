//! Acceptance coverage for Story 19.2 stable identity and reset recipes.

use riscv32_vm::core::domain_load::{
    DomainLoadRegistrationV1, DomainLoadRegistry, MemberPageClass, PageResetBaseV1,
    PageResetRecipeV1, RelocationPatchV1, RuntimePatchV1, VerifiedArtifactProjectionV1,
    VerifiedTemplatePageV1,
};
use txplane_abi::suite::stable_v1::domain_image::DomainLayoutV1;
use txplane_abi::suite::stable_v1::trust_group::{
    LinkBindingV1, MemberGroupExportV1, MemberRuntimeV1,
};
use txplane_abi::support::domain_load_key::{
    CanonicalAddressProfileV1, CanonicalDomainLoadMemberV1, CanonicalDomainLoadPlanV1,
    canonical_plan_bytes_v1, domain_load_key_v1,
};

const PAGE_SIZE: usize = 4096;

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = core::str::from_utf8(pair).expect("ASCII golden hex");
            u8::from_str_radix(text, 16).expect("valid golden hex")
        })
        .collect()
}

fn member0() -> CanonicalDomainLoadMemberV1 {
    CanonicalDomainLoadMemberV1 {
        member_index: 0,
        package_id: 0x1112_1314_1516_1718,
        unit_index: 0x2122_2324,
        contract_artifact_id: 0x3132_3334_3536_3738,
        code_artifact_id: 0x4142_4344_4546_4748,
        domain_image_hash: core::array::from_fn(|index| 0xa0 + index as u8),
        layout: DomainLayoutV1 {
            version: 2,
            code_size: 0x1000,
            rodata_size: 0x2000,
            data_size: 0x3000,
            heap_size: 0x5000,
            stack_size: 0x5000,
        },
        runtime_data_offset: 0x3080,
        group_import_count: 1,
        group_exports: vec![MemberGroupExportV1 {
            group_export_id: 0x51,
            group_entry_offset: 0x120,
        }],
        member_base_offset: 0x1_0000,
        initial_sp_offset: 0x1_fff0,
    }
}

fn member1() -> CanonicalDomainLoadMemberV1 {
    CanonicalDomainLoadMemberV1 {
        member_index: 1,
        package_id: 0x6162_6364_6566_6768,
        unit_index: 0x7172_7374,
        contract_artifact_id: 0x8182_8384_8586_8788,
        code_artifact_id: 0x9192_9394_9596_9798,
        domain_image_hash: core::array::from_fn(|index| 0xc0 + index as u8),
        layout: DomainLayoutV1 {
            version: 2,
            code_size: 0x2000,
            rodata_size: 0x1000,
            data_size: 0x2000,
            heap_size: 0x5000,
            stack_size: 0x4000,
        },
        runtime_data_offset: 0x3080,
        group_import_count: 1,
        group_exports: vec![MemberGroupExportV1 {
            group_export_id: 0x61,
            group_entry_offset: 0x220,
        }],
        member_base_offset: 0x2_0000,
        initial_sp_offset: 0x2_fff0,
    }
}

fn plan(multiple_members: bool) -> CanonicalDomainLoadPlanV1 {
    let mut members = vec![member0()];
    let mut load_member_set = vec![0];
    let mut link_bindings = vec![LinkBindingV1 {
        caller_member_index: 0,
        import_id: 0,
        callee_member_index: 0,
        group_export_id: 0x51,
    }];
    let mut domain_span = 0x2_0000;
    if multiple_members {
        members.push(member1());
        load_member_set.push(1);
        link_bindings = vec![
            LinkBindingV1 {
                caller_member_index: 0,
                import_id: 0,
                callee_member_index: 1,
                group_export_id: 0x61,
            },
            LinkBindingV1 {
                caller_member_index: 1,
                import_id: 0,
                callee_member_index: 0,
                group_export_id: 0x51,
            },
        ];
        domain_span = 0x3_0000;
    }
    let mut plan = CanonicalDomainLoadPlanV1 {
        suite_id: 4,
        address_profile: CanonicalAddressProfileV1 {
            version: 1,
            user_arena_base: 0x1000_0000,
            slot_span: 0x0100_0000,
            object_arena_base: 0x2000_0000,
            kernel_base: 0xc000_0000,
        },
        domain_image_abi_version: 1,
        memory_abi_version: 4,
        trust_group_abi_version: 4,
        domain_binding_id: 0x0102_0304_0506_0708,
        members,
        load_member_set,
        link_bindings,
        link_span: 0x1000,
        domain_span,
    };
    canonicalize_layout(&mut plan);
    plan
}

fn canonicalize_layout(plan: &mut CanonicalDomainLoadPlanV1) {
    let import_counts = plan
        .members
        .iter()
        .map(|member| member.group_import_count)
        .collect::<Vec<_>>();
    let layouts = plan
        .members
        .iter()
        .map(|member| member.layout)
        .collect::<Vec<_>>();
    for member in &mut plan.members {
        let placement = txplane_abi::suite::stable_v1::trust_group::member_placement(
            &import_counts,
            &layouts,
            plan.address_profile.slot_span,
            member.member_index,
        )
        .unwrap();
        member.member_base_offset = placement.member_base_offset;
        member.initial_sp_offset = placement.initial_sp_offset;
    }
    plan.link_span = txplane_abi::suite::stable_v1::trust_group::link_span(&import_counts).unwrap();
    plan.domain_span = txplane_abi::suite::stable_v1::trust_group::domain_end_offset(
        &import_counts,
        &layouts,
        plan.address_profile.slot_span,
    )
    .unwrap();
}

#[test]
fn p0_single_member_dldk_v1_bytes_and_digest_match_golden() {
    let plan = plan(false);
    let expected_bytes = decode_hex(concat!(
        "444c444b01000400000001000000000000100000000100000020000000c00100",
        "0400040008070605040302010100000000000000181716151413121124232221",
        "38373635343332314847464544434241a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf02000000001000000020000000300000",
        "0050000000500000803000000100000001000000510000002001000000100000",
        "0020010001000000000000000100000000000000000000000000000051000000",
        "0010000000200100"
    ));
    let expected_key: [u8; 32] =
        decode_hex("236dc75d170aab53628c3a1a197c08eb5f993cea747cfedca30bef7cad40b2a9")
            .try_into()
            .unwrap();

    assert_eq!(canonical_plan_bytes_v1(&plan).unwrap(), expected_bytes);
    assert_eq!(domain_load_key_v1(&plan).unwrap().to_bytes(), expected_key);
}

#[test]
fn p0_multi_member_dldk_v1_bytes_and_digest_match_golden() {
    let plan = plan(true);
    let expected_bytes = decode_hex(concat!(
        "444c444b01000400000001000000000000100000000100000020000000c00100",
        "0400040008070605040302010200000000000000181716151413121124232221",
        "38373635343332314847464544434241a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf02000000001000000020000000300000",
        "0050000000500000803000000100000001000000510000002001000000100000",
        "0020010001000000686766656463626174737271888786858483828198979695",
        "94939291c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadb",
        "dcdddedf02000000002000000010000000200000005000000040000080300000",
        "0100000001000000610000002002000000200100001002000200000000000000",
        "0100000002000000000000000000000001000000610000000100000000000000",
        "00000000510000000010000000100200"
    ));
    let expected_key: [u8; 32] =
        decode_hex("f96eb1242a118d00e2751cf4b0f6fbda9ee722d5d921a66d98e9c40507c86e3e")
            .try_into()
            .unwrap();

    assert_eq!(canonical_plan_bytes_v1(&plan).unwrap(), expected_bytes);
    assert_eq!(domain_load_key_v1(&plan).unwrap().to_bytes(), expected_key);
}

#[test]
fn p0_each_stable_interpretation_field_mutation_changes_the_key() {
    let base = plan(true);
    let expected = domain_load_key_v1(&base).unwrap();
    let mut mutations = Vec::new();

    let mut changed = base.clone();
    changed.members[0].domain_image_hash[0] ^= 1;
    mutations.push(("artifact digest", changed));
    let mut changed = base.clone();
    changed.members[0].layout.heap_size += 0x1000;
    canonicalize_layout(&mut changed);
    mutations.push(("layout", changed));
    let mut changed = base.clone();
    changed.link_bindings[0].callee_member_index = 0;
    changed.link_bindings[0].group_export_id = 0x51;
    mutations.push(("binding", changed));
    let mut changed = base.clone();
    changed.memory_abi_version += 1;
    mutations.push(("ABI interpretation", changed));
    let mut changed = base.clone();
    changed.address_profile.user_arena_base += 0x1000;
    mutations.push(("address profile", changed));

    for (name, changed) in mutations {
        assert_ne!(domain_load_key_v1(&changed).unwrap(), expected, "{name}");
    }
}

#[test]
fn p0_valid_allowed_member_set_change_changes_the_key() {
    let mut subset = plan(true);
    for member in &mut subset.members {
        member.group_import_count = 0;
    }
    subset.link_bindings.clear();
    subset.load_member_set = vec![0];
    canonicalize_layout(&mut subset);
    let subset_key = domain_load_key_v1(&subset).unwrap();

    let mut complete = subset.clone();
    complete.load_member_set.push(1);
    let complete_key = domain_load_key_v1(&complete).unwrap();

    assert_ne!(subset_key, complete_key);
}

#[test]
fn p0_noncanonical_member_export_load_set_and_binding_orders_are_rejected() {
    let mut bad_members = plan(true);
    bad_members.members.swap(0, 1);
    assert!(canonical_plan_bytes_v1(&bad_members).is_err());

    let mut bad_exports = plan(true);
    bad_exports.members[0]
        .group_exports
        .push(MemberGroupExportV1 {
            group_export_id: 0x50,
            group_entry_offset: 0x124,
        });
    assert!(canonical_plan_bytes_v1(&bad_exports).is_err());

    let mut duplicate_exports = plan(true);
    let duplicate_export = duplicate_exports.members[0].group_exports[0];
    duplicate_exports.members[0]
        .group_exports
        .push(duplicate_export);
    assert!(canonical_plan_bytes_v1(&duplicate_exports).is_err());

    let mut bad_load_set = plan(true);
    bad_load_set.load_member_set.swap(0, 1);
    assert!(canonical_plan_bytes_v1(&bad_load_set).is_err());

    let mut duplicate_load_set = plan(true);
    duplicate_load_set.load_member_set = vec![0, 0];
    assert!(canonical_plan_bytes_v1(&duplicate_load_set).is_err());

    let mut bad_bindings = plan(true);
    bad_bindings.link_bindings.swap(0, 1);
    assert!(canonical_plan_bytes_v1(&bad_bindings).is_err());

    let mut missing_export = plan(true);
    missing_export.link_bindings[0].group_export_id = 0xffff;
    assert!(canonical_plan_bytes_v1(&missing_export).is_err());
}

fn artifact_projections(plan: &CanonicalDomainLoadPlanV1) -> Vec<VerifiedArtifactProjectionV1> {
    plan.load_member_set
        .iter()
        .map(|&member_index| {
            let member = &plan.members[member_index as usize];
            VerifiedArtifactProjectionV1 {
                member_index: member.member_index,
                package_id: member.package_id,
                unit_index: member.unit_index,
                contract_artifact_id: member.contract_artifact_id,
                code_artifact_id: member.code_artifact_id,
                image_hash: member.domain_image_hash,
                layout: member.layout,
                data_template_len: 64,
                relocations: Vec::new(),
            }
        })
        .collect()
}

fn registration(
    handle: u32,
    plan: CanonicalDomainLoadPlanV1,
    claimed_key: [u8; 32],
) -> DomainLoadRegistrationV1 {
    DomainLoadRegistrationV1 {
        domain_id: 77,
        domain_load_handle: handle,
        claimed_key,
        artifacts: artifact_projections(&plan),
        canonical_plan: plan,
    }
}

#[test]
fn p0_registry_recomputes_key_and_rejects_forgery_without_publishing() {
    let plan = plan(true);
    let correct_key = domain_load_key_v1(&plan).unwrap().to_bytes();
    let mut forged_key = correct_key;
    forged_key[0] ^= 0x80;
    let mut registry = DomainLoadRegistry::new();

    assert!(
        registry
            .register(registration(7, plan, forged_key))
            .is_err()
    );
    assert_eq!(registry.len(), 0);
    assert!(registry.resolve(7).is_none());
}

#[test]
fn p0_registry_uses_handles_only_as_transaction_local_indexes() {
    let semantic_plan = plan(true);
    let key = domain_load_key_v1(&semantic_plan).unwrap().to_bytes();
    let mut tx_a = DomainLoadRegistry::new();
    let mut tx_b = DomainLoadRegistry::new();

    let registered_a = tx_a
        .register(registration(7, semantic_plan.clone(), key))
        .unwrap();
    let registered_b = tx_b
        .register(registration(91, semantic_plan.clone(), key))
        .unwrap();
    assert_eq!(
        registered_a.key(),
        registered_b.key(),
        "different handles, same key"
    );

    let mut changed_plan = semantic_plan;
    changed_plan.members[0].domain_image_hash[0] ^= 1;
    let changed_key = domain_load_key_v1(&changed_plan).unwrap().to_bytes();
    let mut another_tx = DomainLoadRegistry::new();
    let changed = another_tx
        .register(registration(7, changed_plan, changed_key))
        .unwrap();
    assert_ne!(
        registered_a.key(),
        changed.key(),
        "same handle, different key"
    );

    let before = tx_a.len();
    assert!(tx_a.register(registration(7, plan(true), key)).is_err());
    assert_eq!(tx_a.len(), before, "duplicate handle must fail atomically");
}

#[test]
fn p0_registry_rejects_artifact_mismatch_atomically() {
    let plan = plan(true);
    let key = domain_load_key_v1(&plan).unwrap().to_bytes();
    let mut forged = registration(7, plan, key);
    forged.artifacts[1].image_hash[0] ^= 1;
    let mut registry = DomainLoadRegistry::new();

    assert!(registry.register(forged).is_err());
    assert!(registry.is_empty());
    assert!(registry.resolve(7).is_none());
}

#[test]
fn p0_entry_cursor_is_validated_per_activation_and_not_stored_in_the_key() {
    let plan = plan(true);
    let key = domain_load_key_v1(&plan).unwrap().to_bytes();
    let mut registry = DomainLoadRegistry::new();
    let registered = registry.register(registration(7, plan, key)).unwrap();

    assert_eq!(registered.validate_entry_member(0).unwrap().0, 0);
    assert_eq!(registered.validate_entry_member(1).unwrap().0, 1);
    assert!(registered.validate_entry_member(2).is_err());
    assert_eq!(registered.key().to_bytes(), key);
}

#[test]
fn p0_directory_explicitly_catalogs_all_private_page_classes() {
    let plan = plan(true);
    let key = domain_load_key_v1(&plan).unwrap().to_bytes();
    let mut registry = DomainLoadRegistry::new();
    let registered = registry.register(registration(7, plan, key)).unwrap();

    for member in &registered.directory().members {
        for class in [
            MemberPageClass::Data,
            MemberPageClass::Heap,
            MemberPageClass::Stack,
        ] {
            let pages = member.pages.iter().filter(|page| page.class == class);
            assert!(pages.clone().next().is_some(), "missing {class:?}");
            assert!(pages.into_iter().all(|page| page.reset.is_some()));
        }
        let runtime_page = member
            .pages
            .iter()
            .find(|page| {
                let end = page.member_page_offset + PAGE_SIZE as u32;
                member.runtime_data_offset >= page.member_page_offset
                    && member.runtime_data_offset < end
            })
            .unwrap();
        assert!(runtime_page.class.is_slot_private());
        let recipe = runtime_page.reset.as_ref().unwrap();
        let runtime_offset = member.runtime_data_offset - runtime_page.member_page_offset;
        let link_offset = txplane_abi::suite::stable_v1::trust_group::GROUP_LINK_TABLE_OFFSET;
        assert_eq!(
            recipe.runtime_patches.as_slice(),
            &[
                RuntimePatchV1::SlotRelativeWord {
                    offset: runtime_offset,
                    member_base_offset: member.member_base_offset,
                    value_offset: link_offset,
                },
                RuntimePatchV1::ConstantWord {
                    offset: runtime_offset + 4,
                    value: member.first_link,
                },
                RuntimePatchV1::SlotRelativeWord {
                    offset: runtime_offset + 8,
                    member_base_offset: member.member_base_offset,
                    value_offset: member.initial_sp_offset,
                },
            ],
        );
        for slot_base in [0x1000_0000u32, 0x1200_0000] {
            let mut expected = [0u8; PAGE_SIZE];
            let mut restored = [0xa5; PAGE_SIZE];
            let initialized = match &recipe.base {
                PageResetBaseV1::TemplatePage { initialized_len, .. } => {
                    vec![0x6d; *initialized_len as usize]
                }
                PageResetBaseV1::ZeroPage => Vec::new(),
            };
            let template = match &recipe.base {
                PageResetBaseV1::TemplatePage {
                    artifact_digest,
                    artifact_page_index,
                    ..
                } => Some(VerifiedTemplatePageV1 {
                    artifact_digest: *artifact_digest,
                    artifact_page_index: *artifact_page_index,
                    initialized: &initialized,
                }),
                PageResetBaseV1::ZeroPage => None,
            };
            expected[..initialized.len()].copy_from_slice(&initialized);
            recipe
                .apply_to_page(
                    &mut restored,
                    slot_base + member.member_base_offset,
                    template,
                )
                .unwrap();
            let runtime = MemberRuntimeV1 {
                group_link_base: slot_base + link_offset,
                first_link: member.first_link,
                saved_sp: slot_base + member.initial_sp_offset,
            };
            let start = runtime_offset as usize;
            let end = start + MemberRuntimeV1::BYTE_LEN;
            let runtime_bytes = runtime.to_le_bytes();
            assert_eq!(&restored[start..end], runtime_bytes.as_slice());
            expected[start..end].copy_from_slice(&runtime_bytes);
            assert_eq!(
                restored, expected,
                "runtime reset must not overwrite other bytes",
            );
        }
        assert!(
            member
                .pages
                .iter()
                .any(|page| page.class == MemberPageClass::Bss)
        );
    }
}

#[test]
fn p0_directory_contains_exactly_the_frozen_allowed_member_set() {
    let mut plan = plan(true);
    for member in &mut plan.members {
        member.group_import_count = 0;
    }
    plan.link_bindings.clear();
    plan.load_member_set = vec![1];
    canonicalize_layout(&mut plan);
    let key = domain_load_key_v1(&plan).unwrap().to_bytes();
    let mut registry = DomainLoadRegistry::new();

    let registered = registry.register(registration(7, plan, key)).unwrap();

    assert_eq!(registered.directory().members.len(), 1);
    assert_eq!(registered.directory().members[0].member_index.0, 1);
    assert!(registered.validate_entry_member(0).is_err());
    assert_eq!(registered.validate_entry_member(1).unwrap().0, 1);
}

#[test]
fn p0_registry_rejects_invalid_span_runtime_and_relocation_atomically() {
    let plan = plan(true);
    let key = domain_load_key_v1(&plan).unwrap().to_bytes();
    let mut registry = DomainLoadRegistry::new();

    let mut bad_span = plan.clone();
    bad_span.domain_span += PAGE_SIZE as u32;
    assert!(registry.register(registration(7, bad_span, key)).is_err());
    assert!(registry.is_empty());

    let mut bad_runtime = plan.clone();
    bad_runtime.members[0].runtime_data_offset =
        bad_runtime.members[0].layout.slot_footprint() - 12;
    assert!(
        registry
            .register(registration(7, bad_runtime, key))
            .is_err()
    );
    assert!(registry.is_empty());

    let mut bad_relocation = registration(7, plan, key);
    bad_relocation.artifacts[0].relocations = vec![RelocationPatchV1::Base32 {
        offset: 2,
        addend: 0,
    }];
    assert!(registry.register(bad_relocation).is_err());
    assert!(registry.is_empty());
}

fn mixed_page_recipe() -> PageResetRecipeV1 {
    PageResetRecipeV1 {
        base: PageResetBaseV1::TemplatePage {
            artifact_digest: [0x5a; 32],
            artifact_page_index: 3,
            initialized_len: 64,
        },
        relocations: vec![RelocationPatchV1::Base32 {
            offset: 16,
            addend: 0x1234,
        }],
        runtime_patches: vec![RuntimePatchV1::MemberRuntime {
            offset: 32,
            value: MemberRuntimeV1 {
                group_link_base: 0x7000_0000,
                first_link: 3,
                saved_sp: 0x1002_fff0,
            },
        }],
    }
}

#[test]
fn p0_mixed_page_recipe_applies_template_zero_tail_relocation_then_runtime() {
    let recipe = mixed_page_recipe();
    let mut page = [0xee; PAGE_SIZE];
    let initialized = [0xa5; 64];
    recipe
        .apply_to_page(
            &mut page,
            0x1002_0000,
            Some(VerifiedTemplatePageV1 {
                artifact_digest: [0x5a; 32],
                artifact_page_index: 3,
                initialized: &initialized,
            }),
        )
        .unwrap();

    let mut expected = [0; PAGE_SIZE];
    expected[..64].fill(0xa5);
    expected[16..20].copy_from_slice(&0x1002_1234u32.to_le_bytes());
    expected[32..44].copy_from_slice(
        &MemberRuntimeV1 {
            group_link_base: 0x7000_0000,
            first_link: 3,
            saved_sp: 0x1002_fff0,
        }
        .to_le_bytes(),
    );
    assert_eq!(page, expected, "the complete 4 KiB page is the oracle");
}

#[test]
fn p0_template_recipe_rejects_wrong_artifact_or_page_without_modifying_target() {
    let recipe = mixed_page_recipe();
    let initialized = [0xa5; 64];
    for source in [
        VerifiedTemplatePageV1 {
            artifact_digest: [0x6b; 32],
            artifact_page_index: 3,
            initialized: &initialized,
        },
        VerifiedTemplatePageV1 {
            artifact_digest: [0x5a; 32],
            artifact_page_index: 4,
            initialized: &initialized,
        },
    ] {
        let original = [0xee; PAGE_SIZE];
        let mut page = original;
        assert!(
            recipe
                .apply_to_page(&mut page, 0x1002_0000, Some(source))
                .is_err()
        );
        assert_eq!(page, original);
    }
}

#[test]
fn p0_invalid_recipe_order_alignment_cross_page_and_overlap_fail_closed() {
    let mut cases = Vec::new();

    let mut unsorted = mixed_page_recipe();
    unsorted.relocations = vec![
        RelocationPatchV1::Base32 {
            offset: 20,
            addend: 1,
        },
        RelocationPatchV1::Base32 {
            offset: 16,
            addend: 2,
        },
    ];
    cases.push(("unsorted", unsorted));

    let mut unaligned = mixed_page_recipe();
    unaligned.relocations = vec![RelocationPatchV1::Base32 {
        offset: 17,
        addend: 1,
    }];
    cases.push(("unaligned", unaligned));

    let mut cross_page = mixed_page_recipe();
    cross_page.relocations = vec![RelocationPatchV1::Base32 {
        offset: 4094,
        addend: 1,
    }];
    cases.push(("cross-page", cross_page));

    let mut same_stage_overlap = mixed_page_recipe();
    same_stage_overlap.relocations = vec![
        RelocationPatchV1::Base32 {
            offset: 16,
            addend: 1,
        },
        RelocationPatchV1::Base32 {
            offset: 16,
            addend: 2,
        },
    ];
    cases.push(("same-stage overlap", same_stage_overlap));

    let mut cross_stage_overlap = mixed_page_recipe();
    cross_stage_overlap.runtime_patches = vec![RuntimePatchV1::MemberRuntime {
        offset: 16,
        value: MemberRuntimeV1::default(),
    }];
    cases.push(("relocation/runtime overlap", cross_stage_overlap));

    for (name, recipe) in cases {
        let original = [0xee; PAGE_SIZE];
        let mut page = original;
        let initialized = [0xa5; 64];
        assert!(
            recipe
                .apply_to_page(
                    &mut page,
                    0x1002_0000,
                    Some(VerifiedTemplatePageV1 {
                        artifact_digest: [0x5a; 32],
                        artifact_page_index: 3,
                        initialized: &initialized,
                    }),
                )
                .is_err(),
            "{name}"
        );
        assert_eq!(page, original, "{name} modified the page before rejection");
    }
}
