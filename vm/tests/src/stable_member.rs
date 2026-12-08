//! The real source-built Fib member and its canonical host-private load plan.
use riscv32_vm::core::{
    DeployedDomainLoadPlan, DomainArtifact, DomainLoadMemberPlan, DeploymentPolicyV1,
    ResourceRequestV1, elf_loader::ElfFile, member_image::{MemberExports, verify_member_deployment},
};
use txplane_abi::{suite::stable_v1::*, support::domain_load_key::*};

fn source_built_package() -> txplane_chain::bpa::VerifiedBpaPackage {
    let bpa = std::env::var("TXPLANE_FIB_BPA").unwrap_or_else(|_| {
        format!("{}/../../contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa", env!("CARGO_MANIFEST_DIR"))
    });
    let package = txplane_chain::bpa::read_verified_package(&std::fs::read(&bpa).expect("source-built Fib BPA"))
        .expect("hash-verified Fib metadata");
    assert_eq!(package.modules.len(), 1);
    package
}

pub fn image(elf: &ElfFile) -> (DomainArtifact, DeployedDomainLoadPlan) {
    image_with_binding(elf, 1)
}

/// Independent deployments of the same verified package use distinct binding keys.
pub fn image_with_binding(elf: &ElfFile, binding: u64) -> (DomainArtifact, DeployedDomainLoadPlan) {
    let package = source_built_package();
    let module = &package.modules[0];
    // Negative tests may intentionally corrupt instructions. They still use the
    // exact verified entry/layout metadata, never fabricate a runtime header.
    let entries = module.entry_offsets.iter().map(|(&entry_id, &external_entry_offset)| {
        artifact::MemberExternalEntryV1 { entry_id, external_entry_offset }
    }).collect::<Vec<_>>();
    let artifact = verify_member_deployment(elf, ResourceRequestV1 {
        heap_size: Some(module.contract_manifest.heap_size),
        stack_size: Some(module.contract_manifest.stack_size),
    }, &DeploymentPolicyV1::default(), layout::ADDRESS_SPACE_PROFILE_V1.slot_span, &MemberExports {
        runtime_data_offset: module.runtime_data_offset,
        import_count: 0,
        external_entries: &entries,
        group_exports: &module.group_exports,
    }).expect("canonical TXMI deployment");
    let address = layout::ADDRESS_SPACE_PROFILE_V1;
    let placement = trust_group::member_placement(&[0], &[artifact.header.layout], address.slot_span, 0).unwrap();
    let domain_span = trust_group::domain_end_offset(&[0], &[artifact.header.layout], address.slot_span).unwrap();
    let member = CanonicalDomainLoadMemberV1 {
        member_index: 0, package_id: 1, unit_index: 0,
        contract_artifact_id: 1, code_artifact_id: 1,
        domain_image_hash: artifact.header.image_hash,
        layout: artifact.header.layout,
        runtime_data_offset: module.runtime_data_offset,
        group_import_count: 0, group_exports: module.group_exports.clone(),
        member_base_offset: placement.member_base_offset,
        initial_sp_offset: placement.initial_sp_offset,
    };
    let key = domain_load_key_v1(&CanonicalDomainLoadPlanV1 {
        suite_id: SUITE_ID,
        address_profile: CanonicalAddressProfileV1 {
            version: address.version, user_arena_base: address.user_arena_base,
            slot_span: address.slot_span, object_arena_base: address.object_arena_base,
            kernel_base: address.kernel_base,
        },
        domain_image_abi_version: DESCRIPTOR.domain_image,
        memory_abi_version: MEMORY_VERSION,
        trust_group_abi_version: TRUST_GROUP_VERSION,
        domain_binding_id: binding, members: vec![member.clone()],
        load_member_set: vec![0], link_bindings: vec![], link_span: 0, domain_span,
    }).expect("canonical stable load key");
    let plan = DeployedDomainLoadPlan {
        domain_id: 0, domain_load_handle: 0x0200_0000 + binding as u32,
        domain_binding_id: binding, domain_load_key: key.to_bytes(),
        members: vec![DomainLoadMemberPlan {
            image_handle: 0, member_index: 0, package_id: member.package_id,
            unit_index: 0, contract_artifact_id: 1, code_artifact_id: 1,
            domain_image_hash: member.domain_image_hash, layout: member.layout,
            runtime_data_offset: member.runtime_data_offset,
            group_import_count: 0, group_exports: member.group_exports,
            member_base_offset: member.member_base_offset,
            initial_sp_offset: member.initial_sp_offset,
        }],
        link_bindings: vec![], load_member_set: vec![0], link_span: 0, domain_span,
    };
    (artifact, plan)
}

/// Probe-ledger input using the same verified member placement as execution.
pub fn transaction_input(artifact: &DomainArtifact, plan: &mut DeployedDomainLoadPlan,
    entry_id: u32, arguments: Vec<u8>) -> Vec<u8> {
    use riscv32_vm::core::{DomainImageCache, EnvironmentSpec, RootCallSpec, Submission, build_tx_execution_input};
    let mut bytes = build_tx_execution_input(vec![Submission { artifact: artifact.clone() }], &[],
        &RootCallSpec { entry_id, arguments, ..Default::default() },
        &EnvironmentSpec::default(), &mut DomainImageCache::new()).unwrap();
    let (header, mut import) = {
        let input = ledger::validate_tx_execution_input(&bytes).unwrap();
        assert_eq!(input.header().contract_import_count, 1);
        (input.header(), input.contract_import(0).unwrap())
    };
    import.domain_load_handle = plan.domain_load_handle;
    import.member_base_offset = plan.members[0].member_base_offset;
    import.initial_sp_offset = plan.members[0].initial_sp_offset;
    plan.members[0].image_handle = import.host_contract_record_handle;
    let offset = header.contract_imports_offset as usize;
    bytes[offset..offset + ledger::ContractImportV1::BYTE_LEN].copy_from_slice(&import.to_le_bytes());
    let metadata = header.entry_metadata_offset as usize;
    let bundle = hook::EntryMetadataBundleHeaderV1::from_le_bytes(
        &bytes[metadata..metadata + hook::EntryMetadataBundleHeaderV1::BYTE_LEN]).unwrap();
    let offset = metadata + bundle.entry_records_offset as usize;
    let mut entry = hook::EntryMetadataRecordV1::from_le_bytes(
        &bytes[offset..offset + hook::EntryMetadataRecordV1::BYTE_LEN]).unwrap();
    entry.external_entry_offset = artifact.external_entry_offset(entry_id).expect("verified SDK entry");
    bytes[offset..offset + hook::EntryMetadataRecordV1::BYTE_LEN].copy_from_slice(&entry.to_le_bytes());
    let input = ledger::validate_tx_execution_input_ready(&bytes).unwrap();
    // The generic VM demo has no member event catalogue. This real-member
    // fixture must publish the authority from the same verified BPA that owns
    // its Entry metadata, including Fib's runtime println event. Re-encode the
    // complete canonical input so the new segment moves every offset correctly.
    let package = source_built_package();
    let declarations = package.modules[0].contract_manifest.event_types.iter()
        .map(|&event_type| ledger::EventDeclarationV1 { contract_handle: 0, event_type })
        .collect::<Vec<_>>();
    let header = input.header();
    assert_eq!((header.contract_import_count, header.event_declaration_count,
        header.call_binding_count, header.object_import_count,
        header.bound_state_access_count, header.root_argument_access_count), (1, 0, 0, 0, 0, 0));
    let imports = [input.contract_import(0).unwrap()];
    let root = input.root_call();
    let environment = input.environment();
    let parts = ledger::TxExecutionInputPartsV1 {
        root_contract_handle: root.root_contract_handle,
        entry_id: root.entry_id,
        contract_imports: &imports,
        event_declarations: &declarations,
        call_bindings: &[],
        object_imports: &[],
        bound_state_access: &[],
        root_argument_access: &[],
        block_height: environment.block_height(),
        epoch: environment.epoch(),
        timestamp: environment.timestamp(),
        entry_metadata: input.entry_metadata(),
        root_arguments: input.root_arguments(),
        sender: input.sender(),
        tx_identity: input.tx_identity(),
    };
    let length = ledger::tx_execution_input_encoded_len(&parts).unwrap();
    let mut encoded = vec![0; length as usize];
    ledger::encode_tx_execution_input_into(&mut encoded, &parts).unwrap();
    let ready = ledger::validate_tx_execution_input_ready(&encoded).unwrap();
    assert_eq!(ready.header().event_declaration_count as usize, declarations.len());
    for (index, declaration) in declarations.iter().enumerate() {
        assert_eq!(ready.event_declaration(index as u32), Some(*declaration));
    }
    assert_eq!(ready.contract_import(0), input.contract_import(0));
    assert_eq!(ready.entry_metadata(), input.entry_metadata());
    assert_eq!(ready.root_arguments(), input.root_arguments());
    encoded
}
