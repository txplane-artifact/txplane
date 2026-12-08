//! Real GK boot rejection of independently forged RootCallV1 fields.
//! Inputs go through Ledger::import_tx, never a host-side input validator.
use super::*;
use riscv32_vm::core::{
    DeployedImage, DomainImageCache, EnvironmentSpec, RootCallSpec, Submission,
    TransactionSource, bootstrap_txplane_with, build_tx_execution_input,
    test_support::{TxPlaneExecutionObserver, TxPlaneTestController, TxPlaneObservationKind as Kind},
};
use serde_json::json;
use txplane_abi::suite::stable_v1::{
    entry_abi::{ABI_TY_OBJECT, ENTRY_METADATA_MAX_ENTRIES, EntryAbiAccessPlanV1,
        EntryAbiRecordV1, EntryAbiWireView, OBJECT_POLICY_READ_ONLY, PolicyConfigRefV1},
    execution_profile::PROFILE_MAX_MODULE_CONFIG_BYTES,
    hook, ledger,
};

// Keep each observer registration within its one-page limit; the shared tag
// joins candidate-write evidence across the expanded canonical ABI record.
fn watch_span(controller: &TxPlaneTestController, address: u32, length: u32, tag: u32) {
    for offset in (0..length).step_by(4096) {
        controller.watch_kernel_memory(address + offset, (length - offset).min(4096), tag);
    }
}

fn digest(bytes: &[u8]) -> String {
    sha256_digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Canonical helper-visible projection: only occupied ABI and derived plan
/// bytes are copied into the private arena, even for a fixed-width wire input.
fn compact_entry(abi: &EntryAbiRecordV1) -> (Vec<u8>, Vec<u8>) {
    let wire = abi.to_le_bytes();
    let view = EntryAbiWireView::parse(&wire).expect("valid fixture ABI");
    let mut abi_bytes = vec![0; view.compact_abi_len()];
    let mut plan_bytes = vec![0; view.compact_plan_len()];
    view.write_compact_abi(|at, bytes| abi_bytes[at..at + bytes.len()].copy_from_slice(bytes));
    view.write_compact_plan(|at, bytes| plan_bytes[at..at + bytes.len()].copy_from_slice(bytes));
    (abi_bytes, plan_bytes)
}

/// Read the selected backend, including Host canonical pages rather than its
/// compatibility GuestMemory shadow. These reads do not mutate Kernel state.
fn read_kernel_bytes(vm: &mut BaseVMImpl, address: u32, length: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    vm.get_state_mut().load_bytes(&mut bytes, address, length)
        .expect("read authoritative Kernel metadata backing");
    bytes
}

/// Read the actual source-built ELF symbol table (no nm/path dependency).
fn symbol(elf: &[u8], needle: &str) -> (u32, u32) {
    assert_eq!(&elf[..6], b"\x7fELF\x01\x01");
    let word = |at| u32::from_le_bytes(elf[at..at+4].try_into().unwrap());
    let half = |at| u16::from_le_bytes(elf[at..at+2].try_into().unwrap()) as usize;
    let section = |index| word(32) as usize + index * half(46);
    let mut found = Vec::new();
    for i in 0..half(48) {
        let sh = section(i);
        if word(sh+4) != 2 { continue; }
        let strings = section(word(sh+24) as usize);
        let strings = word(strings+16) as usize;
        assert_eq!(word(sh+36), 16);
        for offset in (0..word(sh+20) as usize).step_by(16) {
            let row = word(sh+16) as usize + offset;
            let name = &elf[strings+word(row) as usize..];
            let end = name.iter().position(|byte| *byte == 0).unwrap();
            // The pinned toolchain emits v0 names. A path suffix selects the
            // function/static itself, excluding outlined closure descendants.
            if std::str::from_utf8(&name[..end]).unwrap().ends_with(needle) {
                found.push((word(row+4), word(row+8)));
            }
        }
    }
    assert_eq!(found.len(), 1, "unique real Kernel symbol {needle}");
    found[0]
}

/// Stripping only removes debug/symbol sections, never executable input.
fn load_image(elf: &[u8]) -> Vec<(u32, u32, u32, u32, Vec<u8>)> {
    let word = |at| u32::from_le_bytes(elf[at..at+4].try_into().unwrap());
    let half = |at| u16::from_le_bytes(elf[at..at+2].try_into().unwrap()) as usize;
    (0..half(44)).filter_map(|i| {
        let h = word(28) as usize + i * half(42);
        (word(h) == 1).then(|| (word(h+8), word(h+12), word(h+20), word(h+24),
            elf[word(h+4) as usize..(word(h+4)+word(h+16)) as usize].to_vec()))
    }).collect()
}

/// Keep the executed root unchanged; the unused second member exercises all
/// four imported policy slots, including an empty and a shared configuration.
fn input_with_policy_configs(original: &[u8]) -> (Vec<u8>, EntryAbiRecordV1, u32) {
    let input = ledger::validate_tx_execution_input_ready(original).unwrap();
    let mut header = input.header();
    let mut root = input.root_call();
    assert_eq!(root.args_offset + root.args_length, header.total_size);
    let mut metadata = input.entry_metadata().to_vec();
    let mut bundle = hook::EntryMetadataBundleHeaderV1::from_le_bytes(
        &metadata[..hook::EntryMetadataBundleHeaderV1::BYTE_LEN]).unwrap();
    assert_eq!(bundle.entry_record_count, 2);
    let record_at = bundle.entry_records_offset as usize + hook::EntryMetadataRecordV1::BYTE_LEN;
    let record = hook::EntryMetadataRecordV1::from_le_bytes(
        &metadata[record_at..record_at + hook::EntryMetadataRecordV1::BYTE_LEN]).unwrap();
    let first_config = bundle.total_size;
    assert_eq!(first_config % 4, 0);
    let shared = PolicyConfigRefV1 { config_offset: first_config, config_length: 3 };
    let mut abi = EntryAbiRecordV1::object_in_u32_out(1, record.entry_id, OBJECT_POLICY_READ_ONLY);
    abi.param_type_count = 4;
    abi.param_types[..4].fill(ABI_TY_OBJECT);
    abi.object_policy_ids[..4].fill(OBJECT_POLICY_READ_ONLY);
    abi.object_policy_config_refs[..4].copy_from_slice(&[shared, PolicyConfigRefV1::none(),
        PolicyConfigRefV1 { config_offset: first_config + 4, config_length: 5 }, shared]);
    let plan = EntryAbiAccessPlanV1::derive(&abi).expect("four valid policy slots");
    assert_eq!(plan.object_slot_count, 4);
    let abi_at = record.entry_abi_offset as usize;
    metadata[abi_at..abi_at + EntryAbiRecordV1::BYTE_LEN as usize]
        .copy_from_slice(&abi.to_le_bytes());
    let plan_at = record.access_plan_offset as usize;
    metadata[plan_at..plan_at + EntryAbiAccessPlanV1::BYTE_LEN as usize]
        .copy_from_slice(&plan.to_le_bytes());
    // Source metadata keeps only alignment before the next unique config;
    // the final three padding bytes belong to the outer transaction, not it.
    metadata.extend_from_slice(&[0x11, 0x22, 0x33, 0, 0x44, 0x55, 0x66, 0x77, 0x88]);
    bundle.total_size = metadata.len() as u32;
    metadata[..hook::EntryMetadataBundleHeaderV1::BYTE_LEN].copy_from_slice(&bundle.to_le_bytes());
    let mut bytes = original[..header.entry_metadata_offset as usize].to_vec();
    header.entry_metadata_size = metadata.len() as u32;
    bytes.extend_from_slice(&metadata);
    bytes.resize((bytes.len() + 3) & !3, 0);
    root.args_offset = bytes.len() as u32;
    bytes.extend_from_slice(input.root_args());
    header.total_size = bytes.len() as u32;
    bytes[..ledger::TxExecutionInputHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
    let root_at = header.root_call_offset as usize;
    bytes[root_at..root_at + ledger::RootCallV1::BYTE_LEN].copy_from_slice(&root.to_le_bytes());
    ledger::validate_tx_execution_input_ready(&bytes).expect("canonical shared policy-config input");
    (bytes, abi, header.entry_metadata_offset + record.access_plan_offset)
}

/// Add explicit authority to an otherwise unchanged wire input. All segments
/// go through the shared encoder; no offsets are adjusted by a fixture constant.
fn with_event_declarations(original: &[u8], declarations: &[ledger::EventDeclarationV1]) -> Vec<u8> {
    let input = ledger::validate_tx_execution_input(original).unwrap();
    let header = input.header();
    assert_eq!(header.event_declaration_count, 0, "only the initial empty catalogue is replaced");
    let contracts = (0..header.contract_import_count).map(|i| input.contract_import(i).unwrap()).collect::<Vec<_>>();
    let bindings = (0..header.call_binding_count).map(|i| input.call_binding(i).unwrap()).collect::<Vec<_>>();
    let objects = (0..header.object_import_count).map(|i| input.object_import(i).unwrap()).collect::<Vec<_>>();
    let bound = (0..header.bound_state_access_count).map(|i| input.bound_state_access(i).unwrap()).collect::<Vec<_>>();
    let accesses = (0..header.root_argument_access_count).map(|i| input.root_argument_access(i).unwrap()).collect::<Vec<_>>();
    let root = input.root_call();
    let environment = input.environment();
    let parts = ledger::TxExecutionInputPartsV1 {
        root_contract_handle: root.root_contract_handle, entry_id: root.entry_id,
        contract_imports: &contracts, event_declarations: declarations, call_bindings: &bindings,
        object_imports: &objects, bound_state_access: &bound, root_argument_access: &accesses,
        block_height: environment.block_height(), epoch: environment.epoch(),
        timestamp: environment.timestamp(), entry_metadata: input.entry_metadata(),
        root_arguments: input.root_args(), sender: input.sender(), tx_identity: input.tx_identity(),
    };
    let mut bytes = vec![0; ledger::tx_execution_input_encoded_len(&parts).unwrap() as usize];
    ledger::encode_tx_execution_input_into(&mut bytes, &parts).unwrap();
    let encoded = ledger::validate_tx_execution_input(&bytes).unwrap();
    assert_eq!(encoded.header().event_declaration_count as usize, declarations.len());
    for (index, declaration) in declarations.iter().enumerate() {
        assert_eq!(encoded.event_declaration(index as u32), Some(*declaration));
    }
    assert_eq!(encoded.entry_metadata(), input.entry_metadata());
    assert_eq!(encoded.root_args(), input.root_args());
    bytes
}

/// These buffers remain valid wire inputs. Only the Guest importer's relation
/// between Entry rows, contract slices and call targets makes them inadmissible.
fn input_with_invalid_entry_relations(original: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let input = ledger::validate_tx_execution_input_ready(original).unwrap();
    let header = input.header();
    assert_eq!(header.contract_import_count, 2);
    let metadata = header.entry_metadata_offset as usize;
    let bundle = hook::EntryMetadataBundleHeaderV1::from_le_bytes(
        &input.entry_metadata()[..hook::EntryMetadataBundleHeaderV1::BYTE_LEN]).unwrap();
    let second = metadata + bundle.entry_records_offset as usize
        + hook::EntryMetadataRecordV1::BYTE_LEN;
    let record = hook::EntryMetadataRecordV1::from_le_bytes(
        &original[second..second + hook::EntryMetadataRecordV1::BYTE_LEN]).unwrap();

    let mut wrong_owner = original.to_vec();
    let abi_at = metadata + record.entry_abi_offset as usize;
    let mut abi = EntryAbiRecordV1::from_le_bytes(&original[abi_at..]).unwrap();
    abi.contract_handle = header.contract_import_count;
    let plan = EntryAbiAccessPlanV1::derive(&abi).unwrap();
    wrong_owner[abi_at..abi_at + EntryAbiRecordV1::BYTE_LEN as usize]
        .copy_from_slice(&abi.to_le_bytes());
    let plan_at = metadata + record.access_plan_offset as usize;
    wrong_owner[plan_at..plan_at + EntryAbiAccessPlanV1::BYTE_LEN as usize]
        .copy_from_slice(&plan.to_le_bytes());

    let mut wrong_slice = original.to_vec();
    let mut second_import = input.contract_import(1).unwrap();
    second_import.entry_first = 0;
    let second_import_at = header.contract_imports_offset as usize + ledger::ContractImportV1::BYTE_LEN;
    wrong_slice[second_import_at..second_import_at + ledger::ContractImportV1::BYTE_LEN]
        .copy_from_slice(&second_import.to_le_bytes());

    assert_eq!(header.call_binding_count, 0);
    assert_eq!(header.object_import_count, 0);
    assert_eq!(header.bound_state_access_count, 0);
    assert_eq!(header.root_argument_access_count, 0);
    let mut contracts = [input.contract_import(0).unwrap(), input.contract_import(1).unwrap()];
    contracts[1].call_binding_first = 1;
    let bindings = [ledger::CallBindingImportV1 {
        target_contract_handle: 1, entry_id: u32::MAX,
    }];
    let root = input.root_call();
    let environment = input.environment();
    let declarations = (0..header.event_declaration_count)
        .map(|index| input.event_declaration(index).unwrap()).collect::<Vec<_>>();
    let parts = ledger::TxExecutionInputPartsV1 {
        event_declarations: &declarations,
        root_contract_handle: root.root_contract_handle, entry_id: root.entry_id,
        contract_imports: &contracts, call_bindings: &bindings,
        object_imports: &[], bound_state_access: &[], root_argument_access: &[],
        block_height: environment.block_height(), epoch: environment.epoch(),
        timestamp: environment.timestamp(), entry_metadata: input.entry_metadata(),
        root_arguments: input.root_args(), sender: input.sender(), tx_identity: input.tx_identity(),
    };
    let mut missing_target = vec![0; ledger::tx_execution_input_encoded_len(&parts).unwrap() as usize];
    ledger::encode_tx_execution_input_into(&mut missing_target, &parts).unwrap();
    vec![("entry-owner-mismatch", wrong_owner), ("entry-slice-mismatch", wrong_slice),
        ("call-target-entry-missing", missing_target)]
}

#[test]
fn root_handle_and_entry_are_rejected_by_real_kernel_before_user_or_effects() {
    let kernel_file = kernel_path();
    let contract_file = contract_path("basic_fibonacci.txplane.elf");
    let kernel_bytes = std::fs::read(&kernel_file).expect("same-source Kernel");
    // Strict acceptance already builds with STRIP= and seals this same ELF.
    // A development run may pair a stripped ELF with its identical load image.
    let symbol_file = std::env::var("TXPLANE_E04_KERNEL_SYMBOL_ELF").unwrap_or_else(|_| kernel_file.clone());
    let symbol_bytes = std::fs::read(symbol_file).expect("same-build unstripped Kernel");
    assert!(!load_image(&kernel_bytes).is_empty());
    assert!(load_image(&kernel_bytes) == load_image(&symbol_bytes),
        "observer symbols must name the exact executable PT_LOAD bytes/layout");
    let contract_bytes = std::fs::read(&contract_file).expect("same-source Fib");
    let kernel = riscv32_vm::core::elf_loader::ElfParser::parse_data(&kernel_bytes).unwrap();
    let contract = riscv32_vm::core::elf_loader::ElfParser::parse_data(&contract_bytes).unwrap();
    let (artifact, plan0) = stable_member::image_with_binding(&contract, 1);
    let (_, plan1) = stable_member::image_with_binding(&contract, 2);
    let mut plans = [plan0, plan1];
    let bpa_path = std::env::var("TXPLANE_FIB_BPA").unwrap_or_else(|_| format!(
        "{}/../../contract-examples/txplane_fib_entry/out/txplane_fib_entry.bpa", env!("CARGO_MANIFEST_DIR")));
    let bpa = std::fs::read(bpa_path).unwrap();
    let package = txplane_chain::bpa::read_verified_package(&bpa).expect("same verified Fib manifest");
    assert_eq!(package.modules.len(), 1);
    // Both imports below are explicit deployments of this one verified member.
    // Event IDs remain member-local, including full-width u32 IDs; no module
    // receives an implicit println grant from the fixture.
    let declarations = (0..plans.len() as u32).flat_map(|contract_handle| {
        package.modules[0].contract_manifest.event_types.iter()
            .map(move |&event_type| ledger::EventDeclarationV1 { contract_handle, event_type })
    }).collect::<Vec<_>>();
    let arguments = txplane_chain::sdk::encode_dynamic_entry_arguments(
        "fib", "fib_boot_with_params", &12u32.to_le_bytes());
    let mut good = build_tx_execution_input(
        (0..2).map(|_| Submission { artifact: artifact.clone() }).collect(), &[],
        &RootCallSpec { entry_id: 2, arguments, ..Default::default() },
        &EnvironmentSpec::default(), &mut DomainImageCache::new()).unwrap();
    good = with_event_declarations(&good, &declarations);
    let header = ledger::validate_tx_execution_input(&good).unwrap().header();
    assert_eq!(header.contract_import_count, 2);
    let metadata = header.entry_metadata_offset as usize;
    let bundle = hook::EntryMetadataBundleHeaderV1::from_le_bytes(
        &good[metadata..metadata+hook::EntryMetadataBundleHeaderV1::BYTE_LEN]).unwrap();
    let mut imports = Vec::new();
    for (index, plan) in plans.iter_mut().enumerate() {
        let mut import = ledger::validate_tx_execution_input(&good).unwrap()
            .contract_import(index as u32).unwrap();
        import.domain_load_handle = plan.domain_load_handle;
        import.member_base_offset = plan.members[0].member_base_offset;
        import.initial_sp_offset = plan.members[0].initial_sp_offset;
        plan.domain_id = import.domain_id;
        plan.members[0].image_handle = import.host_contract_record_handle;
        let offset = header.contract_imports_offset as usize + index * ledger::ContractImportV1::BYTE_LEN;
        good[offset..offset+ledger::ContractImportV1::BYTE_LEN].copy_from_slice(&import.to_le_bytes());
        let offset = metadata + bundle.entry_records_offset as usize + index * hook::EntryMetadataRecordV1::BYTE_LEN;
        let mut entry = hook::EntryMetadataRecordV1::from_le_bytes(
            &good[offset..offset+hook::EntryMetadataRecordV1::BYTE_LEN]).unwrap();
        entry.external_entry_offset = artifact.external_entry_offset(entry.entry_id).unwrap();
        good[offset..offset+hook::EntryMetadataRecordV1::BYTE_LEN].copy_from_slice(&entry.to_le_bytes());
        imports.push(import);
    }
    ledger::validate_tx_execution_input_ready(&good).expect("unaltered positive input is canonical");
    // The bounded importer first probes one page, then claims this larger
    // payload at its exact size. The Ledger still returns the input only once.
    assert!(good.len() > txplane_abi::suite::stable_v1::core::PAGE_SIZE as usize);
    let raw_runtime = module_runtime_fixture(&kernel);
    // This fixture covers empty Profile configuration, not partial-word
    // copying of a nonempty config span.
    assert_eq!(ExecutionProfileV5::from_le_bytes(&raw_runtime.profile).unwrap()
        .config_bytes.length, 0, "config clearing requires the empty Profile fixture");
    let runtime = riscv32_vm::core::ValidatedStableRuntimeImage::try_from(raw_runtime).unwrap();
    let abis = [[EntryAbiRecordV1::demo_u32_in_u32_out(0, 2)],
                [EntryAbiRecordV1::demo_u32_in_u32_out(1, 0)]];
    let images = imports.iter().enumerate().map(|(i, import)| DeployedImage {
        domain_id: import.domain_id, image_handle: import.host_contract_record_handle,
        domain_load_handle: import.domain_load_handle, member_index: import.member_index,
        member_base_offset: import.member_base_offset, is_root: i == 0,
        entry_abi_records: &abis[i], creatable_object_types: &[], service_capability_bits: 0,
        artifact: artifact.clone(), label: format!("real Fib deployment {i}"),
    }).collect::<Vec<_>>();
    let (grant_base, grant_size) = symbol(&symbol_bytes, "10minikernel5grant5TABLE");
    let grant_rows_bytes = ledger::MAX_GRANTS as u32
        * (48 + 4); // Kernel-private authority row plus mapping rights; not shared wire.
    assert_eq!(grant_size, grant_rows_bytes + 8, "private GrantTable rows plus borrow/count words");
    let grant_count = grant_base + 4 + grant_rows_bytes;
    let (entry_import, _) = symbol(&symbol_bytes, "9entry_abi20import_from_tx_input");
    let (directory_publish, _) =
        symbol(&symbol_bytes, "4boot7txplane24publish_root_directories");
    let (metadata_storage, metadata_storage_size) =
        symbol(&symbol_bytes, "ENTRY_SECURITY_CONFIG_ARENA");
    // PinnedBuffer wraps repr(C) SingleHartCell: a byte borrow flag, three
    // alignment bytes, then the aligned 256 KiB MetadataArena payload.
    // Pin the complete symbol size before deriving the actual payload base.
    let metadata_arena_size = 256 * 1024;
    assert_eq!(metadata_storage_size, metadata_arena_size + 4);
    let metadata_arena = metadata_storage + 4;
    let (written_end_cell, written_end_size) = symbol(&symbol_bytes, "9entry_abi17ENTRY_WRITTEN_END.1");
    assert_eq!(written_end_size, 4, "pinned compiler splits the high-water value from the borrow word");
    // OPT010 places metadata after the actual aligned Profile config. Offset
    // zero remains the no-config sentinel even for this empty Profile.
    let metadata_first = 4;
    assert_eq!(bundle.caller_handle_count, 0, "fixture has no preceding caller table");
    let abi_start = metadata_arena + metadata_first;
    let mut expected_abi = Vec::new();
    let mut first_abi_length = 0;
    let mut first_entry_length = 0;
    for index in 0..bundle.entry_record_count as usize {
        let offset = metadata + bundle.entry_records_offset as usize
            + index * hook::EntryMetadataRecordV1::BYTE_LEN;
        let entry = hook::EntryMetadataRecordV1::from_le_bytes(
            &good[offset..offset+hook::EntryMetadataRecordV1::BYTE_LEN]).unwrap();
        let source = metadata + entry.entry_abi_offset as usize;
        let abi = EntryAbiRecordV1::from_le_bytes(
            &good[source..source + entry.entry_abi_length as usize]).unwrap();
        let (abi_bytes, plan_bytes) = compact_entry(&abi);
        if index == 0 {
            first_abi_length = abi_bytes.len() as u32;
            first_entry_length = (abi_bytes.len() + plan_bytes.len()) as u32;
        }
        expected_abi.extend(abi_bytes);
        expected_abi.extend(plan_bytes);
    }
    let live_abi_length = expected_abi.len() as u32;
    // Model a larger prior import without assuming an array of fixed records.
    // Retain the complete old config-plus-metadata poison extent, while
    // modeling actual prior occupancy instead of reserving unused capacity.
    let abi_length = ENTRY_METADATA_MAX_ENTRIES as u32 * first_entry_length
        + PROFILE_MAX_MODULE_CONFIG_BYTES - metadata_first;
    let previous_end = metadata_first + abi_length;
    assert!(live_abi_length < abi_length, "positive fixture must exercise a stale occupied tail");
    assert_eq!(bundle.binding_count, 0, "the following guard is outside live Entry config");
    assert!(previous_end + 4 <= metadata_arena_size);
    let destination = std::env::var_os("TXPLANE_E04_TXIN_EVIDENCE_DIR").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(&kernel_file).parent().unwrap().join("e04-txin"));
    std::fs::create_dir_all(&destination).unwrap();
    std::fs::write(destination.join("positive.txin"), &good).unwrap();
    std::fs::write(destination.join("fib.elf"), &contract_bytes).unwrap();
    std::fs::write(destination.join("fib.bpa"), &bpa).unwrap();
    let cases = [("positive", None), ("handle-count", Some((0, 2))),
        ("handle-max", Some((0, u32::MAX))), ("entry-zero", Some((4, 0))),
        ("entry-one", Some((4, 1))), ("entry-three", Some((4, 3))),
        ("entry-max", Some((4, u32::MAX)))];
    let mut rows = Vec::new();
    for (index, (name, mutation)) in cases.into_iter().enumerate() {
        let mut input = good.clone();
        if let Some((field, value)) = mutation {
            let offset = header.root_call_offset as usize + field;
            input[offset..offset+4].copy_from_slice(&value.to_le_bytes());
        }
        let observer = TxPlaneExecutionObserver::new();
        let controller = TxPlaneTestController::default();
        controller.watch_kernel_memory(grant_count, 4, 6);
        // Observe candidate bytes in the verified arena payload, without
        // depending on EntryState's private directory layout. The compact
        // record length comes from the admitted wire projection.
        watch_span(&controller, abi_start, first_abi_length, 7);
        if mutation.is_none() {
            controller.watch_kernel_memory(metadata_arena, metadata_first, 8);
            watch_span(&controller, abi_start + first_abi_length,
                abi_length - first_abi_length, 8);
        }
        controller.watch_kernel_instruction(entry_import, 101);
        controller.watch_kernel_instruction(directory_publish, 102);
        let result = stable_ledger::ResultProbe::default();
        let imported_probe = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut vm = BaseVMImpl::new("e04-txin".into(), "1".into(), name.into(),
            ExecutionStrategy::ComplianceFocused, MEMORY_SIZE);
        vm.attach_test_support(index as u64 + 1, observer.clone(), controller);
        bootstrap_txplane_with(&mut vm, &kernel, TransactionSource::Ledger {
            images: &images, domain_loads: &plans,
            module_runtime: Some(riscv32_vm::core::module_runtime::RuntimeImageRef::Validated(&runtime)),
            ledger: Box::new(stable_ledger::ObservedLedger {
                ledger: ledger_mock::LedgerMock::new(input.clone(), 500_000_000), result: result.clone(),
                imported: imported_probe.clone(),
            }), gas_limit: 500_000_000,
        }).expect("ledger source must carry raw input without prevalidation");
        let initial = vm.get_state().memory.read_bytes(grant_count, 4).unwrap();
        assert_eq!(initial, [0; 4]);
        let metadata_seed = if mutation.is_none() {
            // Poison every previously occupied byte and one following canary.
            // The high-water mark excludes the canary; reset must clear the
            // entire tracked extent before importing any new Entry metadata.
            let length = previous_end + 4;
            assert_eq!(read_kernel_bytes(&mut vm, metadata_arena, length), vec![0; length as usize]);
            for address in metadata_arena..metadata_arena + length {
                vm.corrupt_published_byte_for_test(address)
                    .expect("seed stale metadata and its following guard");
            }
            vm.get_state_mut().store_bytes(&previous_end.to_le_bytes(), written_end_cell, 4)
                .expect("seed the prior import high-water mark in the authoritative backend");
            let seeded = read_kernel_bytes(&mut vm, metadata_arena, length);
            assert_eq!(seeded, vec![1; length as usize], "nonzero test precondition");
            Some(seeded)
        } else { None };
        let status = vm.run_to_exit_status(MAX_STEPS);
        let metadata_tail = metadata_seed.as_ref().map(|seeded| {
            assert_eq!(status.class, VmExitClass::Completed, "seeded positive: {}", status.detail);
            let actual = read_kernel_bytes(&mut vm, abi_start, abi_length + 4);
            assert_eq!(&actual[..live_abi_length as usize],
                &expected_abi[..live_abi_length as usize], "live ABI rows must be preserved");
            assert!(actual[live_abi_length as usize..abi_length as usize]
                .iter().all(|byte| *byte == 0), "every stale unused ABI byte must be cleared");
            assert_eq!(&actual[abi_length as usize..], &[1; 4],
                "clearing must stop at the previous import high-water mark");
            json!({"arena_address":metadata_arena, "arena_bytes":metadata_arena_size,
                "active_rows":bundle.entry_record_count, "capacity_rows":ENTRY_METADATA_MAX_ENTRIES,
                "cleared_tail_bytes":abi_length-live_abi_length,
                "seed_sha256":digest(&seeded), "final_sha256":digest(&actual),
                "live_abi_matches_input":true, "unused_tail_zero":true,
                "layout":"compact-abi-and-plan", "live_metadata_bytes":live_abi_length,
                "previous_occupied_bytes":abi_length,
                "guard_after_previous_extent":&actual[abi_length as usize..]})
        });
        let events = observer.snapshot();
        let profile_config_prefix = metadata_seed.map(|seeded| {
            let actual = read_kernel_bytes(&mut vm, metadata_arena, metadata_first);
            assert_eq!(actual, vec![0; metadata_first as usize],
                "empty Profile retains the zero no-config sentinel");
            let imported_at = events.iter().find(|event| {
                event.kind == Kind::KernelCheckpoint && event.call_id == Some(101)
            }).expect("positive fixture reaches Entry import").sequence;
            let writes = events.iter().filter(|event| event.sequence < imported_at
                && event.kernel_write.as_ref().is_some_and(|write| matches!(write.tag, 7 | 8)))
                .collect::<Vec<_>>();
            let mut cleared = vec![0u32; previous_end as usize];
            for event in &writes {
                let write = event.kernel_write.as_ref().unwrap();
                for (offset, byte) in write.bytes.iter().enumerate() {
                    let at = (write.address - metadata_arena) as usize + offset;
                    assert!(at < cleared.len(), "reset must stop at prior occupancy");
                    assert_eq!(*byte, 0, "every prior occupied byte must be cleared before import");
                    cleared[at] += 1;
                }
            }
            assert!(cleared.iter().all(|count| *count == 1),
                "every previously occupied byte must be zeroed exactly once before Entry import");
            json!({"config_length":0, "reserved_bytes":metadata_first,
                "arena_address":metadata_arena, "seed_sha256":digest(&seeded),
                "final_sha256":digest(&actual), "reset_write_events":writes.len(),
                "previous_occupied_bytes":previous_end,
                "every_reserved_byte_zero":true,
                "every_previous_byte_cleared_once_before_entry_import":true})
        });
        let first_abi = read_kernel_bytes(&mut vm, abi_start, first_abi_length);
        let first_abi_matches = first_abi == expected_abi[..first_abi_length as usize];
        let candidate_writes = events.iter().filter(|event| {
            event.kernel_write.as_ref().is_some_and(|write| write.tag == 7)
        }).collect::<Vec<_>>();
        let candidate_nonzero_write = candidate_writes.iter().any(|event| {
            event.kernel_write.as_ref().unwrap().bytes.iter().any(|byte| *byte != 0)
        });
        let publications = events.iter().filter(|event| {
            event.kind == Kind::KernelCheckpoint && event.call_id == Some(102)
        }).collect::<Vec<_>>();
        // These two absent-root cases are structurally valid inputs: both
        // existing rows pass the importer before its final !root_found check.
        // Prove the moved writes really happened before rejection; an earlier
        // parser failure cannot satisfy this regression accidentally.
        let late_root_rejection = matches!(name, "entry-one" | "entry-three");
        if mutation.is_none() || late_root_rejection {
            assert!(candidate_nonzero_write, "first ABI candidate row was written: {name}");
            assert!(first_abi_matches, "first candidate row matches admitted input: {name}");
            let imported_at = events.iter().find(|event| {
                event.kind == Kind::KernelCheckpoint && event.call_id == Some(101)
            }).expect("candidate writes follow the real importer entry").sequence;
            assert!(candidate_writes.iter().all(|event| event.sequence > imported_at
                || (mutation.is_none() && event.kernel_write.as_ref().unwrap()
                    .bytes.iter().all(|byte| *byte == 0))),
                "only prior-occupancy zeroing may precede the importer");
        }
        if mutation.is_none() {
            assert_eq!(publications.len(), 1, "complete positive candidate is published once");
            assert!(candidate_writes.iter().all(|event| event.sequence < publications[0].sequence),
                "candidate row must be complete before directory publication");
        } else {
            assert!(publications.is_empty(), "rejected candidate never reaches publication: {name}");
        }
        let candidate = json!({"first_abi_address":abi_start,
            "first_abi_sha256":digest(&first_abi), "first_abi_matches_input":first_abi_matches,
            "first_abi_write_events":candidate_writes.len(),
            "first_abi_nonzero_write":candidate_nonzero_write,
            "directory_publish_checkpoints":publications.len(),
            "late_root_rejection_with_written_candidate":late_root_rejection});
        let final_count = vm.get_state().memory.read_bytes(grant_count, 4).unwrap();
        let imported_rows = imported_probe.borrow();
        assert_eq!(imported_rows.len(), 1, "one real Ledger import: {name}");
        let imported = &imported_rows[0];
        assert!(imported == &input, "actual bytes returned to Kernel input HCALL: {name}");
        let raw_events = events.iter().map(|e| json!({
            "sequence": e.sequence, "transaction_id": e.transaction_id,
            "kind": format!("{:?}", e.kind), "mode": format!("{:?}", e.mode),
            "call_id": e.call_id, "status": e.status, "pc": e.pc,
            "write": e.kernel_write.as_ref().map(|w| json!({"tag":w.tag,
                "address":w.address,"offset":w.offset,"bytes":w.bytes})),
        })).collect::<Vec<_>>();
        let raw = json!({"name":name,"transaction_id":index+1,"input_sha256":digest(&input),
            "class":status.class.as_str(),"detail":status.detail,"exit_code":vm.get_state().exit_code,
            "ledger_terminal":format!("{:?}", result.borrow()), "grant_initial":initial,
            "grant_final":final_count, "entry_metadata_tail":metadata_tail,
            "profile_config_prefix":profile_config_prefix,
            "entry_candidate":candidate, "events":raw_events});
        let raw_bytes = serde_json::to_vec_pretty(&raw).unwrap();
        std::fs::write(destination.join(format!("{name}.txin")), &input).unwrap();
        std::fs::write(destination.join(format!("{name}.imported.txin")), &imported).unwrap();
        std::fs::write(destination.join(format!("{name}.json")), &raw_bytes).unwrap();
        rows.push(json!({"name":name,"input_sha256":digest(&input),"evidence_sha256":digest(&raw_bytes)}));
        assert_eq!(events.iter().filter(|e| e.kind == Kind::EcallEnter
            && e.call_id == Some(0x82000001)).count(), 2, "size probe then real input claim: {name}");
        if mutation.is_none() {
            assert_eq!(status.class, VmExitClass::Completed, "positive: {}", status.detail);
            assert_eq!(vm.get_state().exit_code, Some(144));
            assert!(events.iter().any(|e| e.kind == Kind::ContextInstalled));
            assert!(events.iter().any(|e| e.kind == Kind::EcallEnter && e.call_id == Some(0x84000001)));
        } else {
            assert_eq!(status.class, VmExitClass::KernelFault, "{name}: {}", status.detail);
            let entry = name.starts_with("entry-");
            assert!(status.detail.contains(if entry {"bad entry metadata import"} else {"ledger returned invalid tx input: Index"}),
                "actual input rejection boundary: {name}: {}", status.detail);
            if entry { assert!(status.detail.contains("a0=0x00000025")); }
            assert_eq!(events.iter().any(|e| e.kind == Kind::KernelCheckpoint && e.call_id == Some(101)), entry);
            assert!(!events.iter().any(|e| e.kind == Kind::ContextInstalled
                || (e.kind == Kind::EcallEnter && matches!(e.call_id, Some(0x84000001 | 0x84000002)))));
            assert!(events.iter().filter_map(|e| e.kernel_write.as_ref())
                .filter(|write| write.tag == 6).all(|write| write.bytes.iter().all(|byte| *byte == 0)),
                "rejection never activates a Grant: {name}");
            assert_eq!(final_count, [0; 4]);
            assert!(result.borrow().is_none(), "no Ledger Stage/Abort");
        }
    }
    // The original root-failure matrix remains above. These two additional
    // executions test nonempty relocation by real Guest code; the second
    // member is never called, so no object authority is fabricated for Fib.
    let (policy_input, policy_abi, policy_plan_at) = input_with_policy_configs(&good);
    let policy_abis = [abis[0], [policy_abi]];
    let policy_images = imports.iter().enumerate().map(|(i, import)| DeployedImage {
        domain_id: import.domain_id, image_handle: import.host_contract_record_handle,
        domain_load_handle: import.domain_load_handle, member_index: import.member_index,
        member_base_offset: import.member_base_offset, is_root: i == 0,
        entry_abi_records: &policy_abis[i], creatable_object_types: &[], service_capability_bits: 0,
        artifact: artifact.clone(), label: format!("policy-config Fib deployment {i}"),
    }).collect::<Vec<_>>();
    // OPT010 materializes each compact ABI/plan before relocating its config
    // refs in place. Shared references still consume only one config copy.
    let (policy_abi_bytes, policy_plan_bytes) = compact_entry(&policy_abi);
    let policy_abi_base = abi_start + first_entry_length;
    let policy_plan_base = policy_abi_base + policy_abi_bytes.len() as u32;
    let config_base = policy_plan_base + policy_plan_bytes.len() as u32;
    let relocated = [0x11, 0x22, 0x33, 0, 0x44, 0x55, 0x66, 0x77, 0x88, 0, 0, 0];
    let mut relocated_policy_abi = policy_abi;
    let source_config_base = policy_abi.object_policy_config_refs[0].config_offset;
    for reference in &mut relocated_policy_abi.object_policy_config_refs[..4] {
        if reference.config_length != 0 {
            reference.config_offset = config_base - metadata_arena
                + reference.config_offset - source_config_base;
        }
    }
    let (policy_abi_bytes, policy_plan_bytes) = compact_entry(&relocated_policy_abi);
    let policy_guard = config_base + relocated.len() as u32;
    let policy_extent = policy_guard + 4 - policy_abi_base;
    // Strict control coverage consumes the original seven-case schedule.
    // Seal these additional executions separately without changing that list.
    let mut policy_rows = Vec::new();
    for (case_index, forged) in [false, true].into_iter().enumerate() {
        let name = if forged { "forged-policy-plan" } else { "shared-policy-configs" };
        let mut input = policy_input.clone();
        if forged {
            let at = policy_plan_at as usize;
            let mut plan = EntryAbiAccessPlanV1::from_le_bytes(&input[at..]).unwrap();
            // Still a well-formed plan record, but no longer derived from its
            // ABI. Raw input must be rejected before importer reuse is possible.
            plan.object_slots[3].policy_config_ref = PolicyConfigRefV1::none();
            assert!(EntryAbiAccessPlanV1::from_le_bytes(&plan.to_le_bytes()).is_some());
            input[at..at + EntryAbiAccessPlanV1::BYTE_LEN as usize]
                .copy_from_slice(&plan.to_le_bytes());
            assert!(ledger::validate_tx_execution_input_ready(&input).is_err());
        }
        let observer = TxPlaneExecutionObserver::new();
        let controller = TxPlaneTestController::default();
        controller.watch_kernel_memory(config_base, relocated.len() as u32, 9);
        controller.watch_kernel_memory(policy_guard, 4, 11);
        controller.watch_kernel_instruction(entry_import, 101);
        controller.watch_kernel_instruction(directory_publish, 102);
        let result = stable_ledger::ResultProbe::default();
        let imported_probe = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut vm = BaseVMImpl::new("e04-policy-config".into(), "1".into(), name.into(),
            ExecutionStrategy::ComplianceFocused, MEMORY_SIZE);
        vm.attach_test_support(8 + case_index as u64, observer.clone(), controller);
        bootstrap_txplane_with(&mut vm, &kernel, TransactionSource::Ledger {
            images: &policy_images, domain_loads: &plans,
            module_runtime: Some(riscv32_vm::core::module_runtime::RuntimeImageRef::Validated(&runtime)),
            ledger: Box::new(stable_ledger::ObservedLedger {
                ledger: ledger_mock::LedgerMock::new(input.clone(), 500_000_000), result: result.clone(),
                imported: imported_probe.clone(),
            }), gas_limit: 500_000_000,
        }).expect("policy-config input reaches the real Kernel through Ledger import");
        assert_eq!(read_kernel_bytes(&mut vm, policy_abi_base, policy_extent), vec![0; policy_extent as usize]);
        for address in policy_abi_base..policy_abi_base + policy_extent {
            vm.corrupt_published_byte_for_test(address)
                .expect("seed config destination and following guard");
        }
        let seeded = read_kernel_bytes(&mut vm, policy_abi_base, policy_extent);
        assert_eq!(seeded, vec![1; policy_extent as usize]);
        let status = vm.run_to_exit_status(MAX_STEPS);
        let actual = read_kernel_bytes(&mut vm, policy_abi_base, policy_extent);
        let events = observer.snapshot();
        assert!(!events.iter().any(|event| {
            event.kernel_write.as_ref().is_some_and(|write| write.tag == 11)
        }), "config/metadata materialization must never write the following guard");
        let writes = events.iter().filter(|event| {
            event.kernel_write.as_ref().is_some_and(|write| write.tag == 9)
        }).collect::<Vec<_>>();
        let checkpoints = |tag| events.iter().filter(|event| {
            event.kind == Kind::KernelCheckpoint && event.call_id == Some(tag)
        }).collect::<Vec<_>>();
        let import_events = checkpoints(101);
        let publish_events = checkpoints(102);
        let mut writes_per_byte = [0u32; 12];
        if forged {
            assert_eq!(status.class, VmExitClass::KernelFault, "{}", status.detail);
            assert!(status.detail.contains("ledger returned invalid tx input"), "{}", status.detail);
            assert!(import_events.is_empty() && publish_events.is_empty() && writes.is_empty());
            assert_eq!(actual, seeded, "forged plan cannot materialize any config");
            assert!(!events.iter().any(|event| event.kind == Kind::ContextInstalled));
            assert!(result.borrow().is_none(), "forged plan cannot reach Ledger Stage/Abort");
        } else {
            assert_eq!(status.class, VmExitClass::Completed, "{}", status.detail);
            assert_eq!(vm.get_state().exit_code, Some(144));
            assert_eq!(import_events.len(), 1);
            assert_eq!(publish_events.len(), 1);
            assert_eq!(read_kernel_bytes(&mut vm, config_base, 12), relocated);
            assert_eq!(read_kernel_bytes(&mut vm, policy_guard, 4), [1; 4],
                "shared config must not allocate a duplicate tail");
            for event in &writes {
                assert!(event.sequence > import_events[0].sequence
                    && event.sequence < publish_events[0].sequence);
                let write = event.kernel_write.as_ref().unwrap();
                for (offset, byte) in write.bytes.iter().enumerate() {
                    let at = write.offset as usize + offset;
                    assert!(at < relocated.len(), "config write reached following guard");
                    assert_eq!(*byte, relocated[at]);
                    writes_per_byte[at] += 1;
                }
            }
            assert_eq!(writes_per_byte, [1; 12],
                "each unique config and its padding must be written exactly once");
            let active_abi = read_kernel_bytes(&mut vm, policy_abi_base, policy_abi_bytes.len() as u32);
            assert_eq!(active_abi, policy_abi_bytes, "all four slot ABI facts and relocated refs survive import");
            assert_eq!(read_kernel_bytes(&mut vm, policy_plan_base, policy_plan_bytes.len() as u32),
                policy_plan_bytes, "derived plan must use the same relocated config references");
        }
        assert_eq!(imported_probe.borrow().as_slice(), &[input.clone()],
            "the real Kernel received the exact raw policy-config input");
        let raw = json!({"name":name, "transaction_id":8+case_index,
            "input_sha256":digest(&input), "class":status.class.as_str(), "detail":status.detail,
            "object_slot_count":4, "nonempty_config_references":3, "unique_configs":2,
            "config_address":config_base, "seed_sha256":digest(&seeded),
            "compact_abi_address":policy_abi_base, "compact_plan_address":policy_plan_base,
            "guard_address":policy_guard,
            "actual_metadata_config_and_guard":actual, "writes_per_byte":writes_per_byte,
            "import_checkpoints":import_events.len(), "publish_checkpoints":publish_events.len(),
            "writes":writes.iter().map(|event| {
                let write = event.kernel_write.as_ref().unwrap();
                json!({"sequence":event.sequence, "address":write.address,
                    "offset":write.offset, "bytes":write.bytes})
            }).collect::<Vec<_>>()});
        let raw_bytes = serde_json::to_vec_pretty(&raw).unwrap();
        std::fs::write(destination.join(format!("{name}.txin")), &input).unwrap();
        std::fs::write(destination.join(format!("{name}.imported.txin")),
            &imported_probe.borrow()[0]).unwrap();
        std::fs::write(destination.join(format!("{name}.json")), &raw_bytes).unwrap();
        policy_rows.push(json!({"name":name, "input_sha256":digest(&input),
            "evidence_sha256":digest(&raw_bytes)}));
    }
    // Keep the original seven-case control schedule and policy-config cases
    // intact. These extra raw Ledger imports exercise contextual checks after
    // wire admission; an earlier parse failure cannot accidentally pass them.
    let mut relation_rows = Vec::new();
    for (case_index, (name, input)) in input_with_invalid_entry_relations(&good).into_iter().enumerate() {
        ledger::validate_tx_execution_input_ready(&input)
            .expect("Entry relation fixture must pass full wire validation");
        let observer = TxPlaneExecutionObserver::new();
        let controller = TxPlaneTestController::default();
        controller.watch_kernel_memory(grant_count, 4, 6);
        watch_span(&controller, abi_start, live_abi_length, 10);
        controller.watch_kernel_instruction(entry_import, 101);
        controller.watch_kernel_instruction(directory_publish, 102);
        let result = stable_ledger::ResultProbe::default();
        let imported_probe = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut vm = BaseVMImpl::new("e04-entry-relations".into(), "1".into(), name.into(),
            ExecutionStrategy::ComplianceFocused, MEMORY_SIZE);
        vm.attach_test_support(10 + case_index as u64, observer.clone(), controller);
        bootstrap_txplane_with(&mut vm, &kernel, TransactionSource::Ledger {
            images: &images, domain_loads: &plans,
            module_runtime: Some(riscv32_vm::core::module_runtime::RuntimeImageRef::Validated(&runtime)),
            ledger: Box::new(stable_ledger::ObservedLedger {
                ledger: ledger_mock::LedgerMock::new(input.clone(), 500_000_000), result: result.clone(),
                imported: imported_probe.clone(),
            }), gas_limit: 500_000_000,
        }).expect("Entry relation fixture reaches the real Ledger import");
        let initial_abi = read_kernel_bytes(&mut vm, abi_start, live_abi_length);
        let status = vm.run_to_exit_status(MAX_STEPS);
        let events = observer.snapshot();
        let checkpoints = |tag| events.iter().filter(|event| {
            event.kind == Kind::KernelCheckpoint && event.call_id == Some(tag)
        }).count();
        assert_eq!(status.class, VmExitClass::KernelFault, "{name}: {}", status.detail);
        assert!(status.detail.contains("bad entry metadata import")
            && status.detail.contains("a0=0x00000025"), "{name}: {}", status.detail);
        assert_eq!(checkpoints(101), 1, "contextual check must run in Guest importer: {name}");
        assert_eq!(checkpoints(102), 0, "invalid relation must never publish directories: {name}");
        assert_eq!(events.iter().filter(|event| event.kind == Kind::EcallEnter
            && event.call_id == Some(0x82000001)).count(), 2, "size probe then real input claim");
        assert!(!events.iter().any(|event| event.kind == Kind::ContextInstalled
            || (event.kind == Kind::EcallEnter
                && matches!(event.call_id, Some(0x84000001 | 0x84000002)))));
        assert!(events.iter().filter_map(|event| event.kernel_write.as_ref())
            .filter(|write| write.tag == 6).all(|write| write.bytes.iter().all(|byte| *byte == 0)));
        assert!(!events.iter().filter_map(|event| event.kernel_write.as_ref())
            .any(|write| write.tag == 10), "relation validation precedes Entry row writes: {name}");
        assert_eq!(read_kernel_bytes(&mut vm, abi_start, live_abi_length), initial_abi);
        assert_eq!(read_kernel_bytes(&mut vm, grant_count, 4), [0; 4]);
        assert!(result.borrow().is_none(), "no Ledger Stage/Abort: {name}");
        assert_eq!(imported_probe.borrow().as_slice(), &[input.clone()],
            "Guest must receive the exact invalid relation, not repaired host input");
        let raw = json!({"name":name, "transaction_id":10+case_index,
            "input_sha256":digest(&input), "wire_validation_passed":true,
            "class":status.class.as_str(), "detail":status.detail,
            "import_checkpoints":checkpoints(101), "publish_checkpoints":checkpoints(102),
            "candidate_rows_unchanged":true, "grant_count":0,
            "events":events.iter().map(|event| json!({
                "sequence":event.sequence,"kind":format!("{:?}", event.kind),
                "call_id":event.call_id,"pc":event.pc,"status":event.status,
                "write":event.kernel_write.as_ref().map(|write| json!({
                    "tag":write.tag,"address":write.address,"offset":write.offset,"bytes":write.bytes})),
            })).collect::<Vec<_>>()});
        let raw_bytes = serde_json::to_vec_pretty(&raw).unwrap();
        std::fs::write(destination.join(format!("{name}.txin")), &input).unwrap();
        std::fs::write(destination.join(format!("{name}.imported.txin")),
            &imported_probe.borrow()[0]).unwrap();
        std::fs::write(destination.join(format!("{name}.json")), &raw_bytes).unwrap();
        relation_rows.push(json!({"name":name, "input_sha256":digest(&input),
            "evidence_sha256":digest(&raw_bytes)}));
    }
    let report = json!({"schema":"txplane.e04.txin-targets.v1", "kernel_sha256":digest(&kernel_bytes),
        "kernel_symbols_sha256":digest(&symbol_bytes),
        "contract_sha256":digest(&contract_bytes),"bpa_sha256":digest(&bpa),
        "grant_count_address":grant_count,"entry_import_address":entry_import,
        "directory_publish_address":directory_publish,
        "entry_metadata_arena_address":metadata_arena,"cases":rows,
        "policy_config_cases":policy_rows, "entry_relation_cases":relation_rows});
    let report_bytes = serde_json::to_vec_pretty(&report).unwrap();
    std::fs::write(destination.join("manifest.json"), &report_bytes).unwrap();
    // Direct stdout bypasses libtest's successful-test capture. The strict
    // component transcript seals these raw files only after all assertions ran.
    use std::io::Write;
    writeln!(std::io::stdout(), "\nE04_TXIN_PROOF test=e04_txin::root_handle_and_entry_are_rejected_by_real_kernel_before_user_or_effects manifest_sha256={}", digest(&report_bytes)).unwrap();
}
