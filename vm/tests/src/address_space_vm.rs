//! Independent VM acceptance tests for T2.
//!
//! One Rust method corresponds to one case in the T2 VM acceptance test design.
//! Known product gaps are ordinary failing assertions: no `ignore`, early-success
//! skip, test-side replacement state machine, or bug workaround is used here.

use host_call::memory::{MemoryTransactionOps, execute_memory_transaction};
use riscv32_vm::core::elf_loader::{ElfParseError, ElfParser};
use riscv32_vm::core::guest_memory::GuestMemory;
use riscv32_vm::core::memory_txn::MemoryTransaction;
use riscv32_vm::core::object_plane::materialize_objects;
use riscv32_vm::core::test_support::DiagnosticExecutionMode;
use riscv32_vm::core::txplane_loader::{RegionKind, plan_slot_geometry};
use riscv32_vm::core::{
    AccessKind, AddressSpaceProfileV1, BackingResidency, BaseVM, BaseVMImpl, CallGateConfig,
    ContextRecordV1, DeploymentPolicyV1, DomainArtifact, DomainImageCache, ExecutionStrategy,
    KernelEntryConfigV1, KernelPageClass, MemoryBackendConfig, MemoryRange, MemoryViewError,
    MemoryViewMetadata, ResourceRequestV1, TransactionSource, TrapRecordV1, VMState,
    bootstrap_identity_pages, bootstrap_txplane_with, materialize_artifacts, verify_deployment,
};
use txplane_abi::suite::stable_v1::core::{
    PAGE_R, PAGE_SIZE, PAGE_U, PAGE_W, PAGE_X, TXPLANE_ABI_V1,
};
use txplane_abi::suite::stable_v1::domain::domain_catalog::{
    DOMAIN_CATALOG_MAGIC, DomainCatalogV1,
};
use txplane_abi::suite::stable_v1::domain::domain_layout_table::{
    DOMAIN_LAYOUT_TABLE_MAGIC, DOMAIN_LAYOUT_TABLE_MAX_ENTRIES, DomainLayoutEntryV1,
    DomainLayoutTableV1,
};
use txplane_abi::suite::stable_v1::domain_image::{
    DomainImageHeaderV1, DomainLayoutV1, compute_domain_image_hash, validate_domain_image,
    validate_domain_image_integrity,
};
use txplane_abi::suite::stable_v1::hcall::{
    HCALL_CONTEXT, HCALL_MEMORY_ALLOC_ZERO, HCALL_MEMORY_BATCH,
};
use txplane_abi::suite::stable_v1::layout::{
    ArenaRangeV1, CanonicalLayoutError, LayoutError, LayoutSizesV1, ObjectArenaAllocator,
    ObjectArenaError, TXPLANE_SLOT_IMAGE_OFFSET, canonical_slot_regions_gk,
};
use txplane_abi::suite::stable_v1::memory::MemorySingleRequestV1;
use txplane_abi::suite::stable_v1::memory::MemoryTxnRequestV1;
use txplane_abi::suite::stable_v1::memory::{
    MEMORY_LOCAL_SPAN_FLAG, MEMORY_LOCAL_VIEW_REF, MemoryOpV1,
};
use txplane_abi::suite::stable_v1::trap::TrapCause;

const IMAGE_MEMORY_SIZE: usize = 0x10_0000;
const IMAGE_USER_BASE: u32 = 0x2_0000;
const IMAGE_SLOT_SPAN: u32 = 0x2_0000;
const IMAGE_ALLOC_BASE_PAGE: u32 = 0x80;
const IMAGE_ALLOC_LIMIT_PAGE: u32 = 0xF0;

fn image_profile() -> AddressSpaceProfileV1 {
    AddressSpaceProfileV1 {
        version: AddressSpaceProfileV1::VERSION,
        user_arena_base: IMAGE_USER_BASE,
        slot_span: IMAGE_SLOT_SPAN,
        object_arena_base: IMAGE_USER_BASE + 2 * IMAGE_SLOT_SPAN,
        kernel_base: 0x8_0000,
    }
}

fn image_backend_config() -> MemoryBackendConfig {
    MemoryBackendConfig {
        backend_page_count: (IMAGE_MEMORY_SIZE as u32) / PAGE_SIZE,
        alloc_base_page: IMAGE_ALLOC_BASE_PAGE,
        alloc_limit_page: IMAGE_ALLOC_LIMIT_PAGE,
        user_arena_base: IMAGE_USER_BASE,
        slot_span: IMAGE_SLOT_SPAN,
        max_slots: 2,
    }
}

#[path = "../fixtures/source.rs"]
mod source;
use source::contract_bytes;

fn verify_contract_bytes(bytes: &[u8]) -> Result<DomainArtifact, String> {
    let elf = ElfParser::parse_data(bytes).map_err(|error| format!("parse: {error:?}"))?;
    verify_deployment(
        &elf,
        ResourceRequestV1 {
            heap_size: Some(PAGE_SIZE),
            stack_size: Some(PAGE_SIZE),
        },
        &DeploymentPolicyV1::default(),
        IMAGE_SLOT_SPAN,
        TXPLANE_SLOT_IMAGE_OFFSET,
    )
    .map_err(|error| format!("verify: {error:?}"))
}

struct ImageFixture {
    tables: riscv32_vm::core::MemoryViewTable,
    memory: GuestMemory,
    cache: DomainImageCache,
    handle: u32,
}

impl ImageFixture {
    fn new() -> Self {
        let artifact = verify_contract_bytes(contract_bytes())
            .expect("source-built PIC must pass the production deployment verifier");
        let mut cache = DomainImageCache::new();
        let handle = cache.insert(7, artifact).expect("verified artifact");
        let mut tables = riscv32_vm::core::MemoryViewTable::new();
        tables
            .configure_with_profile(image_backend_config(), image_profile())
            .unwrap();
        let mut staging = riscv32_vm::core::VMState::new(IMAGE_MEMORY_SIZE);
        staging.memory_views = tables;
        materialize_artifacts(&mut cache, &mut staging)
            .expect("verified artifact materialization is test setup");
        let tables = staging.memory_views;
        let memory = staging.memory;
        Self {
            tables,
            memory,
            cache,
            handle,
        }
    }

    fn artifact(&self) -> &DomainArtifact {
        self.cache
            .resolve(self.handle)
            .expect("fixture image handle")
    }

    fn install(&mut self, slot: u32) -> u32 {
        let request =
            MemoryTxnRequestV1::create_view(slot, self.handle, 0, MemoryTxnRequestV1::BYTE_LEN);
        let mut transaction = MemoryTransaction::begin_with_images(&self.tables, &self.cache);
        let outcome =
            execute_memory_transaction(&mut transaction, &request, &[]).unwrap_or_else(|failure| {
                panic!(
                    "formal CREATE failed before commit for slot {slot}: status={} op={}",
                    failure.status, failure.failed_op_index
                )
            });
        transaction
            .commit(&mut self.tables, &mut self.memory)
            .unwrap_or_else(|error| panic!("formal CREATE commit failed for slot {slot}: {error}"));
        outcome.created_view_id
    }
}

fn artifact_sizes(artifact: &DomainArtifact) -> LayoutSizesV1 {
    let layout = artifact.header.layout;
    LayoutSizesV1 {
        code_size: layout.code_size,
        rodata_size: layout.rodata_size,
        data_size: layout.data_size,
        heap_size: layout.heap_size,
        stack_size: layout.stack_size,
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("word range"))
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn record_failure(failures: &mut Vec<String>, condition: bool, message: impl Into<String>) {
    if !condition {
        failures.push(message.into());
    }
}

fn finish_matrix(failures: Vec<String>) {
    assert!(
        failures.is_empty(),
        "{} acceptance dimension(s) failed:\n- {}",
        failures.len(),
        failures.join("\n- ")
    );
}

#[test]
fn t2_profile_and_slot_boundary_matrix() {
    let valid = image_profile();
    assert_eq!(valid.validate(), Ok(()));

    let mut cases = Vec::new();
    let mut p = valid;
    p.version += 1;
    cases.push(("version", p, LayoutError::UnsupportedVersion));
    p = valid;
    p.slot_span = 0;
    cases.push(("zero span", p, LayoutError::SlotSpanNotPowerOfTwo));
    p = valid;
    p.slot_span = PAGE_SIZE / 2;
    cases.push(("sub-page span", p, LayoutError::SlotSpanNotPowerOfTwo));
    p = valid;
    p.slot_span = 3 * PAGE_SIZE;
    cases.push((
        "non-power-of-two span",
        p,
        LayoutError::SlotSpanNotPowerOfTwo,
    ));
    p = valid;
    p.user_arena_base += PAGE_SIZE;
    cases.push(("misaligned user arena", p, LayoutError::NotPageAligned));
    p = valid;
    p.object_arena_base = p.user_arena_base;
    cases.push(("region order", p, LayoutError::RegionOrder));
    for (name, profile, expected) in cases {
        assert_eq!(profile.validate(), Err(expected), "case={name}");
    }

    assert_eq!(valid.max_slots(), 2);
    for slot in [0, valid.max_slots() - 1] {
        let expected =
            u64::from(valid.user_arena_base) + u64::from(slot) * u64::from(valid.slot_span);
        assert_eq!(
            valid.slot_base(slot).map(u64::from),
            Some(expected),
            "slot={slot}"
        );
        assert!(valid.contains_user_slot(expected as u32));
    }
    for slot in [valid.max_slots(), u32::MAX] {
        assert_eq!(valid.slot_base(slot), None, "illegal slot={slot}");
    }

    let mut table = riscv32_vm::core::MemoryViewTable::new();
    table
        .configure_with_profile(image_backend_config(), valid)
        .unwrap();
    let before = format!("{table:?}");
    assert_eq!(
        table.create_slot_view(valid.max_slots()),
        Err(MemoryViewError::InvalidRange)
    );
    assert_eq!(
        format!("{table:?}"),
        before,
        "failed create changed table state"
    );

    // The VM must consume the frozen region boundaries, not trust a host-supplied
    // max_slots large enough to place a user view in the object arena.
    let mut widened = riscv32_vm::core::MemoryViewTable::new();
    let mut config = image_backend_config();
    config.max_slots = valid.max_slots() + 1;
    let before = format!("{widened:?}");
    assert_eq!(
        widened.configure_with_profile(config, valid),
        Err(MemoryViewError::InvalidRange)
    );
    assert_eq!(
        format!("{widened:?}"),
        before,
        "invalid configuration changed the table"
    );
    // Even a later low-level reconfiguration cannot widen the pinned profile.
    widened
        .configure_with_profile(image_backend_config(), valid)
        .unwrap();
    widened.configure(config);
    let before = format!("{widened:?}");
    assert_eq!(
        widened.create_slot_view(valid.max_slots()),
        Err(MemoryViewError::InvalidRange),
        "[VM][ABI] backend configuration admitted a slot beginning at object_arena_base"
    );
    assert_eq!(format!("{widened:?}"), before);
}

#[test]
fn t2_canonical_layout_and_permission_matrix() {
    let mut fixture = ImageFixture::new();
    let artifact = fixture.artifact().clone();
    let slot_base = IMAGE_USER_BASE;
    let expected =
        canonical_slot_regions_gk(slot_base, IMAGE_SLOT_SPAN, &artifact_sizes(&artifact))
            .expect("verified image must have canonical geometry");
    assert_eq!(expected.stack.end, slot_base + IMAGE_SLOT_SPAN);
    assert_eq!(expected.stack_guard.end, expected.stack.base);
    assert_eq!(expected.stack_guard.len(), PAGE_SIZE);

    let view = fixture.install(0);
    let mut failures = Vec::new();
    let checks = [
        ("code fetch", expected.code, AccessKind::Execute, true),
        ("code write", expected.code, AccessKind::Write, false),
        ("rodata read", expected.rodata, AccessKind::Read, true),
        ("rodata write", expected.rodata, AccessKind::Write, false),
        (
            "data write",
            expected.data,
            AccessKind::Write,
            expected.data.len() != 0,
        ),
        ("heap write", expected.heap, AccessKind::Write, true),
        ("stack write", expected.stack, AccessKind::Write, true),
    ];
    for (name, region, access, should_pass) in checks {
        if region.is_empty() {
            continue;
        }
        for address in [region.base, region.end - 1] {
            let actual = fixture
                .tables
                .validate_user_range(view, address, 1, access)
                .is_ok();
            record_failure(
                &mut failures,
                actual == should_pass,
                format!("{name} at 0x{address:08X}: expected {should_pass}, got {actual}"),
            );
        }
    }
    record_failure(
        &mut failures,
        fixture
            .tables
            .validate_user_range(view, expected.stack_guard.base, 1, AccessKind::Read)
            .is_err(),
        "canonical stack guard is mapped",
    );
    if expected.heap.end < expected.stack_guard.base {
        record_failure(
            &mut failures,
            fixture
                .tables
                .validate_user_range(view, expected.heap.end, 1, AccessKind::Read)
                .is_err(),
            "heap-to-guard gap is mapped (legacy sequential stack geometry leaked in)",
        );
    }

    let (_, code) = artifact
        .section(txplane_abi::suite::stable_v1::domain_image::section_kind::CODE)
        .expect("artifact code section");
    if code.len() as u32 % PAGE_SIZE != 0 {
        let tail_va = expected.code.base + code.len() as u32;
        if let Ok(segments) = fixture
            .tables
            .translate_kernel(tail_va, 1, AccessKind::Read)
        {
            record_failure(
                &mut failures,
                fixture.memory.load_byte(segments[0].0).ok() == Some(0),
                "code file tail was not zero-filled",
            );
        }
    }

    let oversized = LayoutSizesV1 {
        code_size: PAGE_SIZE,
        rodata_size: 0,
        data_size: 0,
        heap_size: IMAGE_SLOT_SPAN,
        stack_size: PAGE_SIZE,
    };
    assert_eq!(
        canonical_slot_regions_gk(slot_base, IMAGE_SLOT_SPAN, &oversized),
        Err(CanonicalLayoutError::RegionsOverlap)
    );
    finish_matrix(failures);
}

#[test]
fn t2_all_layout_consumers_are_consistent() {
    let layouts = [
        (
            "small",
            DomainLayoutV1 {
                version: txplane_abi::suite::stable_v1::domain_image::DOMAIN_LAYOUT_VERSION_V1,
                code_size: 4,
                rodata_size: 0,
                data_size: 0,
                heap_size: 0,
                stack_size: PAGE_SIZE,
            },
        ),
        (
            "non-page",
            DomainLayoutV1 {
                version: txplane_abi::suite::stable_v1::domain_image::DOMAIN_LAYOUT_VERSION_V1,
                code_size: PAGE_SIZE + 3,
                rodata_size: 7,
                data_size: PAGE_SIZE + 1,
                heap_size: PAGE_SIZE,
                stack_size: 2 * PAGE_SIZE,
            },
        ),
        (
            "normal",
            DomainLayoutV1 {
                version: txplane_abi::suite::stable_v1::domain_image::DOMAIN_LAYOUT_VERSION_V1,
                code_size: 2 * PAGE_SIZE,
                rodata_size: PAGE_SIZE,
                data_size: PAGE_SIZE,
                heap_size: 2 * PAGE_SIZE,
                stack_size: 2 * PAGE_SIZE,
            },
        ),
        (
            "near-limit",
            DomainLayoutV1 {
                version: txplane_abi::suite::stable_v1::domain_image::DOMAIN_LAYOUT_VERSION_V1,
                code_size: PAGE_SIZE,
                rodata_size: 0,
                data_size: 0,
                heap_size: IMAGE_SLOT_SPAN - TXPLANE_SLOT_IMAGE_OFFSET - 2 * PAGE_SIZE,
                stack_size: PAGE_SIZE,
            },
        ),
    ];
    let mut failures = Vec::new();
    for (name, layout) in layouts {
        let sizes = LayoutSizesV1 {
            code_size: layout.code_size,
            rodata_size: layout.rodata_size,
            data_size: layout.data_size,
            heap_size: layout.heap_size,
            stack_size: layout.stack_size,
        };
        let canonical = canonical_slot_regions_gk(IMAGE_USER_BASE, IMAGE_SLOT_SPAN, &sizes);
        let planned = plan_slot_geometry(&layout, 0, IMAGE_USER_BASE, IMAGE_SLOT_SPAN);
        record_failure(
            &mut failures,
            layout.fits_slot(IMAGE_SLOT_SPAN, TXPLANE_SLOT_IMAGE_OFFSET) == canonical.is_ok(),
            format!("{name}: shared ABI fits_slot disagrees with canonical guard geometry"),
        );
        match (canonical, planned) {
            (Ok(c), Ok(p)) => {
                let expected = [
                    (RegionKind::Code, c.code),
                    (RegionKind::Rodata, c.rodata),
                    (RegionKind::Data, c.data),
                    (RegionKind::Heap, c.heap),
                    (RegionKind::Stack, c.stack),
                ];
                for (kind, range) in expected {
                    if range.is_empty() {
                        record_failure(
                            &mut failures,
                            p.region(kind).is_none(),
                            format!("{name}/{kind:?}: empty canonical region was emitted"),
                        );
                    } else if let Some(actual) = p.region(kind) {
                        record_failure(
                            &mut failures,
                            actual.base == range.base && actual.pages * PAGE_SIZE == range.len(),
                            format!("{name}/{kind:?}: canonical={range:?}, loader={actual:?}"),
                        );
                    } else {
                        failures.push(format!(
                            "{name}/{kind:?}: production loader omitted region {range:?}"
                        ));
                    }
                }
                record_failure(
                    &mut failures,
                    p.stack_top == c.stack.end,
                    format!(
                        "{name}: loader stack_top=0x{:08X}, canonical=0x{:08X}",
                        p.stack_top, c.stack.end
                    ),
                );
            }
            (Err(_), Err(_)) => {}
            (left, right) => failures.push(format!(
                "{name}: canonical/loader accept stage differs: {left:?} vs {right:?}"
            )),
        }
    }
    finish_matrix(failures);
}

#[test]
fn t2_deployment_verifier_basic_matrix() {
    let base = contract_bytes().to_vec();
    assert!(
        verify_contract_bytes(&base).is_ok(),
        "valid ET_DYN baseline"
    );
    let mut failures = Vec::new();

    for (name, offset, value, expected) in [
        ("ELF64", 4usize, 2u8, "UnsupportedClass"),
        ("big-endian", 5, 2, "UnsupportedDataEncoding"),
    ] {
        let mut bytes = base.clone();
        bytes[offset] = value;
        let error = ElfParser::parse_data(&bytes).expect_err(name);
        record_failure(
            &mut failures,
            format!("{error:?}").contains(expected),
            format!("{name}: unstable parse class {error:?}"),
        );
    }
    let mut wrong_machine = base.clone();
    wrong_machine[18..20].copy_from_slice(&3u16.to_le_bytes());
    assert!(matches!(
        ElfParser::parse_data(&wrong_machine),
        Err(ElfParseError::UnsupportedMachine(3))
    ));

    let mut executable = base.clone();
    executable[16..18].copy_from_slice(&2u16.to_le_bytes());
    let executable_elf = ElfParser::parse_data(&executable).expect("ET_EXEC still parses");
    record_failure(
        &mut failures,
        matches!(
            verify_deployment(
                &executable_elf,
                ResourceRequestV1 {
                    heap_size: Some(PAGE_SIZE),
                    stack_size: Some(PAGE_SIZE)
                },
                &DeploymentPolicyV1::default(),
                IMAGE_SLOT_SPAN,
                TXPLANE_SLOT_IMAGE_OFFSET
            ),
            Err(riscv32_vm::core::DeployError::NotPositionIndependent { .. })
        ),
        "ET_EXEC was not rejected as NotPositionIndependent",
    );

    let phoff = read_u32(&base, 28) as usize;
    let mut writable_executable = base.clone();
    write_u32(&mut writable_executable, phoff + 24, 7);
    record_failure(
        &mut failures,
        verify_contract_bytes(&writable_executable).is_err(),
        "RWX PT_LOAD was accepted",
    );

    let mut bad_sizes = base.clone();
    let filesz = read_u32(&bad_sizes, phoff + 16);
    write_u32(&mut bad_sizes, phoff + 20, filesz.saturating_sub(1));
    match std::panic::catch_unwind(|| verify_contract_bytes(&bad_sizes)) {
        Ok(Err(_)) => {}
        Ok(Ok(_)) => failures.push("PT_LOAD filesz > memsz was accepted".into()),
        Err(_) => failures
            .push("PT_LOAD filesz > memsz panicked instead of returning a typed rejection".into()),
    }

    let mut no_sections = base.clone();
    write_u32(&mut no_sections, 32, 0);
    no_sections[48..50].copy_from_slice(&0u16.to_le_bytes());
    no_sections[50..52].copy_from_slice(&0u16.to_le_bytes());
    record_failure(
        &mut failures,
        verify_contract_bytes(&no_sections).is_ok(),
        "sectionless PT_LOAD image was not handled from program headers",
    );

    let code_offset = read_u32(&base, phoff + 4) as usize;
    let mut illegal_code = no_sections;
    illegal_code[code_offset..code_offset + 4].copy_from_slice(&0u32.to_le_bytes());
    record_failure(
        &mut failures,
        verify_contract_bytes(&illegal_code).is_err(),
        "sectionless RX PT_LOAD containing an invalid RV32IM instruction was accepted (ISA/CFI scan absent)",
    );
    finish_matrix(failures);
}

#[test]
fn t2_domain_image_hash_and_validation_detect_tampering() {
    let artifact = verify_contract_bytes(contract_bytes()).expect("baseline artifact");
    let repeated = verify_contract_bytes(contract_bytes()).expect("repeat artifact");
    assert_eq!(artifact.header.image_hash, repeated.header.image_hash);
    assert_eq!(artifact.bytes, repeated.bytes);
    assert!(validate_domain_image(&artifact.bytes).is_ok());
    assert!(validate_domain_image_integrity(&artifact.bytes).is_ok());
    assert!(
        DomainArtifact::from_bytes(artifact.bytes.clone(), &artifact.header.image_hash).is_ok()
    );

    let mut zeroed = artifact.bytes.to_vec();
    zeroed[DomainImageHeaderV1::IMAGE_HASH_OFFSET..DomainImageHeaderV1::IMAGE_HASH_OFFSET + 32]
        .fill(0);
    assert_eq!(
        host_call::compute::host_call_sha256_impl(&zeroed).unwrap(),
        artifact.header.image_hash
    );
    assert_eq!(
        host_call::compute::host_call_sha256_impl(contract_bytes()).unwrap(),
        artifact.header.source_hash
    );

    let mut cases = Vec::new();
    for (name, offset) in [
        ("magic", 0),
        ("format version", 4),
        ("ABI version", 16),
        ("ISA profile", 20),
        ("layout version", 28),
        ("entry", 52),
        ("section table range", 56),
    ] {
        let mut changed = artifact.bytes.to_vec();
        write_u32(&mut changed, offset, u32::MAX);
        cases.push((name, changed));
    }
    for (name, offset) in [
        ("heap metadata", 44),
        ("source_hash", 68),
        ("image_hash", DomainImageHeaderV1::IMAGE_HASH_OFFSET),
    ] {
        let mut changed = artifact.bytes.to_vec();
        changed[offset] ^= 1;
        cases.push((name, changed));
    }
    for (name, kind) in [
        (
            "code",
            txplane_abi::suite::stable_v1::domain_image::section_kind::CODE,
        ),
        (
            "rodata",
            txplane_abi::suite::stable_v1::domain_image::section_kind::RODATA,
        ),
        (
            "data template",
            txplane_abi::suite::stable_v1::domain_image::section_kind::DATA_TEMPLATE,
        ),
        (
            "relocations",
            txplane_abi::suite::stable_v1::domain_image::section_kind::RELOCATION_TABLE,
        ),
    ] {
        if let Some((section, bytes)) = artifact.section(kind) {
            if !bytes.is_empty() {
                let mut changed = artifact.bytes.to_vec();
                changed[section.file_offset as usize] ^= 0x80;
                cases.push((name, changed));
            }
        }
    }
    let mut extended = artifact.bytes.to_vec();
    extended.push(0);
    cases.push(("trailing bytes", extended));
    cases.push((
        "truncation",
        artifact.bytes[..artifact.bytes.len() - 1].to_vec(),
    ));

    // Both registration APIs must refuse a damaged artifact before it becomes
    // resolvable by MemoryTransaction. Neither index nor its next handle changes.
    let mut cache = DomainImageCache::new();
    let baseline_handle = cache.insert(7, artifact.clone()).unwrap();
    let before = format!("{cache:?}");
    for (name, bytes) in cases {
        assert!(
            validate_domain_image_integrity(&bytes).is_err(),
            "{name} accepted by full validator"
        );
        let candidate = DomainArtifact {
            encoding: riscv32_vm::core::domain_image::ArtifactEncoding::DomainImageV1,
            header: DomainImageHeaderV1::from_le_bytes(&bytes).unwrap(),
            bytes: bytes.into(),
            ..artifact.clone()
        };
        assert!(
            cache.insert(8, candidate.clone()).is_err(),
            "{name} accepted by auto-handle cache"
        );
        assert!(
            cache
                .insert_with_handle(8, baseline_handle + 1, candidate)
                .is_err(),
            "{name} accepted by explicit-handle cache"
        );
        assert_eq!(format!("{cache:?}"), before, "{name} changed cache state");
        assert!(cache.resolve(baseline_handle + 1).is_none());
    }

    let mut wrong_header = artifact.clone();
    wrong_header.header.layout.heap_size ^= 1;
    assert!(
        cache.insert(8, wrong_header).is_err(),
        "unchecked decoded header entered cache"
    );
    assert_eq!(format!("{cache:?}"), before);

    let (code_section, _) = artifact
        .section(txplane_abi::suite::stable_v1::domain_image::section_kind::CODE)
        .expect("code section");
    let mut replaced = artifact.bytes.to_vec();
    replaced[code_section.file_offset as usize] ^= 0x80;
    assert!(
        validate_domain_image(&replaced).is_ok(),
        "payload mutation must remain structurally valid"
    );
    let forged_hash = compute_domain_image_hash(&replaced).unwrap();
    replaced[DomainImageHeaderV1::IMAGE_HASH_OFFSET..DomainImageHeaderV1::IMAGE_HASH_OFFSET + 32]
        .copy_from_slice(&forged_hash);
    assert!(
        validate_domain_image_integrity(&replaced).is_ok(),
        "self-consistency is not authentication"
    );
    assert!(
        DomainArtifact::from_bytes(replaced, &artifact.header.image_hash).is_err(),
        "replacement must not match the trusted deployment digest"
    );
    assert_eq!(cache.insert(8, artifact).unwrap(), baseline_handle + 1);
}

#[test]
fn t2_pic_two_slot_instantiation_shares_only_immutable_pages() {
    let mut fixture = ImageFixture::new();
    let artifact = fixture.artifact().clone();
    let view0 = fixture.install(0);
    let view1 = fixture.install(1);
    let geometry0 = plan_slot_geometry(
        &artifact.header.layout,
        artifact.header.domain_entry_offset,
        IMAGE_USER_BASE,
        IMAGE_SLOT_SPAN,
    )
    .unwrap();
    let geometry1 = plan_slot_geometry(
        &artifact.header.layout,
        artifact.header.domain_entry_offset,
        IMAGE_USER_BASE + IMAGE_SLOT_SPAN,
        IMAGE_SLOT_SPAN,
    )
    .unwrap();

    for kind in [RegionKind::Code, RegionKind::Rodata] {
        let Some(left) = geometry0.region(kind) else {
            continue;
        };
        let right = geometry1
            .region(kind)
            .expect("same immutable class in both slots");
        let left_binding = fixture.tables.global_binding(left.base).unwrap();
        let right_binding = fixture.tables.global_binding(right.base).unwrap();
        assert_eq!(
            left_binding.backend_page, right_binding.backend_page,
            "{kind:?} was copied instead of shared"
        );
        assert_eq!(
            fixture
                .tables
                .validate_user_range(view0, left.base, 1, AccessKind::Write),
            Err(MemoryViewError::PermissionDenied)
        );
    }

    for kind in [RegionKind::Data, RegionKind::Heap, RegionKind::Stack] {
        let Some(left) = geometry0.region(kind) else {
            continue;
        };
        let right = geometry1
            .region(kind)
            .expect("same private class in both slots");
        let left_binding = fixture.tables.global_binding(left.base).unwrap();
        let right_binding = fixture.tables.global_binding(right.base).unwrap();
        assert_ne!(
            left_binding.backend_page, right_binding.backend_page,
            "{kind:?} backing shared across slots"
        );
        assert_eq!(left_binding.private_owner, Some(0));
        assert_eq!(right_binding.private_owner, Some(1));
        assert_eq!(
            fixture
                .memory
                .load_byte(left_binding.backend_page * PAGE_SIZE)
                .unwrap(),
            0,
            "{kind:?} slot0 baseline not zero"
        );
        assert_eq!(
            fixture
                .memory
                .load_byte(right_binding.backend_page * PAGE_SIZE)
                .unwrap(),
            0,
            "{kind:?} slot1 baseline not zero"
        );
    }

    let heap0 = geometry0.region(RegionKind::Heap).expect("fixture heap");
    let heap1 = geometry1.region(RegionKind::Heap).expect("fixture heap");
    let backend0 = fixture
        .tables
        .translate_user(view0, heap0.base, 1, AccessKind::Write)
        .unwrap()[0]
        .0;
    let backend1 = fixture
        .tables
        .translate_user(view1, heap1.base, 1, AccessKind::Read)
        .unwrap()[0]
        .0;
    fixture.memory.store_byte(backend0, 0xA5).unwrap();
    assert_eq!(
        fixture.memory.load_byte(backend1).unwrap(),
        0,
        "private mutation crossed slot boundary"
    );
    assert_eq!(geometry1.entry_pc - geometry0.entry_pc, IMAGE_SLOT_SPAN);
}

fn compact_table() -> riscv32_vm::core::MemoryViewTable {
    let mut table = riscv32_vm::core::MemoryViewTable::new();
    table
        .configure_with_profile(image_backend_config(), image_profile())
        .unwrap();
    table
}

fn bind_adopted_page(
    table: &mut riscv32_vm::core::MemoryViewTable,
    va: u32,
    backend_page: u32,
    perm: u16,
) -> u32 {
    let span = table
        .adopt_backend_span(backend_page, 1)
        .expect("adopt page");
    table.bind_global(va, 1, span, 0, perm).expect("bind page");
    span
}

#[test]
fn t2_memory_view_access_and_slot_isolation_matrix() {
    let mut table = compact_table();
    let slot0 = IMAGE_USER_BASE;
    let slot1 = IMAGE_USER_BASE + IMAGE_SLOT_SPAN;
    let code0 = slot0;
    let data0 = slot0 + PAGE_SIZE;
    let hole0 = slot0 + 2 * PAGE_SIZE;
    let code1 = slot1;
    let object = slot1 + IMAGE_SLOT_SPAN;
    let kernel = 0x8_0000;

    bind_adopted_page(&mut table, code0, 1, PAGE_R | PAGE_X);
    bind_adopted_page(&mut table, data0, 2, PAGE_R | PAGE_W);
    bind_adopted_page(&mut table, code1, 3, PAGE_R | PAGE_X);
    bind_adopted_page(&mut table, object, 4, PAGE_R | PAGE_W);
    bind_adopted_page(&mut table, kernel, 5, PAGE_R | PAGE_W);
    table.mark_kernel_only(kernel, 1).unwrap();
    let view0 = table
        .create_view(MemoryViewMetadata::user_slot(
            0,
            slot0,
            slot0 + IMAGE_SLOT_SPAN - PAGE_SIZE,
            slot0 + IMAGE_SLOT_SPAN,
        ))
        .unwrap();
    let view1 = table
        .create_view(MemoryViewMetadata::user_slot(
            1,
            slot1,
            slot1 + IMAGE_SLOT_SPAN - PAGE_SIZE,
            slot1 + IMAGE_SLOT_SPAN,
        ))
        .unwrap();
    table
        .set_view_perm(view0, code0, 1, PAGE_U | PAGE_R | PAGE_X)
        .unwrap();
    table
        .set_view_perm(view0, data0, 1, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    table
        .set_view_perm(view0, object, 1, PAGE_U | PAGE_R)
        .unwrap();
    table
        .set_view_perm(view1, code1, 1, PAGE_U | PAGE_R | PAGE_X)
        .unwrap();

    let matrix = [
        ("code fetch", code0, 4, AccessKind::Execute, true),
        ("code load", code0, 4, AccessKind::Read, true),
        ("code store", code0, 4, AccessKind::Write, false),
        ("data load", data0, 4, AccessKind::Read, true),
        ("data store", data0, 4, AccessKind::Write, true),
        ("data fetch", data0, 4, AccessKind::Execute, false),
        ("hole", hole0, 1, AccessKind::Read, false),
        ("foreign", code1, 4, AccessKind::Execute, false),
        ("kernel", kernel, 4, AccessKind::Read, false),
        ("authorized object", object, 4, AccessKind::Read, true),
        ("zero length", u32::MAX, 0, AccessKind::Read, true),
        (
            "cross page into hole",
            data0 + PAGE_SIZE - 2,
            4,
            AccessKind::Read,
            false,
        ),
        ("RV32 wrap", u32::MAX - 1, 4, AccessKind::Read, false),
    ];
    for (name, address, len, access, expected) in matrix {
        assert_eq!(
            table
                .validate_user_range(view0, address, len, access)
                .is_ok(),
            expected,
            "case={name} address=0x{address:08X}"
        );
    }

    // Drive the interpreter's ordinary load path and verify USER -> KERNEL keeps
    // the source view active while reporting the same denial as MemoryView.
    let mut machine = GateMachine::new(true);
    let context = machine.fresh_context();
    machine
        .issue_raw_context(&context, ContextRecordV1::BYTE_LEN as u32)
        .unwrap();
    let active_before = machine
        .vm
        .diagnostic_snapshot()
        .unwrap()
        .active_memory_view();
    machine.vm.get_state_mut().set_register(3, GATE_SLOT1);
    let lw_x4_x3 = 3 << 15 | 0x2 << 12 | 4 << 7 | 0x03;
    machine.vm.execute_instruction(lw_x4_x3, false).unwrap();
    let after = machine.vm.diagnostic_snapshot().unwrap();
    assert_eq!(after.mode(), DiagnosticExecutionMode::Kernel);
    assert_eq!(after.active_memory_view(), active_before);
    assert_eq!(machine.trap().cause, TrapCause::LoadAccess as u32);

    let before = format!("{table:?}");
    assert_eq!(
        table.set_view_perm(view0, code1, 1, PAGE_U | PAGE_R | PAGE_X),
        Err(MemoryViewError::PermissionDenied),
        "[VM] a slot-1 immutable executable page was projectable into slot-0"
    );
    assert_eq!(
        format!("{table:?}"),
        before,
        "failed foreign projection changed state"
    );
}

#[test]
fn t2_physical_alias_wx_and_page_owner_are_enforced() {
    let mut table = compact_table();
    let slot0 = IMAGE_USER_BASE;
    let slot1 = IMAGE_USER_BASE + IMAGE_SLOT_SPAN;
    let view0 = table
        .create_view(MemoryViewMetadata::user_slot(
            0,
            slot0,
            slot0 + IMAGE_SLOT_SPAN - PAGE_SIZE,
            slot0 + IMAGE_SLOT_SPAN,
        ))
        .unwrap();
    let view1 = table
        .create_view(MemoryViewMetadata::user_slot(
            1,
            slot1,
            slot1 + IMAGE_SLOT_SPAN - PAGE_SIZE,
            slot1 + IMAGE_SLOT_SPAN,
        ))
        .unwrap();
    let shared = table.adopt_backend_span(7, 1).unwrap();

    table
        .bind_global(slot0, 1, shared, 0, PAGE_R | PAGE_X)
        .unwrap();
    let before = format!("{table:?}");
    assert_eq!(
        table.bind_global(slot1, 1, shared, 0, PAGE_R | PAGE_W),
        Err(MemoryViewError::PermissionDenied),
        "same physical page formed RX/RW aliases"
    );
    assert_eq!(format!("{table:?}"), before);
    table.unbind_global(slot0, 1).unwrap();

    table
        .bind_global(slot0 + PAGE_SIZE, 1, shared, 0, PAGE_R | PAGE_W)
        .unwrap();
    table
        .set_view_perm(view0, slot0 + PAGE_SIZE, 1, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    assert_eq!(
        table
            .global_binding(slot0 + PAGE_SIZE)
            .unwrap()
            .private_owner,
        Some(0)
    );
    let before = format!("{table:?}");
    assert_eq!(
        table.bind_global(slot1, 1, shared, 0, PAGE_R | PAGE_X),
        Err(MemoryViewError::PermissionDenied),
        "private writable backing formed an executable alias"
    );
    assert_eq!(format!("{table:?}"), before);

    table.clear_view_perm(view0, slot0 + PAGE_SIZE, 1).unwrap();
    table.unbind_global(slot0 + PAGE_SIZE, 1).unwrap();
    table
        .bind_global(slot1 + PAGE_SIZE, 1, shared, 0, PAGE_R | PAGE_W)
        .unwrap();
    assert_eq!(
        table
            .global_binding(slot1 + PAGE_SIZE)
            .unwrap()
            .private_owner,
        Some(0),
        "owner was laundered by unbind/rebind"
    );
    let before = format!("{table:?}");
    assert_eq!(
        table.set_view_perm(view1, slot1 + PAGE_SIZE, 1, PAGE_U | PAGE_R),
        Err(MemoryViewError::PermissionDenied),
        "slot-0 private backing was projected to slot-1"
    );
    assert_eq!(format!("{table:?}"), before);
}

#[test]
fn t2_kernel_projection_and_fetch_boundary_matrix() {
    let mut table = compact_table();
    let slot0 = IMAGE_USER_BASE;
    let kernel_code = image_profile().kernel_base;
    let kernel_data = kernel_code + PAGE_SIZE;
    let object_rx = slot0 + 2 * IMAGE_SLOT_SPAN;
    let view = table
        .create_view(MemoryViewMetadata::user_slot(
            0,
            slot0,
            slot0 + IMAGE_SLOT_SPAN - PAGE_SIZE,
            slot0 + IMAGE_SLOT_SPAN,
        ))
        .unwrap();
    let code_span = bind_adopted_page(&mut table, kernel_code, 10, PAGE_R | PAGE_X);
    bind_adopted_page(&mut table, kernel_data, 11, PAGE_R | PAGE_W);
    bind_adopted_page(&mut table, object_rx, 12, PAGE_R | PAGE_X);
    bind_adopted_page(&mut table, slot0, 13, PAGE_R | PAGE_X);
    bind_adopted_page(&mut table, kernel_code - PAGE_SIZE, 14, PAGE_R | PAGE_X);
    bind_adopted_page(&mut table, kernel_code + 2 * PAGE_SIZE, 15, PAGE_R | PAGE_X);
    table.mark_kernel_code(kernel_code, 1).unwrap();
    table.mark_kernel_only(kernel_data, 1).unwrap();
    assert!(table.translate_kernel_code(kernel_code, 4).is_ok());
    assert_eq!(
        table.translate_kernel_code(kernel_data, 4),
        Err(MemoryViewError::PermissionDenied)
    );
    assert_eq!(
        table.set_view_perm(view, kernel_code, 1, PAGE_U | PAGE_R | PAGE_X),
        Err(MemoryViewError::PermissionDenied)
    );
    assert_eq!(
        table.set_view_perm(view, kernel_data, 1, PAGE_U | PAGE_R),
        Err(MemoryViewError::PermissionDenied)
    );

    let mut failures = Vec::new();
    for (address, pages) in [
        (slot0, 1),
        (object_rx, 1),
        (kernel_code - PAGE_SIZE, 1),
        (kernel_code - PAGE_SIZE, 2),
    ] {
        let before = format!("{table:?}");
        let result = table.mark_kernel_code(address, pages);
        record_failure(
            &mut failures,
            result == Err(MemoryViewError::PermissionDenied),
            format!("out-of-kernel classification at {address:#x}/{pages} pages: {result:?}"),
        );
        record_failure(
            &mut failures,
            format!("{table:?}") == before,
            "rejected classification changed mapping/backing metadata",
        );
        assert_eq!(
            table.translate_kernel_code(address, 4),
            Err(MemoryViewError::PermissionDenied)
        );
    }
    assert_eq!(
        table.translate_kernel_code(kernel_code + 2 * PAGE_SIZE, 4),
        Err(MemoryViewError::PermissionDenied),
        "an unclassified kernel-range RX gap is not kernel code"
    );

    // A valid kernel VA must not bless a pre-existing object alias of its backing.
    let candidate = kernel_code + 3 * PAGE_SIZE;
    let object_alias = object_rx + PAGE_SIZE;
    let candidate_span = bind_adopted_page(&mut table, candidate, 16, PAGE_R | PAGE_X);
    table
        .bind_global(object_alias, 1, candidate_span, 0, PAGE_R | PAGE_X)
        .unwrap();
    let before = format!("{table:?}");
    assert_eq!(
        table.mark_kernel_code(candidate, 1),
        Err(MemoryViewError::PermissionDenied)
    );
    assert_eq!(format!("{table:?}"), before);
    table.unbind_global(object_alias, 1).unwrap();
    table.mark_kernel_code(candidate, 1).unwrap();

    // Nor may the same outside alias be introduced after the backing is classified.
    let before = format!("{table:?}");
    assert_eq!(
        table.bind_global(object_alias, 1, candidate_span, 0, PAGE_R | PAGE_X),
        Err(MemoryViewError::PermissionDenied)
    );
    assert_eq!(format!("{table:?}"), before);
    table
        .bind_global(candidate + PAGE_SIZE, 1, candidate_span, 0, PAGE_R | PAGE_X)
        .unwrap();
    assert!(
        table
            .translate_kernel_code(candidate + PAGE_SIZE, 4)
            .is_ok()
    );

    let original = table.global_binding(kernel_code).unwrap();
    match table.unbind_global(kernel_code, 1) {
        Err(_) => {}
        Ok(_) => {
            table
                .bind_global(
                    kernel_code,
                    1,
                    code_span,
                    original.span_page,
                    PAGE_R | PAGE_X,
                )
                .unwrap();
            record_failure(
                &mut failures,
                table.global_binding(kernel_code).unwrap().kernel_page
                    == Some(KernelPageClass::Code),
                "KernelCode class disappeared across unbind/rebind",
            );
            record_failure(
                &mut failures,
                table.set_view_perm(view, kernel_code, 1, PAGE_U | PAGE_R | PAGE_X)
                    == Err(MemoryViewError::PermissionDenied),
                "rebound former kernel page became USER executable",
            );
        }
    }
    finish_matrix(failures);
}

const GATE_MEMORY_SIZE: usize = 0x1_2000;
const GATE_ENTRY: u32 = 0x1000;
const GATE_CONTROL: u32 = 0x2000;
const GATE_REQUEST: u32 = 0x3000;
const GATE_RESPONSE: u32 = 0x4000;
const GATE_STACK_PAGE: u32 = 0x5000;
const GATE_KERNEL_END: u32 = 0x6000;
const GATE_SLOT0: u32 = 0x8000;
const GATE_SLOT1: u32 = 0xC000;
const GATE_SLOT_SPAN: u32 = 0x4000;
const GATE_USER0_DATA: u32 = 0x9000;
const GATE_USER0_STACK: u32 = 0xB000;
const GATE_USER1_DATA: u32 = 0xD000;
const GATE_USER1_STACK: u32 = 0xF000;
const GATE_CONTEXT: u32 = GATE_REQUEST + 0x100;
const GATE_INITIAL_GAS: u64 = 10_000_000;

struct GateMachine {
    vm: BaseVMImpl,
    user0: u32,
}

impl GateMachine {
    fn new(ready: bool) -> Self {
        let mut vm = BaseVMImpl::new(
            "t2-gate".into(),
            "1".into(),
            "independent T2 fixture".into(),
            ExecutionStrategy::DevelopmentFriendly,
            GATE_MEMORY_SIZE,
        );
        let state = vm.get_state_mut();
        state.pc = GATE_ENTRY;
        state.preserve_guest_sp = true;
        state.memory_views.configure(MemoryBackendConfig {
            backend_page_count: GATE_MEMORY_SIZE as u32 / PAGE_SIZE,
            alloc_base_page: GATE_MEMORY_SIZE as u32 / PAGE_SIZE,
            alloc_limit_page: GATE_MEMORY_SIZE as u32 / PAGE_SIZE,
            user_arena_base: GATE_SLOT0,
            slot_span: GATE_SLOT_SPAN,
            max_slots: 2,
        });
        for (va, pages, perm) in [
            (GATE_ENTRY, 1, PAGE_R | PAGE_X),
            (GATE_CONTROL, 1, PAGE_R),
            (GATE_REQUEST, 1, PAGE_R | PAGE_W),
            (GATE_RESPONSE, 1, PAGE_R | PAGE_W),
            (GATE_STACK_PAGE, 1, PAGE_R | PAGE_W),
            (GATE_SLOT0, 1, PAGE_R | PAGE_X),
            (GATE_USER0_DATA, 1, PAGE_R | PAGE_W),
            (GATE_USER0_STACK, 1, PAGE_R | PAGE_W),
            (GATE_SLOT1, 1, PAGE_R | PAGE_X),
            (GATE_USER1_DATA, 1, PAGE_R | PAGE_W),
            (GATE_USER1_STACK, 1, PAGE_R | PAGE_W),
        ] {
            bootstrap_identity_pages(&mut state.memory_views, va, pages, perm, None).unwrap();
        }
        state.memory_views.mark_kernel_code(GATE_ENTRY, 1).unwrap();
        for va in [GATE_CONTROL, GATE_REQUEST, GATE_RESPONSE, GATE_STACK_PAGE] {
            state.memory_views.mark_kernel_only(va, 1).unwrap();
        }
        let boot_view = state
            .memory_views
            .create_view(MemoryViewMetadata::kernel_boot())
            .unwrap();
        let user0 = state
            .memory_views
            .create_view(MemoryViewMetadata::user_slot(
                0,
                GATE_SLOT0,
                GATE_USER0_STACK,
                GATE_USER0_STACK + PAGE_SIZE,
            ))
            .unwrap();
        let user1 = state
            .memory_views
            .create_view(MemoryViewMetadata::user_slot(
                1,
                GATE_SLOT1,
                GATE_USER1_STACK,
                GATE_USER1_STACK + PAGE_SIZE,
            ))
            .unwrap();
        for (view, code, data, stack) in [
            (user0, GATE_SLOT0, GATE_USER0_DATA, GATE_USER0_STACK),
            (user1, GATE_SLOT1, GATE_USER1_DATA, GATE_USER1_STACK),
        ] {
            state
                .memory_views
                .set_view_perm(view, code, 1, PAGE_U | PAGE_R | PAGE_X)
                .unwrap();
            state
                .memory_views
                .set_view_perm(view, data, 1, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
            state
                .memory_views
                .set_view_perm(view, stack, 1, PAGE_U | PAGE_R | PAGE_W)
                .unwrap();
        }
        if ready {
            state
                .memory_views
                .publish_cold_backing(0, 1, user0)
                .unwrap();
            state
                .memory_views
                .publish_cold_backing(1, 2, user1)
                .unwrap();
        }
        vm.enable_call_gate(CallGateConfig {
            kernel_entry: KernelEntryConfigV1 {
                abi_version: TXPLANE_ABI_V1,
                entry_pc: GATE_ENTRY,
                stack_top: GATE_KERNEL_END,
                control_page_va: GATE_CONTROL,
            },
            initial_memory_view: boot_view,
            user_slot_span: GATE_SLOT_SPAN,
            user_range: MemoryRange::new(GATE_SLOT0, GATE_SLOT1 + GATE_SLOT_SPAN),
            kernel_range: MemoryRange::new(0, GATE_KERNEL_END),
            initial_gas: GATE_INITIAL_GAS,
        })
        .unwrap();
        Self { vm, user0 }
    }

    fn fresh_context(&self) -> ContextRecordV1 {
        let mut gpr = [0u32; ContextRecordV1::GPR_COUNT];
        gpr[2] = GATE_USER0_STACK + PAGE_SIZE - 16;
        ContextRecordV1 {
            target_memory_view: self.user0,
            next_pc: GATE_SLOT0,
            gpr,
        }
    }

    fn issue_raw_context(&mut self, record: &ContextRecordV1, len: u32) -> Result<(), String> {
        let state = self.vm.get_state_mut();
        state
            .memory
            .write_bytes(GATE_CONTEXT, &record.to_le_bytes())
            .unwrap();
        state.set_register(10, GATE_CONTEXT);
        state.set_register(11, len);
        state.set_register(12, 0);
        state.set_register(13, 0);
        state.set_register(17, HCALL_CONTEXT);
        self.vm.execute_instruction(0x0000_0073, false)
    }

    fn trap(&self) -> TrapRecordV1 {
        let state = self.vm.get_state();
        let bytes: Vec<u8> = (0..TrapRecordV1::BYTE_LEN)
            .map(|offset| {
                state
                    .memory
                    .load_byte(GATE_CONTROL + offset as u32)
                    .unwrap()
            })
            .collect();
        TrapRecordV1::from_le_bytes(&bytes).expect("interpreter trap record")
    }
}

fn encode_jal(rd: u32, offset: i32) -> u32 {
    let imm = offset as u32;
    (imm >> 20 & 1) << 31
        | (imm >> 1 & 0x3FF) << 21
        | (imm >> 11 & 1) << 20
        | (imm >> 12 & 0xFF) << 12
        | rd << 7
        | 0x6F
}

fn encode_jalr(rd: u32, rs1: u32, immediate: i32) -> u32 {
    (immediate as u32 & 0xFFF) << 20 | rs1 << 15 | rd << 7 | 0x67
}

fn encode_beq(rs1: u32, rs2: u32, offset: i32) -> u32 {
    let imm = offset as u32;
    (imm >> 12 & 1) << 31
        | (imm >> 5 & 0x3F) << 25
        | rs2 << 20
        | rs1 << 15
        | (imm >> 1 & 0xF) << 8
        | (imm >> 11 & 1) << 7
        | 0x63
}

#[test]
fn t2_user_control_flow_stays_in_current_slot() {
    let mut own = GateMachine::new(true);
    own.issue_raw_context(&own.fresh_context(), ContextRecordV1::BYTE_LEN as u32)
        .unwrap();
    own.vm.execute_instruction(encode_jal(1, 8), false).unwrap();
    assert_eq!(own.vm.get_state().pc, GATE_SLOT0 + 8);
    assert_eq!(own.vm.get_state().get_register(1), GATE_SLOT0 + 4);

    // Invalid direct targets fail static admission, before any USER execution.
    use txplane_abi::support::rv32_verify::{verify_regions, ExecutableRegion, Isa};
    for word in [encode_jal(1, (GATE_SLOT1 - GATE_SLOT0) as i32), encode_beq(0, 0, 2), encode_beq(0, 1, 2)] {
        let bytes: Vec<_> = [word, 0x00008067].iter().flat_map(|word| word.to_le_bytes()).collect();
        assert!(verify_regions(&[ExecutableRegion { address: GATE_SLOT0, bytes: &bytes, memory_size: 8 }],
            &[GATE_SLOT0], Isa::Rv32im, true).is_err());
    }
    // Indirect targets retain slot rejection before committing the link register.
    let mut foreign = GateMachine::new(true);
    foreign.issue_raw_context(&foreign.fresh_context(), ContextRecordV1::BYTE_LEN as u32).unwrap();
    foreign.vm.get_state_mut().set_register(1, 0xA5A5_A5A5);
    foreign.vm.get_state_mut().set_register(3, GATE_SLOT1);
    foreign.vm.execute_instruction(encode_jalr(1, 3, 0), false).unwrap();
    let trap = foreign.trap();
    assert_eq!(trap.cause, TrapCause::BadJump as u32);
    assert_eq!(trap.trap_pc, GATE_SLOT0);
    assert_eq!(trap.gpr[1], 0xA5A5_A5A5, "failed JALR committed rd");

    let mut nx = GateMachine::new(true);
    nx.issue_raw_context(&nx.fresh_context(), ContextRecordV1::BYTE_LEN as u32)
        .unwrap();
    nx.vm.get_state_mut().set_register(3, GATE_USER0_DATA);
    nx.vm
        .execute_instruction(encode_jalr(1, 3, 0), false)
        .unwrap();
    assert_eq!(nx.trap().cause, TrapCause::InstructionAccess as u32);

    let mut bit0 = GateMachine::new(true);
    bit0.issue_raw_context(&bit0.fresh_context(), ContextRecordV1::BYTE_LEN as u32)
        .unwrap();
    bit0.vm.get_state_mut().set_register(3, GATE_SLOT0 + 5);
    bit0.vm
        .execute_instruction(encode_jalr(1, 3, 0), false)
        .unwrap();
    assert_eq!(
        bit0.vm.get_state().pc,
        GATE_SLOT0 + 4,
        "JALR did not clear bit 0"
    );

    let mut taken = GateMachine::new(true);
    taken.issue_raw_context(&taken.fresh_context(), ContextRecordV1::BYTE_LEN as u32).unwrap();
    taken.vm.execute_instruction(encode_beq(0, 0, 8), false).unwrap();
    assert_eq!(taken.vm.get_state().pc, GATE_SLOT0 + 8);

    let mut not_taken = GateMachine::new(true);
    not_taken
        .issue_raw_context(&not_taken.fresh_context(), ContextRecordV1::BYTE_LEN as u32)
        .unwrap();
    not_taken.vm.get_state_mut().set_register(5, 1);
    not_taken
        .vm
        .execute_instruction(encode_beq(5, 0, 8), false)
        .unwrap();
    assert_eq!(
        not_taken.vm.get_state().pc,
        GATE_SLOT0 + 4,
        "not-taken branch validated unused target"
    );
}

fn encode_ops(ops: &[MemoryOpV1]) -> Vec<u8> {
    ops.iter().flat_map(MemoryOpV1::to_le_bytes).collect()
}

#[test]
fn t2_memory_batch_wire_and_local_refs_match_kernel() {
    // A valid backward local span reference is resolved by the production decoder.
    let mut tables = compact_table();
    let mut memory = GuestMemory::new(IMAGE_MEMORY_SIZE);
    let valid_ops = [
        MemoryOpV1::alloc_zero(1),
        MemoryOpV1 {
            perm: PAGE_R | PAGE_W,
            ..MemoryOpV1::bind_global_span(0, IMAGE_USER_BASE, 1, MEMORY_LOCAL_SPAN_FLAG, 0)
        },
    ];
    let valid_bytes = encode_ops(&valid_ops);
    let request =
        MemoryTxnRequestV1::ops_only(valid_ops.len() as u32, MemoryTxnRequestV1::BYTE_LEN);
    assert!(request.validate(MemoryTxnRequestV1::BYTE_LEN + valid_bytes.len() as u32));
    let mut transaction = MemoryTransaction::begin(&tables);
    let outcome = execute_memory_transaction(&mut transaction, &request, &valid_bytes)
        .expect("backward local span ref must decode");
    transaction.commit(&mut tables, &mut memory).unwrap();
    assert_eq!(outcome.created_spans.len(), 1);
    assert!(tables.global_binding(IMAGE_USER_BASE).is_some());

    // A forward reference reports the exact first failed operation and publishes nothing.
    let before = format!("{tables:?}");
    let future_ops = [
        MemoryOpV1 {
            perm: PAGE_R,
            ..MemoryOpV1::bind_global_span(
                0,
                IMAGE_USER_BASE + PAGE_SIZE,
                1,
                MEMORY_LOCAL_SPAN_FLAG | 1,
                0,
            )
        },
        MemoryOpV1::alloc_zero(1),
    ];
    let future_bytes = encode_ops(&future_ops);
    let future_request = MemoryTxnRequestV1::ops_only(2, MemoryTxnRequestV1::BYTE_LEN);
    let mut failed = MemoryTransaction::begin(&tables);
    let failure = execute_memory_transaction(&mut failed, &future_request, &future_bytes)
        .expect_err("future local ref must fail");
    assert_eq!(failure.failed_op_index, 0);
    assert_eq!(format!("{tables:?}"), before);

    // Reject the legacy producer-authored executable layout:
    // every non-empty canonical region gets ALLOC + BIND + USER projection.
    let image_fixture = ImageFixture::new();
    let regions = canonical_slot_regions_gk(
        IMAGE_USER_BASE,
        IMAGE_SLOT_SPAN,
        &artifact_sizes(image_fixture.artifact()),
    )
    .expect("verified image has canonical Kernel geometry");
    let mut kernel_ops = Vec::new();
    let mut local_span_ordinal = 0u32;
    for (range, global_perm, user_perm) in [
        (regions.boot, PAGE_R | PAGE_W, PAGE_U | PAGE_R | PAGE_W),
        (regions.code, PAGE_R | PAGE_X, PAGE_U | PAGE_R | PAGE_X),
        (regions.rodata, PAGE_R, PAGE_U | PAGE_R),
        (regions.data, PAGE_R | PAGE_W, PAGE_U | PAGE_R | PAGE_W),
        (regions.heap, PAGE_R | PAGE_W, PAGE_U | PAGE_R | PAGE_W),
        (regions.stack, PAGE_R | PAGE_W, PAGE_U | PAGE_R | PAGE_W),
    ] {
        if range.is_empty() {
            continue;
        }
        let pages = range.len() / PAGE_SIZE;
        kernel_ops.push(MemoryOpV1::alloc_zero(pages));
        kernel_ops.push(MemoryOpV1 {
            perm: global_perm,
            ..MemoryOpV1::bind_global_span(
                0,
                range.base,
                pages,
                MEMORY_LOCAL_SPAN_FLAG | local_span_ordinal,
                0,
            )
        });
        kernel_ops.push(MemoryOpV1::set_view_perm(
            MEMORY_LOCAL_VIEW_REF,
            range.base,
            pages,
            user_perm,
        ));
        local_span_ordinal += 1;
    }
    let kernel_bytes = encode_ops(&kernel_ops);
    let kernel_request = MemoryTxnRequestV1::create_view(
        0,
        image_fixture.handle,
        kernel_ops.len() as u32,
        MemoryTxnRequestV1::BYTE_LEN,
    );
    let mut kernel_tx =
        MemoryTransaction::begin_with_images(&image_fixture.tables, &image_fixture.cache);
    let legacy_result = execute_memory_transaction(&mut kernel_tx, &kernel_request, &kernel_bytes);
    assert!(legacy_result.is_err(), "producer-authored RX must fail before publication");
    // The current producer delegates installation to the admitted-image capability.
    let kernel_request = MemoryTxnRequestV1::create_view(0, image_fixture.handle, 0, MemoryTxnRequestV1::BYTE_LEN);
    let mut kernel_tx = MemoryTransaction::begin_with_images(&image_fixture.tables, &image_fixture.cache);
    let kernel_result = execute_memory_transaction(&mut kernel_tx, &kernel_request, &[]);

    let single = MemorySingleRequestV1::new(MemoryOpV1::alloc_zero(1));
    let single_bytes = single.to_le_bytes();
    let decoded = MemorySingleRequestV1::from_le_bytes(&single_bytes).unwrap();
    assert!(
        decoded.validate(
            txplane_abi::suite::stable_v1::memory::opcode_for_single_call(HCALL_MEMORY_ALLOC_ZERO,)
                .unwrap(),
        )
    );

    let mut failures = Vec::new();
    record_failure(
        &mut failures,
        kernel_result.is_ok(),
        format!(
            "[ABI][Kernel][VM-host] Kernel-shaped CREATE/BIND bytes rejected: {kernel_result:?}"
        ),
    );
    record_failure(
        &mut failures,
        single_bytes.len() == 36,
        "[ABI][VM] frozen single-op request length drifted (not a current Kernel integration check)",
    );
    finish_matrix(failures);
}

#[test]
fn t2_memory_transaction_failure_is_atomic() {
    // Backing write failure: the shadow table and cloned backing must both roll back.
    let mut tables = riscv32_vm::core::MemoryViewTable::new();
    tables.configure(MemoryBackendConfig {
        backend_page_count: 8,
        alloc_base_page: 4,
        alloc_limit_page: 8,
        user_arena_base: 0,
        slot_span: 4 * PAGE_SIZE,
        max_slots: 1,
    });
    let mut memory = GuestMemory::new((5 * PAGE_SIZE) as usize);
    memory.store_byte(0, 0x5A).unwrap();
    let before = format!("{tables:?}");
    let mut transaction = MemoryTransaction::begin(&tables);
    MemoryTransactionOps::alloc_zero_span(&mut transaction, 2).unwrap();
    let error = transaction
        .commit(&mut tables, &mut memory)
        .expect_err("second zero page is outside GuestMemory");
    assert!(
        error.contains("out of bounds"),
        "typed backing error lost: {error}"
    );
    assert_eq!(
        format!("{tables:?}"),
        before,
        "failed backing commit published table state"
    );
    assert_eq!(
        memory.load_byte(0).unwrap(),
        0x5A,
        "failed backing commit modified old bytes"
    );

    // Response-after-commit: the batch removes its own output page. Top-level
    // validation succeeds, so a correct implementation must either stage response
    // publication or roll the mapping change back when response writing fails.
    let mut gate = GateMachine::new(true);
    let request = MemoryTxnRequestV1::ops_only(1, MemoryTxnRequestV1::BYTE_LEN);
    let op = MemoryOpV1::unbind_global(GATE_RESPONSE, 1);
    let mut input = request.to_le_bytes().to_vec();
    input.extend_from_slice(&op.to_le_bytes());
    gate.vm
        .get_state_mut()
        .memory
        .write_bytes(GATE_REQUEST, &input)
        .unwrap();
    let binding_before = gate
        .vm
        .get_state()
        .memory_views
        .global_binding(GATE_RESPONSE);
    {
        let state = gate.vm.get_state_mut();
        state.set_register(10, GATE_REQUEST);
        state.set_register(11, input.len() as u32);
        state.set_register(12, GATE_RESPONSE);
        state.set_register(
            13,
            txplane_abi::suite::stable_v1::memory::MEMORY_TXN_RESPONSE_V3_SIZE as u32,
        );
        state.set_register(17, HCALL_MEMORY_BATCH);
    }
    let result = gate.vm.execute_instruction(0x0000_0073, false);
    assert!(
        result.is_err(),
        "the response write unexpectedly succeeded after unmapping itself"
    );
    assert_eq!(
        gate.vm
            .get_state()
            .memory_views
            .global_binding(GATE_RESPONSE),
        binding_before,
        "[VM] batch committed its unbind even though response publication failed: {result:?}"
    );
}

fn state_snapshot(state: &VMState) -> (u32, [u32; 32], String) {
    let mut registers = [0u32; 32];
    for (index, value) in registers.iter_mut().enumerate() {
        *value = state.get_register(index);
    }
    (state.pc, registers, format!("{:?}", state.memory_views))
}

#[test]
fn t2_context_wire_validation_and_fresh_registers() {
    let mut valid = GateMachine::new(true);
    for index in 1..32 {
        valid
            .vm
            .get_state_mut()
            .set_register(index, 0xCC00_0000 | index as u32);
    }
    let mut fresh = valid.fresh_context();
    fresh.gpr[10] = 10;
    fresh.gpr[11] = 11;
    fresh.gpr[12] = 12;
    fresh.gpr[13] = 13;
    valid
        .issue_raw_context(&fresh, ContextRecordV1::BYTE_LEN as u32)
        .unwrap();
    let diagnostic = valid.vm.diagnostic_snapshot().expect("gate snapshot");
    assert_eq!(diagnostic.mode(), DiagnosticExecutionMode::User);
    assert_eq!(diagnostic.active_memory_view(), valid.user0);
    for index in 0..32 {
        let expected = fresh.gpr[index];
        assert_eq!(
            valid.vm.get_state().get_register(index),
            expected,
            "fresh GPR x{index} retained old residue"
        );
    }

    for (name, mutate) in [
        ("unaligned pc", 0u32),
        ("bad sp", 1u32),
        ("nonzero x0", 2u32),
        ("dead view", 3u32),
    ] {
        let mut machine = GateMachine::new(true);
        let mut record = machine.fresh_context();
        match mutate {
            0 => record.next_pc += 2,
            1 => record.gpr[2] += 1,
            2 => record.gpr[0] = 1,
            _ => record.target_memory_view = 0x7FFF_FFFF,
        }
        let before = state_snapshot(machine.vm.get_state());
        machine
            .issue_raw_context(&record, ContextRecordV1::BYTE_LEN as u32)
            .unwrap();
        let after = state_snapshot(machine.vm.get_state());
        assert_eq!(
            machine.vm.diagnostic_snapshot().unwrap().mode(),
            DiagnosticExecutionMode::Kernel,
            "case={name}"
        );
        // HCALL status/a1 and the normal synchronous PC advance are allowed; all
        // other architectural state must stay on the kernel side.
        assert_eq!(after.0, before.0 + 4, "case={name}: unexpected kernel PC");
        assert_eq!(
            after.1[1..10],
            before.1[1..10],
            "case={name}: unrelated GPR changed"
        );
        assert_eq!(after.2, before.2, "case={name}: table changed");
    }

    let mut failures = Vec::new();
    let mut not_ready = GateMachine::new(false);
    let record = not_ready.fresh_context();
    not_ready
        .issue_raw_context(&record, ContextRecordV1::BYTE_LEN as u32)
        .unwrap();
    record_failure(
        &mut failures,
        not_ready.vm.diagnostic_snapshot().unwrap().mode() == DiagnosticExecutionMode::Kernel,
        "[VM] Context activated a view with no published READY backing",
    );

    let mut producer = GateMachine::new(true);
    let record = producer.fresh_context();
    producer
        .vm
        .get_state_mut()
        .memory
        .write_bytes(GATE_CONTEXT, &record.to_le_bytes())
        .unwrap();
    {
        let state = producer.vm.get_state_mut();
        state.set_register(10, GATE_CONTEXT);
        state.set_register(11, ContextRecordV1::BYTE_LEN as u32);
        state.set_register(12, 0);
        state.set_register(13, 0);
        state.set_register(17, HCALL_CONTEXT);
    }
    producer.vm.execute_instruction(0x0000_0073, false).unwrap();
    record_failure(
        &mut failures,
        producer.vm.diagnostic_snapshot().unwrap().mode() == DiagnosticExecutionMode::User,
        format!(
            "[ABI][Kernel][VM] current direct Context producer did not enter USER; a0 status={}",
            producer.vm.get_state().get_register(10)
        ),
    );
    finish_matrix(failures);
}

fn dlt_row(handle: u32) -> DomainLayoutEntryV1 {
    DomainLayoutEntryV1 {
        domain_image_handle: handle,
        layout: DomainLayoutV1 {
            version: txplane_abi::suite::stable_v1::domain_image::DOMAIN_LAYOUT_VERSION_V1,
            code_size: PAGE_SIZE,
            rodata_size: 0,
            data_size: 0,
            heap_size: PAGE_SIZE,
            stack_size: PAGE_SIZE,
        },
    }
}

fn synthetic_kernel_elf() -> Vec<u8> {
    let boot = txplane_abi::suite::stable_v1::layout::KERNEL_BASE;
    let unified_entry = txplane_abi::suite::stable_v1::layout::KERNEL_ENTRY_PC;
    let mut bytes = vec![0u8; 0x204];
    bytes[0..4].copy_from_slice(b"\x7FELF");
    bytes[4] = 1;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    bytes[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
    write_u32(&mut bytes, 20, 1);
    write_u32(&mut bytes, 24, boot);
    write_u32(&mut bytes, 28, 52);
    bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
    bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
    bytes[44..46].copy_from_slice(&2u16.to_le_bytes());
    bytes[46..48].copy_from_slice(&40u16.to_le_bytes());
    write_u32(&mut bytes, 52, 1); // PT_LOAD
    write_u32(&mut bytes, 56, 0x100);
    write_u32(&mut bytes, 60, boot);
    write_u32(&mut bytes, 64, boot);
    write_u32(&mut bytes, 68, 4);
    write_u32(&mut bytes, 72, 4);
    write_u32(&mut bytes, 76, 5); // R|X
    write_u32(&mut bytes, 80, PAGE_SIZE);
    write_u32(&mut bytes, 84, 1); // PT_LOAD
    write_u32(&mut bytes, 88, 0x200);
    write_u32(&mut bytes, 92, unified_entry);
    write_u32(&mut bytes, 96, unified_entry);
    write_u32(&mut bytes, 100, 4);
    write_u32(&mut bytes, 104, 4);
    write_u32(&mut bytes, 108, 5); // R|X
    write_u32(&mut bytes, 112, PAGE_SIZE);
    write_u32(&mut bytes, 0x100, 0x0000_0013); // nop
    write_u32(&mut bytes, 0x200, 0x0000_0013); // nop
    let note = &txplane_abi::configuration::EXECUTION_CONFIG_NOTE;
    bytes.extend_from_slice(note);
    write_u32(&mut bytes, 100, 4 + note.len() as u32);
    write_u32(&mut bytes, 104, 4 + note.len() as u32);
    bytes
}

#[test]
fn t2_bootstrap_publishes_complete_dlt_before_kernel_runs() {
    let mut failures = Vec::new();
    assert!(!DomainLayoutTableV1::from_entries(&[]).is_valid());
    assert!(DomainLayoutTableV1::from_entries(&[dlt_row(1)]).is_valid());
    let full: Vec<_> = (1..=DOMAIN_LAYOUT_TABLE_MAX_ENTRIES as u32)
        .map(dlt_row)
        .collect();
    assert!(DomainLayoutTableV1::from_entries(&full).is_valid());
    let mut overflow = full.clone();
    overflow.push(dlt_row(0xFFFF));
    let overflow_table = DomainLayoutTableV1::from_entries(&overflow);
    record_failure(
        &mut failures,
        !overflow_table.is_valid(),
        format!(
            "[ABI] capacity+1 rows were silently truncated to {}",
            overflow_table.entry_count
        ),
    );
    record_failure(
        &mut failures,
        !DomainLayoutTableV1::from_entries(&[dlt_row(0)]).is_valid(),
        "[ABI] zero image handle accepted in DLT0",
    );
    record_failure(
        &mut failures,
        !DomainLayoutTableV1::from_entries(&[dlt_row(1), dlt_row(1)]).is_valid(),
        "[ABI] duplicate image handle accepted in DLT0",
    );
    let mut malformed = dlt_row(1);
    malformed.layout.version = u32::MAX;
    record_failure(
        &mut failures,
        !DomainLayoutTableV1::from_entries(&[malformed]).is_valid(),
        "[ABI] malformed layout accepted in DLT0",
    );

    let kernel =
        ElfParser::parse_data(&synthetic_kernel_elf()).expect("synthetic FC00 kernel parses");
    let contract = ElfParser::parse_data(contract_bytes()).expect("source-built contract parses");
    let contracts = vec![("basic_fibonacci".to_string(), &contract)];
    let mut vm = BaseVMImpl::new(
        "t2-dlt".into(),
        "1".into(),
        "DLT-before-first-instruction".into(),
        ExecutionStrategy::ComplianceFocused,
        0x1_0000_0000,
    );
    match bootstrap_txplane_with(
        &mut vm,
        &kernel,
        TransactionSource::HostEncoded {
            contracts: &contracts,
            objects: &[],
        },
    ) {
        Err(error) => failures.push(format!(
            "synthetic valid bootstrap failed before DLT inspection: {error}"
        )),
        Ok(report) => {
            let profile = txplane_abi::suite::stable_v1::layout::ADDRESS_SPACE_PROFILE_V1;
            let root_slot = txplane_abi::suite::stable_v1::core::SLOT_ID_ROOT;
            let root_base = profile.slot_base(root_slot).expect("root slot in profile");
            record_failure(
                &mut failures,
                vm.get_state()
                    .memory_views
                    .backing_identity(root_slot)
                    .is_none(),
                "[VM-host] bootstrap preloaded a logical Slot0 backing before GK MEMORY CREATE",
            );
            record_failure(
                &mut failures,
                (1..16).all(|view| {
                    vm.get_state()
                        .memory_views
                        .resolve_view(view)
                        .is_none_or(|metadata| metadata.owner_slot != root_slot)
                }),
                "[VM-host] bootstrap published a Slot0 user view before GK MEMORY CREATE",
            );
            record_failure(
                &mut failures,
                vm.get_state()
                    .memory_views
                    .global_binding(root_base + TXPLANE_SLOT_IMAGE_OFFSET)
                    .is_none(),
                "[VM-host] bootstrap installed a Slot0 GlobalMap image alias before GK MEMORY CREATE",
            );

            let va = DomainLayoutTableV1::reservation_address();
            match vm.get_state().memory_views.global_binding(va) {
                None => failures.push(format!(
                    "[VM-host] DLT0 at 0x{va:08X} is not mapped before Kernel runs"
                )),
                Some(binding) => {
                    record_failure(
                        &mut failures,
                        binding.kernel_page == Some(KernelPageClass::Data),
                        "DLT0 is not kernel-only",
                    );
                    match vm.get_state().memory_views.kernel_backend_address(va, 16) {
                        Err(error) => {
                            failures.push(format!("DLT0 backing cannot be read: {error:?}"))
                        }
                        Ok(segments) => {
                            let address = segments[0].0;
                            let words: Vec<u32> = (0..4)
                                .map(|index| {
                                    vm.get_state()
                                        .memory
                                        .load_word(address + index * 4)
                                        .unwrap()
                                })
                                .collect();
                            record_failure(
                                &mut failures,
                                words[0] == DOMAIN_LAYOUT_TABLE_MAGIC,
                                format!("DLT0 magic absent: 0x{:08X}", words[0]),
                            );
                            record_failure(
                                &mut failures,
                                words[2] as usize == report.domains.len(),
                                format!(
                                    "DLT0 rows={} verified domains={}",
                                    words[2],
                                    report.domains.len()
                                ),
                            );
                        }
                    }
                }
            }

            let va = DomainCatalogV1::reservation_address();
            match vm.get_state().memory_views.global_binding(va) {
                None => failures.push(format!(
                    "[VM-host] DCT0 at 0x{va:08X} is not mapped before Kernel runs"
                )),
                Some(binding) => {
                    record_failure(
                        &mut failures,
                        binding.kernel_page == Some(KernelPageClass::Data),
                        "DCT0 is not kernel-only",
                    );
                    match vm.get_state().memory_views.kernel_backend_address(va, 36) {
                        Err(error) => {
                            failures.push(format!("DCT0 backing cannot be read: {error:?}"))
                        }
                        Ok(segments) => {
                            let address = segments[0].0;
                            let words: Vec<u32> = (0..9)
                                .map(|index| {
                                    vm.get_state()
                                        .memory
                                        .load_word(address + index * 4)
                                        .unwrap()
                                })
                                .collect();
                            record_failure(
                                &mut failures,
                                words[0] == DOMAIN_CATALOG_MAGIC,
                                format!("DCT0 magic absent: 0x{:08X}", words[0]),
                            );
                            record_failure(
                                &mut failures,
                                words[2] as usize == report.domains.len(),
                                format!(
                                    "DCT0 rows={} verified domains={}",
                                    words[2],
                                    report.domains.len()
                                ),
                            );
                            record_failure(
                                &mut failures,
                                words[3] == words[4],
                                "DCT0 root target does not name its first row",
                            );
                            record_failure(
                                &mut failures,
                                words[7] == report.verified[0].domain_entry_offset,
                                format!(
                                    "DCT0 entry RVA=0x{:08X}, verified RVA=0x{:08X}",
                                    words[7], report.verified[0].domain_entry_offset
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
    finish_matrix(failures);
}

#[test]
fn t2_backing_lifecycle_restores_only_allowed_state() {
    let mut fixture = ImageFixture::new();
    let artifact = fixture.artifact().clone();
    let view = fixture.install(0);
    let geometry = plan_slot_geometry(
        &artifact.header.layout,
        artifact.header.domain_entry_offset,
        IMAGE_USER_BASE,
        IMAGE_SLOT_SPAN,
    )
    .unwrap();
    let heap = geometry.region(RegionKind::Heap).expect("fixture heap");
    let backend = fixture
        .tables
        .translate_user(view, heap.base, 4, AccessKind::Write)
        .unwrap()[0]
        .0;
    fixture.memory.write_bytes(backend, &[0xA5; 4]).unwrap();
    fixture.memory.write_bytes(backend + 1, &[0x5A; 2]).unwrap();
    assert_eq!(
        fixture.tables.dirty_backend_pages(0, &fixture.memory),
        vec![backend / PAGE_SIZE],
        "dirty pages must deduplicate physical writes"
    );

    let retire = MemoryTxnRequestV1::retire_backing(1, view, 0, MemoryTxnRequestV1::BYTE_LEN);
    let mut transaction = MemoryTransaction::begin_with_images(&fixture.tables, &fixture.cache);
    execute_memory_transaction(&mut transaction, &retire, &[]).expect("retire prepare");
    transaction
        .commit(&mut fixture.tables, &mut fixture.memory)
        .expect("retire commit");
    assert!(
        !fixture.tables.contains_view(view),
        "retired view stayed reachable"
    );
    let retired = fixture
        .tables
        .backing_probe(0, &fixture.memory)
        .expect("retired backing probe");
    assert_eq!(retired.residency, BackingResidency::Retired);
    assert_eq!(
        retired.frozen_dirty_backend_pages,
        vec![backend / PAGE_SIZE]
    );

    let restore = MemoryTxnRequestV1::create_view_over(
        0,
        fixture.handle,
        0,
        MemoryTxnRequestV1::BYTE_LEN,
        true,
    );
    let mut restore_tx = MemoryTransaction::begin_with_images(&fixture.tables, &fixture.cache);
    let restored = execute_memory_transaction(&mut restore_tx, &restore, &[]);
    assert!(
        restored.is_ok(),
        "[VM-host] same-domain RETIRED-resident restore must succeed and rewrite only frozen dirty pages; got {restored:?}"
    );
    let outcome = restored.unwrap();
    assert_ne!(
        outcome.created_view_id, view,
        "ViewID was reused after retirement"
    );
    restore_tx
        .commit(&mut fixture.tables, &mut fixture.memory)
        .unwrap();
    assert_eq!(
        fixture
            .tables
            .backing_probe(0, &fixture.memory)
            .unwrap()
            .residency,
        BackingResidency::Active
    );
}

#[test]
fn t2_reclaim_cache_and_residency_preserve_determinism() {
    let artifact = verify_contract_bytes(contract_bytes()).unwrap();
    let mut cache = DomainImageCache::new();
    let h1 = cache
        .insert(1, artifact.clone())
        .expect("verified first artifact");
    let h2 = cache.insert(2, artifact).expect("verified second artifact");
    let mut staging = riscv32_vm::core::VMState::new(IMAGE_MEMORY_SIZE);
    staging.memory_views = compact_table();
    materialize_artifacts(&mut cache, &mut staging).unwrap();
    assert_eq!(
        cache.resolve(h1).unwrap().spans,
        cache.resolve(h2).unwrap().spans,
        "identical immutable artifacts did not share cache spans"
    );

    let mut vm = BaseVMImpl::new(
        "reclaim-test".to_string(),
        "1".to_string(),
        "whole-machine reclaim acceptance".to_string(),
        ExecutionStrategy::ComplianceFocused,
        0x20_000,
    );
    let state = vm.get_state_mut();
    state.memory_views.configure(MemoryBackendConfig {
        backend_page_count: 0x20,
        alloc_base_page: 0x10,
        alloc_limit_page: 0x20,
        user_arena_base: 0,
        slot_span: 4 * PAGE_SIZE,
        max_slots: 1,
    });
    let view = state
        .memory_views
        .create_view(MemoryViewMetadata::user_slot(
            0,
            0,
            3 * PAGE_SIZE,
            4 * PAGE_SIZE,
        ))
        .unwrap();
    let span = state.memory_views.adopt_backend_span(1, 1).unwrap();
    state
        .memory_views
        .bind_global(0, 1, span, 0, PAGE_R | PAGE_W)
        .unwrap();
    state
        .memory_views
        .set_view_perm(view, 0, 1, PAGE_U | PAGE_R | PAGE_W)
        .unwrap();
    state.domain_images = cache;
    state.memory.store_byte(PAGE_SIZE, 0xA5).unwrap();
    vm.reclaim()
        .expect("one-shot VM without a ledger is reclaimable");
    let state = vm.get_state();
    assert!(!state.memory_views.contains_view(view));
    assert!(state.memory_views.global_binding(0).is_none());
    assert!(state.domain_images.is_empty());
    assert_eq!(state.memory.load_byte(PAGE_SIZE).unwrap(), 0);

    // Fill a deliberately tiny allocator with two RETIRED backings. A completed
    // high/low-watermark policy must deterministically evict an eligible victim
    // before reporting resource exhaustion to a cold allocation.
    let mut residency = riscv32_vm::core::MemoryViewTable::new();
    let mut residency_memory = GuestMemory::new(16 * PAGE_SIZE as usize);
    residency.configure(MemoryBackendConfig {
        backend_page_count: 16,
        alloc_base_page: 10,
        alloc_limit_page: 12,
        user_arena_base: IMAGE_USER_BASE,
        slot_span: IMAGE_SLOT_SPAN,
        max_slots: 2,
    });
    for slot in 0..2u32 {
        let base = IMAGE_USER_BASE + slot * IMAGE_SLOT_SPAN;
        let view = residency
            .create_view(MemoryViewMetadata::user_slot(
                slot,
                base,
                base + IMAGE_SLOT_SPAN - PAGE_SIZE,
                base + IMAGE_SLOT_SPAN,
            ))
            .unwrap();
        let (span, _) = residency.alloc_zero_span(1).unwrap();
        residency
            .bind_global(base, 1, span, 0, PAGE_R | PAGE_W)
            .unwrap();
        residency
            .set_view_perm(view, base, 1, PAGE_U | PAGE_R | PAGE_W)
            .unwrap();
        residency
            .publish_cold_backing(slot, slot + 1, view)
            .unwrap();
        residency
            .retire_view_backing(view, &mut residency_memory)
            .unwrap();
    }
    let cold_allocation = residency.alloc_zero_span(1);
    assert!(
        cold_allocation.is_ok(),
        "[VM-host] high/low-watermark eviction did not select an eligible RETIRED backing before allocation: {cold_allocation:?}"
    );
}

#[test]
fn t2_object_arena_address_and_projection_basics() {
    let profile = AddressSpaceProfileV1 {
        version: AddressSpaceProfileV1::VERSION,
        user_arena_base: IMAGE_USER_BASE,
        slot_span: IMAGE_SLOT_SPAN,
        object_arena_base: IMAGE_USER_BASE + 2 * IMAGE_SLOT_SPAN,
        kernel_base: IMAGE_USER_BASE + 2 * IMAGE_SLOT_SPAN + 4 * PAGE_SIZE,
    };
    assert_eq!(profile.validate(), Ok(()));
    let mut allocator = ObjectArenaAllocator::new(&profile);
    let ranges = [1, PAGE_SIZE, PAGE_SIZE + 1]
        .into_iter()
        .map(|length| allocator.alloc(length).unwrap())
        .collect::<Vec<ArenaRangeV1>>();
    assert_eq!(ranges[0].len, PAGE_SIZE);
    assert_eq!(ranges[1].len, PAGE_SIZE);
    assert_eq!(ranges[2].len, 2 * PAGE_SIZE);
    for pair in ranges.windows(2) {
        assert!(pair[0].end() <= pair[1].base);
        assert_eq!(pair[1].base % PAGE_SIZE, 0);
    }
    let before_remaining = allocator.remaining();
    assert_eq!(allocator.alloc(1), Err(ObjectArenaError::Exhausted));
    assert_eq!(
        allocator.remaining(),
        before_remaining,
        "failed allocation moved arena cursor"
    );

    let mut table = compact_table();
    let view0 = table
        .create_view(MemoryViewMetadata::user_slot(
            0,
            IMAGE_USER_BASE,
            IMAGE_USER_BASE + IMAGE_SLOT_SPAN - PAGE_SIZE,
            IMAGE_USER_BASE + IMAGE_SLOT_SPAN,
        ))
        .unwrap();
    let slot1 = IMAGE_USER_BASE + IMAGE_SLOT_SPAN;
    let view1 = table
        .create_view(MemoryViewMetadata::user_slot(
            1,
            slot1,
            slot1 + IMAGE_SLOT_SPAN - PAGE_SIZE,
            slot1 + IMAGE_SLOT_SPAN,
        ))
        .unwrap();
    let object_va = ranges[2].base;
    let object_span = table.adopt_backend_span(20, 2).unwrap();
    table
        .bind_global(object_va, 2, object_span, 0, PAGE_R | PAGE_W)
        .unwrap();
    table
        .set_view_perm(view0, object_va, 2, PAGE_U | PAGE_R)
        .unwrap();
    table
        .set_view_perm(view1, object_va, 2, PAGE_U | PAGE_R)
        .unwrap();
    let p0 = table
        .translate_user(view0, object_va, 1, AccessKind::Read)
        .unwrap()[0]
        .0;
    let p1 = table
        .translate_user(view1, object_va, 1, AccessKind::Read)
        .unwrap()[0]
        .0;
    assert_eq!(p0, p1, "same object VA resolved to different backing");
    // Object-arena ownership is determined by the Kernel Grant plane, not by the
    // slot-private backing owner used for code/data/stack pages. The interpreter is
    // serial and executes only `active_memory_view`, so a suspended view may retain a
    // stale read-only projection until its grant stamp is converged before resumption.
    table
        .set_view_perm(view1, object_va, 2, PAGE_U | PAGE_R | PAGE_W)
        .expect("the authoritative Grant plane may hand object write access to a new view");
    table
        .translate_user(view1, object_va, 1, AccessKind::Write)
        .expect("new object writer was not installed");
    table
        .translate_user(view0, object_va, 1, AccessKind::Read)
        .expect("suspended stale projection was removed before convergence");
    table.clear_view_perm(view0, object_va, 2).unwrap();
    assert_eq!(
        table.validate_user_range(view0, object_va, 1, AccessKind::Read),
        Err(MemoryViewError::PermissionDenied)
    );

    // Tail zeroing is tested through the production object materializer, not by
    // relying on a freshly allocated GuestMemory page being zero.
    let body = vec![0x5Au8; (PAGE_SIZE + 1) as usize];
    let ledger = ledger_mock::LedgerMock::with_objects(
        b"t2-object-input".to_vec(),
        1_000_000,
        vec![(0xAA, 7, body.clone())],
    );
    let mut staging = riscv32_vm::core::VMState::new(IMAGE_MEMORY_SIZE);
    staging.memory_views = compact_table();
    staging.ledger = Some(Box::new(ledger));
    let objects = materialize_objects(&mut staging).expect("production object materialization");
    let materialized_table = staging.memory_views;
    let materialized_memory = staging.memory;
    let object = objects[0];
    assert_eq!(object.logical_length, PAGE_SIZE + 1);
    assert_eq!(object.page_count, 2);
    let (backend_page, _) = materialized_table.span_backend_page(object.span).unwrap();
    for (offset, expected) in body.iter().enumerate() {
        assert_eq!(
            materialized_memory
                .load_byte(backend_page * PAGE_SIZE + offset as u32)
                .unwrap(),
            *expected,
            "object byte {offset}"
        );
    }
    assert_eq!(
        materialized_memory
            .load_byte(backend_page * PAGE_SIZE + object.logical_length)
            .unwrap(),
        0,
        "production materializer did not zero the tail"
    );
}
