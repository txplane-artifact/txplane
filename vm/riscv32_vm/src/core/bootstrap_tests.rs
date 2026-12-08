//! Admission tests for production bootstrap entry points, without ELF fixtures
//! on disk or a real Kernel. Raw byte-helper tests remain in their owner modules.

use super::call_gate::{CallGateConfig, VmPrivateStateV1};
use super::domain_image::{
    DomainImageCache, materialize_artifacts, materialize_registered_artifacts,
};
use super::elf_loader::{
    BaseElfLoader, ElfLoader, ElfParser, load_elf_bytes, load_pt_load_at_base,
};
use super::memory_backend::MemoryBackendState;
use super::memory_txn::MemoryTransaction;
use super::memory_view::{MemoryBackendConfig, MemoryViewMetadata, bootstrap_identity_pages};
use super::object_plane::materialize_objects;
use super::module_runtime::{RuntimeImageRef, StableRuntimeImage, publish_runtime};
use super::txplane_boot::{
    TransactionSource, TxPlaneHost, bootstrap_txplane, bootstrap_txplane_with,
};
use super::txplane_loader::{
    ImagePageCache, publish_cached_kernel_image, publish_contract, publish_kernel_image,
    publish_kernel_image_with_empty_directories,
};
use super::vm_state::VMState;
use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_W};
use txplane_abi::suite::stable_v1::layout::{ADDRESS_SPACE_PROFILE_V1, KERNEL_IMAGE_LAYOUT_V1};

const ADDRESS: u32 = 0x1000;

/// One RV32 PT_LOAD with four initialized bytes and four BSS bytes.
fn elf_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 88];
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1, 1]);
    for (offset, value) in [(16, 2u16), (18, 243), (40, 52), (42, 32), (44, 1)] {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (offset, value) in [
        (20, 1u32),
        (24, ADDRESS),
        (28, 52),
        (52, 1),
        (56, 84),
        (60, ADDRESS),
        (68, 4),
        (72, 8),
        (76, 6),
        (80, 4096),
    ] {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes[84..].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    bytes
}

fn software_fixture() -> VMState {
    let mut state = VMState::new(16 * 4096);
    state.memory_views.configure(MemoryBackendConfig {
        backend_page_count: 16,
        alloc_base_page: 8,
        alloc_limit_page: 16,
        user_arena_base: 0x4000,
        slot_span: 0x4000,
        max_slots: 2,
    });
    bootstrap_identity_pages(&mut state.memory_views, ADDRESS, 1, PAGE_R | PAGE_W, None).unwrap();
    let view = state
        .memory_views
        .create_view(MemoryViewMetadata::kernel_boot())
        .unwrap();
    state.install_private_state(VmPrivateStateV1::new(1000, view));
    state.pc = ADDRESS + 16;
    state.memory.write_bytes(ADDRESS, &[0xAA; 8]).unwrap();
    state.ledger = Some(Box::new(ledger_mock::LedgerMock::with_objects(
        b"bootstrap-test".to_vec(),
        1000,
        vec![(41, 7, vec![0x71; 17])],
    )));
    state
}

fn publish(state: &mut VMState) {
    let runtime = state.host_mmu_runtime.as_mut().unwrap();
    let candidate = runtime
        .prepare_transaction(
            MemoryTransaction::begin(&state.memory_views),
            &mut state.memory_views,
            &state.memory,
            None,
        )
        .unwrap();
    runtime.install(candidate).unwrap();
}

#[derive(Clone, Copy, Debug)]
enum RejectState {
    Active,
    Faulted,
    MissingOwner,
    Reclaimed,
    BootstrapFaulted,
}

const REJECT_STATES: [RejectState; 5] = [
    RejectState::Active,
    RejectState::Faulted,
    RejectState::MissingOwner,
    RejectState::Reclaimed,
    RejectState::BootstrapFaulted,
];

fn rejected_fixture(kind: RejectState) -> VMState {
    let mut state = software_fixture();
    state.initialize_host_mmu_runtime().unwrap();
    if !matches!(kind, RejectState::BootstrapFaulted) {
        publish(&mut state);
        state.store_word(ADDRESS, 0xDEAD_BEEF).unwrap();
    }
    match kind {
        RejectState::Active => {}
        RejectState::Faulted | RejectState::BootstrapFaulted => {
            state.host_mmu_runtime().unwrap().quarantine()
        }
        RejectState::MissingOwner => state.host_mmu_runtime = None,
        RejectState::Reclaimed => {
            state.ledger = None;
            state.reclaim().unwrap();
        }
    }
    state
}

#[derive(Debug, PartialEq, Eq)]
struct Before {
    pc: u32,
    registers: [u32; 32],
    software: Box<[u8; 4096]>,
    tables: String,
    cache: String,
    private: String,
    terminal: String,
    ledger: Option<(bool, Option<u32>)>,
    canonical: Option<(u64, Option<Box<[u8; 4096]>>)>,
}

impl Before {
    fn capture(state: &VMState) -> Self {
        Self {
            pc: state.pc,
            registers: state.registers,
            software: state.memory.copy_page(1),
            // Host rejection deliberately invalidates the live publication
            // seal. Clone drops that execution capability, so this snapshot
            // still detects loader/table edits without treating the required
            // quarantine transition as a bootstrap mutation.
            tables: format!("{:?}", state.memory_views.clone()),
            cache: format!("{:?}", state.domain_images),
            private: format!("{:?}", state.private_state()),
            terminal: format!(
                "{:?}/{:?}/{:?}",
                state.exit_code, state.termination, state.kernel_fail_stop
            ),
            ledger: state
                .ledger
                .as_ref()
                .map(|ledger| (ledger.can_import(), ledger.bound_object_span(0))),
            canonical: state.host_mmu_runtime().map(|runtime| {
                (
                    runtime.canonical().generation(),
                    runtime.canonical().snapshot_page(1).unwrap(),
                )
            }),
        }
    }
}

fn rejects_without_mutation(mut operation: impl FnMut(&mut VMState) -> Result<(), String>) {
    for kind in REJECT_STATES {
        let mut state = rejected_fixture(kind);
        let before = Before::capture(&state);
        let error = operation(&mut state).expect_err("a closed Host bootstrap must reject");
        assert!(
            error.contains("HostFault") && error.contains("bootstrap-only"),
            "{kind:?}: {error}"
        );
        assert_eq!(
            Before::capture(&state),
            before,
            "{kind:?}: no loader/ledger mutation"
        );
        assert!(matches!(
            state.memory_backend_state(),
            MemoryBackendState::HostFaulted | MemoryBackendState::HostReclaimed
        ));
        assert!(
            state.load_word(ADDRESS).is_err(),
            "cannot resume through software"
        );
    }
}

#[test]
fn host_bootstrap_guard_elf_entries_reject_before_pc_bytes_or_file_io() {
    let bytes = elf_bytes();
    let elf = ElfParser::parse_data(&bytes).unwrap();
    rejects_without_mutation(|state| {
        ElfParser::load_into_memory(&elf, state).map_err(|e| e.to_string())
    });
    rejects_without_mutation(|state| load_pt_load_at_base(state, &elf, 0));
    rejects_without_mutation(|state| load_elf_bytes(&bytes, state));
    rejects_without_mutation(|state| load_elf_bytes(b"not an ELF", state));
    rejects_without_mutation(|state| {
        BaseElfLoader.load_elf("/not-opened/bootstrap-test.elf", state)
    });
}

#[test]
fn host_bootstrap_guard_kernel_and_contract_publishers_reject_before_tables_or_cache() {
    let elf = ElfParser::parse_data(&elf_bytes()).unwrap();
    let profile = ADDRESS_SPACE_PROFILE_V1;
    let layout = KERNEL_IMAGE_LAYOUT_V1;
    rejects_without_mutation(|state| {
        publish_contract(state, &profile, 0, 1, &elf)
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    });
    rejects_without_mutation(|state| {
        publish_kernel_image(state, &profile, &layout, &elf).map_err(|e| format!("{e:?}"))
    });
    rejects_without_mutation(|state| {
        publish_kernel_image_with_empty_directories(state, &profile, &layout, &elf)
            .map_err(|e| format!("{e:?}"))
    });
    let cache = ImagePageCache::default();
    rejects_without_mutation(|state| {
        publish_cached_kernel_image(state, &profile, &layout, &elf, &cache)
            .map_err(|e| format!("{e:?}"))
    });
    let prepared = super::host_kernel_content::PreparedHostKernelContent::from_selected_elf(elf);
    rejects_without_mutation(|state| {
        super::txplane_loader::publish_prepared_host_kernel_image(
            state, &profile, &layout, &prepared, &cache,
        )
        .map_err(|e| format!("{e:?}"))
    });
    assert_eq!(cache.counters(), (0, 0, 0));
}

struct ReadOnlyBootHost<'a>(&'a mut VMState);
impl TxPlaneHost for ReadOnlyBootHost<'_> {
    fn boot_state(&self) -> &VMState {
        self.0
    }
    fn boot_state_mut(&mut self) -> &mut VMState {
        panic!("rejected bootstrap cannot borrow mutable state")
    }
    fn enable_gate(&mut self, _: CallGateConfig) -> Result<(), String> {
        panic!("rejected bootstrap cannot open the gate")
    }
}

#[test]
fn host_bootstrap_guard_top_level_rejects_before_mutable_state_or_gate() {
    let elf = ElfParser::parse_data(&elf_bytes()).unwrap();
    rejects_without_mutation(|state| {
        bootstrap_txplane_with(
            &mut ReadOnlyBootHost(state),
            &elf,
            TransactionSource::HostEncoded {
                contracts: &[],
                objects: &[],
            },
        )
        .map(|_| ())
    });
    rejects_without_mutation(|state| {
        bootstrap_txplane(
            &mut ReadOnlyBootHost(state),
            "/not-opened/kernel.elf",
            &[],
            &[],
        )
        .map(|_| ())
    });
}

#[cfg(feature = "host-mmu-only")]
#[test]
fn prepared_host_bootstrap_guard_rejects_before_mutable_state_or_gate() {
    let mut bytes = elf_bytes();
    bytes.extend_from_slice(b"TXPLANE_ABI_SUITE_7");
    bytes.extend_from_slice(&txplane_abi::suite::stable_v1::layout::gate::KERNEL_LAYOUT_NOTE);
    bytes.extend_from_slice(&txplane_abi::configuration::EXECUTION_CONFIG_NOTE);
    let kernel = super::host_kernel_content::PreparedHostKernelContent::parse(&bytes).unwrap();
    rejects_without_mutation(|state| {
        super::txplane_boot::bootstrap_txplane_prepared_host(
            &mut ReadOnlyBootHost(state),
            &kernel,
            TransactionSource::HostEncoded {
                contracts: &[],
                objects: &[],
            },
        )
        .map(|_| ())
    });
}

#[cfg(feature = "host-mmu-only")]
#[test]
fn prepared_host_bootstrap_preserves_raw_rejection_order_and_never_opens_gate() {
    // Two executable PT_LOADs, matching the ordinary loader's valid Kernel
    // fixture. The configuration identity has one readonly file carrier.
    // No Guest code is executed here.
    fn kernel_bytes(marker: &[u8]) -> Vec<u8> {
        let profile = ADDRESS_SPACE_PROFILE_V1;
        let layout = KERNEL_IMAGE_LAYOUT_V1;
        let mut bytes = vec![0; 52 + 64 + 8192];
        bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1, 1]);
        for (offset, value) in [(16, 2u16), (18, 243), (40, 52), (42, 32), (44, 2)] {
            bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [(20, 1u32), (24, profile.kernel_base), (28, 52)] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (index, address) in [
            profile.kernel_base,
            profile.kernel_base + layout.entry_offset,
        ]
        .into_iter()
        .enumerate()
        {
            let ph = 52 + index * 32;
            for (offset, value) in [
                (0, 1u32),
                (4, 116 + index as u32 * 4096),
                (8, address),
                (12, address),
                (16, 4096),
                (20, 4096),
                (24, 5),
                (28, 4),
            ] {
                bytes[ph + offset..ph + offset + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
        bytes.extend_from_slice(marker);
        bytes.extend_from_slice(&txplane_abi::suite::stable_v1::layout::gate::KERNEL_LAYOUT_NOTE);
        let note = &txplane_abi::configuration::EXECUTION_CONFIG_NOTE;
        bytes[116..116 + note.len()].copy_from_slice(note);
        bytes
    }
    struct ColdBootHost(VMState);
    impl TxPlaneHost for ColdBootHost {
        fn boot_state(&self) -> &VMState {
            &self.0
        }
        fn boot_state_mut(&mut self) -> &mut VMState {
            &mut self.0
        }
        fn enable_gate(&mut self, _: CallGateConfig) -> Result<(), String> {
            panic!("invalid content/runtime must never enable the gate")
        }
    }
    let runtime = StableRuntimeImage {
        profile: Vec::new(),
        modules: Vec::new().into(),
    };
    for marker in [
        b"TXPLANE_ABI_SUITE_7".as_slice(),
        b"TXPLANE_ABI_SUITE_7TXPLANE_ABI_SUITE_4",
        b"TXPLANE_ABI_SUITE_",
    ] {
        let bytes = kernel_bytes(marker);
        let raw = ElfParser::parse_data(&bytes).unwrap();
        let prepared =
            super::host_kernel_content::PreparedHostKernelContent::parse(&bytes).unwrap();
        let source = || TransactionSource::Ledger {
            images: &[],
            domain_loads: &[],
            module_runtime: Some(RuntimeImageRef::Raw(&runtime)),
            ledger: Box::new(ledger_mock::LedgerMock::with_objects(
                Vec::new(),
                1000,
                Vec::new(),
            )),
            gas_limit: 1000,
        };
        let fresh = || {
            let mut state = VMState::new(0x1_0000_0000);
            state.initialize_host_mmu_runtime().unwrap();
            state.image_page_cache = Some(ImagePageCache::default());
            ColdBootHost(state)
        };
        let mut raw_host = fresh();
        let mut prepared_host = fresh();
        let raw_error = bootstrap_txplane_with(&mut raw_host, &raw, source()).unwrap_err();
        let prepared_error = super::txplane_boot::bootstrap_txplane_prepared_host(
            &mut prepared_host,
            &prepared,
            source(),
        )
        .unwrap_err();
        assert_eq!(prepared_error, raw_error);
        assert_eq!(
            raw_error,
            RuntimeImageRef::Raw(&runtime)
                .validate_kernel_suite(&bytes)
                .unwrap_err(),
            "must reach the actual content/runtime consumer, not an earlier unrelated failure"
        );
        if marker == b"TXPLANE_ABI_SUITE_7" {
            assert!(
                !raw_error.contains("declaring only ABI compatibility ID 7"),
                "must reach runtime validation: {raw_error}"
            );
        } else {
            assert!(
                raw_error.contains("declaring only ABI compatibility ID 7"),
                "must reject content before bad runtime: {raw_error}"
            );
        }
        for host in [&raw_host, &prepared_host] {
            assert_eq!(
                host.0.memory_backend_state(),
                MemoryBackendState::HostBootstrap
            );
        }
        assert_eq!(raw_host.0.pc, prepared_host.0.pc);
        assert_eq!(raw_host.0.registers, prepared_host.0.registers);
        assert_eq!(
            raw_host.0.image_page_cache.as_ref().unwrap().counters(),
            prepared_host
                .0
                .image_page_cache
                .as_ref()
                .unwrap()
                .counters()
        );
    }
}

#[test]
fn host_bootstrap_guard_materializers_require_owner_even_with_no_artifacts() {
    let mut cache = DomainImageCache::new();
    rejects_without_mutation(|state| materialize_artifacts(&mut cache, state));
    assert!(cache.is_empty());
    rejects_without_mutation(materialize_registered_artifacts);
    rejects_without_mutation(|state| materialize_objects(state).map(|_| ()));
}

#[test]
fn host_bootstrap_guard_runtime_rejects_before_profile_validation_or_cfi() {
    let runtime = StableRuntimeImage {
        profile: vec![],
        modules: vec![].into(),
    };
    rejects_without_mutation(|state| publish_runtime(state, RuntimeImageRef::Raw(&runtime)));
}

#[test]
fn host_bootstrap_guard_prelink_helpers_cannot_write_software_after_publication() {
    use super::prelink::{
        LinkPlan, abi, contract_abi, init_array, link, prepare_dynamic_contract,
        prepare_suite4_dynamic_contract, stack,
    };
    let input = abi::AbiCallInput::default();
    let layout = abi::build_image_layout_v1(&input).unwrap();
    let mut scratch = VMState::new(1usize << 32);
    let image = contract_abi::write_abi_image(&mut scratch, ADDRESS, &[]).unwrap();
    rejects_without_mutation(|state| {
        abi::populate_abi_image_layout_v1(state, &layout, &input).map_err(|e| e.to_string())
    });
    rejects_without_mutation(|state| {
        abi::populate_parallel_abi_v1_stub(state)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    rejects_without_mutation(|state| {
        contract_abi::write_abi_image(state, ADDRESS, &[])
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    rejects_without_mutation(|state| {
        contract_abi::build_boot_stack(state, &image)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    rejects_without_mutation(|state| {
        stack::build_stack(state, stack::AbiAuxv::default())
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    rejects_without_mutation(|state| {
        init_array::write_trampoline(state).map_err(|e| e.to_string())
    });
    rejects_without_mutation(|state| {
        init_array::build_init_chain(state, &[ADDRESS], ADDRESS)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    rejects_without_mutation(|state| {
        init_array::build_init_chain(state, &[], ADDRESS)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    rejects_without_mutation(|state| {
        link::link_libraries(state, &[], link::Unresolved::Reject)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    let plan = LinkPlan::default();
    rejects_without_mutation(|state| {
        prepare_dynamic_contract(state, &[], &[], &plan, ADDRESS)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
    rejects_without_mutation(|state| {
        prepare_suite4_dynamic_contract(state, &[], &[], &plan)
            .map(|_| ())
            .map_err(|e| e.to_string())
    });
}

#[test]
fn host_bootstrap_guard_fresh_host_and_software_load_before_one_way_publication() {
    for host in [false, true] {
        let mut state = software_fixture();
        if host {
            state.initialize_host_mmu_runtime().unwrap();
        }
        load_elf_bytes(&elf_bytes(), &mut state).unwrap();
        assert_eq!(state.pc, ADDRESS);
        assert_eq!(
            state.memory.read_bytes(ADDRESS, 8).unwrap(),
            [0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0]
        );
        let objects = materialize_objects(&mut state).unwrap();
        assert_eq!(objects.len(), 1);
        let page = state
            .memory_views
            .span_backend_page(objects[0].span)
            .unwrap()
            .0;
        assert_eq!(
            state.memory.read_bytes(page * 4096, 17).unwrap(),
            [0x71; 17]
        );
        assert!(state.ledger.as_ref().unwrap().can_import());
        materialize_registered_artifacts(&mut state).unwrap();
        if host {
            publish(&mut state);
            assert_eq!(state.load_word(ADDRESS).unwrap(), 0x4433_2211);
            assert_eq!(
                state
                    .host_mmu_runtime()
                    .unwrap()
                    .canonical()
                    .read::<1>(page * 4096)
                    .unwrap(),
                [0x71]
            );
            assert!(
                state
                    .memory_views
                    .object_watch_dirty_pages(41)
                    .is_none_or(|pages| pages.is_empty())
            );
            assert!(
                load_elf_bytes(&elf_bytes(), &mut state)
                    .unwrap_err()
                    .contains("bootstrap-only")
            );
        }
    }
}

#[test]
fn host_bootstrap_guard_user_or_stopped_bootstrap_cannot_initialize() {
    for stopped in [false, true] {
        let mut state = software_fixture();
        state.initialize_host_mmu_runtime().unwrap();
        if stopped {
            state.exit_code = Some(7);
        } else {
            state.private_state_mut().unwrap().enter_user_mode();
        }
        let before = Before::capture(&state);
        assert!(
            load_elf_bytes(&elf_bytes(), &mut state)
                .unwrap_err()
                .contains("bootstrap-only")
        );
        assert_eq!(Before::capture(&state), before);
        assert_eq!(
            state.memory_backend_state(),
            MemoryBackendState::HostFaulted
        );
    }
}
