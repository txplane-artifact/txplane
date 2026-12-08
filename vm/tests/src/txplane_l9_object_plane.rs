//! L9: the object plane — canonical pages from the host, materialization by the kernel.
//!
//! T4 §4.2 splits pre-existing objects between the two trusted sides, and these
//! cases drive both halves through their real interfaces rather than asserting on the
//! tables underneath:
//!
//! - the **host** builds canonical page spans and reports each to the ledger, which is
//!   what puts a `PageSpanHandle` into the transaction execution input (§4.2 step 3);
//! - the **kernel** claims that input, and chooses: reference the host's span directly
//!   when no initial grant may write, or `MEM_CLONE_SPAN` it into transaction-private
//!   pages when one may, then `MEM_BIND_GLOBAL` the result — with no user-view
//!   permission yet (§4.2 steps 1, 2 and 4).
//!
//! In KERNEL mode throughout, Host materialize_objects calls alloc_zero_span, writes full pages, retains the span
//! and binds it via LedgerPort::bind_object_span. The mock records the handle in its input. The probe calls
//! HCALL_STATE_IMPORT_TX, reads PageSpanHandle from ObjectImportV1 with lw, inserts it in the Host batch template
//! and calls HCALL_MEMORY_BATCH. MemoryTransaction commits clone_span / bind_global atomically. The Kernel writes
//! via the bound VA with sw to establish which pages receive the write.
//!
//! The span handle is never hardcoded and never passed in by the host at Case-build
//! time: the kernel reads it out of the bytes it claimed, so a passing case says the
//! two halves actually met.
//!
//! Page and response evidence is copied before the harness reclaims the VM. Tests
//! assert on those detached snapshots, then check that the real VM was reclaimed.

mod txplane_probe;

use std::collections::BTreeMap;

use riscv32_vm::core::memory_view::{GlobalBinding, MEMORY_PAGE_SIZE};
use riscv32_vm::core::test_support::DiagnosticExecutionMode as ExecutionMode;
use riscv32_vm::core::{
    BaseVM, DeploymentPolicyV1, DomainImageCache, EnvironmentSpec, ObjectSpec, ResourceRequestV1,
    RootCallSpec, Submission, VmExitClass, build_tx_execution_input, verify_deployment,
};
use txplane_abi::suite::stable_v1::core::{AbiHeaderV1, HCALL_CONFLICT, HCALL_OK, PAGE_R, PAGE_W};
use txplane_abi::suite::stable_v1::entry_abi::{GRANT_READ, GRANT_WRITE};
use txplane_abi::suite::stable_v1::hcall::{HCALL_MEMORY_BATCH, HCALL_STATE_IMPORT_TX};
use txplane_abi::suite::stable_v1::ledger::{
    ObjectImportV1, validate_tx_execution_input, validate_tx_execution_input_ready,
};
use txplane_abi::suite::stable_v1::memory::{
    MEMORY_LOCAL_SPAN_FLAG, MEMORY_TXN_REQUEST_V1_SIZE, MEMORY_TXN_RESPONSE_V3_SIZE, MemoryOpV1,
    MemoryTxnRequestV1, MemoryTxnResponseV3, opcode,
};
use txplane_probe::{
    A0, A1, Case, Probe, T1, T2, T3, T4, ecall_with_buffers, li, lw, run_observing_before_reclaim, sw,
};

/// Kernel-private working memory. `TX_INPUT_BUFFER` owns `0x500..0x900` of the same
/// page, so these sit above it.
const REQUEST_AT: u32 = txplane_probe::KERNEL_DATA + 0x900;
const RESPONSE_AT: u32 = txplane_probe::KERNEL_DATA + 0xA00;
const RESPONSE_CAPACITY: u32 = 0x100;

/// Where the kernel's materialization is bound.
///
/// §4.2 step 4 binds it to the object's `ArenaRange`, which T2 places in the object
/// arena; the probe profile has one, so the case uses it rather than an arbitrary hole.
const ARENA_VA: u32 = txplane_probe::PROFILE.object_arena_base;

/// Marker the kernel stores through the binding, to show which pages took the write.
const KERNEL_WROTE: u32 = 0x5EED_0001;

/// Scratch slots this suite observes, as byte offsets.
const OBS_IMPORT_STATUS: u32 = 0x00;
const OBS_SPAN: u32 = 0x04;
const OBS_BATCH_STATUS: u32 = 0x08;
const OBS_BATCH_LENGTH: u32 = 0x0C;

/// The object every case imports: recognisable, and shorter than a page so the tail
/// zeroing is visible.
fn object_body() -> Vec<u8> {
    (0..64u8).map(|byte| byte ^ 0xA5).collect()
}

/// The ledger's own view of an object: `(host_handle, layout_ref, bytes)`.
type HeldObject = (u32, u32, Vec<u8>);

/// A transaction importing one contract and `objects`, plus the ledger's view of the
/// same objects.
fn transaction(objects: &[ObjectSpec]) -> (Vec<u8>, Vec<HeldObject>) {
    let mut cache = DomainImageCache::new();
    let submissions = vec![Submission {
        artifact: verify_deployment(
            &synthetic_submission(),
            ResourceRequestV1::default(),
            &DeploymentPolicyV1::default(),
            txplane_probe::PROFILE.slot_span,
            0x0001_0000,
        )
        .expect("submission verifies"),
    }];
    let encoded = build_tx_execution_input(
        submissions,
        objects,
        &RootCallSpec::default(),
        &EnvironmentSpec::default(),
        &mut cache,
    )
    .expect("input builds");
    let held = objects
        .iter()
        .map(|object| {
            (
                object.host_object_handle,
                object.layout_ref,
                object.bytes.clone(),
            )
        })
        .collect();
    (encoded, held)
}

/// A minimal `ET_DYN` RVA-0 submission, so the transaction has a root contract.
fn synthetic_submission() -> riscv32_vm::core::elf_loader::ElfFile {
    let ph_off = 52usize;
    let data_off = ph_off + 32;
    let mut bytes = vec![0u8; data_off];
    bytes[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    bytes[4] = 1;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&0xF3u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[28..32].copy_from_slice(&(ph_off as u32).to_le_bytes());
    bytes[40..42].copy_from_slice(&52u16.to_le_bytes());
    bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
    bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
    bytes[ph_off..ph_off + 4].copy_from_slice(&1u32.to_le_bytes());
    bytes[ph_off + 4..ph_off + 8].copy_from_slice(&(data_off as u32).to_le_bytes());
    bytes[ph_off + 16..ph_off + 20].copy_from_slice(&0x40u32.to_le_bytes());
    bytes[ph_off + 20..ph_off + 24].copy_from_slice(&0x40u32.to_le_bytes());
    bytes[ph_off + 24..ph_off + 28].copy_from_slice(&5u32.to_le_bytes());
    bytes[ph_off + 28..ph_off + 32].copy_from_slice(&4u32.to_le_bytes());
    // NOP is the full RV32IM word 0x00000013, not four repeated 0x13 bytes.
    for _ in 0..(0x40 / 4 - 1) {
        bytes.extend_from_slice(&txplane_probe::nop().to_le_bytes());
    }
    bytes.extend_from_slice(&0x00008067u32.to_le_bytes()); // explicit terminal ret
    riscv32_vm::core::elf_loader::ElfParser::parse_data(&bytes).expect("parses")
}

/// Byte offset of `page_span_handle` inside an encoded `ObjectImportV1`.
///
/// Found by changing only that field, so this suite never restates the ABI's field
/// order — if the record is reordered, the kernel's load follows.
fn span_handle_field_offset() -> u32 {
    let zero = ObjectImportV1::default().to_le_bytes();
    let marked = ObjectImportV1 {
        page_span_handle: u32::MAX,
        ..Default::default()
    }
    .to_le_bytes();
    let offset = zero
        .iter()
        .zip(marked)
        .position(|(left, right)| *left != right)
        .expect("the field has to encode somewhere");
    u32::try_from(offset).expect("a small object-import record")
}

/// Where the kernel finds object `index`'s span handle inside the claimed input.
fn span_handle_offset_in_input(encoded: &[u8], index: u32) -> u32 {
    let input = validate_tx_execution_input(encoded).expect("the host produced a valid input");
    assert!(index < input.header().object_import_count);
    input.header().object_imports_offset
        + index * u32::try_from(ObjectImportV1::BYTE_LEN).expect("16")
        + span_handle_field_offset()
}

/// A sentinel the request template carries where the canonical span handle goes, so
/// the patch offsets are found rather than computed from field offsets.
const SPAN_SLOT: u32 = 0xFFFF_FFFE;

/// The batch response the kernel was handed, decoded with the shared ABI.
///
/// Read host-side after execution but before reclaim, while the probe's
/// identity-backed response page still contains the interpreter's response.
fn response_of(vm: &impl BaseVM) -> MemoryTxnResponseV3 {
    let memory = &vm.get_state().memory;
    let bytes: Vec<u8> = (0..RESPONSE_CAPACITY)
        .map(|offset| memory.load_byte(RESPONSE_AT + offset).expect("backed"))
        .collect();
    let response = MemoryTxnResponseV3::from_le_bytes(&bytes).expect("response has fixed bytes");
    // Decoding alone accepts an all-zero header: do not let a reclaimed buffer's
    // failed_op_index=0 masquerade as a real rejection of operation zero.
    assert_eq!(
        response.header,
        AbiHeaderV1::v1(MemoryTxnResponseV3::BYTE_LEN)
    );
    assert_eq!(response.reserved, 0);
    let published = memory.load_word(txplane_probe::KERNEL_SCRATCH + OBS_BATCH_LENGTH)
        .expect("the probe saved the actual HCALL response length");
    assert!(published <= RESPONSE_CAPACITY);
    assert!(response.validate(published),
        "packed span/member-region/dirty arrays must exactly match the published response extent");
    response
}

/// Only the object pages and bindings this case needs, not a clone of the VM.
struct ObjectPlaneSnapshot {
    response: MemoryTxnResponseV3,
    canonical: Option<(u32, u32)>,
    bindings: BTreeMap<u32, GlobalBinding>,
    pages: BTreeMap<u32, Vec<u8>>,
}

impl ObjectPlaneSnapshot {
    fn capture(vm: &impl BaseVM, addresses: &[u32]) -> Self {
        let state = vm.get_state();
        // KERNEL_SCRATCH is identity-backed by the probe, like RESPONSE_AT.
        let handle = state
            .memory
            .load_word(txplane_probe::KERNEL_SCRATCH + OBS_SPAN)
            .expect("the probe recorded its imported handle");
        let canonical = state.memory_views.span_backend_page(handle);
        let bindings: BTreeMap<_, _> = addresses
            .iter()
            .filter_map(|&address| {
                state
                    .memory_views
                    .global_binding(address)
                    .map(|binding| (address, binding))
            })
            .collect();
        let mut pages = BTreeMap::new();
        for page in canonical
            .iter()
            .map(|(page, _)| *page)
            .chain(bindings.values().map(|binding| binding.backend_page))
        {
            pages.entry(page).or_insert_with(|| {
                state
                    .memory
                    .read_bytes(page * MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE as usize)
                    .expect("object page is backed")
            });
        }
        Self {
            response: response_of(vm),
            canonical,
            bindings,
            pages,
        }
    }

    fn word_at(&self, page: u32) -> u32 {
        u32::from_le_bytes(self.pages[&page][..4].try_into().expect("one word"))
    }
}

/// A passing pre-reclaim assertion must not be bought by skipping reclamation.
fn assert_reclaimed(probe: &Probe, vm: &impl BaseVM, before: &ObjectPlaneSnapshot) {
    assert!(
        probe.reclaim.is_ok(),
        "reclaim must succeed: {:?}",
        probe.reclaim
    );
    let state = vm.get_state();
    assert!(
        state
            .memory_views
            .span_backend_page(probe.tx_scratch(OBS_SPAN))
            .is_none()
    );
    for (address, binding) in &before.bindings {
        assert!(state.memory_views.global_binding(*address).is_none());
        assert!(state.memory_views.span_backend_page(binding.span).is_none());
    }
    for &page in before.pages.keys() {
        assert!(
            state
                .memory
                .read_bytes(page * MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE as usize)
                .expect("guest physical address remains in range")
                .iter()
                .all(|byte| *byte == 0),
            "reclaimed object page {page} must be zero"
        );
    }
    assert!(
        state
            .memory
            .read_bytes(RESPONSE_AT, MEMORY_TXN_RESPONSE_V3_SIZE)
            .expect("response address remains in range")
            .iter()
            .all(|byte| *byte == 0)
    );
}

/// Encode a batch request, and report every byte offset holding [`SPAN_SLOT`].
fn template(ops: &[MemoryOpV1]) -> (Vec<u8>, Vec<u32>) {
    // No view lifecycle here: object materializations are bound in the kernel's own
    // map, and §4.2 step 4 opens no user permission yet. Use the Suite 4 constructor
    // so the final word is unambiguously a DomainLoadHandle, not the historical image
    // handle field that happened to occupy the same offset.
    let request = MemoryTxnRequestV1::ops_only(
        u32::try_from(ops.len()).expect("a few ops"),
        u32::try_from(MEMORY_TXN_REQUEST_V1_SIZE).expect("32"),
    );
    let mut bytes = request.to_le_bytes().to_vec();
    for op in ops {
        bytes.extend_from_slice(&op.to_le_bytes());
    }
    let needle = SPAN_SLOT.to_le_bytes();
    let slots = bytes
        .windows(4)
        .enumerate()
        .filter(|(_, window)| *window == needle)
        .map(|(offset, _)| u32::try_from(offset).expect("a small request"))
        .collect();
    (bytes, slots)
}

/// Boot body: claim the input, take the span handle out of it, complete the template
/// and issue the batch. `write_marker_at` optionally stores through a bound VA
/// afterwards.
///
/// The harness keeps `t0 = KERNEL_DATA` across the boot body, so this uses t1–t4.
fn claim_then_materialize(
    span_offset_in_input: u32,
    request_len: u32,
    patch_slots: &[u32],
    write_marker_at: Option<u32>,
) -> Vec<u32> {
    let mut body = Vec::new();
    body.extend(ecall_with_buffers(
        HCALL_STATE_IMPORT_TX,
        0,
        0,
        txplane_probe::TX_INPUT_BUFFER,
        txplane_probe::TX_INPUT_CAPACITY,
    ));
    body.extend(li(T3, txplane_probe::KERNEL_SCRATCH));
    body.push(sw(A0, T3, OBS_IMPORT_STATUS as i32));

    // The handle comes from the bytes the ledger served, read the way a kernel reads
    // any record: an ordinary load at a documented offset.
    body.extend(li(T1, txplane_probe::TX_INPUT_BUFFER));
    body.push(lw(T2, T1, span_offset_in_input as i32));
    body.push(sw(T2, T3, OBS_SPAN as i32));

    body.extend(li(T4, REQUEST_AT));
    for slot in patch_slots {
        body.push(sw(T2, T4, *slot as i32));
    }
    body.extend(ecall_with_buffers(
        HCALL_MEMORY_BATCH,
        REQUEST_AT,
        request_len,
        RESPONSE_AT,
        RESPONSE_CAPACITY,
    ));
    body.push(sw(A0, T3, OBS_BATCH_STATUS as i32));
    body.push(sw(A1, T3, OBS_BATCH_LENGTH as i32));

    if let Some(va) = write_marker_at {
        body.extend(li(T1, va));
        body.extend(li(T2, KERNEL_WROTE));
        body.push(sw(T2, T1, 0));
    }
    body
}

/// One read-only object: the kernel binds the host's canonical span itself, so the
/// pages are shared rather than copied (§4.2 step 1).
#[test]
fn a_read_only_object_is_bound_to_the_hosts_own_pages() {
    let body = object_body();
    let (encoded, held) = transaction(&[ObjectSpec {
        host_object_handle: 0xA1,
        layout_ref: 0x11,
        rights: GRANT_READ,
        bytes: body.clone(),
    }]);
    let span_offset = span_handle_offset_in_input(&encoded, 0);

    let (request, slots) = template(&[MemoryOpV1 {
        opcode: opcode::MEM_BIND_GLOBAL,
        // No grant may write, so read-only is all the binding needs — and it is what
        // keeps a shared span shared.
        perm: PAGE_R,
        va: ARENA_VA,
        page_count: 1,
        span_ref: SPAN_SLOT,
        ..MemoryOpV1::default()
    }]);
    assert_eq!(slots.len(), 1, "one handle to complete");

    let (probe, vm, before) = run_observing_before_reclaim(
        Case::kernel(claim_then_materialize(
            span_offset,
            u32::try_from(request.len()).expect("a small request"),
            &slots,
            None,
        ))
        .with_tx_input(encoded)
        .importing_objects(held)
        .with_kernel_blob(REQUEST_AT, request),
        |vm| ObjectPlaneSnapshot::capture(vm, &[ARENA_VA]),
    );

    assert_eq!(probe.exit, VmExitClass::Completed, "{}", probe.exit_detail);
    assert_eq!(
        probe.mode,
        ExecutionMode::Kernel,
        "user mode is never entered"
    );
    assert_eq!(probe.tx_scratch(OBS_IMPORT_STATUS), HCALL_OK);
    assert_eq!(
        probe.tx_scratch(OBS_BATCH_STATUS),
        HCALL_OK,
        "{:?}",
        before.response
    );

    let canonical = probe.tx_scratch(OBS_SPAN);
    assert_ne!(canonical, 0, "the input must name a real span");

    let (canonical_page, page_count) = before
        .canonical
        .expect("the handle the kernel read must resolve");
    assert_eq!(page_count, 1);
    let binding = before
        .bindings
        .get(&ARENA_VA)
        .expect("the kernel bound the materialization");
    assert_eq!(
        binding.backend_page, canonical_page,
        "a read-only materialization is the host's own pages, not a copy"
    );
    assert_eq!(binding.perm, PAGE_R, "no write right, no writable binding");

    // And the pages really hold the object, tail zeroed past the logical length.
    let placed = &before.pages[&canonical_page];
    assert_eq!(&placed[..body.len()], &body[..]);
    assert!(placed[body.len()..].iter().all(|byte| *byte == 0));
    assert_reclaimed(&probe, &vm, &before);
}

/// A writable object: the kernel clones the canonical span first, so its writes land on
/// transaction-private pages and the pre-execution content survives (§4.2 step 2).
#[test]
fn a_writable_object_is_cloned_before_the_kernel_writes_to_it() {
    let body = object_body();
    let (encoded, held) = transaction(&[ObjectSpec {
        host_object_handle: 0xA2,
        layout_ref: 0x22,
        rights: GRANT_READ | GRANT_WRITE,
        bytes: body.clone(),
    }]);
    let span_offset = span_handle_offset_in_input(&encoded, 0);

    let (request, slots) = template(&[
        MemoryOpV1 {
            opcode: opcode::MEM_CLONE_SPAN,
            page_count: 1,
            span_ref: SPAN_SLOT,
            ..MemoryOpV1::default()
        },
        MemoryOpV1 {
            opcode: opcode::MEM_BIND_GLOBAL,
            perm: PAGE_R | PAGE_W,
            va: ARENA_VA,
            page_count: 1,
            // The clone this batch just produced, named by ordinal rather than by a
            // handle nobody can know yet.
            span_ref: MEMORY_LOCAL_SPAN_FLAG,
            ..MemoryOpV1::default()
        },
    ]);
    assert_eq!(slots.len(), 1, "only the clone source is patched");

    let (probe, vm, before) = run_observing_before_reclaim(
        Case::kernel(claim_then_materialize(
            span_offset,
            u32::try_from(request.len()).expect("a small request"),
            &slots,
            Some(ARENA_VA),
        ))
        .with_tx_input(encoded)
        .importing_objects(held)
        .with_kernel_blob(REQUEST_AT, request),
        |vm| ObjectPlaneSnapshot::capture(vm, &[ARENA_VA]),
    );

    assert_eq!(probe.exit, VmExitClass::Completed, "{}", probe.exit_detail);
    assert_eq!(probe.tx_scratch(OBS_IMPORT_STATUS), HCALL_OK);
    assert_eq!(
        probe.tx_scratch(OBS_BATCH_STATUS),
        HCALL_OK,
        "{:?}",
        before.response
    );

    let (canonical_page, _) = before.canonical.expect("canonical span");
    let binding = before.bindings.get(&ARENA_VA).expect("bound");
    assert_ne!(
        binding.backend_page, canonical_page,
        "a writable materialization must be a private copy"
    );

    assert_eq!(
        before.word_at(binding.backend_page),
        KERNEL_WROTE,
        "the kernel's store landed on the private copy"
    );
    let original = u32::from_le_bytes(body[..4].try_into().expect("four bytes"));
    assert_eq!(
        before.word_at(canonical_page),
        original,
        "the pre-execution content must survive the write"
    );
    assert_reclaimed(&probe, &vm, &before);
}

/// Two private materializations of the same object are independent.
///
/// This is what "each transaction gets its own private pages" rests on: the clone is a
/// copy of the canonical pages, so one materialization's writes are unreachable from
/// another's, and the canonical pages a later transaction clones from are untouched.
#[test]
fn two_private_materializations_of_one_object_do_not_share_pages() {
    let body = object_body();
    let (encoded, held) = transaction(&[ObjectSpec {
        host_object_handle: 0xA3,
        layout_ref: 0,
        rights: GRANT_READ | GRANT_WRITE,
        bytes: body.clone(),
    }]);
    let span_offset = span_handle_offset_in_input(&encoded, 0);
    let second_va = ARENA_VA + MEMORY_PAGE_SIZE;

    let (request, slots) = template(&[
        MemoryOpV1 {
            opcode: opcode::MEM_CLONE_SPAN,
            page_count: 1,
            span_ref: SPAN_SLOT,
            ..MemoryOpV1::default()
        },
        MemoryOpV1 {
            opcode: opcode::MEM_CLONE_SPAN,
            page_count: 1,
            span_ref: SPAN_SLOT,
            ..MemoryOpV1::default()
        },
        MemoryOpV1 {
            opcode: opcode::MEM_BIND_GLOBAL,
            perm: PAGE_R | PAGE_W,
            va: ARENA_VA,
            page_count: 1,
            span_ref: MEMORY_LOCAL_SPAN_FLAG,
            ..MemoryOpV1::default()
        },
        MemoryOpV1 {
            opcode: opcode::MEM_BIND_GLOBAL,
            perm: PAGE_R | PAGE_W,
            va: second_va,
            page_count: 1,
            span_ref: MEMORY_LOCAL_SPAN_FLAG | 1,
            ..MemoryOpV1::default()
        },
    ]);
    assert_eq!(slots.len(), 2, "both clones read the same canonical span");

    let (probe, vm, before) = run_observing_before_reclaim(
        Case::kernel(claim_then_materialize(
            span_offset,
            u32::try_from(request.len()).expect("a small request"),
            &slots,
            Some(ARENA_VA),
        ))
        .with_tx_input(encoded)
        .importing_objects(held)
        .with_kernel_blob(REQUEST_AT, request),
        |vm| ObjectPlaneSnapshot::capture(vm, &[ARENA_VA, second_va]),
    );

    assert_eq!(probe.exit, VmExitClass::Completed, "{}", probe.exit_detail);
    assert_eq!(
        probe.tx_scratch(OBS_BATCH_STATUS),
        HCALL_OK,
        "{:?}",
        before.response
    );

    let first = before
        .bindings
        .get(&ARENA_VA)
        .expect("first materialization");
    let second = before
        .bindings
        .get(&second_va)
        .expect("second materialization");
    assert_ne!(
        first.backend_page, second.backend_page,
        "two private materializations must not share pages"
    );

    let original = u32::from_le_bytes(body[..4].try_into().expect("four bytes"));
    assert_eq!(before.word_at(first.backend_page), KERNEL_WROTE);
    assert_eq!(
        before.word_at(second.backend_page),
        original,
        "a write to one materialization must be invisible in the other"
    );
    assert_reclaimed(&probe, &vm, &before);
}

/// The host's canonical pages are not the kernel's to release: a writable object clones
/// from them and a read-only one shares them, so a guest `DROP_SPAN` must be refused.
#[test]
fn the_kernel_cannot_drop_the_hosts_canonical_pages() {
    let (encoded, held) = transaction(&[ObjectSpec {
        host_object_handle: 0xA4,
        layout_ref: 0,
        rights: GRANT_READ,
        bytes: object_body(),
    }]);
    let span_offset = span_handle_offset_in_input(&encoded, 0);

    let (request, slots) = template(&[MemoryOpV1 {
        opcode: opcode::MEM_DROP_SPAN,
        span_ref: SPAN_SLOT,
        ..MemoryOpV1::default()
    }]);

    let (probe, vm, before) = run_observing_before_reclaim(
        Case::kernel(claim_then_materialize(
            span_offset,
            u32::try_from(request.len()).expect("a small request"),
            &slots,
            None,
        ))
        .with_tx_input(encoded)
        .importing_objects(held)
        .with_kernel_blob(REQUEST_AT, request),
        |vm| ObjectPlaneSnapshot::capture(vm, &[]),
    );

    assert_eq!(
        probe.exit,
        VmExitClass::Completed,
        "a refused operation is a status, not a fault: {}",
        probe.exit_detail
    );
    assert_eq!(
        probe.tx_scratch(OBS_BATCH_STATUS),
        HCALL_CONFLICT,
        "the host retains the pre-execution content"
    );
    // And refused as *that operation*, not as a malformed request: a case that passed
    // because the batch never parsed would prove nothing about span retention.
    assert_eq!(
        before.response.failed_op_index, 0,
        "the drop itself is what was refused"
    );
    assert_eq!(before.response.detail, HCALL_CONFLICT);
    assert!(
        before.canonical.is_some(),
        "the refused DROP must leave the span live until whole-VM reclaim"
    );
    assert_reclaimed(&probe, &vm, &before);
}

/// An object whose span was never reported holds the import closed, so no transaction
/// can start against pages that do not exist (§4.3).
///
/// The host side cannot produce this state — `materialize_objects` reports every span
/// or fails — so the case builds it directly on the port.
#[test]
fn an_unreported_span_keeps_the_transaction_from_starting() {
    use ledger_interface::{ImportOutcome, ObjectPlane, TransactionImport};

    let (encoded, held) = transaction(&[ObjectSpec {
        host_object_handle: 0xA5,
        layout_ref: 0,
        rights: GRANT_READ,
        bytes: object_body(),
    }]);
    let mut ledger = ledger_mock::LedgerMock::with_objects(encoded.clone(), 1_000_000, held);

    assert!(!ledger.can_import());
    assert_eq!(
        ledger.import_tx(u32::try_from(encoded.len()).expect("small")),
        ImportOutcome::NoTransaction
    );

    ledger.bind_object_span(0, 42).expect("report a span");
    assert!(ledger.can_import());
    let ImportOutcome::Imported(served) =
        ledger.import_tx(u32::try_from(encoded.len()).expect("small"))
    else {
        panic!("a fully reported transaction must import");
    };
    let input = validate_tx_execution_input_ready(&served)
        .expect("a fully reported transaction must carry every canonical span handle");
    assert_eq!(
        input.object_import(0).expect("import").page_span_handle,
        42,
        "the handle the host reported is what the kernel receives"
    );
}
