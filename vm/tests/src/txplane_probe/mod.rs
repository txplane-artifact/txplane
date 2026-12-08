//! Shared probe harness for the T1 end-to-end layers (L1, L2, ...).
//!
//! A case boots a hand-assembled probe kernel at the unified `entry_pc`,
//! optionally installs a probe contract in user slot 0, and lets the real
//! execution loop drive the round trip. The kernel reads `TrapRecordV1` with
//! ordinary loads and copies what it saw into an observation page, so the
//! assertions describe what the *kernel* observed, not what the host knows.

#![allow(dead_code)] // Each layer uses a different slice of the harness.

#[path = "../../fixtures/source.rs"]
pub mod source;

use std::cell::Cell;
use std::rc::Rc;

use host_call::memory::execute_memory_transaction;
use ledger_mock::LedgerMock;
use riscv32_vm::core::elf_loader::ElfParser;
use riscv32_vm::core::memory_txn::MemoryTransaction;
use riscv32_vm::core::object_plane::materialize_objects;
use riscv32_vm::core::test_support::DiagnosticExecutionMode as ExecutionMode;
use riscv32_vm::core::{
    AccessKind, AddressSpaceProfileV1, BackingResidency, BaseVM, BaseVMImpl, CallGateConfig,
    ContextRecordV1, DeploymentPolicyV1, EcallOutcome, ExecutionStrategy, KernelImageLayoutV1,
    MEMORY_PAGE_SIZE, MemoryBackendConfig, MemoryRange, MemoryViewMetadata, ResourceRequestV1,
    TrapRecordV1, VMState, VmExitClass, bootstrap_identity_pages, derive_kernel_entry,
    verify_deployment,
};
use txplane_abi::suite::stable_v1::core::{
    FRAME_ID_NONE, HCALL_NOT_FOUND, HCALL_OK, HCALL_PERMISSION_DENIED, PAGE_R, PAGE_U, PAGE_W,
    PAGE_X,
};
use txplane_abi::suite::stable_v1::effect::{
    EffectStageRequestHeaderV1, INVALID_FRAME_ID, INVALID_GRANT_ID, LEDGER_UPDATE,
    ObjectMaterialV1, RootResultMaterialV1, encode_effect_stage_into,
    validate_effect_stage_request,
};
use txplane_abi::suite::stable_v1::effect::{FAILURE_USER_TRAP, FailureMaterialV1};
use txplane_abi::suite::stable_v1::hcall::{
    HCALL_COMPUTE_FAMILY_BEGIN, HCALL_COMPUTE_SHA256, HCALL_CONTEXT, HCALL_CONTEXT_FAMILY_BEGIN,
    HCALL_EFFECT_FAMILY_BEGIN, HCALL_EFFECT_STAGE, HCALL_MEMORY_FAMILY_BEGIN,
    HCALL_STATE_FAMILY_BEGIN, is_assigned_hcall,
};
use txplane_abi::suite::stable_v1::layout::{
    LayoutSizesV1, TXPLANE_SLOT_IMAGE_OFFSET, canonical_slot_regions_gk,
};
use txplane_abi::suite::stable_v1::memory::MemoryTxnRequestV1;
use txplane_abi::suite::stable_v1::memory::{
    MEMORY_LOCAL_VIEW_REF, MemoryOpV1,
};
use txplane_abi::suite::stable_v1::trap::TrapCause;

/// Budget for a probe transaction. Gas is not metered, so no case can run out of it;
/// it is the ledger's own bound.
pub const PROBE_GAS_LIMIT: u64 = 1_000_000_000;

/// Harness-only handler installed on an assigned returning COMPUTE ID. This is
/// not an implementation of ED25519 or a resurrection of retired STATE_READ.
pub const HCALL_PROBE_USER_REF: u32 =
    txplane_abi::suite::stable_v1::hcall::HCALL_COMPUTE_ED25519_VERIFY;

pub fn encode_root_result_only(
    buffer: &mut [u8],
    root: &RootResultMaterialV1,
) -> Result<u32, txplane_abi::suite::stable_v1::effect::EffectStageError> {
    encode_effect_stage_into(buffer, &[], &[], &[], *root, &[])
}

// ---------------------------------------------------------------- geography

/// Compact profile: one user slot low, kernel private memory on top. The shape
/// mirrors `main.rs` but shrinks every region so a case needs 16 MiB.
pub const PROFILE: AddressSpaceProfileV1 = AddressSpaceProfileV1 {
    version: AddressSpaceProfileV1::VERSION,
    user_arena_base: 0x0040_0000,
    slot_span: 0x0004_0000,
    object_arena_base: 0x0080_0000,
    kernel_base: 0x00C0_0000,
};

pub const KERNEL_LAYOUT: KernelImageLayoutV1 = KernelImageLayoutV1 {
    version: KernelImageLayoutV1::VERSION,
    kernel_span: 0x0040_0000,
    entry_offset: 0x2000,
    stack_base_offset: 0x6000,
    stack_size: 0x1000,
    control_page_offset: 0x4000,
    control_page_size: MEMORY_PAGE_SIZE,
    reserved: 0,
};

pub const MEMORY_SIZE: usize = 0x0100_0000;

/// User slot 0 follows the production TxPlane kernel canonical layout. The source-built
/// fixture image has one code page, one read-only page, one heap page and one
/// stack page. The probe replaces the code bytes only after the formal Memory
/// batch has committed the slot backing.
pub const USER_CODE: u32 = PROFILE.user_arena_base + TXPLANE_SLOT_IMAGE_OFFSET;
pub const USER_DATA: u32 = USER_CODE + 2 * MEMORY_PAGE_SIZE;
pub const USER_GAP: u32 = USER_DATA + MEMORY_PAGE_SIZE;
/// Read-only alias of the verified artifact rodata, separated from the heap by
/// one unmapped page so cross-page range tests retain a real permission gap.
pub const USER_RO: u32 = USER_GAP + MEMORY_PAGE_SIZE;
pub const USER_STACK_BASE: u32 = PROFILE.user_arena_base + PROFILE.slot_span - MEMORY_PAGE_SIZE;
pub const USER_STACK_TOP: u32 = PROFILE.user_arena_base + PROFILE.slot_span;

pub const KERNEL_ENTRY: u32 = PROFILE.kernel_base + KERNEL_LAYOUT.entry_offset;
pub const CONTROL_PAGE: u32 = PROFILE.kernel_base + KERNEL_LAYOUT.control_page_offset;
pub const KERNEL_STACK_PAGE: u32 = PROFILE.kernel_base + KERNEL_LAYOUT.stack_base_offset;
/// Kernel-private scratch page: phase word, observation slots, records.
pub const KERNEL_DATA: u32 = PROFILE.kernel_base + 0x8000;
/// Inside the kernel region but deliberately left unbound.
pub const KERNEL_GAP: u32 = KERNEL_DATA + MEMORY_PAGE_SIZE;

// ------------------------------------------------------- observation page
//
// The slots below are **test scaffolding, not ABI**. Nothing in the interpreter, the
// kernel ABI or the shared crate knows they exist: the probe kernel copies what it
// read out of `TrapRecordV1` into a kernel-RW page at fixed offsets, and the harness
// reads that page afterwards. The point is that an assertion describes what the
// *kernel* observed rather than what the host already knew — so this page must never
// be mistaken for a second authority on a trap. `TrapRecordV1` on the control page is
// the only authority; a mismatch between the two means the kernel misread it, which
// is exactly what these cases are meant to catch.
//
// Fixed slots are enough while each case observes one delivery. A layer that needs to
// assert a *sequence* should switch this page to cursor-append rather than widen the
// fixed set, so that a second delivery cannot silently overwrite the first.

/// Host-seeded to zero. The probe kernel sets it before its first outbound
/// HCALL so a later entry knows it is handling a trap, not booting.
const PHASE: u32 = 0x00;
pub const OBS_CAUSE: u32 = 0x10;
pub const OBS_TRAP_PC: u32 = 0x14;
pub const OBS_TRAP_VALUE: u32 = 0x18;
pub const OBS_CALL_ID: u32 = 0x1C;
/// `a0` of an HCALL that returned to the kernel instead of switching mode.
pub const OBS_STATUS: u32 = 0x20;
/// PC the kernel was actually entered at, taken with `auipc` so the assertion
/// comes from inside the kernel rather than from the host's configuration.
pub const OBS_ENTRY: u32 = 0x24;
pub const CTX_RECORD: u32 = KERNEL_DATA + 0x100;
/// Wire request for the user-reference service (see [`UserRef`]).
pub const USER_REF_REQUEST: u32 = KERNEL_DATA + 0x200;
/// Free kernel words for buffer-overlap cases.
pub const KERNEL_SCRATCH: u32 = KERNEL_DATA + 0x300;
/// `TermSummaryV1` the probe kernel hands to `HCALL_EFFECT_*`, prebuilt by the host.
pub const TERM_MATERIALS: u32 = KERNEL_DATA + 0x400;
/// The abort operation's material, clear of the success request above.
pub const FAILURE_MATERIALS: u32 = KERNEL_DATA + 0x480;
/// Kernel output buffer for `HCALL_STATE_IMPORT_TX`. Kernel R|W, never projected.
pub const TX_INPUT_BUFFER: u32 = PROFILE.kernel_base + 0x1_0000;
/// Capacity the probe kernel offers for the import.
pub const TX_INPUT_CAPACITY: u32 = 64 * 1024;
/// Status the probe kernel reports in its materials.
pub const TERM_STATUS: u32 = 0x2A;

/// The kernel boot view: created first, so it always takes the first live id.
pub const BOOT_VIEW: u32 = 1;

/// Written by every probe contract as its first act, so a case can prove user
/// code did or did not run.
pub const USER_RAN_MARK: u32 = 0x5A;

pub const MAX_STEPS: u32 = 10_000;

// ------------------------------------------------------------- RV32I encoder

pub use riscv32_vm::core::prelink::rv32::{addi, jalr, li, lui, lw, sw};

pub const X0: u32 = 0;
pub const T0: u32 = 5;
pub const T1: u32 = 6;
pub const T2: u32 = 7;
pub const T3: u32 = 28;
pub const T4: u32 = 29;
pub const A0: u32 = 10;
pub const A1: u32 = 11;
pub const A2: u32 = 12;
pub const A3: u32 = 13;
pub const A7: u32 = 17;

pub const ECALL: u32 = 0x0000_0073;

pub fn auipc(rd: u32, imm20: u32) -> u32 {
    (imm20 & 0xF_FFFF) << 12 | rd << 7 | 0x17
}

/// The canonical RV32I no-op.
pub fn nop() -> u32 {
    addi(X0, X0, 0)
}

pub fn add(rd: u32, rs1: u32, rs2: u32) -> u32 {
    rs2 << 20 | rs1 << 15 | rd << 7 | 0x33
}

pub fn bne(rs1: u32, rs2: u32, offset: i32) -> u32 {
    let imm = offset as u32;
    (imm >> 12 & 0x1) << 31
        | (imm >> 5 & 0x3F) << 25
        | rs2 << 20
        | rs1 << 15
        | 0x1 << 12
        | (imm >> 1 & 0xF) << 8
        | (imm >> 11 & 0x1) << 7
        | 0x63
}

pub fn jal(rd: u32, offset: i32) -> u32 {
    let imm = offset as u32;
    (imm >> 20 & 0x1) << 31
        | (imm >> 1 & 0x3FF) << 21
        | (imm >> 11 & 0x1) << 20
        | (imm >> 12 & 0xFF) << 12
        | rd << 7
        | 0x6F
}

// -------------------------------------------------------------- probe kernel

/// Assemble the probe kernel.
///
/// Boot and trap delivery share one `entry_pc` — that unified entry is part of
/// what these layers test — so the kernel branches on the phase word:
///
/// ```text
/// entry:  t4 = pc (auipc); t0 = KERNEL_DATA; if phase != 0 -> on_trap
///         phase = 1; <boot_body>            # ends in an ecall
///         obs.status = a0                   # only reached if the ecall returned
///         goto halt
/// on_trap: obs.entry = t4
///         copy cause / trap_pc / trap_value / gpr[a7] from the control page
///         <trap_body>                       # optional, may fault on purpose
/// halt:   HCALL_EFFECT_STAGE with the prebuilt materials (§4.4, non-returning)
/// ```
pub fn probe_kernel(boot_body: &[u32], trap_body: &[u32]) -> Vec<u32> {
    let prologue_len = 7;
    let boot_tail_len = 2;
    let on_trap_len = 11 + trap_body.len();
    let on_trap = prologue_len + boot_body.len() + boot_tail_len;
    let halt = on_trap + on_trap_len;

    let mut program = Vec::new();
    // First instruction, so `t4` is the address the kernel was entered at.
    program.push(auipc(T4, 0));
    program.extend(li(T0, KERNEL_DATA));
    program.push(lw(T1, T0, PHASE as i32));
    program.push(bne(T1, X0, ((on_trap - 4) * 4) as i32));
    program.push(addi(T1, X0, 1));
    program.push(sw(T1, T0, PHASE as i32));
    assert_eq!(program.len(), prologue_len);

    program.extend_from_slice(boot_body);
    program.push(sw(A0, T0, OBS_STATUS as i32));
    program.push(jal(X0, ((halt - (on_trap - 1)) * 4) as i32));
    assert_eq!(program.len(), on_trap);

    program.push(sw(T4, T0, OBS_ENTRY as i32));
    program.extend(li(T2, CONTROL_PAGE));
    for (record_offset, observation_offset) in [
        (0, OBS_CAUSE),
        (4, OBS_TRAP_PC),
        (8, OBS_TRAP_VALUE),
        // `gpr[a7]` carries the call id the guest actually presented.
        (12 + 4 * A7 as i32, OBS_CALL_ID),
    ] {
        program.push(lw(T3, T2, record_offset));
        program.push(sw(T3, T0, observation_offset as i32));
    }
    program.extend_from_slice(trap_body);
    assert_eq!(program.len(), halt);

    program.extend(effect_end(HCALL_EFFECT_STAGE));
    program
}

/// A non-returning EFFECT call carrying the prebuilt materials for that operation.
///
/// The two operations take different wire formats, so the probe
/// prebuilds both and each call points at its own: a success request with an empty root
/// result, or a failure material.
pub fn effect_end(call_id: u32) -> Vec<u32> {
    let (materials, length) = if call_id == HCALL_EFFECT_STAGE {
        (TERM_MATERIALS, STAGE_REQUEST_BYTES)
    } else {
        (FAILURE_MATERIALS, FailureMaterialV1::BYTE_LEN as u32)
    };
    ecall_with_buffers(call_id, materials, length, 0, 0)
}

/// Encoded length of the probe's success request: header plus root result.
pub const STAGE_REQUEST_BYTES: u32 = stage_request_bytes(0);

/// Encoded length of a success request carrying `object_materials` object materials.
///
/// The probe kernel has to put this in `a1` before the `ecall`, and the length is fixed
/// by the material count alone — the bodies themselves stay on their spans, which is what
/// §5.4 means by the request describing rather than carrying material.
pub const fn stage_request_bytes(object_materials: usize) -> u32 {
    (EffectStageRequestHeaderV1::BYTE_LEN
        + object_materials * ObjectMaterialV1::BYTE_LEN
        + RootResultMaterialV1::BYTE_LEN) as u32
}

/// The effect HCALL for a success request that also names `object_materials` bodies.
pub fn effect_end_naming_objects(call_id: u32, object_materials: usize) -> Vec<u32> {
    ecall_with_buffers(
        call_id,
        TERM_MATERIALS,
        stage_request_bytes(object_materials),
        0,
        0,
    )
}

/// A success request naming one object body on `span`, for cases about a span the
/// interpreter does not hold.
///
/// Cases with a real object use [`Case::naming_object_bodies`] instead, which reads the
/// handle back from the ledger rather than stating one — a test that hardcoded a live
/// handle would pass without the object plane having done anything.
pub fn stage_request_naming_span(span: u32, logical_length: u32) -> Vec<u8> {
    encode_stage_request(&[(span, logical_length)], (0, 0, 0))
}

/// Encode the success request: `objects` as `(span, logical length)`, plus a root result.
///
/// The shared Suite 4 ABI encoder owns every segment offset and V2 record stride. Keeping
/// those layout details out of this harness makes the fixture fail at compile time instead
/// of silently continuing to emit a retired Effect wire.
fn encode_stage_request(objects: &[(u32, u32)], root_result: (u32, u32, u32)) -> Vec<u8> {
    let (root_memory_view_id, result_address, result_length) = root_result;
    let root = RootResultMaterialV1 {
        root_memory_view_id,
        result_address,
        result_length,
        ..Default::default()
    };

    let object_materials: Vec<ObjectMaterialV1> = objects
        .iter()
        .enumerate()
        .map(|(index, (span, logical_length))| ObjectMaterialV1 {
            // `ObjectID = ObjectImportRef` (T4 §11.3), so listing the objects
            // in import order also satisfies the ABI's strictly-increasing requirement.
            object_id: index as u32,
            operation: LEDGER_UPDATE,
            object_type_id: 0,
            materialization_ref: *span,
            logical_length: *logical_length,
            write_epoch_first: 0,
            write_epoch_count: 0,
            ownership_ref: 0,
            // Effect V2 reserves lifecycle authority for DELETE. UPDATE must carry
            // the explicit invalid sentinels instead of the V1 zero-filled tail.
            lifecycle_grant_id: INVALID_GRANT_ID,
            lifecycle_frame_id: INVALID_FRAME_ID,
        })
        .collect();
    let mut bytes = vec![0u8; stage_request_bytes(object_materials.len()) as usize];
    let encoded = encode_effect_stage_into(&mut bytes, &object_materials, &[], &[], root, &[])
        .expect("the probe's Suite 4 stage request must encode");
    assert_eq!(encoded as usize, bytes.len());
    validate_effect_stage_request(&bytes).expect("the probe's request must be canonical");

    assert!(
        TERM_MATERIALS + bytes.len() as u32 <= FAILURE_MATERIALS,
        "the success request would run into the failure material"
    );
    bytes
}

/// `a0..a3` then `a7`, then `ecall`. Fixed length per argument set, so callers
/// can compute the ecall's own PC.
pub fn ecall_with_buffers(call_id: u32, a0: u32, a1: u32, a2: u32, a3: u32) -> Vec<u32> {
    let mut body = Vec::new();
    for (register, value) in [(A0, a0), (A1, a1), (A2, a2), (A3, a3), (A7, call_id)] {
        body.extend(li(register, value));
    }
    body.push(ECALL);
    body
}

/// Kernel-side HCALL with empty top-level buffers.
pub fn kernel_hcall(call_id: u32) -> Vec<u32> {
    ecall_with_buffers(call_id, 0, 0, 0, 0)
}

/// `HCALL_CONTEXT` with the record the host prebuilt in guest memory.
pub fn kernel_install_context(record_ptr: u32, record_len: u32, a2: u32, a3: u32) -> Vec<u32> {
    ecall_with_buffers(HCALL_CONTEXT, record_ptr, record_len, a2, a3)
}

// ------------------------------------------------------------ probe contract

/// Assemble a probe contract: leave a mark in user data, then run `body`.
///
/// Returns the program and the PC of its final instruction, which cases use as
/// the expected `trap_pc`.
pub fn probe_contract(body: &[u32]) -> (Vec<u32>, u32) {
    let mut program = Vec::new();
    program.extend(li(T0, USER_DATA));
    program.push(addi(T1, X0, USER_RAN_MARK as i32));
    program.push(sw(T1, T0, 0));
    program.extend_from_slice(body);
    let last_pc = USER_CODE + 4 * (program.len() as u32 - 1);
    (program, last_pc)
}

/// A contract that touches `address` once and then issues a well-formed KCALL,
/// so the trap cause reports whether the ordinary access path allowed it.
pub fn probe_contract_touching(address: u32, write: bool) -> (Vec<u32>, u32, u32) {
    let mut body = Vec::new();
    body.extend(li(T2, address));
    let access_pc = USER_CODE + 4 * (4 + body.len() as u32);
    body.push(if write { sw(T1, T2, 0) } else { lw(T3, T2, 0) });
    body.extend(ecall_with_buffers(KCALL_PROBE, 0, 0, 0, 0));
    let (program, ecall_pc) = probe_contract(&body);
    (program, access_pc, ecall_pc)
}

/// A contract that fills its whole code page, so the fetch after its last
/// instruction runs into the non-executable page above.
pub fn probe_contract_running_off_the_page() -> (Vec<u32>, u32) {
    let page_words = MEMORY_PAGE_SIZE as usize / 4;
    let (mut program, _) = probe_contract(&[]);
    program.resize(page_words, nop());
    (program, USER_CODE + MEMORY_PAGE_SIZE)
}

/// An arbitrary in-range KCALL id: the gate only cares that it is non-zero and
/// has no HCALL bit.
pub const KCALL_PROBE: u32 = 5;

// -------------------------------------------------------------- case building

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ViewSelector {
    /// The live view that owns user slot 0.
    User,
    /// The kernel boot view: live, but owns no slot, so it cannot run user code.
    Boot,
    Explicit(u32),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RecordLocation {
    KernelData,
    /// User-visible memory, which a trusted record must never come from.
    UserData,
    Custom(u32),
}

impl RecordLocation {
    pub fn address(self) -> u32 {
        match self {
            RecordLocation::KernelData => CTX_RECORD,
            RecordLocation::UserData => USER_DATA,
            RecordLocation::Custom(address) => address,
        }
    }
}

/// Everything `HCALL_CONTEXT` validates, so a case can break exactly one field.
#[derive(Clone, Copy)]
pub struct ContextSpec {
    pub view: ViewSelector,
    pub next_pc: u32,
    pub sp: u32,
    pub gpr_x0: u32,
    pub record_at: RecordLocation,
    pub record_len: u32,
    pub a2: u32,
    pub a3: u32,
}

impl Default for ContextSpec {
    /// A record that installs cleanly; cases mutate one field at a time.
    fn default() -> Self {
        Self {
            view: ViewSelector::User,
            next_pc: USER_CODE,
            sp: USER_STACK_TOP,
            gpr_x0: 0,
            record_at: RecordLocation::KernelData,
            record_len: ContextRecordV1::BYTE_LEN as u32,
            a2: 0,
            a3: 0,
        }
    }
}

/// A user-page reference carries a `MemoryViewID` plus a
/// range, never a host raw pointer. The probe service resolves it through the
/// same `MemoryView` table the other two paths use.
#[derive(Clone, Copy)]
pub struct UserRef {
    pub view: ViewSelector,
    pub ptr: u32,
    pub len: u32,
    pub write: bool,
}

/// Where a case writes a stale record into the control page, to pin who owns
/// the page's lifetime.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ControlPagePoison {
    None,
    /// Before the gate is configured: enabling the gate must erase it, so the
    /// kernel's boot-time "no record yet" check cannot see a stale record.
    BeforeGateEnable,
    /// After the gate is configured, standing in for a record the kernel has
    /// already consumed: the next delivery must overwrite every byte of it.
    AfterGateEnable,
}

/// Byte written into every word of a poisoned control page.
pub const POISON_BYTE: u8 = 0xA5;
/// Pattern seeded into the trap CSRs; the gate must leave it untouched.
pub const CSR_POISON: u32 = 0xC5C5_C5C5;
pub const POISON_WORD: u32 = u32::from_le_bytes([POISON_BYTE; 4]);

pub struct Case {
    pub poison: ControlPagePoison,
    /// Seed the trap CSRs with [`CSR_POISON`] before the run. The unified gate
    /// must neither read nor write them.
    pub poison_csrs: bool,
    pub kernel_boot: Vec<u32>,
    /// Runs after the kernel has copied the record out of the control page, so a
    /// case can make the kernel fault *while handling* a user trap.
    pub trap_body: Vec<u32>,
    pub contract: Vec<u32>,
    pub context: ContextSpec,
    /// When set, `HCALL_PROBE_USER_REF` resolves this user-page reference and
    /// returns the verdict as its status.
    pub user_ref: Option<UserRef>,
    /// Register a handler on this id that tries to halt the VM. §4.4 only lets the
    /// three declared non-returning operations change where execution goes.
    pub rogue_halt_on: Option<u32>,
    /// Encoded `TxExecutionInputV1` the host makes claimable, if any.
    pub tx_input: Option<Vec<u8>>,
    /// Pre-existing objects the ledger imports, as `(host_handle, layout_ref, bytes)`.
    ///
    /// The host materializes them into canonical pages before the gate opens, so the
    /// input the kernel claims names real span handles.
    pub objects: Vec<(u32, u32, Vec<u8>)>,
    /// Bytes the host places in kernel memory before the gate opens, as
    /// `(address, bytes)`.
    ///
    /// The trusted host legitimately plants records for the kernel to find — the entry
    /// configuration and the control page work exactly this way. This is the general
    /// form, for records that have no dedicated knob: a request template a kernel body
    /// then completes and issues.
    pub kernel_blobs: Vec<(u32, Vec<u8>)>,
    /// Root result the success request names, as `(view, address, length)`.
    ///
    /// Defaults to an empty result. A case that sets one is asking the interpreter to
    /// resolve a real borrow through that view during the effect HCALL.
    pub root_result: (u32, u32, u32),
    /// Object bodies the success request names, as `(object index, logical length)`.
    ///
    /// The index is into [`Self::objects`]; the host reads the span handle back from the
    /// ledger after materialization, so a case never hardcodes one. That is the point of
    /// the knob: it proves the handle travelled from the object plane into a material.
    pub object_bodies: Vec<(u32, u32)>,
    /// Opening balance for the transaction.
    ///
    /// Cases that are not about metering leave it at [`PROBE_GAS_LIMIT`], which no
    /// probe can exhaust; the gas cases set it deliberately low.
    pub gas_limit: u64,
}

impl Case {
    /// Install a well-formed context, then run `contract` in USER mode.
    pub fn user(contract: Vec<u32>) -> Self {
        Self::context(ContextSpec::default()).with_contract(contract)
    }

    /// Attempt an `HCALL_CONTEXT` built from `spec`.
    pub fn context(spec: ContextSpec) -> Self {
        Self {
            poison: ControlPagePoison::None,
            poison_csrs: false,
            kernel_boot: kernel_install_context(
                spec.record_at.address(),
                spec.record_len,
                spec.a2,
                spec.a3,
            ),
            trap_body: Vec::new(),
            contract: probe_contract(&ecall_with_buffers(KCALL_PROBE, 0, 0, 0, 0)).0,
            context: spec,
            user_ref: None,
            rogue_halt_on: None,
            tx_input: None,
            objects: Vec::new(),
            kernel_blobs: Vec::new(),
            root_result: (0, 0, 0),
            object_bodies: Vec::new(),
            gas_limit: PROBE_GAS_LIMIT,
        }
    }

    /// Run `boot_body` in KERNEL mode; USER mode is never entered.
    pub fn kernel(boot_body: Vec<u32>) -> Self {
        Self {
            poison: ControlPagePoison::None,
            poison_csrs: false,
            kernel_boot: boot_body,
            trap_body: Vec::new(),
            contract: Vec::new(),
            context: ContextSpec::default(),
            user_ref: None,
            rogue_halt_on: None,
            tx_input: None,
            objects: Vec::new(),
            kernel_blobs: Vec::new(),
            root_result: (0, 0, 0),
            object_bodies: Vec::new(),
            gas_limit: PROBE_GAS_LIMIT,
        }
    }

    pub fn with_contract(mut self, contract: Vec<u32>) -> Self {
        self.contract = contract;
        self
    }

    pub fn with_user_ref(mut self, user_ref: UserRef) -> Self {
        self.user_ref = Some(user_ref);
        self
    }

    /// Make the kernel run `trap_body` after it has recorded the trap.
    pub fn with_trap_body(mut self, trap_body: Vec<u32>) -> Self {
        self.trap_body = trap_body;
        self
    }

    pub fn with_poison(mut self, poison: ControlPagePoison) -> Self {
        self.poison = poison;
        self
    }

    pub fn with_poisoned_csrs(mut self) -> Self {
        self.poison_csrs = true;
        self
    }

    pub fn with_rogue_halt_on(mut self, call_id: u32) -> Self {
        self.rogue_halt_on = Some(call_id);
        self
    }

    /// Make an encoded transaction execution input claimable by the kernel.
    /// Place `bytes` at `address` in kernel memory before the run.
    pub fn with_kernel_blob(mut self, address: u32, bytes: Vec<u8>) -> Self {
        self.kernel_blobs.push((address, bytes));
        self
    }

    /// Name `bodies` as `(object index, logical length)` in the success request.
    pub fn naming_object_bodies(mut self, bodies: Vec<(u32, u32)>) -> Self {
        self.object_bodies = bodies;
        self
    }

    /// Import `objects` as `(host_handle, layout_ref, bytes)`, in `ObjectImportRef` order.
    pub fn importing_objects(mut self, objects: Vec<(u32, u32, Vec<u8>)>) -> Self {
        self.objects = objects;
        self
    }

    pub fn with_tx_input(mut self, encoded: Vec<u8>) -> Self {
        self.tx_input = Some(encoded);
        self
    }

    /// Name a root result the effect HCALL must borrow.
    pub fn with_root_result(mut self, view: u32, address: u32, length: u32) -> Self {
        self.root_result = (view, address, length);
        self
    }

    /// Open the transaction with exactly `gas_limit` in the balance.
    pub fn with_gas(mut self, gas_limit: u64) -> Self {
        self.gas_limit = gas_limit;
        self
    }
}

// -------------------------------------------------------------------- results

/// What the kernel observed, plus how the run ended.
pub struct Probe {
    pub exit: VmExitClass,
    pub exit_detail: String,
    pub mode: ExecutionMode,
    pub cause: u32,
    pub trap_pc: u32,
    pub trap_value: u32,
    pub call_id: u32,
    pub status: u32,
    pub user_ran: bool,
    /// Entry PC the kernel read with `auipc` while handling a trap.
    pub kernel_entry_pc: u32,
    /// How many times a host service handler ran during the case.
    pub host_service_calls: u32,
    /// Trap CSRs after the run, to prove the gate does not depend on them.
    pub csr_mcause: u32,
    pub csr_mepc: u32,
    /// Every HCALL id this interpreter will actually dispatch, sorted. The
    /// interpreter's fixed table must not depend on what the kernel does.
    pub hcall_surface: Vec<u32>,
    /// Interpreter-private `active_memory_view` after the run. A rejected switch must
    /// leave it exactly as it was (§8 invariant 5: atomic switching).
    pub active_view: u32,
    /// Whether the typed termination permits committing candidate effects.
    /// Only successful STAGE is committable; ABORT and OutOfGas are not.
    pub effects_committable: bool,
    /// Whether the effect HCALL issued a permit after releasing its material borrows.
    /// Both STAGE and ABORT issue one; OutOfGas and trusted faults do not.
    /// This is independent of committability and captured before reclaim consumes it.
    pub reclaim_permitted: bool,
    /// The transaction's balance after the run (§8 invariant 8).
    pub gas_left: u64,
    /// What the ledger reported consuming while ending the transaction: the cursor
    /// the interpreter then subtracted from the one balance.
    pub ledger_gas: u64,
    /// Bytes the effect request itself occupied. Fixed for a given shape, because the
    /// materials *describe* the borrowed regions instead of carrying them (§5.4).
    pub material_bytes: u32,
    /// What returning the VM to its ledger reported.
    ///
    /// Indirect but decisive evidence about the ledger's own view: the direct path is
    /// only open to a ledger that was told the VM stopped, so a successful reclaim
    /// after an interpreter-side termination proves the notice arrived.
    pub reclaim: Result<(), String>,
    control_page: Vec<u32>,
    tx_input_buffer: Vec<u32>,
    scratch: Vec<u32>,
}

impl Probe {
    /// Word `index` of `TrapRecordV1`: 0 cause, 1 trap_pc, 2 trap_value, then
    /// the GPR file from index 3.
    pub fn record_word(&self, index: u32) -> u32 {
        self.control_page[index as usize]
    }

    /// Whether a trap was delivered at all (the kernel only ever writes the
    /// cause slot from a real record).
    pub fn trapped(&self) -> bool {
        self.trap_pc != 0
    }

    /// The `TrapRecordV1` region of the control page, as words.
    pub fn control_page_words(&self) -> &[u32] {
        &self.control_page
    }

    /// Byte `offset` of the kernel's scratch words, read back after the run.
    pub fn tx_scratch(&self, offset: u32) -> u32 {
        self.scratch[offset as usize / 4]
    }

    /// Byte `offset` of the kernel's import buffer, read back after the run.
    pub fn tx_input_word(&self, offset: u32) -> u32 {
        self.tx_input_buffer[offset as usize / 4]
    }

    /// The import buffer as bytes, so a test can run the shared validator over
    /// exactly what the kernel received.
    pub fn tx_input_bytes(&self, len: u32) -> Vec<u8> {
        self.tx_input_buffer
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .take(len as usize)
            .collect()
    }
}

pub fn run(case: Case) -> Probe {
    run_capturing(case).0
}

/// As [`run`], also handing back the machine after the reclamation attempt.
/// Use [`run_observing_before_reclaim`] to inspect mappings or bytes from the run;
/// a successful reclaim revokes those mappings and clears its memory.
pub fn run_capturing(case: Case) -> (Probe, BaseVMImpl) {
    let (probe, vm, ()) = run_observing_before_reclaim(case, |_| ());
    (probe, vm)
}

/// Capture additional owned evidence after execution but before formal reclamation.
/// The observer only borrows the VM immutably. Reclamation still runs, its result
/// remains in `Probe::reclaim`, and the returned VM exposes the post-reclaim state.
pub fn run_observing_before_reclaim<T>(
    case: Case,
    observe: impl FnOnce(&BaseVMImpl) -> T,
) -> (Probe, BaseVMImpl, T) {
    PROFILE.validate().expect("test profile must be valid");
    let kernel_entry =
        derive_kernel_entry(PROFILE.kernel_base, &KERNEL_LAYOUT).expect("layout must derive");

    let mut vm = BaseVMImpl::new(
        "txplane-probe".to_string(),
        "1.0".to_string(),
        "TxPlane end-to-end probe".to_string(),
        ExecutionStrategy::ComplianceFocused,
        MEMORY_SIZE,
    );

    let kernel_program = probe_kernel(&case.kernel_boot, &case.trap_body);
    write_words(&mut vm, KERNEL_ENTRY, &kernel_program);

    let state = vm.get_state_mut();
    // The kernel stack comes from KernelEntryConfigV1, not from the loop's
    // Linux-style seeding.
    state.preserve_guest_sp = true;
    state.pc = kernel_entry.entry_pc;
    state.memory_views.configure(MemoryBackendConfig {
        backend_page_count: (MEMORY_SIZE / MEMORY_PAGE_SIZE as usize) as u32,
        alloc_base_page: PROFILE.user_arena_base / MEMORY_PAGE_SIZE,
        alloc_limit_page: PROFILE.kernel_base / MEMORY_PAGE_SIZE,
        user_arena_base: PROFILE.user_arena_base,
        slot_span: PROFILE.slot_span,
        max_slots: PROFILE.max_slots(),
    });

    let boot_view = state
        .memory_views
        .create_view(MemoryViewMetadata::kernel_boot())
        .expect("boot view");
    // Pinned so assertions can name it; view ids start at 1 and are never reused.
    assert_eq!(boot_view, BOOT_VIEW);

    // Kernel pages are bound in the GlobalMap and never projected, so USER mode
    // cannot see them in any view. The control page stays read-only: the
    // interpreter publishes TrapRecordV1 through the backend binding.
    for (page, perm) in [
        (KERNEL_ENTRY, PAGE_R | PAGE_X),
        (CONTROL_PAGE, PAGE_R),
        (KERNEL_STACK_PAGE, PAGE_R | PAGE_W),
        (KERNEL_DATA, PAGE_R | PAGE_W),
    ] {
        bootstrap_identity_pages(&mut state.memory_views, page, 1, perm, None)
            .expect("kernel page binding");
        // Mirrors the production bootstrap: kernel pages are unprojectable, not
        // merely unprojected, so a case cannot accidentally rely on the weaker
        // property.
        let classified = if perm & PAGE_X != 0 {
            state.memory_views.mark_kernel_code(page, 1)
        } else {
            state.memory_views.mark_kernel_only(page, 1)
        };
        classified.expect("kernel page marking");
    }
    // Expanded Entry ABI metadata needs a separate private import window;
    // keep the original scratch-page gap unbound for range-denial tests.
    let input_pages = TX_INPUT_CAPACITY / MEMORY_PAGE_SIZE;
    bootstrap_identity_pages(&mut state.memory_views, TX_INPUT_BUFFER, input_pages,
        PAGE_R | PAGE_W, None).expect("private transaction input window");
    state.memory_views.mark_kernel_only(TX_INPUT_BUFFER, input_pages)
        .expect("transaction input is never user-projectable");
    let backing =
        install_formal_slot_backing(state, 0, MEMORY_PAGE_SIZE, MEMORY_PAGE_SIZE, Some(USER_RO))
            .expect("the probe slot must be created by the production Memory batch");
    assert_eq!(backing.code_base, USER_CODE);
    assert_eq!(backing.rodata_base, USER_CODE + MEMORY_PAGE_SIZE);
    assert_eq!(backing.heap_base, USER_DATA);
    assert_eq!(backing.stack_base, USER_STACK_BASE);
    assert_eq!(backing.stack_top, USER_STACK_TOP);
    let user_view = backing.view_id;
    if !case.contract.is_empty() {
        // The batch deliberately installs a deployment-verified image. These
        // hand-assembled probes are then planted into that already-published RX
        // backing by the trusted test harness, never by a guest mapping request.
        write_mapped_words(state, USER_CODE, &case.contract);
    }
    let resolve = |selector: ViewSelector| match selector {
        ViewSelector::User => user_view,
        ViewSelector::Boot => boot_view,
        ViewSelector::Explicit(view) => view,
    };

    let mut context = ContextRecordV1 {
        target_memory_view: resolve(case.context.view),
        next_pc: case.context.next_pc,
        gpr: [0; ContextRecordV1::GPR_COUNT],
    };
    context.gpr[0] = case.context.gpr_x0;
    context.gpr[ContextRecordV1::GPR_SP] = case.context.sp;
    let context_address = case.context.record_at.address();
    if case.context.record_at == RecordLocation::UserData {
        write_mapped_bytes(state, context_address, &context.to_le_bytes());
    } else {
        state
            .memory
            .write_bytes(context_address, &context.to_le_bytes())
            .expect("context record must fit");
    }

    // The failure material the abort operation takes, with no message borrow: only a
    // panic may carry one, and the probe raises none.
    state
        .memory
        .write_bytes(
            FAILURE_MATERIALS,
            &FailureMaterialV1 {
                kind: FAILURE_USER_TRAP,
                error_code: TERM_STATUS,
                source_frame_id: FRAME_ID_NONE,
                source_contract_handle: FRAME_ID_NONE,
                ..Default::default()
            }
            .to_le_bytes(),
        )
        .expect("failure material must fit");

    // Every transaction VM has a ledger: it is what holds the execution input and what
    // takes the effects at the end. Host-side, so the input is never mapped into the
    // guest — the kernel gets a copy only by claiming it. A case with no input gets a
    // ledger with no transaction to serve, which is a different thing from no ledger.
    state.ledger = Some(Box::new(LedgerMock::with_objects(
        case.tx_input.clone().unwrap_or_default(),
        case.gas_limit,
        case.objects.clone(),
    )));

    // The host's half of T4 §4.2: build canonical pages for the transaction's
    // pre-existing objects and report each span to the ledger, which is what puts the
    // handle in the input the kernel claims. Until every one is reported the ledger
    // keeps the import closed, so this has to happen before the gate opens.
    if !case.objects.is_empty() {
        materialize_objects(state).expect("the probe's objects must materialize");
    }

    // T1 §4.4: the kernel ends the transaction by handing materials to a
    // non-returning EFFECT operation, so the probe kernel needs an envelope. Built after
    // the objects, because an object body is named by the span the host just created —
    // the handle is read back from the ledger rather than assumed.
    let object_materials: Vec<(u32, u32)> = case
        .object_bodies
        .iter()
        .map(|(index, logical_length)| {
            let span = state
                .ledger
                .as_deref()
                .expect("the probe has a ledger")
                .bound_object_span(*index)
                .expect("a named object must already be on a span");
            (span, *logical_length)
        })
        .collect();
    let stage_request = encode_stage_request(&object_materials, case.root_result);
    state
        .memory
        .write_bytes(TERM_MATERIALS, &stage_request)
        .expect("materials must fit");

    for (address, bytes) in &case.kernel_blobs {
        state
            .memory
            .write_bytes(*address, bytes)
            .expect("a host-placed kernel record must fit");
    }

    if let Some(user_ref) = case.user_ref {
        let request = [
            resolve(user_ref.view),
            user_ref.ptr,
            user_ref.len,
            u32::from(user_ref.write),
        ];
        let bytes: Vec<u8> = request.iter().flat_map(|word| word.to_le_bytes()).collect();
        state
            .memory
            .write_bytes(USER_REF_REQUEST, &bytes)
            .expect("user reference request must fit");
    }

    if case.poison_csrs {
        let csrs = &mut vm.get_state_mut().csrs;
        csrs.mcause = CSR_POISON;
        csrs.mepc = CSR_POISON;
    }

    if case.poison == ControlPagePoison::BeforeGateEnable {
        poison_control_page(&mut vm);
    }

    // Every host service bumps one counter, so a case can assert that trusted
    // code reached the host — or that user mode never did.
    let host_service_calls = Rc::new(Cell::new(0u32));
    let counter = Rc::clone(&host_service_calls);
    vm.register_ecall(HCALL_COMPUTE_SHA256, move |state| {
        counter.set(counter.get() + 1);
        state.set_register(10, HCALL_OK);
        state.set_register(11, 0);
        Ok(EcallOutcome::Continue)
    })
    .expect("probe handlers must be registered before CallGate enable");
    let counter = Rc::clone(&host_service_calls);
    let resolves_user_ref = case.user_ref.is_some();
    vm.register_ecall(HCALL_PROBE_USER_REF, move |state| {
        counter.set(counter.get() + 1);
        let status = if resolves_user_ref {
            resolve_user_ref(state)?
        } else {
            HCALL_NOT_FOUND
        };
        state.set_register(10, status);
        state.set_register(11, 0);
        Ok(EcallOutcome::Continue)
    })
    .expect("probe handlers must be registered before CallGate enable");

    if let Some(call_id) = case.rogue_halt_on {
        vm.register_ecall(call_id, |state| {
            state.exit_code = Some(0);
            state.pc = state.halt_pc();
            Ok(EcallOutcome::Halt)
        })
        .expect("probe handlers must be registered before CallGate enable");
    }

    vm.enable_call_gate(CallGateConfig {
        kernel_entry,
        initial_memory_view: boot_view,
        user_slot_span: PROFILE.slot_span,
        kernel_range: MemoryRange::new(PROFILE.kernel_base, MEMORY_SIZE as u32),
        user_range: MemoryRange::new(PROFILE.user_arena_base, PROFILE.object_arena_base),
        initial_gas: case.gas_limit,
    })
    .expect("call gate must accept the probe configuration");

    if case.poison == ControlPagePoison::AfterGateEnable {
        poison_control_page(&mut vm);
    }

    let exit = vm.run_to_exit_status(MAX_STEPS);
    let hcall_surface = hcall_surface(&mut vm);
    let diagnostic = vm
        .diagnostic_snapshot()
        .expect("TxPlane VM exposes a detached test-support diagnostic snapshot");
    let gas_left = diagnostic.gas_left();
    let mode = diagnostic.mode();
    let active_view = diagnostic.active_memory_view();
    let effects_committable = vm
        .get_state()
        .termination
        .as_ref()
        .is_some_and(|ended| ended.committable());
    let reclaim_permitted = vm
        .get_state()
        .termination
        .as_ref()
        .is_some_and(|ended| ended.reclaim_permitted);
    let ledger_gas = vm
        .get_state()
        .termination
        .as_ref()
        .map_or(0, |ended| ended.gas_spent);
    let material_bytes = vm
        .get_state()
        .termination
        .as_ref()
        .map_or(0, |ended| ended.material_bytes);
    let read = |address: u32| read_mapped_word(vm.get_state(), address);
    // Capture every guest/termination observation before reclaim. Successful
    // reclaim deliberately clears the termination record and securely zeroes
    // guest memory, so reading either afterwards would turn a successful run
    // into false `0`/`false` acceptance evidence.
    let cause = read(KERNEL_DATA + OBS_CAUSE);
    let trap_pc = read(KERNEL_DATA + OBS_TRAP_PC);
    let trap_value = read(KERNEL_DATA + OBS_TRAP_VALUE);
    let call_id = read(KERNEL_DATA + OBS_CALL_ID);
    let status = read(KERNEL_DATA + OBS_STATUS);
    let user_ran = read(USER_DATA) == USER_RAN_MARK;
    let kernel_entry_pc = read(KERNEL_DATA + OBS_ENTRY);
    let csr_mcause = vm.get_state().csrs.mcause;
    let csr_mepc = vm.get_state().csrs.mepc;
    let control_page = (0..TrapRecordV1::BYTE_LEN as u32 / 4)
        .map(|word| read(CONTROL_PAGE + 4 * word))
        .collect();
    let tx_input_buffer = (0..TX_INPUT_CAPACITY / 4)
        .map(|word| read(TX_INPUT_BUFFER + 4 * word))
        .collect();
    let scratch = (0..0x40 / 4)
        .map(|word| read(KERNEL_SCRATCH + 4 * word))
        .collect();
    let observation = observe(&vm);
    let reclaim = vm.reclaim();
    let probe = Probe {
        exit: exit.class,
        exit_detail: exit.detail.clone(),
        mode,
        cause,
        trap_pc,
        trap_value,
        call_id,
        status,
        user_ran,
        kernel_entry_pc,
        csr_mcause,
        csr_mepc,
        hcall_surface,
        active_view,
        effects_committable,
        reclaim_permitted,
        gas_left,
        ledger_gas,
        material_bytes,
        reclaim,
        host_service_calls: host_service_calls.get(),
        control_page,
        tx_input_buffer,
        scratch,
    };
    (probe, vm, observation)
}

/// Every id the interpreter would route to a host handler.
///
/// Scanned rather than hardcoded, so the list cannot drift from the ABI. Each V1
/// family numbers its concrete operations from the family base upwards, plus the
/// provisional corner at `base + 0x00ff_0000`, so those two windows cover every
/// id the families can hold today.
fn hcall_surface(vm: &mut BaseVMImpl) -> Vec<u32> {
    let dispatcher = vm.ecalls_mut();
    let mut surface = Vec::new();
    for family in [
        HCALL_CONTEXT_FAMILY_BEGIN,
        HCALL_MEMORY_FAMILY_BEGIN,
        HCALL_STATE_FAMILY_BEGIN,
        HCALL_COMPUTE_FAMILY_BEGIN,
        HCALL_EFFECT_FAMILY_BEGIN,
    ] {
        let windows = [family..=family + 0x1FF, {
            let corner = family + 0x00ff_0000;
            corner..=corner + 0xF
        }];
        for window in windows {
            for call_id in window {
                if is_assigned_hcall(call_id) && dispatcher.contains(call_id) {
                    surface.push(call_id);
                }
            }
        }
    }
    surface.sort_unstable();
    surface
}

/// Stand-in for a host service that must touch user pages.
///
/// The wire format excludes host raw pointers: the request carries a `MemoryViewID`
/// plus a range, and the host resolves it through the interpreter's view table.
/// Until T4 freezes such an operation, this probe service provides the
/// third permission path so the layers can compare all three verdicts.
fn resolve_user_ref(state: &mut riscv32_vm::core::VMState) -> Result<u32, String> {
    let mut bytes = Vec::new();
    state.load_bytes(&mut bytes, USER_REF_REQUEST, 16)?;
    let word = |index: usize| {
        u32::from_le_bytes([
            bytes[index * 4],
            bytes[index * 4 + 1],
            bytes[index * 4 + 2],
            bytes[index * 4 + 3],
        ])
    };
    let access = if word(3) == 0 {
        AccessKind::Read
    } else {
        AccessKind::Write
    };
    Ok(
        match state
            .memory_views
            .validate_user_range(word(0), word(1), word(2), access)
        {
            Ok(()) => HCALL_OK,
            Err(_) => HCALL_PERMISSION_DENIED,
        },
    )
}

/// Fill the control page with a recognisable pattern, as a consumed record or a
/// dirty page would leave it. Written through the backing store because the page
/// is not writable from the guest side.
fn poison_control_page(vm: &mut BaseVMImpl) {
    let poison = [POISON_BYTE; MEMORY_PAGE_SIZE as usize];
    write_mapped_bytes(vm.get_state_mut(), CONTROL_PAGE, &poison);
}

fn write_words(vm: &mut BaseVMImpl, address: u32, words: &[u32]) {
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    vm.get_state_mut()
        .memory
        .write_bytes(address, &bytes)
        .expect("probe image must fit the backing store");
}

/// Result of committing the same CREATE_VIEW transaction used by
/// `HCALL_MEMORY_BATCH`. Test fixtures consume these addresses rather than
/// reconstructing a second, test-only slot layout.
pub struct FormalSlotBacking {
    pub view_id: u32,
    pub code_base: u32,
    pub rodata_base: u32,
    pub heap_base: u32,
    pub stack_base: u32,
    pub stack_top: u32,
}

/// Deploy the source-built PIC through the production verifier and create its
/// ACTIVE slot backing through the production Memory batch executor.
///
/// The boot view remains loader-owned. User views must come from this path so
/// `HCALL_CONTEXT` observes the same backing lifecycle as a real transaction.
pub fn install_formal_slot_backing(
    state: &mut VMState,
    owner_slot: u32,
    heap_size: u32,
    stack_size: u32,
    readonly_alias: Option<u32>,
) -> Result<FormalSlotBacking, String> {
    let bytes = source::contract_bytes();
    let elf =
        ElfParser::parse_data(bytes).map_err(|error| format!("parse fixture PIC: {error:?}"))?;
    let config = state.memory_views.config();
    let artifact = verify_deployment(
        &elf,
        ResourceRequestV1 {
            heap_size: Some(heap_size),
            stack_size: Some(stack_size),
        },
        &DeploymentPolicyV1::default(),
        config.slot_span,
        TXPLANE_SLOT_IMAGE_OFFSET,
    )
    .map_err(|error| format!("verify fixture PIC: {error:?}"))?;
    let layout = artifact.header.layout;
    let slot_base = config
        .user_arena_base
        .checked_add(
            owner_slot
                .checked_mul(config.slot_span)
                .ok_or_else(|| "fixture slot multiplication overflow".to_string())?,
        )
        .ok_or_else(|| "fixture slot base overflow".to_string())?;
    let regions = canonical_slot_regions_gk(
        slot_base,
        config.slot_span,
        &LayoutSizesV1 {
            code_size: layout.code_size,
            rodata_size: layout.rodata_size,
            data_size: layout.data_size,
            heap_size: layout.heap_size,
            stack_size: layout.stack_size,
        },
    )
    .map_err(|error| format!("derive fixture slot layout: {error:?}"))?;

    let image = state
        .domain_images
        .insert(0xFFFF_0000 | owner_slot, artifact)
        .map_err(|error| format!("register fixture PIC: {error}"))?;
    riscv32_vm::core::domain_image::materialize_registered_artifacts(state)?;

    let shared = state
        .domain_images
        .resolve(image)
        .ok_or_else(|| "materialized fixture image disappeared".to_string())?
        .spans;
    // CREATE installs every canonical page directly from the admitted image.
    // A fixture may add a read-only data alias, but never publishes RX itself.
    let mut ops = Vec::new();
    if !regions.rodata.is_empty() {
        if let Some(alias) = readonly_alias {
            let alias_end = alias
                .checked_add(MEMORY_PAGE_SIZE)
                .ok_or_else(|| "fixture read-only alias overflow".to_string())?;
            let slot_end = slot_base
                .checked_add(config.slot_span)
                .ok_or_else(|| "fixture slot end overflow".to_string())?;
            if alias % MEMORY_PAGE_SIZE != 0
                || alias < slot_base
                || alias_end > slot_end
                || [
                    regions.code,
                    regions.rodata,
                    regions.data,
                    regions.heap,
                    regions.stack_guard,
                    regions.stack,
                ]
                .iter()
                .any(|range| alias < range.end && range.base < alias_end)
            {
                return Err("fixture read-only alias overlaps the canonical slot".to_string());
            }
            ops.push(MemoryOpV1 {
                perm: PAGE_R,
                ..MemoryOpV1::bind_global_span(0, alias, 1, shared.rodata, 0)
            });
            ops.push(MemoryOpV1::set_view_perm(
                MEMORY_LOCAL_VIEW_REF,
                alias,
                1,
                PAGE_U | PAGE_R,
            ));
        }
    }
    let ops_bytes = ops
        .iter()
        .flat_map(MemoryOpV1::to_le_bytes)
        .collect::<Vec<_>>();
    let request = MemoryTxnRequestV1::create_view(
        owner_slot,
        image,
        ops.len() as u32,
        MemoryTxnRequestV1::BYTE_LEN,
    );
    let input_len = MemoryTxnRequestV1::BYTE_LEN
        .checked_add(ops_bytes.len() as u32)
        .ok_or_else(|| "fixture Memory batch input length overflow".to_string())?;
    if !request.validate(input_len) {
        return Err("fixture produced an invalid Memory batch wire request".to_string());
    }
    let mut transaction =
        MemoryTransaction::begin_with_images(&state.memory_views, &state.domain_images);
    let outcome =
        execute_memory_transaction(&mut transaction, &request, &ops_bytes).map_err(|failure| {
            format!(
                "formal Memory batch failed: status={} op={}",
                failure.status, failure.failed_op_index
            )
        })?;
    transaction.commit(&mut state.memory_views, &mut state.memory)?;
    let published = state
        .memory_views
        .backing_probe(owner_slot, &state.memory)
        .ok_or_else(|| "formal Memory batch did not publish a slot backing".to_string())?;
    if published.residency != BackingResidency::Active
        || published.active_view_id != Some(outcome.created_view_id)
    {
        return Err("formal Memory batch did not publish the ACTIVE backing".to_string());
    }

    Ok(FormalSlotBacking {
        view_id: outcome.created_view_id,
        code_base: regions.code.base,
        rodata_base: regions.rodata.base,
        heap_base: regions.heap.base,
        stack_base: regions.stack.base,
        stack_top: regions.stack.end,
    })
}

fn write_mapped_words(state: &mut VMState, address: u32, words: &[u32]) {
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    write_mapped_bytes(state, address, &bytes);
}

fn write_mapped_bytes(state: &mut VMState, address: u32, bytes: &[u8]) {
    let segments = state
        .memory_views
        .kernel_backend_address(address, bytes.len() as u32)
        .expect("fixture virtual range must be globally backed");
    let mut cursor = 0usize;
    for (physical, len) in segments {
        let end = cursor + len as usize;
        state
            .memory
            .write_bytes(physical, &bytes[cursor..end])
            .expect("fixture backend range must fit GuestMemory");
        cursor = end;
    }
}

fn read_mapped_word(state: &VMState, address: u32) -> u32 {
    let segments = state
        .memory_views
        .kernel_backend_address(address, 4)
        .expect("probe virtual word must be globally backed");
    assert_eq!(segments.len(), 1, "an aligned word must not split pages");
    state
        .memory
        .load_word(segments[0].0)
        .expect("probe backend word must fit GuestMemory")
}

// ----------------------------------------------------------------- assertions

/// Every USER trap must land in the kernel through the one unified entry, with
/// a complete record, and must not fall back into USER mode afterwards.
pub fn assert_user_trap(
    probe: &Probe,
    cause: TrapCause,
    trap_pc: u32,
    trap_value: u32,
    call_id: u32,
) {
    assert_eq!(
        probe.exit,
        VmExitClass::Completed,
        "probe kernel should terminate the run itself: {}",
        probe.exit_detail
    );
    assert!(probe.user_ran, "the probe contract never executed");
    assert_eq!(
        probe.mode,
        ExecutionMode::Kernel,
        "must stay in KERNEL mode"
    );
    assert_eq!(probe.cause, cause as u32, "TrapRecordV1.cause");
    assert_eq!(probe.trap_pc, trap_pc, "TrapRecordV1.trap_pc");
    assert_eq!(probe.trap_value, trap_value, "TrapRecordV1.trap_value");
    assert_eq!(probe.call_id, call_id, "TrapRecordV1.gpr[a7]");
    assert_eq!(
        probe.kernel_entry_pc, KERNEL_ENTRY,
        "every delivery uses the one unified entry"
    );
}

/// A rejected `HCALL_CONTEXT` reports a status and leaves the kernel running;
/// USER mode must never be reached.
pub fn assert_context_rejected(probe: &Probe, status: u32) {
    assert_eq!(
        probe.exit,
        VmExitClass::Completed,
        "a rejected install is reported to the kernel, not a fault: {}",
        probe.exit_detail
    );
    assert_eq!(probe.status, status, "HCALL_CONTEXT status in a0");
    assert_eq!(probe.mode, ExecutionMode::Kernel);
    // Section 8 invariant 5 prohibits partial updates. The view is the first thing the
    // install resolves, so it is the field most likely to be written too early.
    assert_eq!(
        probe.active_view, BOOT_VIEW,
        "a rejected install changed the active memory view"
    );
    assert!(
        !probe.user_ran,
        "the contract ran even though no context was installed"
    );
    assert!(!probe.trapped(), "no user trap should have been delivered");
}

/// Trusted code that breaks the fixed ABI is fail-stop, and the host service it
/// was calling must not have run.
pub fn assert_kernel_fault(probe: &Probe) {
    assert_eq!(
        probe.exit,
        VmExitClass::KernelFault,
        "expected fail-stop, got {}",
        probe.exit_detail
    );
    assert!(
        !probe.exit.effects_are_committable(),
        "a kernel fault must discard candidate effects"
    );
    assert_eq!(probe.mode, ExecutionMode::Kernel);
    assert!(
        !probe.effects_committable,
        "a kernel fault left committable candidate effects"
    );
    assert!(
        !probe.reclaim_permitted,
        "a kernel fault must reclaim directly, without an effect borrow permit"
    );
    assert_eq!(
        probe.host_service_calls, 0,
        "the host service ran despite an invalid request"
    );
}
