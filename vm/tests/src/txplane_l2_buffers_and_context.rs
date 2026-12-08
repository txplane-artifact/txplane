//! L2 of the T1 acceptance plan: top-level buffer validation and the
//! trusted context handoff.
//!
//! Covered acceptance items (T1 §3.2 / §10.2):
//! - `ValidRange` boundaries for a USER KCALL: zero length, address wrap,
//!   cross-page permission gaps, read-only output, overlapping input/output,
//!   and kernel pages presented as user buffers — all `InvalidBuffer`, and the
//!   KCALL service is never entered;
//! - the same rules on the KERNEL side, where a violation is `KernelFault` and
//!   the host service must not run — including a user pointer masquerading as a
//!   kernel request;
//! - every rejection class of `ContextRecordV1`: structural, invalid view,
//!   non-executable `next_pc`, out-of-bounds stack pointer;
//! - one page vector judged by all three permission paths (ordinary access,
//!   KCALL top-level check, HCALL user-page reference) with identical verdicts.

mod txplane_probe;
use txplane_probe::HCALL_PROBE_USER_REF;

use riscv32_vm::core::test_support::DiagnosticExecutionMode as ExecutionMode;
use riscv32_vm::core::{ContextRecordV1, VmExitClass};
use txplane_abi::suite::stable_v1::core::{
    HCALL_INVALID_ARGUMENT, HCALL_INVALID_HANDLE, HCALL_NOT_FOUND, HCALL_OK, HCALL_OUT_OF_BOUNDS,
    HCALL_PERMISSION_DENIED, MEMORY_VIEW_ID_INVALID,
};
use txplane_abi::suite::stable_v1::trap::TrapCause;
use txplane_probe::{
    CONTROL_PAGE, Case, ContextSpec, KCALL_PROBE, KERNEL_GAP, KERNEL_SCRATCH, Probe,
    RecordLocation, USER_CODE, USER_DATA, USER_GAP, USER_REF_REQUEST, USER_RO, USER_STACK_BASE,
    USER_STACK_TOP, UserRef, ViewSelector, assert_context_rejected, assert_kernel_fault,
    assert_user_trap, ecall_with_buffers, probe_contract, probe_contract_touching, run,
};

/// A KCALL whose top-level buffers are exactly `a0..a3`.
fn user_kcall_with_buffers(input: u32, input_len: u32, output: u32, output_len: u32) -> Probe {
    let (contract, ecall_pc) = probe_contract(&ecall_with_buffers(
        KCALL_PROBE,
        input,
        input_len,
        output,
        output_len,
    ));
    let probe = run(Case::user(contract));
    // Every case in this group must reach the gate from USER mode at the ecall.
    assert_eq!(probe.trap_pc, ecall_pc, "trap must come from the ecall");
    probe
}

/// A kernel HCALL whose top-level buffers are exactly `a0..a3`.
fn kernel_hcall_with_buffers(input: u32, input_len: u32, output: u32, output_len: u32) -> Probe {
    run(Case::kernel(ecall_with_buffers(
        HCALL_PROBE_USER_REF,
        input,
        input_len,
        output,
        output_len,
    )))
}

// ------------------------------------------------- USER KCALL top-level buffers
//
// On contract ecall (KCALL), the gate checks top-level ValidRange (a0/a1 input and a2/a3 output) page by page
// against USER MemoryView permissions. Invalid ranges deliver TRAP_INVALID_BUFFER to the Kernel before KCALL
// service. Check cause, trap_value and actual delivery.

/// `ValidRange` short-circuits on length: a zero-length buffer is legal and its
/// pointer is never dereferenced, however wild it looks.
#[test]
fn zero_length_buffers_are_never_dereferenced() {
    let probe = user_kcall_with_buffers(0xDEAD_BEEF, 0, 0xFFFF_FFF0, 0);
    assert_eq!(
        probe.cause,
        TrapCause::Kcall as u32,
        "zero-length buffers must not fail the range check"
    );
    assert!(probe.user_ran);
}

/// Wrap-free integer semantics: a range that overflows the address space is
/// rejected before any page lookup.
#[test]
fn a_wrapping_range_is_an_invalid_buffer() {
    let input = user_kcall_with_buffers(0xFFFF_F000, 0x2000, 0, 0);
    assert_user_trap(
        &input,
        TrapCause::InvalidBuffer,
        input.trap_pc,
        0xFFFF_F000,
        KCALL_PROBE,
    );

    let output = user_kcall_with_buffers(USER_DATA, 4, 0xFFFF_F000, 0x2000);
    assert_eq!(output.cause, TrapCause::InvalidBuffer as u32);
    assert_eq!(
        output.trap_value, 0xFFFF_F000,
        "trap_value names the offending buffer"
    );
}

/// A range is valid only if *every* covered page permits the access. These
/// ranges start on a page that does and end on one that does not.
#[test]
fn a_cross_page_permission_gap_is_an_invalid_buffer() {
    // Output starts in the writable data page and reaches into the read-only page.
    let crossing_write = user_kcall_with_buffers(0, 0, USER_DATA + 0xFFC, 8);
    assert_eq!(crossing_write.cause, TrapCause::InvalidBuffer as u32);
    assert_eq!(crossing_write.trap_value, USER_DATA + 0xFFC);

    // Input starts in the read-only page and reaches into the unmapped hole.
    let crossing_read = user_kcall_with_buffers(USER_RO + 0xFFC, 8, 0, 0);
    assert_eq!(crossing_read.cause, TrapCause::InvalidBuffer as u32);
    assert_eq!(crossing_read.trap_value, USER_RO + 0xFFC);

    // The same ranges confined to their first page are accepted, so the
    // rejection is about the second page and not about the length.
    let confined = user_kcall_with_buffers(USER_RO + 0xFFC, 4, USER_DATA + 0xFFC, 4);
    assert_eq!(confined.cause, TrapCause::Kcall as u32);
}

/// The output region needs `USER+W`; readable is not enough.
#[test]
fn a_read_only_output_region_is_an_invalid_buffer() {
    let probe = user_kcall_with_buffers(USER_DATA, 4, USER_RO, 4);
    assert_eq!(probe.cause, TrapCause::InvalidBuffer as u32);
    assert_eq!(probe.trap_value, USER_RO);

    // Reading from that same page is fine, so the verdict is about the access
    // kind rather than the page being unusable.
    let reading = user_kcall_with_buffers(USER_RO, 4, USER_DATA, 4);
    assert_eq!(reading.cause, TrapCause::Kcall as u32);
}

/// The V1 gate does not support in-place transforms: the top-level input and
/// output must not overlap even when both are individually valid.
#[test]
fn overlapping_input_and_output_is_an_invalid_buffer() {
    let probe = user_kcall_with_buffers(USER_DATA, 8, USER_DATA + 4, 8);
    assert_eq!(probe.cause, TrapCause::InvalidBuffer as u32);
    assert_eq!(
        probe.trap_value, KCALL_PROBE,
        "neither buffer is at fault, so trap_value falls back to the call id"
    );

    // One byte apart is legal, which pins the overlap test to the exact boundary.
    let adjacent = user_kcall_with_buffers(USER_DATA, 8, USER_DATA + 8, 8);
    assert_eq!(adjacent.cause, TrapCause::Kcall as u32);
}

/// Page class, not just permissions: kernel pages are invisible to USER mode, so
/// naming one as a KCALL buffer fails even though the kernel itself may read it.
#[test]
fn a_kernel_page_as_a_user_buffer_is_an_invalid_buffer() {
    let probe = user_kcall_with_buffers(CONTROL_PAGE, 4, 0, 0);
    assert_eq!(probe.cause, TrapCause::InvalidBuffer as u32);
    assert_eq!(probe.trap_value, CONTROL_PAGE);

    let unmapped = user_kcall_with_buffers(USER_GAP, 4, 0, 0);
    assert_eq!(unmapped.cause, TrapCause::InvalidBuffer as u32);
    assert_eq!(unmapped.trap_value, USER_GAP);
}

/// The gate validates the top-level range only. Whatever the buffer *contains*
/// carries no authority, which is why KCALL payloads must use offsets relative
/// to that range instead of nested raw pointers.
#[test]
fn the_gate_validates_only_the_top_level_range() {
    // The accepted buffer holds a kernel address; the gate neither follows nor
    // rejects it — resolving payload contents is the kernel's job.
    let probe = user_kcall_with_buffers(USER_DATA, 4, 0, 0);
    assert_eq!(probe.cause, TrapCause::Kcall as u32);
    assert_eq!(
        probe.host_service_calls, 0,
        "no host service may be reached from a USER KCALL"
    );
}

// ----------------------------------------------- KERNEL HCALL top-level buffers
//
// Kernel ecall (HCALL) uses the same ValidRange logic with KERNEL page permissions. Invalid ranges fail-stop as
// KernelFault before Host service execution, without a status return.

/// A user pointer presented as a kernel request is an ABI violation: the range
/// must be `KERNEL+R`, and kernel-class pages are the ones no view exposes.
#[test]
fn a_user_pointer_as_a_kernel_request_is_a_kernel_fault() {
    let probe = kernel_hcall_with_buffers(USER_DATA, 4, 0, 0);
    assert_kernel_fault(&probe);

    let as_response = kernel_hcall_with_buffers(0, 0, USER_DATA, 4);
    assert_kernel_fault(&as_response);
}

/// The response region needs `KERNEL+W`. The control page is deliberately
/// kernel read-only, so it can never serve as one.
#[test]
fn a_read_only_kernel_response_buffer_is_a_kernel_fault() {
    let probe = kernel_hcall_with_buffers(0, 0, CONTROL_PAGE, 4);
    assert_kernel_fault(&probe);
}

/// Unmapped kernel memory fails the same way as unmapped user memory.
#[test]
fn an_unmapped_kernel_buffer_is_a_kernel_fault() {
    let probe = kernel_hcall_with_buffers(KERNEL_GAP, 4, 0, 0);
    assert_kernel_fault(&probe);
}

/// The non-overlap rule is a property of the gate, not of the page class.
#[test]
fn overlapping_kernel_buffers_are_a_kernel_fault() {
    let probe = kernel_hcall_with_buffers(KERNEL_SCRATCH, 8, KERNEL_SCRATCH + 4, 8);
    assert_kernel_fault(&probe);
}

/// The zero-length rule is symmetric: trusted code may pass empty buffers and
/// still reach the service.
#[test]
fn zero_length_kernel_buffers_reach_the_host() {
    let probe = kernel_hcall_with_buffers(0xDEAD_BEEF, 0, 0xFFFF_FFF0, 0);
    assert_eq!(
        probe.exit,
        VmExitClass::Completed,
        "expected a normal return: {}",
        probe.exit_detail
    );
    assert_eq!(probe.host_service_calls, 1);
    assert_eq!(probe.status, HCALL_NOT_FOUND);
}

/// Well-formed kernel buffers reach the service, which is the control case for
/// every rejection above.
#[test]
fn well_formed_kernel_buffers_reach_the_host() {
    let probe = kernel_hcall_with_buffers(KERNEL_SCRATCH, 8, KERNEL_SCRATCH + 8, 8);
    assert_eq!(
        probe.exit,
        VmExitClass::Completed,
        "expected a normal return: {}",
        probe.exit_detail
    );
    assert_eq!(probe.host_service_calls, 1);
}

// ------------------------------------------------------ ContextRecordV1 classes
//
// On HCALL_CONTEXT, install_user_context checks record length, absence of a response buffer, Kernel-private record
// storage, x0=0, a live slot-owning view, executable next_pc inside that view's slot window and sp within its
// stack. Success atomically changes Mode, active_memory_view, PC and all registers. Failure returns status to
// KERNEL with all fields intact.

/// Control case: the default record installs and the contract runs.
#[test]
fn a_well_formed_context_record_installs() {
    let probe = run(Case::context(ContextSpec::default()));
    assert!(probe.user_ran, "the contract should have run");
    assert_user_trap(&probe, TrapCause::Kcall, probe.trap_pc, 0, KCALL_PROBE);
}

/// The record has one fixed size; `a1` must state exactly that size.
///
/// 16 is the superseded `HcallContextReqV1` envelope: a caller that still sends a
/// pointer-to-a-pointer is rejected here rather than dereferencing one.
#[test]
fn a_wrong_record_length_is_an_invalid_argument() {
    for record_len in [
        0,
        16,
        ContextRecordV1::BYTE_LEN as u32 - 4,
        ContextRecordV1::BYTE_LEN as u32 + 4,
    ] {
        let probe = run(Case::context(ContextSpec {
            record_len,
            ..Default::default()
        }));
        assert_context_rejected(&probe, HCALL_INVALID_ARGUMENT);
    }
}

/// `HCALL_CONTEXT` has no response buffer, so `a2` and `a3` must be zero.
#[test]
fn a_response_buffer_on_context_is_an_invalid_argument() {
    for (a2, a3) in [(KERNEL_SCRATCH, 0), (0, 4), (KERNEL_SCRATCH, 4)] {
        let probe = run(Case::context(ContextSpec {
            a2,
            a3,
            ..Default::default()
        }));
        assert_context_rejected(&probe, HCALL_INVALID_ARGUMENT);
    }
}

/// The record must live in kernel-class memory. A user-visible record could be
/// rewritten by the slot it is about to launch.
#[test]
fn a_record_in_user_memory_is_an_invalid_argument() {
    let probe = run(Case::context(ContextSpec {
        record_at: RecordLocation::UserData,
        ..Default::default()
    }));
    assert_context_rejected(&probe, HCALL_INVALID_ARGUMENT);

    let unmapped = run(Case::context(ContextSpec {
        record_at: RecordLocation::Custom(KERNEL_GAP),
        ..Default::default()
    }));
    assert_context_rejected(&unmapped, HCALL_INVALID_ARGUMENT);
}

/// `x0` is wired to zero by the ISA, so a record claiming otherwise is malformed.
#[test]
fn a_non_zero_x0_is_an_invalid_argument() {
    let probe = run(Case::context(ContextSpec {
        gpr_x0: 1,
        ..Default::default()
    }));
    assert_context_rejected(&probe, HCALL_INVALID_ARGUMENT);
}

/// The target must be a live view that owns a slot: the reserved handle and the
/// slotless boot view are both unusable for running user code.
#[test]
fn an_unusable_target_view_is_an_invalid_handle() {
    for view in [
        ViewSelector::Explicit(MEMORY_VIEW_ID_INVALID),
        ViewSelector::Explicit(0xDEAD_BEEF),
        ViewSelector::Boot,
    ] {
        let probe = run(Case::context(ContextSpec {
            view,
            ..Default::default()
        }));
        assert_context_rejected(&probe, HCALL_INVALID_HANDLE);
    }
}

/// `next_pc` must be executable in the target view and instruction aligned.
#[test]
fn a_non_executable_next_pc_is_permission_denied() {
    for next_pc in [
        USER_DATA,     // mapped and readable, but not executable
        USER_GAP,      // unmapped
        CONTROL_PAGE,  // kernel class
        USER_CODE + 2, // misaligned
    ] {
        let probe = run(Case::context(ContextSpec {
            next_pc,
            ..Default::default()
        }));
        assert_context_rejected(&probe, HCALL_PERMISSION_DENIED);
    }
}

/// `sp` must sit inside the view's own stack window, 16-byte aligned, with a
/// writable word below it.
#[test]
fn an_out_of_bounds_stack_pointer_is_out_of_bounds() {
    for sp in [
        USER_STACK_TOP + 0x10, // above the window
        USER_STACK_BASE,       // no writable word below
        USER_STACK_TOP - 4,    // not 16-byte aligned
        0,
    ] {
        let probe = run(Case::context(ContextSpec {
            sp,
            ..Default::default()
        }));
        assert_context_rejected(&probe, HCALL_OUT_OF_BOUNDS);
    }

    // The window's own bounds are usable: `sp == stack_top` means no frame yet.
    let at_top = run(Case::context(ContextSpec {
        sp: USER_STACK_TOP,
        ..Default::default()
    }));
    assert!(at_top.user_ran);
}

// ------------------------------------------- one authority, three access paths
//
// Three paths must agree on one page (§8 invariant 9): BaseInstructionExecutor loads/stores use translate_user,
// KCALL top-level ValidRange uses validate_user_range, and HCALL Host services supply a MemoryViewID and range to
// validate_user_range.

/// A page vector and the verdict every path must reach.
struct Vector {
    address: u32,
    write: bool,
    allowed: bool,
    what: &'static str,
}

const VECTORS: &[Vector] = &[
    Vector {
        address: USER_DATA,
        write: false,
        allowed: true,
        what: "user data, read",
    },
    Vector {
        address: USER_DATA,
        write: true,
        allowed: true,
        what: "user data, write",
    },
    Vector {
        address: USER_RO,
        write: false,
        allowed: true,
        what: "read-only page, read",
    },
    Vector {
        address: USER_RO,
        write: true,
        allowed: false,
        what: "read-only page, write",
    },
    Vector {
        address: USER_CODE,
        write: false,
        allowed: true,
        what: "code page, read",
    },
    Vector {
        address: USER_CODE,
        write: true,
        allowed: false,
        what: "code page, write",
    },
    Vector {
        address: USER_GAP,
        write: false,
        allowed: false,
        what: "unmapped hole, read",
    },
    Vector {
        address: CONTROL_PAGE,
        write: false,
        allowed: false,
        what: "kernel page, read",
    },
];

/// Path 1: an ordinary user load or store. Allowed iff no access fault was
/// delivered before the contract's closing KCALL.
fn ordinary_access_allows(vector: &Vector) -> bool {
    let (contract, access_pc, ecall_pc) = probe_contract_touching(vector.address, vector.write);
    let probe = run(Case::user(contract));
    assert_eq!(probe.mode, ExecutionMode::Kernel);
    if probe.cause == TrapCause::Kcall as u32 {
        assert_eq!(probe.trap_pc, ecall_pc, "{}", vector.what);
        return true;
    }
    let expected = if vector.write {
        TrapCause::StoreAccess
    } else {
        TrapCause::LoadAccess
    };
    assert_eq!(probe.cause, expected as u32, "{}", vector.what);
    assert_eq!(probe.trap_pc, access_pc, "{}", vector.what);
    assert_eq!(probe.trap_value, vector.address, "{}", vector.what);
    false
}

/// Path 2: the KCALL top-level check. Allowed iff the gate produced a service
/// request instead of `InvalidBuffer`.
fn kcall_buffer_allows(vector: &Vector) -> bool {
    let probe = if vector.write {
        user_kcall_with_buffers(0, 0, vector.address, 4)
    } else {
        user_kcall_with_buffers(vector.address, 4, 0, 0)
    };
    match probe.cause {
        cause if cause == TrapCause::Kcall as u32 => true,
        cause if cause == TrapCause::InvalidBuffer as u32 => {
            assert_eq!(probe.trap_value, vector.address, "{}", vector.what);
            false
        }
        cause => panic!("{}: unexpected cause 0x{cause:02X}", vector.what),
    }
}

/// Path 3: a host service resolving a `(MemoryViewID, range)` reference, as
/// required by every HCALL that touches user pages.
fn hcall_reference_allows(vector: &Vector) -> bool {
    let probe = run(Case::kernel(ecall_with_buffers(
        HCALL_PROBE_USER_REF,
        USER_REF_REQUEST,
        16,
        0,
        0,
    ))
    .with_user_ref(UserRef {
        view: ViewSelector::User,
        ptr: vector.address,
        len: 4,
        write: vector.write,
    }));
    assert_eq!(
        probe.exit,
        VmExitClass::Completed,
        "{}: {}",
        vector.what,
        probe.exit_detail
    );
    assert_eq!(probe.host_service_calls, 1, "{}", vector.what);
    match probe.status {
        HCALL_OK => true,
        HCALL_PERMISSION_DENIED => false,
        status => panic!("{}: unexpected status 0x{status:08X}", vector.what),
    }
}

/// §3.2: ordinary access, the KCALL top-level check, and a host service's
/// user-page reference all read the same `MemoryView` table, so they must agree
/// on every vector. Disagreement would mean a second permission authority.
#[test]
fn all_three_permission_paths_agree() {
    for vector in VECTORS {
        let ordinary = ordinary_access_allows(vector);
        let kcall = kcall_buffer_allows(vector);
        let reference = hcall_reference_allows(vector);
        assert_eq!(
            (ordinary, kcall, reference),
            (vector.allowed, vector.allowed, vector.allowed),
            "{}: paths disagree (ordinary={ordinary}, kcall={kcall}, reference={reference})",
            vector.what
        );
    }
}
