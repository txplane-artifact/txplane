//! L3 of the T1 acceptance plan: physical exceptions and the fail-stop
//! rule for trusted code.
//!
//! Covered acceptance items (T1 §7.2 / §7.3 / §10.3):
//! - every USER physical exception — illegal instruction, non-executable fetch,
//!   illegal jump, privileged data access — is turned into a `TrapRecordV1` and
//!   delivered to the *one* unified `entry_pc`, with a distinguishable cause and
//!   a `trap_value` that names the offending instruction or address;
//! - the same events in KERNEL mode are `KernelFault`: the VM stops at once, the
//!   host service never runs, and no candidate effect may be committed;
//! - a fault raised while the kernel is already handling a trap does not
//!   re-enter the kernel, so exception handling cannot recurse.
//!
//! USER faults in the first half of this file: an illegal instruction, NX fetch, out-of-slot jump or access to a
//! Kernel page fails BaseInstructionExecutor preflight or decoding
//!   → `CallGate::enter_kernel(cause, trap_value)`
//!   then the backend writes TrapRecordV1 (cause, trap_pc, trap_value and all registers). Switch to KERNEL, install
//!   its stack and set PC to entry_pc. The probe copies the record to the observation page and ends with
//!   HCALL_EFFECT_STAGE. Verify distinct causes, the exact faulting PC and the instruction or address in
//!   trap_value.

mod txplane_probe;
use txplane_probe::HCALL_PROBE_USER_REF;

use riscv32_vm::core::VmExitClass;
use riscv32_vm::core::test_support::DiagnosticExecutionMode as ExecutionMode;
use txplane_abi::suite::stable_v1::trap::TrapCause;
use txplane_probe::{
    CONTROL_PAGE, Case, KERNEL_DATA, KERNEL_ENTRY, KERNEL_GAP, PROFILE, T1, T2, T3, USER_CODE,
    USER_DATA, USER_GAP, USER_RO, assert_user_trap, ecall_with_buffers, jalr, li, lw, nop,
    probe_contract, probe_contract_running_off_the_page, run, sw,
};

/// An encoding no RV32IM opcode claims.
const UNKNOWN_OPCODE: u32 = 0x0000_007B;
/// `ebreak`. The frozen profile has no breakpoint cause, so it is reported as an
/// illegal instruction carrying the instruction word.
const EBREAK: u32 = 0x0010_0073;
/// First address of the slot above user slot 0.
const OUT_OF_SLOT: u32 = PROFILE.user_arena_base + PROFILE.slot_span;

/// One USER fault class and everything the kernel must be able to say about it.
struct Fault {
    what: &'static str,
    contract: Vec<u32>,
    cause: TrapCause,
    /// `TrapRecordV1.trap_pc`: the instruction that faulted, or the address the
    /// interpreter could not fetch from.
    trap_pc: u32,
    trap_value: u32,
}

/// A contract whose faulting instruction is its last one, so `trap_pc` is known.
fn contract_ending_with(body: &[u32]) -> (Vec<u32>, u32) {
    probe_contract(body)
}

fn user_faults() -> Vec<Fault> {
    let mut faults = Vec::new();

    for (what, word) in [("unknown opcode", UNKNOWN_OPCODE), ("ebreak", EBREAK)] {
        let (contract, pc) = contract_ending_with(&[word]);
        faults.push(Fault {
            what,
            contract,
            cause: TrapCause::IllegalInstruction,
            trap_pc: pc,
            // The record carries the instruction word, not an address.
            trap_value: word,
        });
    }

    // Fetch-side: execution runs past the end of the executable page into the
    // read-only page above it. The fault is reported at the address that could
    // not be fetched.
    let (contract, first_unmapped) = probe_contract_running_off_the_page();
    faults.push(Fault {
        what: "fetch from a non-executable page",
        contract,
        cause: TrapCause::InstructionAccess,
        trap_pc: first_unmapped,
        trap_value: first_unmapped,
    });

    // Jump-side: the target is inside the slot, so slot CFI passes and the page
    // permissions decide.
    for (what, target) in [
        ("jump to a data page", USER_DATA),
        ("jump to an unmapped page", USER_GAP),
        ("misaligned jump target", USER_CODE + 2),
    ] {
        let mut body = Vec::new();
        body.extend(li(T2, target));
        body.push(jalr(0, T2, 0));
        let (contract, pc) = contract_ending_with(&body);
        faults.push(Fault {
            what,
            contract,
            cause: TrapCause::InstructionAccess,
            // The jump is rejected before the PC moves.
            trap_pc: pc,
            trap_value: target,
        });
    }

    // Slot-level CFI: leaving the protection domain is its own cause, checked
    // before the target's page permissions are consulted.
    for (what, target) in [
        ("jump into the next slot", OUT_OF_SLOT),
        ("jump into kernel memory", KERNEL_ENTRY),
    ] {
        let mut body = Vec::new();
        body.extend(li(T2, target));
        body.push(jalr(0, T2, 0));
        let (contract, pc) = contract_ending_with(&body);
        faults.push(Fault {
            what,
            contract,
            cause: TrapCause::BadJump,
            trap_pc: pc,
            trap_value: target,
        });
    }

    // Data side. Misalignment folds into the access causes: the frozen profile
    // has no separate alignment cause.
    for (what, address) in [
        ("load from an unmapped page", USER_GAP),
        ("load from a kernel page", CONTROL_PAGE),
        ("misaligned load", USER_DATA + 1),
    ] {
        let mut body = Vec::new();
        body.extend(li(T2, address));
        body.push(lw(T3, T2, 0));
        let (contract, pc) = contract_ending_with(&body);
        faults.push(Fault {
            what,
            contract,
            cause: TrapCause::LoadAccess,
            trap_pc: pc,
            trap_value: address,
        });
    }
    for (what, address) in [
        ("store to a read-only page", USER_RO),
        ("store to a kernel page", KERNEL_DATA),
        ("misaligned store", USER_DATA + 2),
    ] {
        let mut body = Vec::new();
        body.extend(li(T2, address));
        body.push(sw(T1, T2, 0));
        let (contract, pc) = contract_ending_with(&body);
        faults.push(Fault {
            what,
            contract,
            cause: TrapCause::StoreAccess,
            trap_pc: pc,
            trap_value: address,
        });
    }

    faults
}

/// §7.2: the interpreter turns every USER physical exception into a trusted
/// record and delivers it to the one unified entry, and the kernel can tell the
/// classes apart from `cause` plus `trap_value`.
#[test]
fn user_physical_exceptions_reach_one_entry_with_a_distinguishable_cause() {
    for fault in user_faults() {
        let probe = run(Case::user(fault.contract));
        assert_eq!(
            probe.cause, fault.cause as u32,
            "{}: cause (trap_pc=0x{:08X}, trap_value=0x{:08X})",
            fault.what, probe.trap_pc, probe.trap_value
        );
        assert_eq!(probe.trap_pc, fault.trap_pc, "{}: trap_pc", fault.what);
        assert_eq!(
            probe.trap_value, fault.trap_value,
            "{}: trap_value",
            fault.what
        );
        assert_eq!(
            probe.kernel_entry_pc, KERNEL_ENTRY,
            "{}: must enter at the unified entry",
            fault.what
        );
        assert_eq!(
            probe.mode,
            ExecutionMode::Kernel,
            "{}: must stay in KERNEL mode",
            fault.what
        );
        assert_eq!(
            probe.host_service_calls, 0,
            "{}: no host service may run for a user fault",
            fault.what
        );
        assert_eq!(
            probe.exit,
            VmExitClass::Completed,
            "{}: a user fault is the kernel's to normalise, not fail-stop: {}",
            fault.what,
            probe.exit_detail
        );
    }
}

/// A user fault is a `UserError` only once the kernel decides so; at the
/// interpreter level it must remain committable-neutral, i.e. the kernel keeps
/// running and owns the outcome.
#[test]
fn a_user_fault_leaves_the_kernel_in_control() {
    let (contract, pc) = contract_ending_with(&[UNKNOWN_OPCODE]);
    let probe = run(Case::user(contract));
    // The contract never reached an ecall, so `a7` is still the zero the context
    // install gave it.
    assert_user_trap(&probe, TrapCause::IllegalInstruction, pc, UNKNOWN_OPCODE, 0);
    assert!(
        probe.exit.effects_are_committable(),
        "the kernel ended the run itself, so the host may still seal effects"
    );
}

/// Section 8 invariant 1: USER cannot change mode using privileged instructions.
///
/// Under RV32IM, ecall is the only legal USER encoding of SYSTEM. All others deliver an illegal-instruction trap to
/// the Kernel. The three encodings exercise distinct cases of the same invariant.
///
/// This test covers two corrected regressions: USER breakpoints must not report success outside Kernel effect
/// handling, and privileged CSR/return instructions must not bypass slot-level control-flow checks.
#[test]
fn user_cannot_forge_kernel_mode() {
    /// mret: USER cannot perform a privileged trap return.
    const MRET: u32 = 0x3020_0073;
    /// ebreak: USER cannot terminate the VM successfully.
    const EBREAK: u32 = 0x0010_0073;
    /// csrw mepc, x0: USER cannot write the trap CSR.
    const CSRW_MEPC: u32 = 0x3410_1073;

    for (what, encoding) in [("mret", MRET), ("ebreak", EBREAK), ("csrw mepc", CSRW_MEPC)] {
        let (contract, offending_pc) = probe_contract(&[encoding]);
        let probe = run(Case::user(contract));

        assert!(
            probe.user_ran,
            "{what}: the contract must have run up to the privileged instruction"
        );
        // Handle these like every other illegal instruction, with the same cause and common entry.
        assert_user_trap(
            &probe,
            TrapCause::IllegalInstruction,
            offending_pc,
            encoding,
            0,
        );
        // The IllegalInstruction record shows that interpreter trap delivery switched to KERNEL. The instruction
        // itself did not change mode.
        assert_eq!(probe.mode, ExecutionMode::Kernel, "{what}");
        assert_eq!(
            probe.record_word(0),
            TrapCause::IllegalInstruction as u32,
            "{what}: the record the kernel read must say illegal instruction"
        );
        assert_eq!(
            probe.host_service_calls, 0,
            "{what}: no host service may run for a privileged instruction"
        );
    }
}

// --------------------------------------------------------- KERNEL fail-stop
//
// A Kernel fetch, access or call-number fault ends execution directly as KernelFault without delivering a record or
// returning to USER. VmExitStatus::effects_are_committable() is false and all candidate effects are discarded (§7.3
// and §8 invariant 7).

/// Every KERNEL-mode physical exception is fail-stop: T1 §7.3 requires the
/// interpreter to stop the VM instead of entering the kernel again.
#[test]
fn kernel_physical_exceptions_are_fail_stop() {
    let load = |address: u32| {
        let mut body = Vec::new();
        body.extend(li(T2, address));
        body.push(lw(T3, T2, 0));
        body
    };
    let store = |address: u32| {
        let mut body = Vec::new();
        body.extend(li(T2, address));
        body.push(sw(T1, T2, 0));
        body
    };
    let jump = |target: u32| {
        let mut body = Vec::new();
        body.extend(li(T2, target));
        body.push(jalr(0, T2, 0));
        body
    };

    let cases: Vec<(&str, Vec<u32>)> = vec![
        ("unknown opcode", vec![UNKNOWN_OPCODE]),
        ("load from unmapped kernel memory", load(KERNEL_GAP)),
        // The control page is the interpreter's to write: the kernel may read
        // the record but never forge one.
        ("store to the read-only control page", store(CONTROL_PAGE)),
        ("store to unmapped kernel memory", store(KERNEL_GAP)),
        ("fetch from a non-executable kernel page", jump(KERNEL_DATA)),
        // Privileged mode must never execute user code, even though the kernel
        // may read and write those same pages.
        ("fetch from user code", jump(USER_CODE)),
    ];

    for (what, body) in cases {
        let probe = run(Case::kernel(body));
        assert_eq!(
            probe.exit,
            VmExitClass::KernelFault,
            "{what}: expected fail-stop, got {}",
            probe.exit_detail
        );
        assert!(
            !probe.exit.effects_are_committable(),
            "{what}: candidate effects must be discarded"
        );
        assert_eq!(probe.mode, ExecutionMode::Kernel, "{what}");
        assert!(
            !probe.trapped(),
            "{what}: a kernel fault must not publish a TrapRecord"
        );
        assert_eq!(
            probe.host_service_calls, 0,
            "{what}: no host service may run"
        );
    }
}

/// The kernel may read the control page — the fail-stop above is about writing
/// it, not about the page being unreachable.
#[test]
fn the_kernel_may_read_the_control_page_it_cannot_write() {
    let mut body = Vec::new();
    body.extend(li(T2, CONTROL_PAGE));
    body.push(lw(T3, T2, 0));
    body.extend(ecall_with_buffers(
        txplane_probe::HCALL_PROBE_USER_REF,
        0,
        0,
        0,
        0,
    ));
    let probe = run(Case::kernel(body));
    assert_eq!(
        probe.exit,
        VmExitClass::Completed,
        "reading the control page must be legal: {}",
        probe.exit_detail
    );
    assert_eq!(probe.host_service_calls, 1);
}

// ------------------------------------------------------------- no recursion
//
// If the Kernel faults while handling a delivered USER trap, fail-stop immediately. A second delivery would
// overwrite the control page record and reenter the Kernel stack.

/// §7.3: a fault inside the exception path must not deliver a second record.
///
/// The contract takes a load fault, the kernel records it, and then the kernel
/// itself faults. If the interpreter re-entered the kernel, the observation
/// would have been overwritten with the kernel's own `StoreAccess`.
#[test]
fn a_fault_while_handling_a_trap_does_not_re_enter_the_kernel() {
    let mut body = Vec::new();
    body.extend(li(T2, USER_GAP));
    body.push(lw(T3, T2, 0));
    let (contract, access_pc) = contract_ending_with(&body);

    let mut trap_body = Vec::new();
    trap_body.extend(li(T2, CONTROL_PAGE));
    trap_body.push(sw(T1, T2, 0));
    trap_body.push(nop());

    let probe = run(Case::user(contract).with_trap_body(trap_body));

    assert_eq!(
        probe.exit,
        VmExitClass::KernelFault,
        "the kernel's own fault must stop the VM: {}",
        probe.exit_detail
    );
    assert!(!probe.exit.effects_are_committable());
    assert_eq!(
        probe.cause,
        TrapCause::LoadAccess as u32,
        "the record must still be the user's; a second delivery would overwrite it"
    );
    assert_eq!(probe.trap_pc, access_pc);
    assert_eq!(probe.trap_value, USER_GAP);
    assert_eq!(probe.mode, ExecutionMode::Kernel);
}
