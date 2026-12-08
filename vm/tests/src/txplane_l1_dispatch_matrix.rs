//! L1 of the T1 acceptance plan: the `mode × call-id` dispatch matrix,
//! exercised through a real execution loop instead of poking the call gate.
//!
//! Covered acceptance items (T1 §10.1):
//! - six-row matrix: USER × {KCALL, HCALL, a7=0} and KERNEL × {registered HCALL,
//!   undefined HCALL, KCALL};
//! - a user HCALL id computed at runtime is still a privileged ecall;
//! - a failed initialisation must never reach USER mode.

mod txplane_probe;
use txplane_probe::HCALL_PROBE_USER_REF;

use riscv32_vm::core::test_support::DiagnosticExecutionMode as ExecutionMode;
use riscv32_vm::core::{MEMORY_PAGE_SIZE, TrapRecordV1, VmExitClass};
use txplane_abi::suite::stable_v1::core::{
    HCALL_INVALID_HANDLE, HCALL_NOT_FOUND, HCALL_OK, MEMORY_VIEW_ID_INVALID,
};
use txplane_abi::suite::stable_v1::hcall::{
    HCALL_COMPUTE_BLAKE2S_256, HCALL_COMPUTE_SHA256, HCALL_EFFECT_ABORT, HCALL_EFFECT_STAGE,
};
use txplane_abi::suite::stable_v1::kcall::{KCALL_CALL, KCALL_PANIC, KCALL_RETURN};
use txplane_abi::suite::stable_v1::term::TermSummaryV1;
use txplane_abi::suite::stable_v1::trap::TrapCause;
use txplane_probe::{
    A7, CSR_POISON, Case, ContextSpec, ControlPagePoison, ECALL, KCALL_PROBE, KERNEL_SCRATCH,
    POISON_WORD, T1, T2, TERM_MATERIALS, USER_DATA, USER_RAN_MARK, USER_STACK_TOP, ViewSelector,
    X0, add, addi, assert_context_rejected, assert_kernel_fault, assert_user_trap,
    ecall_with_buffers, effect_end, kernel_hcall, li, probe_contract, run,
};

/// A well-formed KCALL: `a0..a3` empty, so only the call id matters.
fn user_kcall(call_id: u32) -> Vec<u32> {
    ecall_with_buffers(call_id, 0, 0, 0, 0)
}

// ------------------------------------------------------------- USER mode rows
//
// Contract ecall goes through BaseInstructionExecutor to CallGate::handle_ecall. call_class classifies A7 with the
// current Mode. enter_kernel writes TrapRecordV1 to the control page through the backend binding and installs the
// Kernel stack and common entry_pc. The probe copies the record to the observation page, then calls
// HCALL_EFFECT_STAGE. Vary only A7. Check cause, trap_value, gpr[a7] and that USER never reaches the Host service.

/// Row 1: every execution-control KCALL crosses the same mandatory gate and
/// publishes the exact call id in the trusted register snapshot.
#[test]
fn execution_control_kcalls_enter_the_kernel_as_service_requests() {
    for call_id in [KCALL_CALL, KCALL_RETURN, KCALL_PANIC] {
        let (contract, ecall_pc) = probe_contract(&user_kcall(call_id));
        let probe = run(Case::user(contract));
        assert_user_trap(&probe, TrapCause::Kcall, ecall_pc, 0, call_id);
        assert_eq!(
            probe.host_service_calls, 0,
            "KCALL 0x{call_id:08X} reached a host handler"
        );
    }
}

/// Row 2: a user HCALL is privileged. It must be normalised by the kernel, not
/// answered by the host.
#[test]
fn user_hcall_is_privileged_and_never_reaches_the_host() {
    let (contract, ecall_pc) = probe_contract(&user_kcall(HCALL_COMPUTE_SHA256));
    let probe = run(Case::user(contract));
    assert_user_trap(
        &probe,
        TrapCause::UserPrivilegedEcall,
        ecall_pc,
        HCALL_COMPUTE_SHA256,
        HCALL_COMPUTE_SHA256,
    );
    assert_eq!(
        probe.host_service_calls, 0,
        "the SHA-256 service ran for USER mode"
    );
}

/// Row 3: `a7 = 0` names no service at all.
#[test]
fn user_ecall_with_call_id_zero_is_an_invalid_kcall() {
    let (contract, ecall_pc) = probe_contract(&user_kcall(0));
    let probe = run(Case::user(contract));
    assert_user_trap(&probe, TrapCause::InvalidKcall, ecall_pc, 0, 0);
}

/// §3.3: the id is classified from the register at trap time, so computing it at
/// runtime cannot dodge the mode check.
#[test]
fn a_computed_hcall_id_is_still_a_privileged_ecall() {
    let mut body = Vec::new();
    body.extend(li(T1, HCALL_COMPUTE_SHA256 & !0xFFF));
    body.push(addi(T2, X0, (HCALL_COMPUTE_SHA256 & 0xFFF) as i32));
    body.push(add(A7, T1, T2));
    body.push(ECALL);
    let (contract, ecall_pc) = probe_contract(&body);

    let probe = run(Case::user(contract));
    assert_user_trap(
        &probe,
        TrapCause::UserPrivilegedEcall,
        ecall_pc,
        HCALL_COMPUTE_SHA256,
        HCALL_COMPUTE_SHA256,
    );
    assert_eq!(probe.host_service_calls, 0);
}

// ----------------------------------------------------------- KERNEL mode rows
//
// In KERNEL mode the probe issues ecall. CallGate::handle_ecall dispatches registered HCALLs through
// EcallDispatcher to the Host and returns a0/a1 synchronously. Unknown HCALLs and KCALLs fail-stop without
// returning to USER or producing committable effects. Case::kernel installs no user contract.

/// Row 4: a registered HCALL reaches the host, returns a status in `a0`, and
/// execution continues in KERNEL mode.
#[test]
fn kernel_registered_hcall_reaches_the_host_and_returns_a_status() {
    let probe = run(Case::kernel(kernel_hcall(HCALL_PROBE_USER_REF)));
    assert_eq!(
        probe.exit,
        VmExitClass::Completed,
        "a registered HCALL must not be fail-stop: {}",
        probe.exit_detail
    );
    assert_eq!(probe.mode, ExecutionMode::Kernel);
    assert_eq!(
        probe.host_service_calls, 1,
        "the host service must have run"
    );
    // The STATE family has no frozen operations yet, so the stub reports "no
    // such operation" rather than panicking — reaching it is the point.
    assert_eq!(probe.status, HCALL_NOT_FOUND);
    assert!(
        !probe.trapped(),
        "no trap record should have been published"
    );
    assert!(!probe.user_ran, "this case never enters USER mode");
}

/// Row 5: an assigned-but-unsupported id or an unassigned family id is not
/// executable, and either one issued by trusted code is fail-stop.
#[test]
fn kernel_undefined_hcall_is_fail_stop() {
    // In the ABI table but deliberately not dispatched by this interpreter,
    // inside a family window, and outside every family.
    for call_id in [HCALL_COMPUTE_BLAKE2S_256, 0x8100_9999, 0x8600_0001] {
        let probe = run(Case::kernel(kernel_hcall(call_id)));
        assert_kernel_fault(&probe);
        assert_eq!(
            probe.status, 0,
            "0x{call_id:08X}: no status may be returned to the kernel"
        );
    }
}

/// Row 6: KCALL is the user-facing half of the boundary. Trusted code issuing
/// one is an ABI violation, not a service request.
#[test]
fn kernel_kcall_is_fail_stop() {
    let probe = run(Case::kernel(kernel_hcall(KCALL_PROBE)));
    assert_kernel_fault(&probe);
    assert!(
        !probe.trapped(),
        "no trap record should have been published"
    );
}

// ------------------------------------------------------- initialisation gate
//
// On HCALL_CONTEXT the gate checks record length, buffers, target view, executable next_pc and stack bounds. Any
// failure returns a status to KERNEL with Mode and active_memory_view unchanged (§10.1).

/// §10.1: if initialisation fails, the VM must never reach USER mode.
#[test]
fn a_rejected_context_install_never_reaches_user_mode() {
    let probe = run(Case::context(ContextSpec {
        // MemoryViewID 0 is the reserved "none" handle: never installable.
        view: ViewSelector::Explicit(MEMORY_VIEW_ID_INVALID),
        ..Default::default()
    }));
    assert_context_rejected(&probe, HCALL_INVALID_HANDLE);
}

// ------------------------------------------------- ending the transaction (§4.4)
//
// The Kernel writes TermSummaryV1 to the request buffer, then calls HCALL_EFFECT_STAGE/ABORT. host_call::effects
// stages candidate effects, sets exit_code and guest_termination, and returns EcallOutcome::Halt. The exit class
// determines sealing eligibility.

/// Staging success materials ends the VM and lets the host seal candidate effects.
#[test]
fn staging_materials_ends_the_transaction_as_committable() {
    let probe = run(Case::kernel(effect_end(HCALL_EFFECT_STAGE)));
    assert_eq!(
        probe.exit,
        VmExitClass::Completed,
        "staging is the success path: {}",
        probe.exit_detail
    );
    assert!(probe.exit.effects_are_committable());
    assert_eq!(probe.mode, ExecutionMode::Kernel);
    assert!(!probe.trapped(), "ending the run is not a trap");
}

/// Aborting takes the failure materials instead: the run still ends normally — it is
/// a protocol-recognised result, not a fault — but nothing may be committed.
#[test]
fn aborting_ends_the_transaction_as_uncommittable() {
    let probe = run(Case::kernel(effect_end(HCALL_EFFECT_ABORT)));
    assert_eq!(
        probe.exit,
        VmExitClass::UserError,
        "abort is a recognised outcome, not a KernelFault: {}",
        probe.exit_detail
    );
    assert!(!probe.exit.effects_are_committable());
    assert_eq!(probe.mode, ExecutionMode::Kernel);
}

/// §4.4: a failed check on a non-returning operation stays in KERNEL mode and
/// returns a status like any synchronous HCALL, so the kernel keeps running.
#[test]
fn malformed_materials_are_rejected_without_ending_the_vm() {
    let cases = [
        (
            "wrong length",
            ecall_with_buffers(HCALL_EFFECT_STAGE, TERM_MATERIALS, 8, 0, 0),
        ),
        (
            "response buffer present",
            ecall_with_buffers(
                HCALL_EFFECT_STAGE,
                TERM_MATERIALS,
                TermSummaryV1::BYTE_LEN as u32,
                KERNEL_SCRATCH,
                4,
            ),
        ),
    ];
    // Materials in user memory are a top-level buffer violation instead, which the
    // gate catches before the operation runs (L2 covers that class).
    for (what, boot) in cases {
        let probe = run(Case::kernel(boot));
        // The probe kernel records `a0` and then stages properly, so the run still
        // completes — proving the rejection returned instead of ending the VM.
        assert_eq!(
            probe.exit,
            VmExitClass::Completed,
            "{what}: {}",
            probe.exit_detail
        );
        assert_ne!(probe.status, HCALL_OK, "{what}: must report a failure");
        assert_eq!(probe.mode, ExecutionMode::Kernel, "{what}");
    }
}

/// §4.4: only the three declared operations may change where execution goes. A host
/// handler that halts on a synchronous id has left the ABI, so the gate faults
/// instead of silently transferring control.
#[test]
fn a_returning_hcall_may_not_change_the_execution_path() {
    let probe =
        run(Case::kernel(kernel_hcall(HCALL_PROBE_USER_REF))
            .with_rogue_halt_on(HCALL_PROBE_USER_REF));
    assert_eq!(
        probe.exit,
        VmExitClass::KernelFault,
        "a synchronous HCALL must not end the VM: {}",
        probe.exit_detail
    );
    assert!(!probe.exit.effects_are_committable());
}

/// T1 adds no CSR: the record carries everything the kernel needs, so a
/// delivery must neither read nor write the trap CSRs. The kernel's unified entry
/// relies on this — it classifies from `cause` alone and never looks at `mcause`.
#[test]
fn a_delivery_leaves_the_trap_csrs_untouched() {
    const CALL_ID: u32 = 0x2B;
    let (contract, ecall_pc) = probe_contract(&user_kcall(CALL_ID));
    let probe = run(Case::user(contract).with_poisoned_csrs());
    assert_user_trap(&probe, TrapCause::Kcall, ecall_pc, 0, CALL_ID);
    assert_eq!(
        (probe.csr_mcause, probe.csr_mepc),
        (CSR_POISON, CSR_POISON),
        "the gate fabricated CSR state the kernel could come to depend on"
    );
}

/// The kernel may only read the control page, so it cannot erase a record it has
/// consumed. The interpreter owns both ends instead: enabling the gate leaves the
/// page blank, which is how the kernel tells "no record yet" at boot.
#[test]
fn enabling_the_gate_leaves_no_stale_record() {
    let probe = run(Case::kernel(kernel_hcall(HCALL_PROBE_USER_REF))
        .with_poison(ControlPagePoison::BeforeGateEnable));
    assert_eq!(probe.exit, VmExitClass::Completed, "{}", probe.exit_detail);
    assert!(
        probe.control_page_words().iter().all(|word| *word == 0),
        "a stale record survived gate enable"
    );
}

/// The other end: a delivery must overwrite every word of the record a previous
/// delivery left behind, so a consumed record can never be mistaken for a fresh
/// one and the kernel never needs to erase anything.
#[test]
fn a_delivery_overwrites_every_word_of_a_stale_record() {
    const CALL_ID: u32 = 0x31;
    let (contract, ecall_pc) = probe_contract(&user_kcall(CALL_ID));
    let probe = run(Case::user(contract).with_poison(ControlPagePoison::AfterGateEnable));
    assert_user_trap(&probe, TrapCause::Kcall, ecall_pc, 0, CALL_ID);

    // Registers the contract never touched are published as zero, which is only
    // observable because the poison would otherwise still be there.
    for index in [0, 4, 9, 31] {
        assert_eq!(
            probe.record_word(3 + index),
            0,
            "gpr[{index}] still holds the stale pattern"
        );
    }
    let record = probe.control_page_words();
    assert!(
        !record[..TrapRecordV1::BYTE_LEN / 4]
            .iter()
            .any(|word| *word == POISON_WORD),
        "part of the stale record survived the delivery"
    );
    // Beyond the record the page is the interpreter's to define; today the only
    // guarantee is that the record itself is complete.
    assert_eq!(record.len(), TrapRecordV1::BYTE_LEN / 4);
}

/// §10.3: the kernel must see a complete register snapshot, not just the cause.
///
/// The contract leaves a known pattern in `t0`, `t1`, `a7` and runs on the `sp`
/// the install gave it, so every one of those must reappear in the record.
#[test]
fn the_trap_record_carries_the_whole_register_file() {
    const CALL_ID: u32 = 7;
    let (contract, ecall_pc) = probe_contract(&user_kcall(CALL_ID));
    let probe = run(Case::user(contract));
    assert_user_trap(&probe, TrapCause::Kcall, ecall_pc, 0, CALL_ID);

    let gpr = |index: u32| probe.record_word(3 + index);
    assert_eq!(gpr(0), 0, "x0 is always published as zero");
    assert_eq!(gpr(2), USER_STACK_TOP, "sp survives the round trip");
    assert_eq!(
        gpr(txplane_probe::T0),
        USER_DATA,
        "t0 as the contract left it"
    );
    assert_eq!(gpr(T1), USER_RAN_MARK, "t1 as the contract left it");
    assert_eq!(gpr(A7), CALL_ID);
    assert_eq!(
        probe.record_word(0),
        TrapCause::Kcall as u32,
        "the host reads back exactly what the kernel saw"
    );
    // The whole 140-byte record is inside the control page.
    assert!(TrapRecordV1::BYTE_LEN < MEMORY_PAGE_SIZE as usize);
}
