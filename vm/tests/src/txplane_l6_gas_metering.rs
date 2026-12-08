//! L6 of the T1 acceptance plan: gas metering and the one authoritative balance.
//!
//! Covered acceptance items (T1 §4.2 / §5 / §7.2 / §8 invariant 8 / §10.5):
//! - user instructions, kernel instructions and every registered HCALL family are
//!   charged, at a price that is a function of what was executed;
//! - the exhaustion boundary is exact: a budget equal to the run's cost completes and
//!   lands on zero, one unit less ends the transaction as `OutOfGas`;
//! - an operation the transaction cannot pay for produces **no** partial host effect,
//!   which is the whole reason the charge happens before the handler;
//! - `OutOfGas` is a resource failure, never a `KernelFault`, and it does not re-enter
//!   the guest kernel to run cleanup;
//! - the balance has one authority: the ledger reports a cursor, the interpreter
//!   subtracts it, and the guest can neither read nor influence the number;
//! - the same transaction spends the same gas on every run.
//!
//! BaseInstructionExecutor::execute_instruction charges each instruction via CallGate::charge_instruction under
//! TXPLANE_GAS_SCHEDULE_V1 before execution. For HCALL, CallGate::handle_kernel_ecall validates top-level buffers
//! before CallGate::charge_hcall charges for service and dispatches. Effect HCALLs pass Waterline(gas_left) to the
//! ledger, then settle its GasCursor against the same balance via VMState::settle_ledger_gas. On exhaustion, zero
//! the balance, notify interpreter_out_of_gas() and halt with OutOfGas.
//!
//! Use differences or measure first and recompute. Avoid hard-coding the probe prologue length so fee changes and
//! probe instruction changes do not create false failures.

mod txplane_probe;

use riscv32_vm::core::test_support::DiagnosticExecutionMode as ExecutionMode;
use riscv32_vm::core::{GasCost, TXPLANE_GAS_SCHEDULE_V1, VmExitClass};
use txplane_abi::suite::stable_v1::compute::DIGEST_V1_LEN;
use txplane_abi::suite::stable_v1::hcall::{HCALL_COMPUTE_SHA256, HCALL_STATE_IMPORT_TX};
use txplane_probe::{
    Case, ContextSpec, KCALL_PROBE, KERNEL_SCRATCH, T1, T3, X0, addi, ecall_with_buffers,
    kernel_hcall, li, lw, nop, probe_contract, run,
};

/// A budget no probe case can exhaust, for the runs that only measure.
const PLENTY: u64 = 1_000_000;

/// The price of one ordinary instruction, from the frozen table.
const INSTRUCTION: u64 = TXPLANE_GAS_SCHEDULE_V1.instruction as u64;

/// What one case spends end to end, measured with a budget it cannot exhaust.
fn spent(case: Case) -> u64 {
    let probe = run(case.with_gas(PLENTY));
    assert_eq!(
        probe.exit,
        VmExitClass::Completed,
        "a measuring run must finish: {}",
        probe.exit_detail
    );
    PLENTY - probe.gas_left
}

/// A price the schedule says is exact.
fn price(cost: GasCost) -> u64 {
    match cost {
        GasCost::Exact(cost) => cost,
        GasCost::Unaffordable => panic!("a registered operation must have a representable price"),
    }
}

/// The simplest complete transaction: boot, install a context, run a contract that
/// marks user data and returns through a KCALL, terminate through EFFECT.
fn round_trip() -> Case {
    Case::context(ContextSpec::default())
}

/// A contract of `padding` extra instructions before its KCALL.
fn contract_with_padding(padding: usize) -> Vec<u32> {
    let mut body = vec![nop(); padding];
    body.extend(ecall_with_buffers(KCALL_PROBE, 0, 0, 0, 0));
    probe_contract(&body).0
}

// ------------------------------------------------------------ what is charged

/// §10.5 asks for user *and* kernel instructions to be charged. Adding instructions to
/// either side moves the bill by exactly the scheduled price, measured as a difference
/// so the probe's own prologue never has to be counted.
#[test]
fn both_user_and_kernel_instructions_are_charged_at_the_scheduled_price() {
    const ADDED: usize = 16;

    let kernel_delta = spent(Case::kernel(vec![nop(); ADDED])) - spent(Case::kernel(Vec::new()));
    assert_eq!(
        kernel_delta,
        ADDED as u64 * INSTRUCTION,
        "kernel instructions are metered like any other (§4.2: KCALL handling and \
         kernel modules are ordinary RISC-V instructions)"
    );

    let user_delta = spent(round_trip().with_contract(contract_with_padding(ADDED)))
        - spent(round_trip().with_contract(contract_with_padding(0)));
    assert_eq!(
        user_delta,
        ADDED as u64 * INSTRUCTION,
        "user instructions are metered at the same price as kernel ones"
    );
}

/// The price is a function of the decoded instruction rather than a flat rate.
#[test]
fn the_price_depends_on_which_instruction_it_is() {
    // mul t1, t1, t1 — OP with funct7 = 1, the RV32M encoding.
    const MUL: u32 = 0x0263_0333;

    let baseline = spent(Case::kernel(vec![addi(T1, X0, 1), nop()]));
    let multiply = spent(Case::kernel(vec![addi(T1, X0, 1), MUL]));
    assert_eq!(
        multiply - baseline,
        u64::from(TXPLANE_GAS_SCHEDULE_V1.multiply_divide),
        "a multiply costs the base price plus the RV32M surcharge"
    );

    let setup = li(T1, KERNEL_SCRATCH);
    let with_load = spent(Case::kernel(vec![setup[0], setup[1], lw(T3, T1, 0)]));
    let with_nop = spent(Case::kernel(vec![setup[0], setup[1], nop()]));
    assert_eq!(
        with_load - with_nop,
        u64::from(TXPLANE_GAS_SCHEDULE_V1.memory_access),
        "a load costs the base price plus the view-table surcharge"
    );
}

/// Each family charges its own service fee on top of the `ecall` instruction, and the
/// fee scales with the top-level buffers the gate validated.
///
/// One representative operation per family rather than all nineteen ids: within a
/// family the handler differs but the price does not, and `gas.rs` already pins that
/// no family is free.
#[test]
fn each_hcall_family_charges_its_service_fee() {
    let baseline = spent(Case::kernel(Vec::new()));

    // (what, buffers, body) — the state family's probe operation names its
    // destination inside the request, so its top-level output buffer is empty.
    let cases: [(&str, u32, u32, u32, Vec<u32>); 2] = [
        (
            "state",
            HCALL_STATE_IMPORT_TX,
            0,
            0,
            ecall_with_buffers(HCALL_STATE_IMPORT_TX, KERNEL_SCRATCH, 0, 0, 0),
        ),
        (
            "compute",
            HCALL_COMPUTE_SHA256,
            4,
            DIGEST_V1_LEN,
            sha256_call(),
        ),
    ];

    for (what, call_id, input_len, output_capacity, body) in cases {
        let instructions = body.len() as u64;
        let charged = spent(Case::kernel(body)) - baseline - instructions * INSTRUCTION;
        assert_eq!(
            charged,
            price(TXPLANE_GAS_SCHEDULE_V1.hcall_cost(call_id, input_len, output_capacity)),
            "the {what} family's service fee is not what the schedule says"
        );
    }

    // The context family is charged the same way, but its fee is only observable on a
    // case that installs a context — the round trip does.
    let round_trip_cost = spent(round_trip());
    assert!(
        round_trip_cost > baseline,
        "installing a context and running a contract must cost more than booting alone"
    );
}

/// A ledger operation is charged twice, and the two charges are different things: the
/// gate's fixed service fee, priced from the frozen table before anything happens, and
/// the chain's own consumption, measured while it runs and subtracted afterwards.
#[test]
fn a_ledger_operation_pays_a_service_fee_and_a_cursor() {
    let probe = run(round_trip().with_gas(PLENTY));
    assert_eq!(probe.exit, VmExitClass::Completed, "{}", probe.exit_detail);

    assert!(
        probe.ledger_gas > 0,
        "the ledger reported consuming nothing while ending the transaction"
    );
    let total = PLENTY - probe.gas_left;
    assert!(
        total > probe.ledger_gas,
        "the interpreter's own instruction and service fees must be in the bill too"
    );
}

// ---------------------------------------------------------------- the boundary

/// A budget equal to the transaction's cost completes and lands exactly on zero; one
/// unit less does not complete at all. Section 10.5 covers exact exhaustion and a one-unit shortfall on a single
/// measurement, which is the only way to make them exact.
#[test]
fn the_exhaustion_boundary_is_exact() {
    let cost = spent(round_trip());

    let exact = run(round_trip().with_gas(cost));
    assert_eq!(
        exact.exit,
        VmExitClass::Completed,
        "a budget equal to the cost is enough: {}",
        exact.exit_detail
    );
    assert_eq!(exact.gas_left, 0, "and it leaves nothing behind");
    assert!(
        exact.effects_committable,
        "the transaction completed through STAGE"
    );
    assert!(exact.reclaim_permitted);

    let short = run(round_trip().with_gas(cost - 1));
    assert_eq!(
        short.exit,
        VmExitClass::OutOfGas,
        "one unit short ends the transaction: {}",
        short.exit_detail
    );
    assert_eq!(short.gas_left, 0, "§7.2 forfeits the remainder");
    assert!(
        !short.effects_committable,
        "a transaction that ran out stages nothing at all (§8 invariant 7)"
    );
    assert!(!short.reclaim_permitted);
}

/// One unit short fails *because* the ledger's cursor is part of the accounting. If it
/// were not, the interpreter's own fees would total less than the budget and the run
/// would finish — so this is what pins the cursor into the one balance.
#[test]
fn the_ledger_cursor_is_part_of_the_one_balance() {
    let measured = run(round_trip().with_gas(PLENTY));
    let cost = PLENTY - measured.gas_left;
    let interpreter_only = cost - measured.ledger_gas;

    let without_the_cursor = run(round_trip().with_gas(interpreter_only));
    assert_eq!(
        without_the_cursor.exit,
        VmExitClass::OutOfGas,
        "a budget covering only the interpreter's fees must not be enough: the chain's \
         execution is spent from the same balance"
    );
    assert!(!without_the_cursor.effects_committable);
    assert!(!without_the_cursor.reclaim_permitted);
}

/// A balance of `u64::MAX` neither wraps nor short-circuits.
#[test]
fn a_sixty_four_bit_balance_behaves_like_any_other() {
    let cost = spent(round_trip());
    let huge = run(round_trip().with_gas(u64::MAX));
    assert_eq!(huge.exit, VmExitClass::Completed, "{}", huge.exit_detail);
    assert_eq!(
        u64::MAX - huge.gas_left,
        cost,
        "the same transaction costs the same whatever the opening balance"
    );
}

/// An empty balance stops the very first instruction, before the kernel does anything.
#[test]
fn an_empty_balance_stops_the_first_instruction() {
    let probe = run(round_trip().with_gas(0));
    assert_eq!(probe.exit, VmExitClass::OutOfGas, "{}", probe.exit_detail);
    assert!(!probe.user_ran, "user code never ran");
    assert!(!probe.effects_committable);
    assert!(!probe.reclaim_permitted);
    assert!(
        !probe.trapped(),
        "and no trap was delivered: there was nothing to hand the kernel"
    );
}

// ----------------------------------------------------- no partial host effect

/// `HCALL_COMPUTE_SHA256` with buffers the gate accepts.
///
/// The probe answers this id with a counting stub, so what proves the handler ran is
/// the harness's own service counter rather than anything it wrote — which is the
/// better observable anyway: it counts *reaching* the host, which is exactly what a
/// transaction that cannot pay must never do.
fn sha256_call() -> Vec<u32> {
    ecall_with_buffers(
        HCALL_COMPUTE_SHA256,
        KERNEL_SCRATCH,
        4,
        KERNEL_SCRATCH + 0x10,
        DIGEST_V1_LEN,
    )
}

/// §10.5: an HCALL the transaction cannot afford produces no partial host effect.
///
/// The budget at which the operation becomes affordable is *found* rather than
/// computed, because computing it would mean hardcoding the probe kernel's prologue and
/// epilogue. Reaching the host is monotone in the budget, so a binary search finds the
/// single threshold, and the assertion covers both sides of it.
#[test]
fn an_unaffordable_hcall_produces_no_host_effect() {
    let reached_the_host =
        |budget: u64| run(Case::kernel(sha256_call()).with_gas(budget)).host_service_calls > 0;

    let affordable = spent(Case::kernel(sha256_call()));
    assert!(
        reached_the_host(affordable),
        "the measuring run must have reached the host at all"
    );

    let mut too_little = 0u64;
    let mut enough = affordable;
    while enough - too_little > 1 {
        let budget = too_little + (enough - too_little) / 2;
        if reached_the_host(budget) {
            enough = budget;
        } else {
            too_little = budget;
        }
    }

    let short = run(Case::kernel(sha256_call()).with_gas(too_little));
    assert_eq!(
        short.exit,
        VmExitClass::OutOfGas,
        "one unit under the price the run must end rather than proceed: {}",
        short.exit_detail
    );
    assert_eq!(
        short.host_service_calls, 0,
        "the host must not have been reached by an operation nobody paid for"
    );
    assert!(!short.effects_committable);
    assert!(!short.reclaim_permitted);

    let paid = run(Case::kernel(sha256_call()).with_gas(enough));
    assert_eq!(
        paid.host_service_calls, 1,
        "and one unit more must buy the whole operation, exactly once"
    );
}

/// §5: installing a user context follows charge-before-effect too, so a balance that
/// cannot pay for the switch leaves mode, view and PC exactly as they were.
///
/// The threshold is found the same way. The predicate has to be "the switch happened"
/// rather than "the contract ran": once the install is paid for, the run either dies in
/// USER mode or gets far enough to come back, and only the first of those leaves
/// `mode == User` at the end.
#[test]
fn an_unaffordable_context_install_never_reaches_user_mode() {
    let affordable = spent(round_trip());

    let mut too_little = 0u64;
    let mut enough = affordable;
    while enough - too_little > 1 {
        let budget = too_little + (enough - too_little) / 2;
        let probe = run(round_trip().with_gas(budget));
        if probe.user_ran || probe.mode == ExecutionMode::User {
            enough = budget;
        } else {
            too_little = budget;
        }
    }

    let short = run(round_trip().with_gas(too_little));
    assert_eq!(short.exit, VmExitClass::OutOfGas, "{}", short.exit_detail);
    assert!(!short.user_ran, "the contract must not have run");
    assert_eq!(
        short.mode,
        ExecutionMode::Kernel,
        "mode must not move on a switch nobody paid for"
    );
}

// -------------------------------------------------------- class and authority

/// §7.2: exhaustion is a transaction resource failure. Not a `KernelFault`, and it does
/// not re-enter the kernel to run cleanup — so no trap is delivered on the way out.
///
/// A kernel-only case, because a round trip legitimately delivers a KCALL trap long
/// before it runs out: "no trap" is only evidence about exhaustion if no trap was ever
/// due.
#[test]
fn exhaustion_is_a_resource_failure_that_bypasses_the_kernel() {
    let case = || Case::kernel(vec![nop(); 4]);
    let cost = spent(case());
    let probe = run(case().with_gas(cost - 1));

    assert_eq!(probe.exit, VmExitClass::OutOfGas);
    assert!(
        !probe.exit.reaches_kernel(),
        "the guest kernel does not get to normalise exhaustion"
    );
    assert!(
        !probe.exit.effects_are_committable(),
        "and nothing it produced may be sealed"
    );
    assert!(
        !probe.trapped(),
        "no TrapRecord: §7.2 does not run kernel cleanup after exhaustion"
    );
}

/// The ledger hears about exhaustion directly and issues no permit for it.
///
/// Proved through the reclaim barrier rather than by inspecting the ledger: the direct
/// path is only open to a ledger that was told the VM stopped, and the permit path is
/// the only other way in. A reclaim that succeeds therefore means the notice arrived.
#[test]
fn exhaustion_reaches_the_ledger_and_issues_no_permit() {
    let cost = spent(round_trip());
    let probe = run(round_trip().with_gas(cost - 1));

    assert_eq!(probe.exit, VmExitClass::OutOfGas);
    assert!(!probe.effects_committable);
    assert!(!probe.reclaim_permitted);
    assert!(
        probe.reclaim.is_ok(),
        "the ledger refused a direct reclaim, so it never heard about the exhaustion: {:?}",
        probe.reclaim
    );
}

/// §9 / §10.5: neither cache state nor wall-clock speed may change `gas_left`. Two runs
/// of the same transaction agree exactly.
#[test]
fn the_same_transaction_always_spends_the_same_gas() {
    let first = run(round_trip().with_gas(PLENTY));
    let second = run(round_trip().with_gas(PLENTY));
    assert_eq!(first.exit, second.exit);
    assert_eq!(
        first.gas_left, second.gas_left,
        "gas is a function of the transaction, not of the host"
    );
}

/// §4.3: the guest is given no balance snapshot and no query interface. The observable
/// consequence is that nothing the kernel can read changes when only the budget does.
#[test]
fn the_guest_cannot_observe_the_balance() {
    let modest = run(round_trip().with_gas(PLENTY));
    let generous = run(round_trip().with_gas(PLENTY * 4));

    assert_eq!(modest.exit, generous.exit);
    assert_eq!(
        modest.control_page_words(),
        generous.control_page_words(),
        "the balance is not visible anywhere the kernel reads"
    );
    assert_eq!(
        PLENTY - modest.gas_left,
        PLENTY * 4 - generous.gas_left,
        "and the transaction costs the same either way"
    );
}

/// The kernel's own HCALLs are charged, so a kernel that loops over a host service
/// cannot buy unbounded host work at a fixed price.
#[test]
fn repeating_an_hcall_costs_more_each_time() {
    let once = spent(Case::kernel(kernel_hcall(HCALL_STATE_IMPORT_TX)));
    let mut twice_body = kernel_hcall(HCALL_STATE_IMPORT_TX);
    twice_body.extend(kernel_hcall(HCALL_STATE_IMPORT_TX));
    let twice = spent(Case::kernel(twice_body));

    let service = price(TXPLANE_GAS_SCHEDULE_V1.hcall_cost(HCALL_STATE_IMPORT_TX, 0, 0));
    let instructions = kernel_hcall(HCALL_STATE_IMPORT_TX).len() as u64 * INSTRUCTION;
    assert_eq!(
        twice - once,
        service + instructions,
        "the second call costs exactly what the first did"
    );
}
