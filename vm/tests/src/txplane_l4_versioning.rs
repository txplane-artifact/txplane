//! L4 of the T1 acceptance plan: versioning and extension.
//!
//! §10.4 asks for one experiment: with the interpreter binary and its HCALL table
//! unchanged, replace the kernel's `KCallTable` and add a `KCALL_SERVICE`; old
//! ids, unknown ids, and a historical `ExecutionProfile` must all reach a
//! deterministic result.
//!
//! The table is a kernel artifact, so "replacing it" means running a different
//! kernel image on a byte-identical host: these tests build two probe kernels
//! whose only difference is the dispatch table, then assert that the
//! interpreter's dispatch surface and delivery behaviour are the same for both.
//! Selecting a profile is T8's mechanism; what belongs here is that the
//! interpreter never needs to know which table is in effect.

mod txplane_probe;

use riscv32_vm::core::VmExitClass;
use riscv32_vm::core::test_support::DiagnosticExecutionMode as ExecutionMode;
use txplane_abi::suite::stable_v1::hcall::{
    HCALL_COMPUTE_ED25519_VERIFY, HCALL_COMPUTE_SHA256, HCALL_CONTEXT, HCALL_EFFECT_ABORT,
    HCALL_EFFECT_OBSERVE, HCALL_EFFECT_STAGE, HCALL_MEMORY_ALLOC_ZERO, HCALL_MEMORY_BATCH,
    HCALL_MEMORY_BIND_GLOBAL, HCALL_MEMORY_CLEAR_VIEW_PERM, HCALL_MEMORY_CLONE_SPAN,
    HCALL_MEMORY_CREATE_VIEW, HCALL_MEMORY_DESTROY_VIEW, HCALL_MEMORY_DROP_SPAN,
    HCALL_MEMORY_SET_VIEW_PERM, HCALL_MEMORY_UNBIND_GLOBAL, HCALL_MEMORY_ZERO_SPAN,
    HCALL_STATE_IMPORT_TX,
};
use txplane_abi::suite::stable_v1::trap::TrapCause;
use txplane_probe::{
    Case, KERNEL_ENTRY, OBS_CALL_ID, OBS_STATUS, Probe, T0, T1, T2, T3, X0, bne,
    ecall_with_buffers, jal, li, lw, probe_contract, probe_kernel, run, sw,
};

/// A KCALL the old table already served.
const KCALL_LEGACY: u32 = 0x0000_0021;
/// The `KCALL_SERVICE` module added by the new table.
const KCALL_ADDED: u32 = 0x0000_0022;

const STATUS_LEGACY: u32 = 0x11;
const STATUS_ADDED: u32 = 0x22;
/// What a versioned table answers for an id it does not know.
const STATUS_UNKNOWN: u32 = 0x7F;

/// Assemble a kernel-side `KCallTable` as a trap body.
///
/// It reads the id the user actually presented out of the observation slot the
/// kernel filled from `TrapRecordV1.gpr[a7]`, walks its entries, and records the
/// answering status. An id no entry claims takes the table's unknown path.
///
/// ```text
/// t3 = presented id
/// per entry: t2 = id; if t3 != t2 -> next; t1 = status; obs.status = t1; goto done
/// unknown:   t1 = STATUS_UNKNOWN; obs.status = t1
/// done:
/// ```
fn kcall_table(entries: &[(u32, u32)]) -> Vec<u32> {
    const ENTRY_WORDS: usize = 7;
    const UNKNOWN_WORDS: usize = 3;
    let done = 1 + entries.len() * ENTRY_WORDS + UNKNOWN_WORDS;

    let mut body = vec![lw(T3, T0, OBS_CALL_ID as i32)];
    for (index, (call_id, status)) in entries.iter().enumerate() {
        let start = body.len();
        body.extend(li(T2, *call_id));
        // Skip this entry's four answering words when the id does not match.
        body.push(bne(T3, T2, 5 * 4));
        body.extend(li(T1, *status));
        body.push(sw(T1, T0, OBS_STATUS as i32));
        let jal_index = body.len();
        body.push(jal(X0, ((done - jal_index) * 4) as i32));
        assert_eq!(body.len() - start, ENTRY_WORDS);
        assert_eq!(jal_index, 1 + index * ENTRY_WORDS + 6);
    }
    body.extend(li(T1, STATUS_UNKNOWN));
    body.push(sw(T1, T0, OBS_STATUS as i32));
    assert_eq!(body.len(), done);
    body
}

/// The table an older `ExecutionProfile` froze.
fn old_table() -> Vec<u32> {
    kcall_table(&[(KCALL_LEGACY, STATUS_LEGACY)])
}

/// The replacement table: same legacy numbering, plus one added service.
fn new_table() -> Vec<u32> {
    kcall_table(&[(KCALL_LEGACY, STATUS_LEGACY), (KCALL_ADDED, STATUS_ADDED)])
}

/// Run `call_id` from USER mode against a kernel carrying `table`.
fn run_against(table: Vec<u32>, call_id: u32) -> Probe {
    let (contract, ecall_pc) = probe_contract(&ecall_with_buffers(call_id, 0, 0, 0, 0));
    let probe = run(Case::user(contract).with_trap_body(table));
    // Whatever the table decides, the interpreter's half of the round trip is
    // fixed: a KCALL is delivered to the unified entry with the id untouched.
    assert_eq!(probe.exit, VmExitClass::Completed, "{}", probe.exit_detail);
    assert_eq!(probe.cause, TrapCause::Kcall as u32, "call 0x{call_id:08X}");
    assert_eq!(probe.trap_pc, ecall_pc);
    assert_eq!(probe.trap_value, 0, "a KCALL carries no trap value");
    assert_eq!(probe.call_id, call_id, "the id must arrive unchanged");
    assert_eq!(probe.kernel_entry_pc, KERNEL_ENTRY);
    assert_eq!(probe.mode, ExecutionMode::Kernel);
    assert_eq!(
        probe.host_service_calls, 0,
        "a KCALL must never reach a host service"
    );
    probe
}

/// The 20 operations this interpreter dispatches. `HCALL_COMPUTE_BLAKE2S_256` and
/// `HCALL_COMPUTE_BLS12381_G2_VERIFY` are ABI-assigned but deliberately absent, so
/// the list also pins that the table is a closed set rather than a family scan.
fn expected_hcall_surface() -> Vec<u32> {
    let mut expected = vec![
        HCALL_CONTEXT,
        HCALL_MEMORY_BATCH,
        HCALL_MEMORY_CREATE_VIEW,
        HCALL_MEMORY_DESTROY_VIEW,
        HCALL_MEMORY_ALLOC_ZERO,
        HCALL_MEMORY_CLONE_SPAN,
        HCALL_MEMORY_BIND_GLOBAL,
        HCALL_MEMORY_SET_VIEW_PERM,
        HCALL_MEMORY_CLEAR_VIEW_PERM,
        HCALL_MEMORY_UNBIND_GLOBAL,
        HCALL_MEMORY_ZERO_SPAN,
        HCALL_MEMORY_DROP_SPAN,
        HCALL_STATE_IMPORT_TX,
        HCALL_COMPUTE_SHA256,
        HCALL_COMPUTE_ED25519_VERIFY,
        HCALL_EFFECT_STAGE,
        HCALL_EFFECT_ABORT,
        HCALL_EFFECT_OBSERVE,
    ];
    expected.sort_unstable();
    expected
}

// ------------------------------------------- the KCALL space is kernel-owned
//
// For any contract KCALL number, the gate classifies A7[31] and delivers to the Kernel without interpreting the
// number. Kernel KCallTable supplies its meaning. Verify that the interpreter's discovered hcall_surface is
// independent of the KCALL number.

/// §3.1 / §125: the interpreter classifies by bit 31 alone. Every non-zero id
/// below the HCALL bit is delivered verbatim, so renumbering or extending the
/// table cannot require an interpreter change.
#[test]
fn the_interpreter_never_interprets_a_kcall_id() {
    for call_id in [
        1,
        2,
        KCALL_LEGACY,
        99,
        0x0000_FFFF,
        0x0FFF_FFFF,
        0x7FFF_FFFF, // the last id that is still a KCALL
    ] {
        let probe = run_against(old_table(), call_id);
        assert_eq!(
            probe.hcall_surface,
            expected_hcall_surface(),
            "call 0x{call_id:08X}: the HCALL table must not depend on the KCALL id"
        );
    }
}

/// The other side of the boundary, so the sweep above is bounded by a real edge
/// rather than by where the sample happened to stop.
#[test]
fn the_first_hcall_id_is_already_privileged() {
    let (contract, ecall_pc) = probe_contract(&ecall_with_buffers(0x8000_0000, 0, 0, 0, 0));
    let probe = run(Case::user(contract).with_trap_body(old_table()));
    assert_eq!(
        probe.cause,
        TrapCause::UserPrivilegedEcall as u32,
        "bit 31 alone decides the direction"
    );
    assert_eq!(probe.trap_pc, ecall_pc);
    assert_eq!(probe.trap_value, 0x8000_0000);
    assert_eq!(probe.host_service_calls, 0);
}

// ------------------------------------------------- replacing the KCallTable
//
// Run the same contract with two KCallTable implementations in the probe trap handler. The interpreter binary and
// HCALL surface remain byte-identical. Only the status from the Kernel changes (§8 invariant 11).

/// §10.4: replacing the table and adding a `KCALL_SERVICE` is a kernel-only
/// change. The interpreter's dispatch surface is identical across all four runs,
/// and only the kernel image differs.
#[test]
fn replacing_the_kcall_table_is_a_kernel_only_change() {
    let old_image = probe_kernel(&[], &old_table());
    let new_image = probe_kernel(&[], &new_table());
    assert_ne!(
        old_image, new_image,
        "the experiment is vacuous unless the kernel image actually changed"
    );

    let runs = [
        (
            "old table, legacy id",
            old_table(),
            KCALL_LEGACY,
            STATUS_LEGACY,
        ),
        (
            "old table, unknown id",
            old_table(),
            KCALL_ADDED,
            STATUS_UNKNOWN,
        ),
        (
            "new table, legacy id",
            new_table(),
            KCALL_LEGACY,
            STATUS_LEGACY,
        ),
        (
            "new table, added id",
            new_table(),
            KCALL_ADDED,
            STATUS_ADDED,
        ),
    ];

    let mut surfaces = Vec::new();
    for (what, table, call_id, expected_status) in runs {
        let probe = run_against(table, call_id);
        assert_eq!(probe.status, expected_status, "{what}: table answer");
        surfaces.push(probe.hcall_surface);
    }
    for surface in &surfaces {
        assert_eq!(
            surface,
            &expected_hcall_surface(),
            "the interpreter's HCALL table changed with the kernel's KCALL table"
        );
    }
}

/// Old numbering keeps its meaning when the table is replaced: the legacy id
/// answers identically under both tables, byte for byte.
#[test]
fn the_legacy_numbering_survives_the_replacement() {
    let old = run_against(old_table(), KCALL_LEGACY);
    let new = run_against(new_table(), KCALL_LEGACY);
    assert_eq!(old.status, new.status);
    assert_eq!(old.cause, new.cause);
    assert_eq!(old.trap_pc, new.trap_pc);
    assert_eq!(old.trap_value, new.trap_value);
    assert_eq!(old.call_id, new.call_id);
    assert_eq!(old.kernel_entry_pc, new.kernel_entry_pc);
}

/// An id the table does not know is answered by the table, not by the
/// interpreter: the delivery is a plain KCALL and the status is the table's
/// unknown path. Repeating it must give the same answer every time.
#[test]
fn an_unknown_kcall_id_has_a_deterministic_answer() {
    let mut observations = Vec::new();
    for _ in 0..3 {
        for call_id in [KCALL_ADDED, 0x0000_0777, 0x7FFF_FFFF] {
            let probe = run_against(old_table(), call_id);
            assert_eq!(probe.status, STATUS_UNKNOWN, "call 0x{call_id:08X}");
            observations.push((
                call_id,
                probe.cause,
                probe.trap_pc,
                probe.trap_value,
                probe.status,
                probe.kernel_entry_pc,
                probe.exit,
            ));
        }
    }
    let first_round = &observations[..3];
    for round in observations.chunks(3) {
        assert_eq!(
            round, first_round,
            "repeated runs must observe the same thing"
        );
    }
}

/// A historical profile is just the older table still in effect. Running it
/// after the newer one exists must give the same deterministic results, since
/// the interpreter holds no per-profile state.
#[test]
fn a_historical_table_still_runs_deterministically() {
    let before = run_against(old_table(), KCALL_LEGACY);
    let unknown_before = run_against(old_table(), KCALL_ADDED);

    // Exercise the replacement in between.
    let _ = run_against(new_table(), KCALL_ADDED);

    let after = run_against(old_table(), KCALL_LEGACY);
    let unknown_after = run_against(old_table(), KCALL_ADDED);

    assert_eq!(before.status, after.status);
    assert_eq!(unknown_before.status, unknown_after.status);
    assert_eq!(before.hcall_surface, after.hcall_surface);
    assert_eq!(after.status, STATUS_LEGACY);
    assert_eq!(unknown_after.status, STATUS_UNKNOWN);
}

/// A table entry answering an id is a kernel decision, so the same id can mean
/// different things under different tables without the interpreter noticing.
#[test]
fn the_same_id_may_mean_different_things_under_different_tables() {
    let remapped = kcall_table(&[(KCALL_LEGACY, STATUS_ADDED)]);
    let probe = run_against(remapped, KCALL_LEGACY);
    assert_eq!(
        probe.status, STATUS_ADDED,
        "the table, not the interpreter, assigns meaning"
    );
    assert_eq!(probe.hcall_surface, expected_hcall_surface());
}
