//! L8 of the T1/4 acceptance plan: the effect HCALL's synchronous borrow window.
//!
//! Covered acceptance items (T4 §5.4 / §7.3 / §7.4):
//! - the materials the kernel hands over do **not** carry the result bytes; they name a
//!   region in a view, and the host reads it *during* the effect HCALL — §5.4 calls this a
//!   time-bounded borrow that starts when the root result is validated and ends when the
//!   host finishes staging;
//! - the borrow is resolved through the view the material names, so a region the guest
//!   could not legally hand over is refused rather than read from somewhere else;
//! - a borrow the interpreter cannot resolve is a trusted-side fault: the transaction
//!   fail-stops and stages **nothing**, because §7.3 forbids half a `StagedExecutionResult`;
//! - an empty result is legal and borrows nothing.
//!
//! Kernel KCALL_RETURN records the result region. terminate_transaction calls Suite 4 encode_effect_stage_into to
//! build the Effect V2 request (48 + 24 bytes). On HCALL_EFFECT_STAGE the interpreter validates it with
//! validate_effect_stage_request. GuestMaterial::resolve translates MemoryViewID (GlobalMap for view 0, otherwise
//! the user projection). The ledger consumes root result bytes in §7.3 order and records TransactionTerminationV1.
//! Verify per-byte charging, view resolution and fail-closed behavior with nothing staged on unreadable input.

mod txplane_probe;

use riscv32_vm::core::VmExitClass;
use txplane_abi::suite::stable_v1::effect::{EffectStageRequestHeaderV1, RootResultMaterialV1};
use txplane_abi::suite::stable_v1::hcall::{HCALL_EFFECT_ABORT, HCALL_EFFECT_STAGE};
use txplane_probe::{
    Case, ContextSpec, KERNEL_SCRATCH, PROBE_GAS_LIMIT, effect_end, effect_end_naming_objects, run,
};

/// What the ledger charges for an effect HCALL before any borrow, and per borrowed byte.
///
/// Mirrors `ledger_mock`'s cost model. Stated here rather than imported so a change to the
/// mock's prices shows up as a failure in *this* file, where the reasoning lives: the
/// cursor is the only externally visible evidence that bytes were actually taken.
const EFFECT_BASE: u64 = 1_000;
const PER_BORROWED_BYTE: u64 = 1;

/// A kernel-memory region the probe kernel can legally hand over.
///
/// View `0` names the kernel's own map. Event arena borrows
/// resolve too — the kernel's materials may point at kernel memory.
const KERNEL_RESULT_BYTES: u32 = 16;

/// The interpreter takes the borrow during the HCALL, and the cursor proves it: the ledger
/// prices every byte it copied, so a request naming a region costs strictly more than one
/// naming nothing.
#[test]
fn the_root_result_borrow_is_taken_during_the_effect_hcall() {
    let empty = run(Case::kernel(Vec::new()));
    assert_eq!(empty.exit, VmExitClass::Completed, "{}", empty.exit_detail);
    assert_eq!(
        empty.ledger_gas, EFFECT_BASE,
        "an empty root result must borrow nothing"
    );
    assert!(
        empty.effects_committable,
        "the staged materials are committable"
    );
    assert!(empty.reclaim_permitted);

    let borrowed =
        run(Case::kernel(Vec::new()).with_root_result(0, KERNEL_SCRATCH, KERNEL_RESULT_BYTES));
    assert_eq!(
        borrowed.exit,
        VmExitClass::Completed,
        "{}",
        borrowed.exit_detail
    );
    assert_eq!(
        borrowed.ledger_gas,
        EFFECT_BASE + u64::from(KERNEL_RESULT_BYTES) * PER_BORROWED_BYTE,
        "the ledger must have copied exactly the region the material named"
    );
    assert!(borrowed.effects_committable);
    assert!(borrowed.reclaim_permitted);
}

/// §5.4: the bytes stay in the slot and the material only *describes* them. So the request
/// itself is the fixed header plus root result — however long the result is.
#[test]
fn the_request_never_carries_the_result_bytes() {
    let short = run(Case::kernel(Vec::new()).with_root_result(0, KERNEL_SCRATCH, 4));
    let long = run(Case::kernel(Vec::new()).with_root_result(0, KERNEL_SCRATCH, 64));

    assert_eq!(
        short.material_bytes, long.material_bytes,
        "a longer result must not grow the request: the kernel describes it, not copies it"
    );
    assert_eq!(
        short.material_bytes,
        (EffectStageRequestHeaderV1::BYTE_LEN + RootResultMaterialV1::BYTE_LEN) as u32,
        "the fixed ABI header plus root result, and nothing else in this slice"
    );
    // But the *borrow* does grow, which is the whole point of the split.
    assert!(long.ledger_gas > short.ledger_gas);
}

/// A borrow the interpreter cannot resolve fail-stops the transaction. §7.3: if the host
/// cannot take every material, the call fails closed rather than producing half a result.
#[test]
fn an_unresolvable_borrow_fails_closed_and_stages_nothing() {
    // A kernel address with no backing page. The material is structurally perfect, so this
    // is exactly the case the structural check cannot catch.
    const UNMAPPED: u32 = 0x0F00_0000;

    let probe = run(Case::kernel(Vec::new()).with_root_result(0, UNMAPPED, 4));

    assert_eq!(
        probe.exit,
        VmExitClass::KernelFault,
        "an unreadable root result is a trusted-side failure, not a contract error: {}",
        probe.exit_detail
    );
    assert!(
        !probe.effects_committable,
        "nothing may be staged when the borrow could not be taken (§7.3)"
    );
    assert!(!probe.reclaim_permitted);
    assert!(
        !probe.exit.effects_are_committable(),
        "and the class must forbid sealing whatever was in flight"
    );
}

/// The borrow is resolved through the view the material names, not through whatever the
/// interpreter happens to have active. A user page reached with the *wrong* view id is
/// refused, which is what keeps a material from naming another slot's memory.
#[test]
fn the_borrow_is_resolved_through_the_view_the_material_names() {
    // The user data page exists, but only the case's own user view projects it. View 7 is
    // not a live view here, so naming it must fail even though the address is real.
    let probe =
        run(Case::context(ContextSpec::default()).with_root_result(7, txplane_probe::USER_DATA, 4));

    assert_eq!(
        probe.exit,
        VmExitClass::KernelFault,
        "a borrow through a view that does not exist must be refused: {}",
        probe.exit_detail
    );
    assert!(!probe.effects_committable);
    assert!(!probe.reclaim_permitted);
}

/// An object body is borrowed from its **page span**, not from a view.
///
/// T4 §4.2 step 4 binds an object's materialization into its `ArenaRange` without
/// granting any user-view permission, and a read-only object may still be sitting on the
/// host's own canonical span — so there is no `(view, address)` that could name the body.
/// The material carries `materialization_ref` instead, and the interpreter resolves it
/// through the backend's span registry.
///
/// Host materialize_objects builds canonical pages and reports the span to the ledger. The ledger fills
/// ObjectImportV1.page_span_handle. The Kernel names the same span in ObjectMaterialV1 on HCALL_EFFECT_STAGE.
/// GuestMaterial::resolve_span reads through the span registry, then the ledger charges by byte. Verify payload
/// consumption via the cursor and exclude §7.1 tail-page padding.
#[test]
fn an_object_body_is_borrowed_from_its_span() {
    // A body that is not a whole page, so the span carries padding the ledger must not be
    // charged for and must not receive.
    const BODY: u32 = 40;
    let object = (0x0B00_0001, 0x1000, vec![0x33u8; BODY as usize]);

    let named = run(
        Case::kernel(effect_end_naming_objects(HCALL_EFFECT_STAGE, 1))
            .importing_objects(vec![object.clone()])
            .naming_object_bodies(vec![(0, BODY)]),
    );

    assert_eq!(named.exit, VmExitClass::Completed, "{}", named.exit_detail);
    assert!(named.effects_committable, "the staged body is committable");
    assert!(named.reclaim_permitted);
    assert_eq!(
        named.ledger_gas,
        EFFECT_BASE + u64::from(BODY) * PER_BORROWED_BYTE,
        "exactly the object's logical length was taken — the rest of the page is padding \
         that §7.1 keeps out of the ledger"
    );

    // The same transaction without naming the body borrows nothing, which is what shows
    // the cost above came from the span rather than from importing an object at all.
    let unnamed = run(Case::kernel(Vec::new()).importing_objects(vec![object]));
    assert_eq!(
        unnamed.exit,
        VmExitClass::Completed,
        "{}",
        unnamed.exit_detail
    );
    assert_eq!(unnamed.ledger_gas, EFFECT_BASE);
}

/// A material naming a span the interpreter does not hold fails closed.
///
/// The request is structurally perfect — the ABI only checks that the handle *could* be a
/// span — so this is exactly the case the structural check cannot catch, and §7.3 forbids
/// staging part of a result.
#[test]
fn an_object_body_on_a_span_that_does_not_exist_fails_closed() {
    // No objects are imported, so no span exists; the harness cannot read a handle back,
    // which is why this case names the span through the generic kernel-blob knob instead.
    let probe = run(
        Case::kernel(effect_end_naming_objects(HCALL_EFFECT_STAGE, 1)).with_kernel_blob(
            txplane_probe::TERM_MATERIALS,
            txplane_probe::stage_request_naming_span(0x7FFF, 4),
        ),
    );

    assert_eq!(
        probe.exit,
        VmExitClass::KernelFault,
        "an object body on an unknown span is a trusted-side failure: {}",
        probe.exit_detail
    );
    assert!(
        !probe.effects_committable,
        "nothing may be staged when a body could not be taken (§7.3)"
    );
    assert!(!probe.reclaim_permitted);
}

/// The borrow window closes with the HCALL, so what the ledger holds afterwards is a copy.
/// Reclaiming the VM — which is what revokes the mappings — must therefore still succeed.
#[test]
fn the_material_outlives_the_mapping_because_it_was_copied() {
    let probe = run(Case::kernel(Vec::new())
        .with_root_result(0, KERNEL_SCRATCH, KERNEL_RESULT_BYTES)
        .with_gas(PROBE_GAS_LIMIT));

    assert_eq!(probe.exit, VmExitClass::Completed, "{}", probe.exit_detail);
    assert!(probe.effects_committable);
    assert!(
        probe.reclaim_permitted,
        "a permit was issued for staged material"
    );
    assert!(
        probe.reclaim.is_ok(),
        "reclamation is what revokes the mappings, and the ledger no longer needs them: {:?}",
        probe.reclaim
    );
}

/// A reclaim permit proves the material borrow ended, not that effects can commit.
/// An OOG inside either effect HCALL records a terminal without granting a permit.
#[test]
fn effect_termination_separates_committability_from_reclaim_permission() {
    for (name, call_id, expected_exit, expected_committable) in [
        ("stage", HCALL_EFFECT_STAGE, VmExitClass::Completed, true),
        ("abort", HCALL_EFFECT_ABORT, VmExitClass::UserError, false),
    ] {
        let probe = run(Case::kernel(effect_end(call_id)));
        assert_eq!(
            (
                probe.exit,
                probe.effects_committable,
                probe.reclaim_permitted
            ),
            (expected_exit, expected_committable, true),
            "case={name}: exit class, committability and reclaim permission are independent"
        );
        assert!(probe.reclaim.is_ok(), "case={name}: {:?}", probe.reclaim);

        // Measure the full cost so the shortfall happens while settling the ledger,
        // independently of the probe prologue and the gate's fixed service fees.
        let cost = PROBE_GAS_LIMIT - probe.gas_left;
        let exhausted = run(Case::kernel(effect_end(call_id)).with_gas(cost - 1));
        assert_eq!(
            (
                exhausted.exit,
                exhausted.effects_committable,
                exhausted.reclaim_permitted
            ),
            (VmExitClass::OutOfGas, false, false),
            "case={name}-oog: an effect terminal alone grants neither commit nor reclaim permission"
        );
        assert_eq!(
            exhausted.ledger_gas, EFFECT_BASE,
            "case={name}-oog: reached ledger"
        );
        assert!(
            exhausted.material_bytes > 0,
            "case={name}-oog: recorded terminal"
        );
        assert!(
            exhausted.reclaim.is_ok(),
            "case={name}-oog: direct reclaim: {:?}",
            exhausted.reclaim
        );
    }
}
