//! The contract every [`LedgerPort`](crate::LedgerPort) implementation must satisfy.
//!
//! This exists because 「Option B」 leaves two implementations of the same protocol in
//! play: the chain's runtime and the interpreter's mock. Structural agreement is not
//! enough — two implementations can share a type and still disagree about *when* an
//! import may succeed or *whether* a rejected call issues a permit. These cases pin
//! the behaviour both sides must share, and either side can run them.
//!
//! Each case takes a factory rather than an instance, because most of them need a
//! fresh VM: the protocol is mostly about one-shot transitions.

use crate::{
    Borrow, DirtySetAuthority, EffectOutcome, EffectSink, FrameAuthority, GasCursor,
    GrantAuthority, HcallStatus, ImportOutcome, LedgerPort, MaterialResolver, ObjectPlane,
    SpanBorrow, TerminalSignals, TransactionImport, VmReclaim, Waterline,
};

/// Builds a fresh port whose transaction input is `tx_input` and whose budget is
/// `gas_limit`.
pub trait PortFactory {
    type Port: LedgerPort;

    /// A valid input for this implementation. Strict consumers supply canonical
    /// wire bytes; transport-only mocks may retain an opaque payload.
    fn transaction_input(&self, _objects: &[&[u8]]) -> Vec<u8> {
        TX_INPUT.to_vec()
    }

    fn build(&self, tx_input: Vec<u8>, gas_limit: u64) -> Self::Port;

    /// As [`Self::build`], with `objects` imported in `ObjectImportRef` order.
    ///
    /// A separate method rather than a parameter on `build`, because the object cases
    /// are the only ones that need objects and every other case would have to pass an
    /// empty slice to say so.
    fn build_with_objects(
        &self,
        tx_input: Vec<u8>,
        gas_limit: u64,
        objects: &[&[u8]],
    ) -> Self::Port;
}

/// A resolver that answers from a flat buffer, standing in for guest memory.
///
/// Address `0` is never mapped, so a null address stays out of bounds — the same
/// convention the chain's toy backend uses. `spans` stands in for the backend's span
/// registry: handle `n` is `spans[n - 1]`, so handle `0` names no span, matching the
/// real one.
#[derive(Default)]
pub struct FlatResolver {
    pub bytes: Vec<u8>,
    pub spans: Vec<Vec<u8>>,
}

impl MaterialResolver for FlatResolver {
    fn resolve(&self, borrow: Borrow) -> Result<Vec<u8>, crate::MaterialError> {
        if borrow.length == 0 {
            return Ok(Vec::new());
        }
        let start = usize::try_from(borrow.address).map_err(|_| HcallStatus::OutOfBounds)?;
        let length = usize::try_from(borrow.length).map_err(|_| HcallStatus::OutOfBounds)?;
        let end = start.checked_add(length).ok_or(HcallStatus::OutOfBounds)?;
        if start == 0 {
            return Err(HcallStatus::OutOfBounds.into());
        }
        self.bytes
            .get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or(HcallStatus::OutOfBounds.into())
    }

    fn resolve_span(&self, borrow: SpanBorrow) -> Result<Vec<u8>, crate::MaterialError> {
        if borrow.length == 0 {
            return Ok(Vec::new());
        }
        let index = usize::try_from(borrow.span)
            .ok()
            .and_then(|span| span.checked_sub(1))
            .ok_or(HcallStatus::InvalidHandle)?;
        let pages = self.spans.get(index).ok_or(HcallStatus::InvalidHandle)?;
        let start = usize::try_from(borrow.offset).map_err(|_| HcallStatus::OutOfBounds)?;
        let length = usize::try_from(borrow.length).map_err(|_| HcallStatus::OutOfBounds)?;
        let end = start.checked_add(length).ok_or(HcallStatus::OutOfBounds)?;
        pages
            .get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or(HcallStatus::OutOfBounds.into())
    }

    fn grant_authority(&self, grant_id: u32) -> Result<GrantAuthority, crate::MaterialError> {
        (grant_id == 1)
            .then_some(GrantAuthority {
                parent_grant_id: 0,
                object_id: 1,
                subject_kind: 2,
                subject_id: 1,
                range_offset: 0,
                range_length: 16,
                rights: 1 | 2,
                status: 1,
            })
            .ok_or(HcallStatus::NotFound.into())
    }

    fn frame_authority(&self, frame_id: u32) -> Result<FrameAuthority, crate::MaterialError> {
        (frame_id == 1)
            .then_some(FrameAuthority {
                contract_handle: 1,
                domain_id: 1,
                valid: true,
            })
            .ok_or(HcallStatus::NotFound.into())
    }

    fn dirty_set_authority(
        &self,
        dirty_set_handle: u32,
    ) -> Result<DirtySetAuthority, crate::MaterialError> {
        (dirty_set_handle == 1)
            .then_some(DirtySetAuthority {
                object_id: 1,
                grant_id: 1,
                source_frame_id: 1,
            })
            .ok_or(HcallStatus::NotFound.into())
    }
}

/// A resolver that refuses everything, for cases about unreadable material.
pub struct RefusingResolver;

impl MaterialResolver for RefusingResolver {
    fn resolve(&self, _borrow: Borrow) -> Result<Vec<u8>, crate::MaterialError> {
        Err(HcallStatus::OutOfBounds.into())
    }

    fn resolve_span(&self, _borrow: SpanBorrow) -> Result<Vec<u8>, crate::MaterialError> {
        Err(HcallStatus::OutOfBounds.into())
    }
}

const TX_INPUT: &[u8] = b"transaction-execution-input";
const BUDGET: u64 = 1_000_000;

fn resolver() -> FlatResolver {
    // One page of recognisable bytes; page zero stays unmapped.
    let mut bytes = vec![0u8; 0x2000];
    for (index, slot) in bytes.iter_mut().enumerate().skip(0x1000) {
        *slot = u8::try_from(index & 0xFF).expect("masked to a byte");
    }
    FlatResolver {
        bytes,
        spans: (0..9).map(|_| vec![0x5a; 16]).collect(),
        ..FlatResolver::default()
    }
}

/// Run every case. A conforming implementation passes all of them.
///
/// Two request blobs, because the two effect operations carry different wire formats: a
/// success request describes object materials, events and a root result, while a failure
/// material is one fixed record. A single blob could only be legal for one of them.
pub fn verify<F: PortFactory>(factory: &F, request: &[u8], failure: &[u8]) {
    the_import_is_one_shot(factory);
    a_short_destination_consumes_nothing(factory);
    a_ledger_with_no_transaction_says_so(factory, request);
    staging_terminates_and_issues_one_permit(factory, request);
    aborting_terminates_and_issues_one_permit(factory, failure);
    a_second_effect_call_is_a_fault(factory, request);
    out_of_gas_terminates_without_a_permit(factory, request);
    unreadable_material_does_not_terminate_successfully(factory, request);
    interpreter_out_of_gas_takes_the_direct_path(factory);
    a_fault_takes_the_direct_path(factory);
    direct_reclaim_is_refused_after_staging(factory, request);
    reclaim_must_finish_before_reuse(factory, request);
    every_outcome_reports_a_cursor(factory, request);
    objects_are_described_then_bound_once(factory);
    an_unbound_object_holds_the_import_closed(factory);
    an_object_index_outside_the_transaction_is_a_fault(factory);
}

/// Two objects, distinct bytes: the ledger describes them, the caller reports the span
/// it built for each, and neither can be rebound onto different pages afterwards.
fn objects_are_described_then_bound_once<F: PortFactory>(factory: &F) {
    let first: &[u8] = b"first-object";
    let second: &[u8] = &[0xAB; 5_000]; // spans more than one page
    let mut port = factory.build_with_objects(
        factory.transaction_input(&[first, second]),
        BUDGET,
        &[first, second],
    );

    assert_eq!(port.object_count(), 2);
    for (index, expected) in [(0u32, first), (1, second)] {
        let material = port
            .materialize_object(index)
            .expect("an in-range object must be describable");
        assert_eq!(material.bytes, expected, "object {index} bytes");
        assert!(
            port.bound_object_span(index).is_none(),
            "nothing is bound before the caller builds pages"
        );
    }

    port.bind_object_span(0, 11).expect("first binding");
    port.bind_object_span(1, 12).expect("first binding");
    assert_eq!(port.bound_object_span(0), Some(11));
    assert_eq!(port.bound_object_span(1), Some(12));

    assert!(
        port.bind_object_span(0, 13).is_err(),
        "rebinding would move an object onto pages the host no longer owns for it"
    );
    assert!(port.bind_object_span(0, 0).is_err(), "span 0 names no span");
    assert_eq!(
        port.bound_object_span(0),
        Some(11),
        "a refused bind changes nothing"
    );
}

/// T4 §4.3: no import while an object still has no pages, because the import is
/// what carries the span handles to the kernel.
fn an_unbound_object_holds_the_import_closed<F: PortFactory>(factory: &F) {
    let mut port =
        factory.build_with_objects(factory.transaction_input(&[b"only"]), BUDGET, &[b"only"]);
    assert!(!port.can_import(), "an unbound object must hold it closed");
    assert_eq!(
        port.import_tx(port.tx_input_len()),
        ImportOutcome::NoTransaction,
        "fail closed rather than serve a span of 0"
    );

    port.bind_object_span(0, 7).expect("bind the one object");
    assert!(port.can_import(), "binding every object opens the import");
    assert!(matches!(
        port.import_tx(port.tx_input_len()),
        ImportOutcome::Imported(_)
    ));
}

/// An index the transaction does not have means the two sides disagree about the
/// transaction — never an absent object.
fn an_object_index_outside_the_transaction_is_a_fault<F: PortFactory>(factory: &F) {
    let mut port =
        factory.build_with_objects(factory.transaction_input(&[b"only"]), BUDGET, &[b"only"]);
    assert!(port.materialize_object(1).is_err());
    assert!(port.bind_object_span(1, 9).is_err());
    assert!(port.bound_object_span(1).is_none());

    let empty = factory.build(factory.transaction_input(&[]), BUDGET);
    assert_eq!(empty.object_count(), 0);
    assert!(empty.materialize_object(0).is_err());
    assert!(
        empty.can_import(),
        "a transaction with no objects has nothing to wait for"
    );
}

/// The one import succeeds once; every later attempt is a conflict.
fn the_import_is_one_shot<F: PortFactory>(factory: &F) {
    let mut port = factory.build(factory.transaction_input(&[]), BUDGET);
    assert!(port.can_import(), "a fresh transaction must be importable");
    let required = port.tx_input_len();
    assert_eq!(
        usize::try_from(required).expect("a length the host produced"),
        factory.transaction_input(&[]).len()
    );

    let first = port.import_tx(required);
    assert_eq!(
        first,
        ImportOutcome::Imported(factory.transaction_input(&[]))
    );
    assert_eq!(first.registers(), (HcallStatus::Ok, required));
    assert!(!port.can_import(), "the import opportunity was consumed");

    let second = port.import_tx(port.tx_input_len());
    assert_eq!(second, ImportOutcome::AlreadyImported);
    assert_eq!(second.registers(), (HcallStatus::Conflict, 0));
}

/// A destination too small reports the requirement, writes nothing, and leaves the
/// opportunity intact so the caller can retry.
fn a_short_destination_consumes_nothing<F: PortFactory>(factory: &F) {
    let mut port = factory.build(factory.transaction_input(&[]), BUDGET);
    let required = port.tx_input_len();

    let short = port.import_tx(required - 1);
    assert_eq!(short, ImportOutcome::NeedsCapacity { required });
    assert_eq!(short.registers(), (HcallStatus::OutOfBounds, required));
    assert!(
        port.can_import(),
        "a refused import must not consume the one attempt"
    );

    assert!(matches!(
        port.import_tx(required),
        ImportOutcome::Imported(_)
    ));
}

/// A ledger with nothing to import reports that, repeatedly, and still serves the
/// transaction's end: a VM has to be able to stop even when there was nothing to claim.
fn a_ledger_with_no_transaction_says_so<F: PortFactory>(factory: &F, request: &[u8]) {
    let mut port = factory.build(Vec::new(), BUDGET);
    assert!(!port.can_import());
    assert_eq!(port.tx_input_len(), 0);
    for _ in 0..2 {
        let outcome = port.import_tx(4_096);
        assert_eq!(outcome, ImportOutcome::NoTransaction);
        assert_eq!(outcome.registers(), (HcallStatus::NotFound, 0));
    }
    assert!(
        port.stage(Waterline(BUDGET), request, &resolver()).is_ok(),
        "a ledger with no transaction must still take the transaction's end"
    );
}

fn staging_terminates_and_issues_one_permit<F: PortFactory>(factory: &F, request: &[u8]) {
    let mut port = factory.build(factory.transaction_input(&[]), BUDGET);
    let outcome = port
        .stage(Waterline(BUDGET), request, &resolver())
        .expect("a well-formed stage must not fault");
    let EffectOutcome::Terminated { permit, .. } = outcome else {
        panic!("staging must terminate the VM");
    };
    port.begin_vm_reclaim(&permit)
        .expect("reclaim after staging");
    port.finish_vm_reclaim().expect("reclaim completes");
}

fn aborting_terminates_and_issues_one_permit<F: PortFactory>(factory: &F, failure: &[u8]) {
    let mut port = factory.build(factory.transaction_input(&[]), BUDGET);
    let outcome = port
        .abort(Waterline(BUDGET), failure, &resolver())
        .expect("a well-formed abort must not fault");
    let EffectOutcome::Terminated { permit, .. } = outcome else {
        panic!("aborting must terminate the VM");
    };
    let _permit = permit;
}

/// Both effect operations are non-returning, so a second one is a protocol fault
/// rather than a status: there is no guest left to receive a status.
fn a_second_effect_call_is_a_fault<F: PortFactory>(factory: &F, request: &[u8]) {
    let mut port = factory.build(factory.transaction_input(&[]), BUDGET);
    let _ = port
        .stage(Waterline(BUDGET), request, &resolver())
        .expect("first stage");
    assert!(
        port.stage(Waterline(BUDGET), request, &resolver()).is_err(),
        "an effect HCALL after termination must fault"
    );
}

/// A waterline below the cost stops before anything is staged, and issues no permit.
fn out_of_gas_terminates_without_a_permit<F: PortFactory>(factory: &F, request: &[u8]) {
    let mut port = factory.build(factory.transaction_input(&[]), BUDGET);
    let outcome = port
        .stage(Waterline(0), request, &resolver())
        .expect("out of gas is not a fault");
    assert!(
        matches!(outcome, EffectOutcome::OutOfGas { .. }),
        "an empty budget must produce OutOfGas"
    );
    // No permit was issued, so only the direct path may reclaim.
    let mut port = factory.build(factory.transaction_input(&[]), BUDGET);
    let _ = port.stage(Waterline(0), request, &resolver());
    port.begin_direct_reclaim()
        .expect("OutOfGas reclaims directly");
    port.finish_vm_reclaim().expect("reclaim completes");
}

/// Material the interpreter cannot resolve must not yield a successful termination:
/// truncated material is worse than a refused call.
fn unreadable_material_does_not_terminate_successfully<F: PortFactory>(
    factory: &F,
    request: &[u8],
) {
    let mut port = factory.build(factory.transaction_input(&[]), BUDGET);
    match port.stage(Waterline(BUDGET), request, &RefusingResolver) {
        Ok(EffectOutcome::Terminated { .. }) => {
            panic!("unresolvable material must not produce a staged result");
        }
        Ok(EffectOutcome::Rejected { .. } | EffectOutcome::OutOfGas { .. }) | Err(_) => {}
    }
}

fn interpreter_out_of_gas_takes_the_direct_path<F: PortFactory>(factory: &F) {
    let mut port = factory.build(factory.transaction_input(&[]), BUDGET);
    port.interpreter_out_of_gas().expect("first signal");
    port.begin_direct_reclaim()
        .expect("interpreter OutOfGas reclaims directly");
    port.finish_vm_reclaim().expect("reclaim completes");
}

fn a_fault_takes_the_direct_path<F: PortFactory>(factory: &F) {
    let mut port = factory.build(factory.transaction_input(&[]), BUDGET);
    port.terminate_on_fault();
    port.terminate_on_fault(); // idempotent
    port.begin_direct_reclaim()
        .expect("a fault reclaims directly");
    port.finish_vm_reclaim().expect("reclaim completes");
}

/// The permit is the only way in after an effect HCALL: the direct path must refuse,
/// because borrowed material may still be live.
fn direct_reclaim_is_refused_after_staging<F: PortFactory>(factory: &F, request: &[u8]) {
    let mut port = factory.build(factory.transaction_input(&[]), BUDGET);
    let _ = port
        .stage(Waterline(BUDGET), request, &resolver())
        .expect("stage");
    assert!(
        port.begin_direct_reclaim().is_err(),
        "direct reclaim must be refused for an effect HCALL path"
    );
}

/// Reclamation is a state, not a moment: finishing without beginning is a fault, and
/// a forged permit is refused.
fn reclaim_must_finish_before_reuse<F: PortFactory>(factory: &F, request: &[u8]) {
    let mut port = factory.build(factory.transaction_input(&[]), BUDGET);
    assert!(
        port.finish_vm_reclaim().is_err(),
        "finishing without beginning must fault"
    );

    let outcome = port
        .stage(Waterline(BUDGET), request, &resolver())
        .expect("stage");
    let EffectOutcome::Terminated { permit, .. } = outcome else {
        panic!("staging must terminate");
    };
    let real = permit;
    let mut foreign_port = factory.build(factory.transaction_input(&[]), BUDGET);
    let foreign_outcome = foreign_port
        .stage(Waterline(BUDGET), request, &resolver())
        .expect("foreign stage");
    let EffectOutcome::Terminated {
        permit: foreign, ..
    } = foreign_outcome
    else {
        panic!("foreign staging must terminate");
    };
    assert!(
        port.begin_vm_reclaim(&foreign).is_err(),
        "a permit issued by another VM must be refused"
    );
    port.begin_vm_reclaim(&real).expect("the real permit works");
}

/// Whatever the answer, work was done, so a cursor comes back — the interpreter
/// updates its balance on every path.
fn every_outcome_reports_a_cursor<F: PortFactory>(factory: &F, request: &[u8]) {
    let mut staged = factory.build(factory.transaction_input(&[]), BUDGET);
    let outcome = staged
        .stage(Waterline(BUDGET), request, &resolver())
        .expect("stage");
    assert!(
        outcome.spent() > GasCursor(0),
        "staging consumed nothing, which cannot be right"
    );

    let mut broke = factory.build(factory.transaction_input(&[]), BUDGET);
    let outcome = broke
        .stage(Waterline(0), request, &resolver())
        .expect("out of gas");
    assert!(
        matches!(outcome, EffectOutcome::OutOfGas { .. }),
        "empty budget"
    );
    // A cursor is a measurement: even the refused path reports what it burned.
    let _ = outcome.spent();
}
