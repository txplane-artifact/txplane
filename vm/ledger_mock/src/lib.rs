//! A ledger that lives entirely in memory, so `TxPlane` runs without a chain.
//!
//! Two implementations of [`ledger_interface`] exist on purpose: the chain's runtime for
//! real transactions, and this one for the CLI, the interpreter's own tests and
//! anyone reading the protocol who does not want a node. It is the default backend of
//! the CLI, which means the ordinary development path exercises the same seam
//! production uses instead of a shortcut that only the CLI understands.
//!
//! It is a *mock*, not a simulation: it settles no fees, writes no state and keeps
//! staged material only until the process exits. What it does reproduce faithfully is
//! the part the interpreter depends on — the lifecycle, the one-shot import, the
//! permit-gated reclaim barrier, and the gas cursor.

#![forbid(unsafe_code)]

use ledger_interface::{
    Borrow, EffectOutcome, EffectSink, GasCursor, ImportOutcome, MaterialResolver, ObjectMaterial,
    ObjectPlane, PortFault, ReclaimAuthority, ReclaimPermit, SpanBorrow, TerminalSignals,
    TransactionImport, VmReclaim, Waterline,
};
use sha2::{Digest, Sha256};
use txplane_abi::suite::stable_v1::effect::{
    EffectStageRequestV1, FailureMaterialV1, validate_effect_stage_request,
    validate_failure_material,
};
use txplane_abi::suite::stable_v1::ledger::{ObjectImportV1, TxExecutionInputHeaderV1};

/// Where a VM is in its life. T4 §7.3 makes reclamation a state rather than a
/// moment, so that a VM cannot be handed out again while material is still borrowed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Lifecycle {
    Running,
    /// Stopped. `staged` records whether an effect HCALL borrowed material, which is
    /// what decides between the permit path and the direct path.
    Terminated {
        staged: bool,
    },
    Reclaiming,
    Reclaimed,
}

/// How a transaction ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalClass {
    /// `HCALL_EFFECT_STAGE`: the contract finished and asked for its effects.
    Staged,
    /// `HCALL_EFFECT_ABORT`: the contract failed in a way it chose to report.
    Aborted,
    /// The interpreter's balance ran out, inside or outside an effect HCALL.
    OutOfGas,
    /// A trusted-implementation fault stopped the VM.
    Faulted,
}

/// What a finished transaction left behind.
#[derive(Clone, Debug)]
pub struct Terminal {
    pub class: TerminalClass,
    /// The request bytes as the kernel presented them.
    pub request: Vec<u8>,
    /// Guest ranges copied out while the views were still live, in declared order.
    pub borrowed: Vec<Vec<u8>>,
    /// A digest over the request and the borrowed material, in order.
    pub receipt: [u8; 32],
    /// The cursor at termination: what chain-side execution consumed.
    pub gas_used: u64,
}

/// One piece of guest-owned material to take, whichever way the request names it.
///
/// Both shapes exist because the material formats name memory two different ways: an
/// object body is on a page span, while a root result, an event's contents and a panic
/// message are at an address inside a view. Keeping them in one list is what lets the
/// staging loop price, take and fail over all of them identically.
#[derive(Clone, Copy, Debug)]
enum Material {
    Range(Borrow),
    Span(SpanBorrow),
}

impl Material {
    /// Bytes this material will cost, before taking it.
    const fn length(self) -> u32 {
        match self {
            Self::Range(borrow) => borrow.length,
            Self::Span(borrow) => borrow.length,
        }
    }

    fn take(
        self,
        resolver: &dyn MaterialResolver,
    ) -> Result<Vec<u8>, ledger_interface::MaterialError> {
        match self {
            Self::Range(borrow) => resolver.resolve(borrow),
            Self::Span(borrow) => resolver.resolve_span(borrow),
        }
    }

    /// How to name this material in a fault message.
    fn describe(self) -> String {
        match self {
            Self::Range(borrow) => format!(
                "view {} address {:#x} len {}",
                borrow.view, borrow.address, borrow.length
            ),
            Self::Span(borrow) => format!(
                "span {} offset {:#x} len {}",
                borrow.span, borrow.offset, borrow.length
            ),
        }
    }
}

/// Everything a success request asks the host to take, in the layout's own order.
///
/// T4 §7.3 orders synchronous staging. The wire format fixes the
/// physical order of the request itself: object materials, then events, then the root
/// result. Taking them in that order means the receipt digest follows the encoding
/// rather than an order this mock invented.
///
/// All of these have to be taken inside this HCALL — §5.4 makes the root result a borrow
/// that expires when the call does, and §7.1 says the same of the object bodies.
fn materials_of(request: &EffectStageRequestV1<'_>) -> Vec<Material> {
    material_regions(
        request
            .object_materials()
            .map(|object| (object.materialization_ref, object.logical_length)),
        request.event_materials().map(|event| {
            [
                (event.topics_address, event.topics_length),
                (event.payload_address, event.payload_length),
            ]
        }),
        &request.root_result,
    )
}

fn material_regions(
    objects: impl Iterator<Item = (u32, u32)>,
    events: impl Iterator<Item = [(u32, u32); 2]>,
    root: &txplane_abi::suite::stable_v1::effect::RootResultMaterialV1,
) -> Vec<Material> {
    let mut materials = Vec::new();
    for (span, logical_length) in objects {
        // A `DELETE` carries no materialization at all, and the shared ABI already forces
        // its handle and length to zero, so it borrows nothing. `CREATE` and `UPDATE`
        // carry exactly `logical_length` bytes: §7.1 keeps tail-page padding out of the
        // ledger, which is why the length comes from the material and not from the span.
        if logical_length != 0 {
            materials.push(Material::Span(SpanBorrow {
                span: span,
                offset: 0,
                length: logical_length,
            }));
        }
    }
    for regions in events {
        // The arena is kernel memory, so these resolve against the kernel's own map.
        for (address, length) in regions {
            if length != 0 {
                materials.push(Material::Range(Borrow {
                    view: 0,
                    address,
                    length,
                }));
            }
        }
    }
    if root.result_length != 0 {
        materials.push(Material::Range(Borrow {
            view: root.root_memory_view_id,
            address: root.result_address,
            length: root.result_length,
        }));
    }
    materials
}

/// The one borrow a failure material can carry.
///
/// Only `FAILURE_USER_PANIC` may name a message. The host must
/// copy it while the source frame's view is still valid.
fn message_borrow_of(material: &FailureMaterialV1) -> Option<Material> {
    (material.message_length != 0).then_some(Material::Range(Borrow {
        view: material.message_memory_view_id,
        address: material.message_address,
        length: material.message_length,
    }))
}

/// What the mock charges. Deliberately crude — the point is that a cursor advances and
/// can cross the waterline, not that these numbers mean anything.
mod cost {
    pub const EFFECT_BASE: u64 = 1_000;
    pub const PER_BORROWED_BYTE: u64 = 1;
}

/// One pre-existing object this ledger imports, and the pages it ended up on.
#[derive(Clone, Debug)]
struct HeldObject {
    host_object_handle: u32,
    layout_ref: u32,
    bytes: Vec<u8>,
    /// Canonical span the interpreter built, once it reports one.
    span: Option<u32>,
}

/// An in-memory ledger for one transaction.
#[derive(Debug)]
pub struct LedgerMock {
    tx_input: Vec<u8>,
    objects: Vec<HeldObject>,
    imported: bool,
    lifecycle: Lifecycle,
    gas_limit: u64,
    gas_used: u64,
    /// The nonce of the permit handed out at termination, so a permit that was never
    /// issued can be told apart from the real one.
    issued_permit: Option<u64>,
    reclaim_authority: ReclaimAuthority,
    terminal: Option<Terminal>,
    hcalls: u64,
}

impl LedgerMock {
    /// A ledger holding `tx_input` for a transaction budgeted at `gas_limit`.
    ///
    /// An empty `tx_input` means there is *no* transaction to serve rather than a
    /// zero-length one: a transaction execution input always carries a header, so zero
    /// bytes cannot be a real one. Such a ledger still accepts effects, which is what
    /// lets a VM run and terminate without a transaction to import.
    #[must_use]
    pub fn new(tx_input: Vec<u8>, gas_limit: u64) -> Self {
        Self::with_objects(tx_input, gas_limit, Vec::new())
    }

    /// A ledger that also imports pre-existing objects, in `ObjectImportRef` order.
    ///
    /// Each entry is `(host_object_handle, layout_ref, bytes)`. Until the interpreter
    /// reports a canonical span for every one of them, the import stays closed
    /// (T4 §4.3).
    #[must_use]
    pub fn with_objects(
        tx_input: Vec<u8>,
        gas_limit: u64,
        objects: Vec<(u32, u32, Vec<u8>)>,
    ) -> Self {
        let objects = objects
            .into_iter()
            .map(|(host_object_handle, layout_ref, bytes)| HeldObject {
                host_object_handle,
                layout_ref,
                bytes,
                span: None,
            })
            .collect();
        Self {
            tx_input,
            objects,
            imported: false,
            lifecycle: Lifecycle::Running,
            gas_limit,
            gas_used: 0,
            issued_permit: None,
            reclaim_authority: ReclaimAuthority::new(),
            terminal: None,
            hcalls: 0,
        }
    }

    /// What the transaction left behind, once it stopped.
    #[must_use]
    pub fn terminal(&self) -> Option<&Terminal> {
        self.terminal.as_ref()
    }

    #[must_use]
    pub const fn gas_used(&self) -> u64 {
        self.gas_used
    }

    #[must_use]
    pub const fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    /// How many ledger HCALLs were served. A cheap way for tests to show that a run
    /// really went through the port.
    #[must_use]
    pub const fn hcalls(&self) -> u64 {
        self.hcalls
    }

    #[must_use]
    pub const fn is_running(&self) -> bool {
        matches!(self.lifecycle, Lifecycle::Running)
    }

    /// Whether the VM has been returned and could be handed out again.
    #[must_use]
    pub const fn is_reclaimed(&self) -> bool {
        matches!(self.lifecycle, Lifecycle::Reclaimed)
    }

    /// Advance the cursor and report whether it crossed `available`.
    ///
    /// The waterline belongs to the interpreter, so this compares against the value it
    /// passed in rather than against any balance of its own; `gas_limit` is kept only
    /// as a second bound for a mock used without an interpreter.
    fn charge(&mut self, amount: u64, available: Waterline) -> bool {
        self.gas_used = self.gas_used.saturating_add(amount);
        let cursor = GasCursor(self.gas_used);
        cursor.crossed(available) || self.gas_used > self.gas_limit
    }

    fn cursor(&self) -> GasCursor {
        GasCursor(self.gas_used)
    }

    /// Take one effect request: price it, resolve its borrows, then stop the VM.
    fn effect(
        &mut self,
        class: TerminalClass,
        available: Waterline,
        request: &[u8],
        resolver: &dyn MaterialResolver,
    ) -> Result<EffectOutcome, PortFault> {
        if !self.is_running() {
            // Both effect operations are non-returning, so there is no guest left to
            // hand a status to; a second one can only be a protocol violation.
            return Err(PortFault::new(format!(
                "effect HCALL on a VM that is {:?}",
                self.lifecycle
            )));
        }
        self.hcalls += 1;

        // Price first. T4 §7.4 keeps OutOfGas out of the borrow window, so the
        // check happens before any guest range is read.
        if self.charge(cost::EFFECT_BASE, available) {
            self.stop(TerminalClass::OutOfGas, Vec::new(), Vec::new());
            return Ok(EffectOutcome::OutOfGas {
                spent: self.cursor(),
            });
        }

        // Decode with the shared ABI. A malformed request from the kernel is a
        // trusted-side fault, not a contract error: fail-stop rather than a status the
        // guest could interpret.
        let borrows = match class {
            TerminalClass::Staged => {
                match validate_effect_stage_request(request).map(|decoded| materials_of(&decoded)) {
                    Ok(materials) => materials,
                    Err(error) => {
                        self.stop(TerminalClass::Faulted, request.to_vec(), Vec::new());
                        return Err(PortFault::new(format!(
                            "malformed effect request: {error:?}"
                        )));
                    }
                }
            }
            _ => match validate_failure_material(request) {
                Ok(material) => message_borrow_of(&material).into_iter().collect(),
                Err(error) => {
                    self.stop(TerminalClass::Faulted, request.to_vec(), Vec::new());
                    return Err(PortFault::new(format!(
                        "malformed failure material: {error:?}"
                    )));
                }
            },
        };

        let mut borrowed = Vec::with_capacity(borrows.len());
        for borrow in borrows {
            if self.charge(
                u64::from(borrow.length()) * cost::PER_BORROWED_BYTE,
                available,
            ) {
                self.stop(TerminalClass::OutOfGas, Vec::new(), Vec::new());
                return Ok(EffectOutcome::OutOfGas {
                    spent: self.cursor(),
                });
            }
            match borrow.take(resolver) {
                Ok(bytes) => borrowed.push(bytes),
                Err(status) => {
                    // Material the interpreter refuses to hand over cannot be staged
                    // partially: §7.3 forbids half a StagedExecutionResult.
                    self.stop(TerminalClass::Faulted, request.to_vec(), borrowed);
                    return Err(PortFault::new(format!(
                        "material at {} is unreadable: {status:?}",
                        borrow.describe()
                    )));
                }
            }
        }

        let permit = self
            .stop(class, request.to_vec(), borrowed)
            .expect("STAGE/ABORT always issue a reclaim permit");
        Ok(EffectOutcome::Terminated {
            permit,
            spent: self.cursor(),
            receipt: self.terminal.as_ref().map_or([0; 32], |it| it.receipt),
        })
    }

    /// Record termination and, for paths that borrowed material, mint the one permit
    /// that unlocks reclamation.
    fn stop(
        &mut self,
        class: TerminalClass,
        request: Vec<u8>,
        borrowed: Vec<Vec<u8>>,
    ) -> Option<ReclaimPermit> {
        let staged = matches!(class, TerminalClass::Staged | TerminalClass::Aborted);
        let mut digest = Sha256::new();
        digest.update(&request);
        for material in &borrowed {
            digest.update(material);
        }
        let receipt: [u8; 32] = digest.finalize().into();

        self.terminal = Some(Terminal {
            class,
            request,
            borrowed,
            receipt,
            gas_used: self.gas_used,
        });
        self.lifecycle = Lifecycle::Terminated { staged };

        if staged {
            // A nonce derived from the run, so a permit the mock never issued is
            // distinguishable from the real one.
            let nonce = u64::from_le_bytes(receipt[..8].try_into().unwrap_or([0; 8])) | 1;
            self.issued_permit = Some(nonce);
            Some(self.reclaim_authority.issue(nonce))
        } else {
            None
        }
    }
}

impl LedgerMock {
    /// Whether every imported object has canonical pages behind it.
    fn objects_are_bound(&self) -> bool {
        self.objects.iter().all(|object| object.span.is_some())
    }

    /// Write `span` into the encoded input's `ObjectImportV1` record for `index`.
    ///
    /// A span handle is node-local and cannot exist before the interpreter builds the
    /// pages, so an encoded input necessarily leaves a hole where it goes. Filling that
    /// hole belongs to the ledger, because the input is the ledger's and the kernel
    /// reads the handle out of it — and it is done through the ABI's own codec rather
    /// than a field offset restated here.
    ///
    /// Blobs that are not one of our encoded inputs are left alone: the port's contract
    /// suite deliberately runs against opaque bytes, and an implementation that scribbled
    /// into them at a guessed offset would pass the suite while corrupting real inputs.
    fn record_span_in_input(&mut self, index: u32, span: u32) {
        let Some(header) = TxExecutionInputHeaderV1::from_le_bytes(&self.tx_input) else {
            return;
        };
        let (header_size, total_size, object_imports_offset, object_import_count, expected_size) = (
            header.header_size,
            header.total_size,
            header.object_imports_offset,
            header.object_import_count,
            TxExecutionInputHeaderV1::BYTE_LEN,
        );
        if header_size as usize != expected_size
            || total_size as usize != self.tx_input.len()
            || object_imports_offset == 0
            || index >= object_import_count
        {
            return;
        }
        let at = object_imports_offset as usize + index as usize * ObjectImportV1::BYTE_LEN;
        let Some(record) = self
            .tx_input
            .get(at..at + ObjectImportV1::BYTE_LEN)
            .and_then(ObjectImportV1::from_le_bytes)
        else {
            return;
        };
        let filled = ObjectImportV1 {
            page_span_handle: span,
            ..record
        };
        self.tx_input[at..at + ObjectImportV1::BYTE_LEN].copy_from_slice(&filled.to_le_bytes());
    }
}

impl ObjectPlane for LedgerMock {
    fn object_count(&self) -> u32 {
        u32::try_from(self.objects.len()).unwrap_or(u32::MAX)
    }

    fn materialize_object(&self, index: u32) -> Result<ObjectMaterial<'_>, PortFault> {
        let object = self
            .objects
            .get(index as usize)
            .ok_or_else(|| PortFault::new(format!("no object import at index {index}")))?;
        Ok(ObjectMaterial {
            host_object_handle: object.host_object_handle,
            layout_ref: object.layout_ref,
            object_type_id: 1,
            bytes: &object.bytes,
        })
    }

    fn bind_object_span(&mut self, index: u32, span: u32) -> Result<(), PortFault> {
        if span == 0 {
            return Err(PortFault::new(format!(
                "object {index} was bound to span 0, which names no span"
            )));
        }
        let object = self
            .objects
            .get_mut(index as usize)
            .ok_or_else(|| PortFault::new(format!("no object import at index {index}")))?;
        if let Some(existing) = object.span {
            return Err(PortFault::new(format!(
                "object {index} is already on span {existing}"
            )));
        }
        object.span = Some(span);
        self.record_span_in_input(index, span);
        Ok(())
    }

    fn bound_object_span(&self, index: u32) -> Option<u32> {
        self.objects.get(index as usize).and_then(|it| it.span)
    }
}

impl TransactionImport for LedgerMock {
    fn tx_input_len(&self) -> u32 {
        u32::try_from(self.tx_input.len()).unwrap_or(u32::MAX)
    }

    fn can_import(&self) -> bool {
        !self.imported && !self.tx_input.is_empty() && self.is_running() && self.objects_are_bound()
    }

    fn import_tx(&mut self, output_capacity: u32) -> ImportOutcome {
        if self.tx_input.is_empty() {
            return ImportOutcome::NoTransaction;
        }
        if !self.objects_are_bound() {
            // Fail closed rather than hand the kernel a span of 0: §4.3 forbids the root
            // contract from running unless every object's pages are fixed, and reporting
            // "no transaction" keeps the cause next to the effect.
            return ImportOutcome::NoTransaction;
        }
        if !self.can_import() {
            return ImportOutcome::AlreadyImported;
        }
        let required = self.tx_input_len();
        if output_capacity < required {
            // Reporting the requirement without consuming the attempt is what lets a
            // kernel size its buffer and retry, rather than losing its one input.
            return ImportOutcome::NeedsCapacity { required };
        }
        self.imported = true;
        self.hcalls += 1;
        ImportOutcome::Imported(self.tx_input.clone())
    }
}

impl EffectSink for LedgerMock {
    fn stage(
        &mut self,
        available: Waterline,
        request: &[u8],
        resolver: &dyn MaterialResolver,
    ) -> Result<EffectOutcome, PortFault> {
        self.effect(TerminalClass::Staged, available, request, resolver)
    }

    fn abort(
        &mut self,
        available: Waterline,
        request: &[u8],
        resolver: &dyn MaterialResolver,
    ) -> Result<EffectOutcome, PortFault> {
        self.effect(TerminalClass::Aborted, available, request, resolver)
    }
}

impl TerminalSignals for LedgerMock {
    fn interpreter_out_of_gas(&mut self) -> Result<(), PortFault> {
        if !self.is_running() {
            return Err(PortFault::new(format!(
                "interpreter reported OutOfGas on a VM that is {:?}",
                self.lifecycle
            )));
        }
        self.gas_used = self.gas_limit;
        self.stop(TerminalClass::OutOfGas, Vec::new(), Vec::new());
        Ok(())
    }

    fn terminate_on_fault(&mut self) {
        // Idempotent, and never rewrites a transaction that already ended: a fault
        // arriving after a clean termination must not turn it into a failure.
        if self.is_running() {
            self.stop(TerminalClass::Faulted, Vec::new(), Vec::new());
        }
    }
}

impl VmReclaim for LedgerMock {
    fn begin_vm_reclaim(&mut self, permit: &ReclaimPermit) -> Result<(), PortFault> {
        match self.lifecycle {
            Lifecycle::Terminated { staged: true } => {
                if !self
                    .issued_permit
                    .is_some_and(|nonce| self.reclaim_authority.accepts(permit, nonce))
                {
                    return Err(PortFault::new("reclaim permit was never issued"));
                }
                self.issued_permit = None;
                self.lifecycle = Lifecycle::Reclaiming;
                Ok(())
            }
            other => Err(PortFault::new(format!(
                "permit reclaim on a VM that is {other:?}"
            ))),
        }
    }

    fn begin_direct_reclaim(&mut self) -> Result<(), PortFault> {
        match self.lifecycle {
            Lifecycle::Terminated { staged: false } => {
                self.lifecycle = Lifecycle::Reclaiming;
                Ok(())
            }
            // An effect HCALL borrowed material, so only the permit proves it is safe
            // to tear the VM down.
            other => Err(PortFault::new(format!(
                "direct reclaim on a VM that is {other:?}"
            ))),
        }
    }

    fn finish_vm_reclaim(&mut self) -> Result<(), PortFault> {
        match self.lifecycle {
            Lifecycle::Reclaiming => {
                self.lifecycle = Lifecycle::Reclaimed;
                Ok(())
            }
            other => Err(PortFault::new(format!(
                "finished a reclaim that never began: {other:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ledger_interface::contract::{self, PortFactory};
    use txplane_abi::suite::stable_v1::effect::{
        EffectStageRequestHeaderV1, FAILURE_USER_PANIC, FAILURE_USER_TRAP, INVALID_FRAME_ID,
        INVALID_GRANT_ID, LEDGER_DELETE, LEDGER_UPDATE, ObjectMaterialV1, RootResultMaterialV1,
        encode_effect_stage_into,
    };

    struct Factory;

    impl PortFactory for Factory {
        type Port = LedgerMock;

        fn build(&self, tx_input: Vec<u8>, gas_limit: u64) -> Self::Port {
            LedgerMock::new(tx_input, gas_limit)
        }

        fn build_with_objects(
            &self,
            tx_input: Vec<u8>,
            gas_limit: u64,
            objects: &[&[u8]],
        ) -> Self::Port {
            let held = objects
                .iter()
                .enumerate()
                .map(|(index, bytes)| {
                    // Handles are the host's to invent; distinct ones per object are all
                    // the suite needs.
                    let index = u32::try_from(index).expect("a handful of objects");
                    (0x0B0_0000 + index, 0x1000 + index, bytes.to_vec())
                })
                .collect();
            LedgerMock::with_objects(tx_input, gas_limit, held)
        }
    }

    /// A success request whose root result lies inside the contract suite's mapped page.
    fn request() -> Vec<u8> {
        stage_request_with(
            &[],
            &RootResultMaterialV1 {
                root_memory_view_id: 1,
                result_address: 0x1000,
                result_length: 64,
                ..Default::default()
            },
        )
    }

    /// A failure material carrying a message borrow in the same page.
    fn failure() -> Vec<u8> {
        FailureMaterialV1 {
            kind: FAILURE_USER_PANIC,
            error_code: 7,
            source_frame_id: 1,
            source_contract_handle: 2,
            message_memory_view_id: 1,
            message_address: 0x1000,
            message_length: 16,
            reserved: 0,
        }
        .to_le_bytes()
        .to_vec()
    }

    #[test]
    fn the_mock_satisfies_the_port_contract() {
        contract::verify(&Factory, &request(), &failure());
    }

    /// An empty root result borrows nothing, so the resolver is never consulted — the
    /// shape a transaction that returns no bytes produces (T3 §4.4 allows it).
    #[test]
    fn an_empty_root_result_borrows_nothing() {
        let bytes = stage_request_with(&[], &RootResultMaterialV1::default());

        let mut ledger = LedgerMock::new(b"tx".to_vec(), 10_000);
        let outcome = ledger
            .stage(Waterline(10_000), &bytes, &contract::RefusingResolver)
            .expect("no borrow means the resolver is never consulted");
        assert!(matches!(outcome, EffectOutcome::Terminated { .. }));
        let terminal = ledger.terminal().expect("a terminal result");
        assert_eq!(terminal.class, TerminalClass::Staged);
        assert!(terminal.borrowed.is_empty());
    }

    /// A non-panic failure may not carry a message, so the shared ABI refuses it and the
    /// mock fail-stops rather than staging a material it cannot trust.
    #[test]
    fn a_trap_that_carries_a_message_is_a_fault() {
        let mut ledger = LedgerMock::new(b"tx".to_vec(), 10_000);
        let material = FailureMaterialV1 {
            kind: FAILURE_USER_TRAP,
            ..FailureMaterialV1::from_le_bytes(&failure()).expect("valid panic material")
        };
        let fault = ledger
            .abort(
                Waterline(10_000),
                &material.to_le_bytes(),
                &contract::RefusingResolver,
            )
            .expect_err("a malformed failure material must fail-stop");
        assert!(fault.0.contains("malformed failure material"), "{fault}");
    }

    #[test]
    fn a_truncated_request_is_a_fault() {
        let mut truncated = request();
        truncated.truncate(truncated.len() - 1);

        let mut ledger = LedgerMock::new(b"tx".to_vec(), 10_000);
        let fault = ledger
            .stage(Waterline(10_000), &truncated, &contract::RefusingResolver)
            .expect_err("a malformed request must fail-stop");
        assert!(fault.0.contains("malformed"), "{fault}");
        // Fail-stop still leaves a reclaimable VM, on the direct path.
        assert_eq!(
            ledger.terminal().map(|terminal| terminal.class),
            Some(TerminalClass::Faulted)
        );
        ledger
            .begin_direct_reclaim()
            .expect("a faulted VM reclaims");
    }

    #[test]
    fn borrowed_material_is_copied_before_reclamation() {
        let mut ledger = LedgerMock::new(b"tx".to_vec(), 10_000);
        let source = contract::FlatResolver {
            bytes: (0..0x2000u32)
                .map(|index| u8::try_from(index & 0xFF).expect("masked to a byte"))
                .collect(),
            ..contract::FlatResolver::default()
        };
        let outcome = ledger
            .stage(Waterline(10_000), &request(), &source)
            .expect("stage");
        let EffectOutcome::Terminated {
            permit,
            spent,
            receipt,
        } = outcome
        else {
            panic!("staging terminates");
        };

        let terminal = ledger.terminal().expect("a terminal result");
        assert_eq!(receipt, terminal.receipt);
        assert_eq!(terminal.borrowed.len(), 1);
        assert_eq!(terminal.borrowed[0].len(), 64);
        assert_eq!(terminal.borrowed[0][0], 0x00, "0x1000 & 0xFF");
        assert_eq!(spent, GasCursor(cost::EFFECT_BASE + 64));

        ledger.begin_vm_reclaim(&permit).expect("reclaim");
        ledger.finish_vm_reclaim().expect("reclaim completes");
        assert!(ledger.is_reclaimed());
        // The material outlives the VM because it was copied, not referenced.
        assert_eq!(ledger.terminal().expect("terminal").borrowed[0].len(), 64);
    }

    #[test]
    fn a_fault_after_a_clean_termination_does_not_rewrite_it() {
        let mut ledger = LedgerMock::new(b"tx".to_vec(), 10_000);
        let _ = ledger
            .stage(Waterline(10_000), &request(), &contract_resolver())
            .expect("stage");
        ledger.terminate_on_fault();
        assert_eq!(
            ledger.terminal().map(|terminal| terminal.class),
            Some(TerminalClass::Staged),
            "a late fault must not turn a finished transaction into a failure"
        );
    }

    #[test]
    fn the_waterline_beats_the_mock_own_limit() {
        // The interpreter is the single authority: a generous local limit does not let
        // a call proceed past what the interpreter says is left.
        let mut ledger = LedgerMock::new(b"tx".to_vec(), u64::MAX);
        let outcome = ledger
            .stage(Waterline(10), &request(), &contract_resolver())
            .expect("out of gas is not a fault");
        assert!(matches!(outcome, EffectOutcome::OutOfGas { .. }));
        assert_eq!(
            ledger.terminal().map(|terminal| terminal.class),
            Some(TerminalClass::OutOfGas)
        );
    }

    fn contract_resolver() -> contract::FlatResolver {
        contract::FlatResolver {
            bytes: vec![0x5A; 0x2000],
            ..contract::FlatResolver::default()
        }
    }

    /// Build a success request carrying `objects` and `root`, with no epochs or events.
    ///
    /// The offsets are derived here rather than restated, and the result is handed
    /// straight to the shared ABI's validator — so a fixture that disagreed with the
    /// canonical layout would fail on itself instead of proving something false.
    fn stage_request_with(objects: &[ObjectMaterialV1], root: &RootResultMaterialV1) -> Vec<u8> {
        let mut bytes = vec![
            0;
            EffectStageRequestHeaderV1::BYTE_LEN
                + objects.len() * ObjectMaterialV1::BYTE_LEN
                + RootResultMaterialV1::BYTE_LEN
        ];
        let length = encode_effect_stage_into(&mut bytes, objects, &[], &[], *root, &[])
            .expect("canonical stable fixture");
        bytes.truncate(length as usize);
        assert!(
            validate_effect_stage_request(&bytes).is_ok(),
            "the fixture itself must be a canonical request"
        );
        bytes
    }

    /// One modified pre-existing object, whose body sits on span `span`.
    fn updated_object(object_id: u32, span: u32, logical_length: u32) -> ObjectMaterialV1 {
        ObjectMaterialV1 {
            object_id,
            operation: LEDGER_UPDATE,
            // An update names an object that already has a type, so restating it is
            // refused by the shared ABI.
            object_type_id: 0,
            materialization_ref: span,
            logical_length,
            write_epoch_first: 0,
            write_epoch_count: 0,
            // Zero is "ownership unchanged", which is what an update of a borrowed
            // object does; the fixtures here never transfer an object.
            ownership_ref: 0,
            lifecycle_grant_id: INVALID_GRANT_ID,
            lifecycle_frame_id: INVALID_FRAME_ID,
        }
    }

    #[test]
    fn stable_object_effects_reject_retired_record_layouts() {
        use txplane_abi::suite::stable_v1::effect as v4;
        let source = contract::FlatResolver {
            bytes: Vec::new(),
            spans: vec![vec![0x2A; 4096]],
        };
        let root = RootResultMaterialV1::default();
        let mut current = vec![0; 256];
        let length = v4::encode_effect_stage_into(
            &mut current,
            &[v4::ObjectMaterialV1 {
                object_id: 0,
                operation: v4::LEDGER_UPDATE,
                materialization_ref: 1,
                logical_length: 12,
                lifecycle_grant_id: v4::INVALID_GRANT_ID,
                lifecycle_frame_id: v4::INVALID_FRAME_ID,
                ..Default::default()
            }],
            &[],
            &[],
            root,
            &[],
        )
        .unwrap();
        current.truncate(length as usize);
        let mut ledger = LedgerMock::new(Vec::new(), 10_000);
        ledger.stage(Waterline(10_000), &current, &source).unwrap();
        assert_eq!(ledger.terminal().unwrap().borrowed, vec![vec![0x2A; 12]]);
        // Reconstruct the retired 32-byte object record as negative bytes only.
        // Keep its header self-consistent; the stable validator must reject the
        // missing lifecycle fields, not just a stale total_size.
        let mut header = EffectStageRequestHeaderV1::from_le_bytes(&current).unwrap();
        let mut legacy = current.clone();
        let removed = ObjectMaterialV1::BYTE_LEN - 32;
        let at = header.object_materials_offset as usize + 32;
        legacy.drain(at..at + removed);
        header.total_size -= removed as u32;
        header.root_result_offset -= removed as u32;
        legacy[..EffectStageRequestHeaderV1::BYTE_LEN].copy_from_slice(&header.to_le_bytes());
        let mut truncated = current;
        truncated.pop();
        for wrong_wire in [legacy, truncated] {
            let mut ledger = LedgerMock::new(Vec::new(), 10_000);
            assert!(
                ledger
                    .stage(Waterline(10_000), &wrong_wire, &source)
                    .is_err()
            );
            let terminal = ledger.terminal().unwrap();
            assert_eq!(terminal.class, TerminalClass::Faulted);
            assert!(terminal.borrowed.is_empty());
        }
    }

    /// An object body is taken from its page span, and only `logical_length` of it.
    ///
    /// §7.1: `CREATE`/`UPDATE` carry the current materialization with the body length
    /// strictly equal to `LogicalLength`, and tail-page padding does not enter the
    /// ledger. A span is page-granular, so the padding is always there to be taken by
    /// mistake — this pins that it is not.
    ///
    /// It also pins the order: the wire format puts object materials before the root
    /// result, so that is the order the receipt covers them in.
    #[test]
    fn an_object_body_is_taken_from_its_span_without_the_tail_padding() {
        const BODY: u32 = 12;
        const SPAN: u32 = 1;

        // A whole page behind a 12-byte object: the body, then padding that must not move.
        let mut page = vec![0xEEu8; 0x1000];
        page[..BODY as usize].fill(0x2A);
        let source = contract::FlatResolver {
            bytes: vec![0x5A; 0x2000],
            spans: vec![page],
        };

        let request = stage_request_with(
            &[updated_object(0, SPAN, BODY)],
            &RootResultMaterialV1 {
                root_memory_view_id: 1,
                result_address: 0x1000,
                result_length: 8,
                ..Default::default()
            },
        );

        let mut ledger = LedgerMock::new(b"tx".to_vec(), 10_000);
        let outcome = ledger
            .stage(Waterline(10_000), &request, &source)
            .expect("staging takes both materials");
        assert!(matches!(outcome, EffectOutcome::Terminated { .. }));

        let terminal = ledger.terminal().expect("a terminal result");
        assert_eq!(
            terminal.borrowed.len(),
            2,
            "the object body and the root result are both taken"
        );
        assert_eq!(
            terminal.borrowed[0],
            vec![0x2A; BODY as usize],
            "the object body comes first and stops at logical_length"
        );
        assert_eq!(
            terminal.borrowed[1].len(),
            8,
            "the root result follows, resolved through its view"
        );
        assert_eq!(
            outcome.spent(),
            GasCursor(cost::EFFECT_BASE + u64::from(BODY) + 8),
            "every byte taken is priced, whichever way it was named"
        );
    }

    /// A `DELETE` carries no materialization, so it borrows nothing — a resolver that
    /// refuses every span is never consulted.
    #[test]
    fn a_deleted_object_borrows_no_body() {
        let request = stage_request_with(
            &[ObjectMaterialV1 {
                object_id: 0,
                operation: LEDGER_DELETE,
                object_type_id: 0,
                materialization_ref: 0,
                logical_length: 0,
                write_epoch_first: 0,
                write_epoch_count: 0,
                ownership_ref: 0,
                lifecycle_grant_id: 1,
                lifecycle_frame_id: 0,
            }],
            &RootResultMaterialV1::default(),
        );

        let mut ledger = LedgerMock::new(b"tx".to_vec(), 10_000);
        ledger
            .stage(Waterline(10_000), &request, &contract::RefusingResolver)
            .expect("a delete has no body to take");
        assert!(ledger.terminal().expect("terminal").borrowed.is_empty());
    }

    /// An object body the interpreter cannot reach fail-stops the transaction. §7.3
    /// forbids half a `StagedExecutionResult`, so a span it refuses must stage nothing —
    /// the same rule the root result already follows.
    #[test]
    fn an_object_body_the_interpreter_refuses_fails_closed() {
        let request =
            stage_request_with(&[updated_object(0, 9, 4)], &RootResultMaterialV1::default());

        let mut ledger = LedgerMock::new(b"tx".to_vec(), 10_000);
        let fault = ledger
            .stage(Waterline(10_000), &request, &contract::RefusingResolver)
            .expect_err("an unreadable object body is a trusted-side fault");
        assert!(fault.0.contains("span 9"), "{fault}");
        assert_eq!(
            ledger.terminal().map(|terminal| terminal.class),
            Some(TerminalClass::Faulted)
        );
    }
}
