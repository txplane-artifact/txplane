//! Test-only observation of the actual ledger-owned result, before reclamation.
use std::{cell::RefCell, rc::Rc};
use ledger_interface::*;
use ledger_mock::{LedgerMock, Terminal};

pub type ResultProbe = Rc<RefCell<Option<Terminal>>>;

#[derive(Debug)]
pub struct ObservedLedger {
    pub ledger: LedgerMock,
    pub result: ResultProbe,
    pub imported: Rc<RefCell<Vec<Vec<u8>>>>,
}

impl TransactionImport for ObservedLedger {
    fn tx_input_len(&self) -> u32 { self.ledger.tx_input_len() }
    fn can_import(&self) -> bool { self.ledger.can_import() }
    fn import_tx(&mut self, capacity: u32) -> ImportOutcome {
        let outcome = self.ledger.import_tx(capacity);
        if let ImportOutcome::Imported(bytes) = &outcome {
            self.imported.borrow_mut().push(bytes.clone());
        }
        outcome
    }
}
impl ObjectPlane for ObservedLedger {
    fn object_count(&self) -> u32 { self.ledger.object_count() }
    fn materialize_object(&self, index: u32) -> Result<ObjectMaterial<'_>, PortFault> {
        self.ledger.materialize_object(index)
    }
    fn bind_object_span(&mut self, index: u32, span: u32) -> Result<(), PortFault> {
        self.ledger.bind_object_span(index, span)
    }
    fn bound_object_span(&self, index: u32) -> Option<u32> { self.ledger.bound_object_span(index) }
}
impl EffectSink for ObservedLedger {
    fn stage(&mut self, gas: Waterline, request: &[u8], resolver: &dyn MaterialResolver) -> Result<EffectOutcome, PortFault> {
        let outcome = self.ledger.stage(gas, request, resolver);
        *self.result.borrow_mut() = self.ledger.terminal().cloned();
        outcome
    }
    fn abort(&mut self, gas: Waterline, request: &[u8], resolver: &dyn MaterialResolver) -> Result<EffectOutcome, PortFault> {
        let outcome = self.ledger.abort(gas, request, resolver);
        *self.result.borrow_mut() = self.ledger.terminal().cloned();
        outcome
    }
}
impl TerminalSignals for ObservedLedger {
    fn interpreter_out_of_gas(&mut self) -> Result<(), PortFault> { self.ledger.interpreter_out_of_gas() }
    fn terminate_on_fault(&mut self) { self.ledger.terminate_on_fault(); }
}
impl VmReclaim for ObservedLedger {
    fn begin_vm_reclaim(&mut self, permit: &ReclaimPermit) -> Result<(), PortFault> { self.ledger.begin_vm_reclaim(permit) }
    fn begin_direct_reclaim(&mut self) -> Result<(), PortFault> { self.ledger.begin_direct_reclaim() }
    fn finish_vm_reclaim(&mut self) -> Result<(), PortFault> { self.ledger.finish_vm_reclaim() }
}
