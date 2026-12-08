//! This chain's ledger port, checked against the contract both implementations share.
//!
//! Option B leaves two implementations of one protocol in play: this crate's
//! `LedgerHcallRuntime` and the interpreter's `ledger_mock`. Structural agreement is
//! not enough. Two implementations can share every type and still disagree about *when*
//! an import may succeed or *whether* a rejected call issues a permit, and no positive
//! test catches that — both sides pass their own suites while drifting apart on what to
//! refuse. `ledger_interface::contract::verify` is the one place that pins the shared
//! ordering, so this crate runs it too.

#![cfg(feature = "riscv32-vm")]

use std::cell::RefCell;
use std::rc::Rc;

use ledger_interface::contract::{self, PortFactory};
use txplane_chain::ledger_abi::{
    EffectStageRequestV1, EventMaterialV1, FailureMaterialV1, encode_effect_stage_request,
    encode_failure_material,
};
use txplane_chain::ledger_runtime::LedgerHcallRuntime;
use txplane_chain::vm::LedgerBridge;

/// Where the contract suite's `FlatResolver` has readable bytes: it maps one page of
/// recognisable data at `0x1000` and deliberately leaves page zero unmapped.
const READABLE: u32 = 0x1000;

#[path = "support/stable_ledger_input.rs"]
mod stable_input;

struct ChainPortFactory;

impl PortFactory for ChainPortFactory {
    type Port = LedgerBridge;

    fn transaction_input(&self, objects: &[&[u8]]) -> Vec<u8> {
        stable_input::input(objects)
    }

    fn build(&self, tx_input: Vec<u8>, gas_limit: u64) -> Self::Port {
        self.build_with_objects(tx_input, gas_limit, &[])
    }

    fn build_with_objects(
        &self,
        tx_input: Vec<u8>,
        gas_limit: u64,
        objects: &[&[u8]],
    ) -> Self::Port {
        let mut runtime = LedgerHcallRuntime::new(tx_input, gas_limit);
        runtime.set_object_inputs(
            objects
                .iter()
                .enumerate()
                .map(|(index, bytes)| {
                    // Handles are node-local and opaque to the port; any distinct
                    // non-zero pair will do, and distinctness is what the cases check.
                    let ordinal = u32::try_from(index).expect("a small test fixture") + 1;
                    (ordinal, ordinal + 0x100, (*bytes).to_vec())
                })
                .collect(),
        );
        LedgerBridge::new(Rc::new(RefCell::new(runtime)), 1, 90)
    }
}

/// A well-formed success request for the contract's object-free transactions:
/// one event and a borrowed root result. Object authority and UPDATE body handling
/// are covered by ledger_bridge's contextual materialization tests; the shared
/// port contract here checks termination, borrowing, gas and reclaim ordering.
///
/// Every borrow points into the resolver's mapped page, because the cases that are
/// about gas and permits must not fail for the unrelated reason that a range was
/// unreadable — `unreadable_material_does_not_terminate_successfully` supplies its own
/// refusing resolver when it wants that.
fn stage_request() -> Vec<u8> {
    encode_effect_stage_request(&EffectStageRequestV1 {
        object_materials: Vec::new(),
        ownership_materials: Vec::new(),
        recipient_bytes: Vec::new(),
        write_epochs: Vec::new(),
        event_materials: vec![EventMaterialV1 {
            source_frame_id: 1,
            emitter_contract_handle: 1,
            event_type: 1,
            topics_address: READABLE,
            topics_length: 8,
            payload_address: READABLE + 8,
            payload_length: 16,
        }],
        root_memory_view_id: 0,
        result_address: READABLE + 32,
        result_length: 8,
        object_projections: Vec::new(),
    })
    .expect("the fixture is a well-formed stage request")
}

fn failure_material() -> Vec<u8> {
    encode_failure_material(&FailureMaterialV1 {
        kind: txplane_chain::ledger_abi::FAILURE_USER_PANIC,
        error_code: 7,
        source_frame_id: 1,
        source_contract_handle: 1,
        // A panic message is all-or-nothing: view, address and length must be either
        // wholly absent or wholly present, so a described message needs a real view.
        message_memory_view_id: 1,
        message_address: READABLE,
        message_length: 16,
        reserved: 0,
    })
    .expect("the fixture is a well-formed failure material")
}

#[test]
fn this_chain_satisfies_the_shared_ledger_port_contract() {
    contract::verify(&ChainPortFactory, &stage_request(), &failure_material());
}
