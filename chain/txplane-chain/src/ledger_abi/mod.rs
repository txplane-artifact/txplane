//! Ledger import/effect ABI V1.
//!
//! Fixed records, offsets, encoding, and structural validation live in
//! `txplane_abi`. This module keeps the chain's owned construction/materialization
//! aggregates as a compatibility facade.

mod codec;
mod model;

pub use codec::{
    AbiError, FixedWireV1, decode_effect_stage_request, decode_failure_material,
    decode_tx_execution_input, encode_effect_stage_request, encode_failure_material,
    encode_tx_execution_input, validate_effect_stage_request, validate_failure_material,
    validate_tx_execution_input,
};
pub use model::*;
pub use txplane_abi::suite::stable_v1::ledger::{
    LedgerLayoutError, TxExecutionInputPartsV1, bind_object_import_page_span,
    encode_tx_execution_input_into, tx_execution_input_encoded_len,
    validate_tx_execution_input_ready,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use tests::test_input;
