//! Selected shared Ledger ABI.
//!
//! Wire records, codecs, HCALL identifiers, and fixed addresses are owned by
//! `common/txplane_abi`.  This module is deliberately a pure facade: Kernel
//! runtime projections that are not wire ABI live in [`super::ledger_runtime`].

pub use crate::wire::ledger::*;
