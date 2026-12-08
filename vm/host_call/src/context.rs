//! Context family: intentionally not a host service.
//!
//! `HCALL_CONTEXT` never reaches this crate. T1 §4.3 makes installing a user
//! context an interpreter-private atomic transition — mode, active view, PC and the
//! whole register file change together, and none of it is observable half-done — so
//! the call gate handles it directly and the host table's entry for the id exists
//! only to fail loudly if something ever routes it here.
//!
//! There is therefore nothing to stub: a stand-in here could not switch mode, and
//! anything that could would have to live in the gate anyway.
